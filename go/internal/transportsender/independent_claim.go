// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/filewitness"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const independentClaimVersion = "fi-independent-sender-claim/1"
const independentClaimMaxMembers=4096
const independentClaimMaxJSON=4*1024*1024

// One claim owner per producer. The claim is immutable, not a receiver ACK,
// and is stored outside the active producer spool and generation queue.
type IndependentClaim struct{
 Version string
 SourceID string
 ProducerSpool string
 GenerationID string
 Members []IndependentSnapshotProof
 // Omit false to preserve exact legacy claim digests and replay identity.
 DirectPool bool `json:",omitempty"`
}

func independentClaimSHA(s string)bool{
 b,err:=hex.DecodeString(s)
 return err==nil&&len(b)==32&&strings.ToLower(s)==s
}
func independentClaimSafeID(s string)bool{
 if len(s)==0||len(s)>160{return false}
 for _,r:=range s{
  if !((r>='a'&&r<='z')||(r>='A'&&r<='Z')||(r>='0'&&r<='9')||r=='-'||r=='.'||r=='_'){return false}
 }
 return s!="."&&s!=".."&&strings.TrimRight(s,".")==s
}
func (c IndependentClaim) validate()error{
 if c.Version!=independentClaimVersion||c.SourceID==""||!filepath.IsAbs(c.ProducerSpool)||!independentClaimSafeID(c.GenerationID)||
  len(c.Members)==0||len(c.Members)>independentClaimMaxMembers{
  return errors.New("invalid FI independent claim identity or member count")
 }
 seen:=map[string]bool{}
 for _,m:=range c.Members{
  key:=strings.ToLower(m.BatchID)
  if !independentClaimSafeID(m.BatchID)||seen[key]||!independentClaimSHA(m.DataSHA256)||
   !independentClaimSHA(m.ManifestSHA256)||m.DataBytes<=0||m.RecordCount<=0{
   return errors.New("invalid or duplicate FI independent claim member")
  }
  seen[key]=true
 }
 return nil
}

func readIndependentClaimMember(path string)(IndependentSnapshotProof,error){
 f,err:=openIndependentSnapshotFile(path)
 if err!=nil{return IndependentSnapshotProof{},err}
 const limit=1024*1024
 data,readErr:=io.ReadAll(io.LimitReader(f,limit+1))
 closeErr:=f.Close()
 if err:=errors.Join(readErr,closeErr);err!=nil{return IndependentSnapshotProof{},err}
 if len(data)>limit{return IndependentSnapshotProof{},errors.New("FI claim manifest too large")}
 m,err:=spool.DecodeManifest(strings.NewReader(string(data)))
 if err!=nil{return IndependentSnapshotProof{},err}
 if !independentClaimSafeID(m.BatchID)||filepath.Base(path)!="batch-"+m.BatchID+".manifest.json"{
  return IndependentSnapshotProof{},errors.New("FI claim manifest name/identity mismatch")
 }
 digest:=sha256.Sum256(data)
 return IndependentSnapshotProof{BatchID:m.BatchID,DataSHA256:m.DataSHA256,ManifestSHA256:hex.EncodeToString(digest[:]),DataBytes:m.DataBytes,RecordCount:m.RecordCount},nil
}

func independentClaimDir(root string)string{return filepath.Join(root,"active-claim")}
func verifyIndependentClaimSource(c IndependentClaim,source string)error{
 physical,err:=spool.PhysicalSpoolDir(source)
 if err!=nil{return err}
 if physical!=c.ProducerSpool{return errors.New("FI claim producer spool identity conflict")}
 return nil
}
func verifyIndependentClaimRoots(source,root string)error{
 if !filepath.IsAbs(source)||!filepath.IsAbs(root){return errors.New("FI claim requires absolute roots")}
 for _,p:=range []string{source,root}{
  info,err:=os.Lstat(p)
  if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return fmt.Errorf("FI claim root is not an established real directory: %q",p)}
 }
 for _,pair:=range [][2]string{{source,root},{root,source}}{
  rel,err:=filepath.Rel(pair[0],pair[1])
  if err!=nil{return err}
  if rel=="."||(!filepath.IsAbs(rel)&&rel!=".."&&!strings.HasPrefix(rel,".."+string(filepath.Separator))){return errors.New("FI claim roots overlap")}
 }
 return nil
}

func writeIndependentClaimIntent(dir string,c IndependentClaim)error{
 raw,err:=json.Marshal(c)
 if err!=nil{return err}
 if len(raw)>independentClaimMaxJSON{return errors.New("FI claim intent exceeds bound")}
 f,err:=os.OpenFile(filepath.Join(dir,"intent.json"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return err}
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){_ =f.Close();return errors.Join(err,io.ErrShortWrite)}
 return errors.Join(f.Sync(),f.Close())
}

func loadIndependentClaimIntent(dir string)(IndependentClaim,error){
 f,err:=openIndependentSnapshotFile(filepath.Join(dir,"intent.json"))
 if err!=nil{return IndependentClaim{},err}
 raw,e:=io.ReadAll(io.LimitReader(f,independentClaimMaxJSON+1))
 if err:=errors.Join(e,f.Close());err!=nil{return IndependentClaim{},err}
 if len(raw)>independentClaimMaxJSON{return IndependentClaim{},errors.New("FI claim intent exceeds bound")}
 dec:=json.NewDecoder(strings.NewReader(string(raw)));dec.DisallowUnknownFields()
 var c IndependentClaim
 if err:=dec.Decode(&c);err!=nil{return c,err}
 var extra any
 if err:=dec.Decode(&extra);err!=io.EOF{return c,errors.New("FI claim intent has trailing data")}
 return c,c.validate()
}

// BeginIndependentClaim persists exact membership and one generation ID
// before copying any data. Caller supplies only producer-released manifests,
// owns the single sender lane, and has already checked native ACLs/identity.
// A surviving claim always wins over a fresh discovery; no second generation
// can be assigned while the first claim exists.
func BeginIndependentClaim(ctx context.Context,source,root,sourceID string,manifests []string,maxDataBytes uint64)(IndependentClaim,error){
 return beginIndependentClaimAccounted(ctx,source,root,sourceID,manifests,maxDataBytes,nil)
}
func beginIndependentClaimAccounted(ctx context.Context,source,root,sourceID string,manifests []string,maxDataBytes uint64,a *IndependentWorkingAccounting)(IndependentClaim,error){
 return beginIndependentClaimFrom(ctx,source,root,source,sourceID,manifests,maxDataBytes,a)
}

// The release source is the original producer's admitted working spool.
// Payload identity remains bound to its actual physical spool in the intent.
func beginIndependentClaimFrom(ctx context.Context,source,root,releaseSource,sourceID string,manifests []string,maxDataBytes uint64,a *IndependentWorkingAccounting)(result IndependentClaim,retErr error){
 if ctx==nil||sourceID==""||maxDataBytes==0||!filepath.IsAbs(releaseSource){return IndependentClaim{},errors.New("FI claim requires context, source and bound")}
 if err:=ctx.Err();err!=nil{return IndependentClaim{},err}
 if err:=verifyIndependentClaimRoots(source,root);err!=nil{return IndependentClaim{},err}
 active:=independentClaimDir(root)
 if _,err:=os.Lstat(active);err==nil{
  c,err:=loadIndependentClaimIntent(active)
  if err==nil&&c.SourceID!=sourceID{err=errors.New("FI claim source identity conflict")}
  if err==nil{err=verifyIndependentClaimSource(c,source)}
  return c,err
 }else if !errors.Is(err,os.ErrNotExist){return IndependentClaim{},err}
 if len(manifests)==0||len(manifests)>independentClaimMaxMembers{return IndependentClaim{},errors.New("FI claim member count outside bound")}
 id,err:=transportgeneration.NewGenerationID()
 if err!=nil{return IndependentClaim{},err}
 physical,err:=spool.PhysicalSpoolDir(source)
 if err!=nil{return IndependentClaim{},err}
 c:=IndependentClaim{Version:independentClaimVersion,SourceID:sourceID,ProducerSpool:physical,GenerationID:id,DirectPool:a!=nil&&a.DirectPool}
 // The sender has read-only access to this producer-owned catalog.
 // A finalized manifest is not by itself eligible for delivery.
 released,err:=spool.ReadCheckpointReleases(filepath.Join(filepath.Dir(releaseSource),"release"))
 if err!=nil{return IndependentClaim{},fmt.Errorf("read exact producer checkpoint releases: %w",err)}
 var bytes uint64
 for _,path:=range manifests{
  if err:=ctx.Err();err!=nil{return IndependentClaim{},err}
  // The spool writer returns a kernel-normalized physical path, while
  // configuration can contain a different casing or a native short name.
  // Compare directory objects, not lexical spelling. Reject a reparse
  // final component; full native ancestry admission remains mandatory.
  sourceInfo,err:=filewitness.Lstat(source)
  if err!=nil{return IndependentClaim{},err}
  parentInfo,err:=filewitness.Lstat(filepath.Dir(path))
  if err!=nil{return IndependentClaim{},err}
  if !parentInfo.IsDir()||parentInfo.Mode()&os.ModeSymlink!=0||
   !os.SameFile(sourceInfo,parentInfo){return IndependentClaim{},errors.New("FI claim manifest outside exact producer spool")}
  m,err:=readIndependentClaimMember(path)
  if err!=nil{return IndependentClaim{},err}
  expected:=spool.ReleasedBatch{BatchID:m.BatchID,ManifestSHA256:m.ManifestSHA256,DataSHA256:m.DataSHA256,RecordCount:m.RecordCount}
  committed,ok:=released[strings.ToLower(m.BatchID)]
  if !ok||committed!=expected{return IndependentClaim{},errors.New("FI sender cannot claim a batch without its exact durable producer checkpoint release")}
  if uint64(m.DataBytes)>maxDataBytes-bytes{return IndependentClaim{},errors.New("FI claim data budget exceeded")}
  bytes+=uint64(m.DataBytes);c.Members=append(c.Members,m)
 }
 if err:=c.validate();err!=nil{return IndependentClaim{},err}
 var staging string
 if a!=nil{
  if err:=a.validate();err!=nil{return IndependentClaim{},err}
  raw,err:=json.Marshal(c)
  if err!=nil||len(raw)==0||len(raw)>independentClaimMaxJSON{return IndependentClaim{},errors.Join(err,errors.New("FI claim intent exceeds bound"))}
  peak:=uint64(len(raw))
  finish,err:=a.Reserve(peak)
  if err!=nil{return IndependentClaim{},err}
  if finish==nil{return IndependentClaim{},errors.Join(errors.New("FI claim intent reservation missing settlement"),a.Poison())}
  defer func(){
   retErr=settleSenderWorking(a,finish,0,peak,func()(uint64,error){
    activeBytes,err:=senderPrivateFootprint(active)
    if err!=nil{return 0,err}
    if staging==""{return activeBytes,nil}
    tempBytes,err:=senderPrivateFootprint(staging)
    if err!=nil||tempBytes>^uint64(0)-activeBytes{return 0,errors.Join(err,errors.New("FI claim intent footprint invalid"))}
    return activeBytes+tempBytes,nil
   },retErr)
  }()
 }
 staging,err=os.MkdirTemp(root,".claim-intent-")
 if err!=nil{return IndependentClaim{},err}
 // Do not delete failed private work. It never supplies a valid claim
 // unless the exact intent directory has been durably promoted.
 if err:=writeIndependentClaimIntent(staging,c);err!=nil{return IndependentClaim{},err}
 if err:=publishGenerationDirectory(staging,active);err!=nil{return IndependentClaim{},err}
 return c,nil
}

func verifyIndependentClaimSnapshot(dir string,c IndependentClaim)error{
 entries,err:=os.ReadDir(dir)
 if err!=nil{return err}
 if len(entries)!=2*len(c.Members){return errors.New("FI claim snapshot has unexpected/missing artifacts")}
 for _,m:=range c.Members{
  path:=filepath.Join(dir,"batch-"+m.BatchID+".manifest.json")
  read,err:=readIndependentClaimMember(path)
  if err!=nil{return err}
  if read!=m{return errors.New("FI claim snapshot manifest differs from exact intent")}
  v,err:=spool.VerifyManifest(path)
  if err!=nil{return err}
  if !v.Verified||v.Manifest.DataSHA256!=m.DataSHA256||v.Manifest.RecordCount!=m.RecordCount||
   v.Manifest.DataBytes!=m.DataBytes{return errors.New("FI claim snapshot data differs from exact intent")}
 }
 return nil
}

// RecoverIndependentClaimSnapshot reuses the stable claim ID. An interrupted
// private copy is preserved and retried; a completed snapshot is reverified
// without requiring source rereads. No producer files are removed, and no
// transport generation is published here.
func RecoverIndependentClaimSnapshot(ctx context.Context,source,root,sourceID string)(IndependentClaim,string,error){
 if ctx==nil{return IndependentClaim{},"",errors.New("FI claim context required")}
 if err:=ctx.Err();err!=nil{return IndependentClaim{},"",err}
 if err:=verifyIndependentClaimRoots(source,root);err!=nil{return IndependentClaim{},"",err}
 active:=independentClaimDir(root)
 c,err:=loadIndependentClaimIntent(active)
 if err!=nil{return c,"",err}
 if c.SourceID!=sourceID{return c,"",errors.New("FI claim source identity conflict")}
 if err:=verifyIndependentClaimSource(c,source);err!=nil{return c,"",err}
 snapshot:=filepath.Join(active,"snapshot")
 if info,err:=os.Lstat(snapshot);err==nil{
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return c,"",errors.New("FI claim snapshot is not a real directory")}
  if err:=verifyIndependentClaimSnapshot(snapshot,c);err!=nil{return c,"",err}
  return c,snapshot,nil
 }else if !errors.Is(err,os.ErrNotExist){return c,"",err}
 attempt,err:=os.MkdirTemp(active,".snapshot-attempt-")
 if err!=nil{return c,"",err}
 for _,m:=range c.Members{
  if err:=ctx.Err();err!=nil{return c,"",err}
  path:=filepath.Join(source,"batch-"+m.BatchID+".manifest.json")
  read,err:=readIndependentClaimMember(path)
  if err!=nil{return c,"",err}
  if read!=m{return c,"",errors.New("FI original publication changed since claim intent")}
  proof,err:=SnapshotIndependentPublishedBatch(ctx,path,attempt)
  if err!=nil{return c,"",err}
  if proof!=m{return c,"",errors.New("FI snapshot proof conflicts with claim intent")}
 }
 if err:=verifyIndependentClaimSnapshot(attempt,c);err!=nil{return c,"",err}
 if err:=publishGenerationDirectory(attempt,snapshot);err!=nil{return c,"",err}
 return c,snapshot,nil
}
