// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/filewitness"
 "context"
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

const independentPoolHandoffVersion="fi-independent-pool-handoff/1"
const poolHandoffName="pool-handoff.json"
const poolSourceRetiredName="pool-source-retired.json"

type independentPoolHandoff struct{
 Version string
 ClaimSHA256 string
 Transfer transportgeneration.TransferResult
}

func readPoolHandoff(path string)(independentPoolHandoff,error){
 var r independentPoolHandoff
 f,err:=openIndependentSnapshotFile(path)
 if err!=nil{return r,err}
 const max=1<<20
 raw,e:=io.ReadAll(io.LimitReader(f,max+1))
 if err:=errors.Join(e,f.Close());err!=nil{return r,err}
 if len(raw)>max{return r,errors.New("FI pool receipt exceeds bound")}
 d:=json.NewDecoder(strings.NewReader(string(raw)));d.DisallowUnknownFields()
 if err:=d.Decode(&r);err!=nil{return r,err}
 var extra any
 if d.Decode(&extra)!=io.EOF{return r,errors.New("FI pool receipt has trailing data")}
 return r,nil
}

func persistPoolHandoff(dir,name string,want independentPoolHandoff)error{
 return persistPoolHandoffAccounted(dir,name,want,nil)
}
func persistPoolHandoffAccounted(dir,name string,want independentPoolHandoff,a *IndependentWorkingAccounting)error{
 path:=filepath.Join(dir,name)
 if prior,err:=readPoolHandoff(path);err==nil{
  if prior!=want{return errors.New("FI pool custody receipt conflict")}
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 raw,err:=json.Marshal(want)
 if err!=nil{return err}
 if len(raw)>1<<20{return errors.New("FI pool receipt exceeds bound")}
 if a!=nil{return persistAccountedSenderReceipt(dir,name,".pool-receipt-open-",raw,a)}
 f,err:=os.CreateTemp(dir,".pool-receipt-open-")
 if err!=nil{return err}
 defer os.Remove(f.Name())
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){return errors.Join(err,f.Close(),io.ErrShortWrite)}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 return publishGenerationDirectory(f.Name(),path)
}

func poolReceiptState(dir,name string,want independentPoolHandoff)(bool,error){
 prior,err:=readPoolHandoff(filepath.Join(dir,name))
 if errors.Is(err,os.ErrNotExist){return false,nil}
 if err!=nil{return false,err}
 if prior!=want{return false,errors.New("FI pool receipt does not match exact sealed claim")}
 return true,nil
}

type poolOriginalArtifact struct{
 name,digest string
 bytes uint64
}

func poolClaimArtifacts(c IndependentClaim)[]poolOriginalArtifact{
 out:=make([]poolOriginalArtifact,0,len(c.Members)*2)
 for _,m:=range c.Members{
  // Manifest must leave producer visibility before its data file.
  out=append(out,poolOriginalArtifact{"batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,0},
   poolOriginalArtifact{"batch-"+m.BatchID+".jsonl",m.DataSHA256,uint64(m.DataBytes)})
 }
 return out
}

func verifyPoolOriginal(path string,a poolOriginalArtifact)(os.FileInfo,error){
 s,err:=inspectRetirementFile(path,"FI pool original")
 if err!=nil{return nil,err}
 if !s.exists{return nil,os.ErrNotExist}
 if a.bytes==0{err=verifyRetirementManifest(path,s.info,a.digest)}else{err=verifyRetirementData(path,s.info,a.bytes,a.digest)}
 return s.info,err
}

func reclaimPoolOriginal(path string,a poolOriginalArtifact)error{
 before,err:=verifyPoolOriginal(path,a)
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 after,err:=filewitness.Lstat(path)
 if err!=nil{return err}
 if !after.Mode().IsRegular()||!os.SameFile(before,after)||before.Size()!=after.Size()||!before.ModTime().Equal(after.ModTime()){
  return errors.New("FI pool original changed before reclamation")
 }
 return os.Remove(path)
}

// reclaimPoolOriginalDirectory removes only reviewed exact claim artifacts.
// Unknown files and reparse points are not recursively deleted. A durable
// retired receipt authorizes missing files on replay of interrupted cleanup.
func reclaimPoolOriginalDirectory(dir string,artifacts []poolOriginalArtifact)error{
 info,err:=os.Lstat(dir)
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return errors.New("FI pool cleanup directory is not real")}
 expected:=map[string]poolOriginalArtifact{}
 for _,a:=range artifacts{expected[a.name]=a}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return err}
 for _,e:=range entries{
  if _,ok:=expected[e.Name()];!ok||!e.Type().IsRegular(){return errors.New("FI pool cleanup contains an unreviewed artifact")}
 }
 for _,a:=range artifacts{
  if err:=reclaimPoolOriginal(filepath.Join(dir,a.name),a);err!=nil{return err}
 }
 return os.Remove(dir)
}

// CommitIndependentPoolHandoff makes the verified compressed pool object
// authoritative before moving or deleting any exact original spool member.
// The caller owns the admitted producer lane, same-volume claim directory
// and native-verified private pool; delivery MUST NOT consume the staged
// pool generation while this transaction is active. This primitive does
// not release the active claim or authorize a delivery worker. A subsequent
// scheduler transaction must publish readiness and close the claim safely.
//
// Two durable receipts distinguish pool admission from completed source
// namespace retirement. No receiver acknowledgement is required. Replay
// verifies the same pool bytes and resumes exactly the same claim; missing
// retired originals are permitted only after source-retired is committed.
func CommitIndependentPoolHandoff(ctx context.Context,source,claimRoot,pool,sourceID string)(TransportGeneration,error){
 return commitIndependentPoolHandoffAccounted(ctx,source,claimRoot,pool,sourceID,nil)
}
func commitIndependentPoolHandoffAccounted(ctx context.Context,source,claimRoot,pool,sourceID string,accounting *IndependentWorkingAccounting)(TransportGeneration,error){
 var zero TransportGeneration
 if ctx==nil||sourceID==""{return zero,errors.New("FI pool handoff requires context and source")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentClaimRoots(source,claimRoot);err!=nil{return zero,err}
 for _,local:=range []string{source,claimRoot}{
  if err:=verifyIndependentPoolRoots(local,pool);err!=nil{return zero,err}
 }
 dir:=independentClaimDir(claimRoot)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,err}
 if c.SourceID!=sourceID{return zero,errors.New("FI pool handoff source identity differs")}
 if err:=verifyIndependentClaimSource(c,source);err!=nil{return zero,err}
 // Legacy acknowledgement-driven retirement and new ownership transfer
 // must never compete for the same active claim.
 if _,err:=os.Lstat(filepath.Join(dir,"acknowledgement.json"));!errors.Is(err,os.ErrNotExist){
  return zero,errors.New("FI pool handoff cannot adopt a legacy acknowledged claim")
 }
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+c.GenerationID))
 if err!=nil{return zero,err}
 if err:=verifyIndependentSealedMembership(ctx,c,p);err!=nil{return zero,err}
 transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
 if err!=nil{return zero,err}
 digest,err:=independentClaimDigest(c)
 if err!=nil{return zero,err}
 receipt:=independentPoolHandoff{Version:independentPoolHandoffVersion,ClaimSHA256:digest,Transfer:transfer}
 admitted,err:=poolReceiptState(dir,poolHandoffName,receipt)
 if err!=nil{return zero,err}
 retired,err:=poolReceiptState(dir,poolSourceRetiredName,receipt)
 if err!=nil{return zero,err}
 if retired&&!admitted{return zero,errors.New("FI source retirement has no pool admission receipt")}
 artifacts:=poolClaimArtifacts(c)
 retiredDir:=filepath.Join(dir,"retired-source")
 if !admitted{
  // Before initial admission, prove the exact signed object from the
  // original claim and prove every source member is still present.
  if !c.DirectPool{
   local,err:=transportgeneration.LoadSealedGeneration(filepath.Join(dir,"sealed","generation-"+c.GenerationID))
   if err!=nil{return zero,err}
   original,err:=transportgeneration.WritePublishedGeneration(io.Discard,local)
   if err!=nil{return zero,err}
   if original!=transfer{return zero,errors.New("FI pool object does not match original signed generation")}
  }else{
   // The direct path already verified the signed canonical membership.
   // Its immutable intent is the authority, not a redundant local copy.
   for _,name:=range []string{"snapshot","sealed"}{
    if _,err:=os.Lstat(filepath.Join(dir,name));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI direct pool claim contains unexpected local copy")}
   }
  }
  if _,err:=os.Lstat(retiredDir);!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI unexpected source retirement before pool admission")}
  for _,a:=range artifacts{
   if err:=ctx.Err();err!=nil{return zero,err}
   if _,err:=verifyPoolOriginal(filepath.Join(source,a.name),a);err!=nil{return zero,err}
  }
  if err:=persistPoolHandoffAccounted(dir,poolHandoffName,receipt,accounting);err!=nil{return zero,err}
 }
 if !retired{
  if err:=os.MkdirAll(retiredDir,0700);err!=nil{return zero,err}
  info,err:=os.Lstat(retiredDir)
  if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI pool retirement directory unavailable")}
  for i:=0;i<len(artifacts);i+=2{
   if err:=ctx.Err();err!=nil{return zero,err}
   var pair [2]independentRetirementArtifact
   for j:=0;j<2;j++{
    a:=artifacts[i+j]
    pair[j],err=prepareIndependentRetirementArtifact(filepath.Join(source,a.name),filepath.Join(retiredDir,a.name),a.digest,a.bytes)
    if err!=nil{return zero,err}
   }
   guard,err:=spool.AcquirePublishBoundaryContext(ctx,source)
   if err!=nil{return zero,err}
   err=func()error{
    for _,a:=range pair{if err:=publishIndependentRetirementArtifact(a);err!=nil{return err}}
    return nil
   }()
   if err:=errors.Join(err,guard.Close());err!=nil{return zero,err}
  }
  if err:=persistPoolHandoffAccounted(dir,poolSourceRetiredName,receipt,accounting);err!=nil{return zero,err}
 }
 // A surviving producer original after the durable namespace transition
 // is contradictory state, never grounds for a second deletion.
 for _,a:=range artifacts{
  if _,err:=os.Lstat(filepath.Join(source,a.name));!errors.Is(err,os.ErrNotExist){
   return zero,fmt.Errorf("FI source artifact still exists or is unproven after retirement: %s",a.name)
  }
 }
 // In delegated mode the authority owns all three working-copy
 // deletions and their exact-once capacity credit. Leave them intact
 // until that operation; ordinary source retirement is only a rename.
 if accounting==nil||accounting.ReclaimWorking==nil{
  if err:=reclaimPoolOriginalDirectory(retiredDir,artifacts);err!=nil{return zero,err}
  if err:=reclaimPoolOriginalDirectory(filepath.Join(dir,"snapshot"),artifacts);err!=nil{return zero,err}
 }
 // The compressed object in the pool is now the only authoritative
 // payload. Keep the local sealed copy for the scheduler's final
 // claim-closure transaction; do not leave it as permanent backlog.
 return TransportGeneration{GenerationID:c.GenerationID,GenerationDir:p.DirectoryPath,Published:p},nil
}
