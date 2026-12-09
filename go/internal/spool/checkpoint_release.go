// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "sort"
 "strings"
)

const MaxCheckpointReleaseMembers=4096
const checkpointReleaseVersion="fi-producer-checkpoint-release/1"
const maxCheckpointReleaseBytes=4*1024*1024

// ReleasedBatch is an exact producer checkpoint reference, not a receipt from
// the receiver. No path outside the producer's published spool is represented.
type ReleasedBatch struct{
 BatchID string `json:"batch_id"`
 ManifestSHA256 string `json:"manifest_sha256"`
 DataSHA256 string `json:"data_sha256"`
 RecordCount int `json:"record_count"`
}
type checkpointRelease struct{
 Version string `json:"version"`
 Members []ReleasedBatch `json:"members"`
}

func ReleasedBatchReference(manifestPath,manifestSHA,dataSHA string,records int)(ReleasedBatch,error){
 name:=filepath.Base(manifestPath)
 if !strings.HasPrefix(name,"batch-")||!strings.HasSuffix(name,".manifest.json"){
  return ReleasedBatch{},errors.New("FI release reference is not a manifest")
 }
 r:=ReleasedBatch{BatchID:strings.TrimSuffix(strings.TrimPrefix(name,"batch-"),".manifest.json"),
 ManifestSHA256:manifestSHA,DataSHA256:dataSHA,RecordCount:records}
 return r,r.validate()
}
func (r ReleasedBatch)validate()error{
 if len(r.BatchID)==0||len(r.BatchID)>160||r.RecordCount<=0||
 !validSHA256(r.ManifestSHA256)||!validSHA256(r.DataSHA256)||
 strings.ToLower(r.ManifestSHA256)!=r.ManifestSHA256||strings.ToLower(r.DataSHA256)!=r.DataSHA256{
  return errors.New("invalid FI release member")
 }
 for _,c:=range r.BatchID{
  if !((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='.'||c=='_'){
   return errors.New("unsafe FI release batch identity")
  }
 }
 if r.BatchID=="."||r.BatchID==".."||strings.HasSuffix(r.BatchID,"."){return errors.New("ambiguous FI release batch identity")}
 return nil
}
// ReleaseMembershipBytesBound bounds the JSON array for a known number
// of valid members without allocating an array of maximum-sized objects.
// All accepted identity characters are JSON-safe ASCII.
func ReleaseMembershipBytesBound(count int)(uint64,error){
 if count<0||count>MaxCheckpointReleaseMembers{return 0,ErrReservedGroupTooLarge}
 if count==0{return 2,nil}
 maximum:=ReleasedBatch{BatchID:strings.Repeat("a",160),ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("a",64),RecordCount:int(^uint(0)>>1)}
 raw,err:=json.Marshal(maximum)
 if err!=nil{return 0,err}
 return uint64(2+count*len(raw)+count-1),nil
}

func releaseReservationBound(count int)(uint64,error){
 if count==0{return 0,nil}
 members,err:=ReleaseMembershipBytesBound(count)
 if err!=nil{return 0,err}
 empty,err:=json.Marshal(checkpointRelease{Version:checkpointReleaseVersion})
 if err!=nil{return 0,err}
 bound:=uint64(len(empty))+members
 if bound>maxCheckpointReleaseBytes{return 0,ErrReservedGroupTooLarge}
 return bound,nil
}

func releaseEncoding(members []ReleasedBatch)([]byte,string,error){
 if len(members)==0||len(members)>MaxCheckpointReleaseMembers{return nil,"",errors.New("invalid FI checkpoint release member count")}
 ordered:=append([]ReleasedBatch(nil),members...)
 sort.Slice(ordered,func(i,j int)bool{return strings.ToLower(ordered[i].BatchID)<strings.ToLower(ordered[j].BatchID)})
 for i,m:=range ordered{
  if err:=m.validate();err!=nil{return nil,"",err}
  if i>0&&strings.EqualFold(ordered[i-1].BatchID,m.BatchID){return nil,"",errors.New("duplicate FI release member")}
 }
 raw,err:=json.Marshal(checkpointRelease{Version:checkpointReleaseVersion,Members:ordered})
 if err!=nil{return nil,"",err}
 if len(raw)>maxCheckpointReleaseBytes{return nil,"",errors.New("FI checkpoint release too large")}
 digest:=sha256.Sum256(raw)
 return raw,"release-"+hex.EncodeToString(digest[:])+".json",nil
}
func readReleaseFile(path string)([]byte,error){
 info,err:=os.Lstat(path)
 if err!=nil{return nil,err}
 if !info.Mode().IsRegular()||info.Size()>maxCheckpointReleaseBytes{return nil,errors.New("FI checkpoint release is not a bounded regular file")}
 f,err:=os.Open(path)
 if err!=nil{return nil,err}
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(info,opened){_ =f.Close();return nil,errors.New("FI release object changed")}
 raw,readErr:=io.ReadAll(io.LimitReader(f,maxCheckpointReleaseBytes+1))
 if err:=errors.Join(readErr,f.Close());err!=nil{return nil,err}
 if len(raw)>maxCheckpointReleaseBytes{return nil,errors.New("FI checkpoint release too large")}
 return raw,nil
}
func verifyReleaseDirectory(dir string)error{
 if !filepath.IsAbs(dir){return errors.New("FI release directory must be absolute")}
 info,err:=os.Lstat(dir)
 if err!=nil{return err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return errors.New("FI release directory must be an installed real directory")}
 return nil
}

// PublishCheckpointRelease is called ONLY after the owning producer's
// durable checkpoint commits. A single immutable group covers all new
// batches in that checkpoint; there is no per-record or per-batch fsync.
// Recovery can repeat this operation without changing its identity.
// The caller must prove native producer ownership of dir beforehand.
func PublishCheckpointRelease(dir string,members []ReleasedBatch)error{
 if len(members)==0{return nil}
 if err:=verifyReleaseDirectory(dir);err!=nil{return err}
 raw,name,err:=releaseEncoding(members)
 if err!=nil{return err}
 path:=filepath.Join(dir,name)
 if old,err:=readReleaseFile(path);err==nil{
  if string(old)!=string(raw){return errors.New("FI checkpoint release identity conflict")}
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 f,err:=os.CreateTemp(dir,".release-open-")
 if err!=nil{return err}
 temporary:=f.Name()
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){_ =f.Close();return errors.Join(err,io.ErrShortWrite)}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 if err:=durableRename(temporary,path);err!=nil{
  if old,readErr:=readReleaseFile(path);readErr==nil&&string(old)==string(raw){return nil}
  return err
 }
 return nil
}

// ReadCheckpointReleases supplies exact released membership to the sender.
// Open artifacts remain invisible. Duplicate exact references are legal
// after checkpoint replay; conflicting references fail the producer lane.
func ReadCheckpointReleases(dir string)(map[string]ReleasedBatch,error){
 if err:=verifyReleaseDirectory(dir);err!=nil{return nil,err}
 out:=map[string]ReleasedBatch{}
 f,err:=os.Open(dir)
 if err!=nil{return nil,err}
 defer f.Close()
 for{
  entries,readErr:=f.ReadDir(256)
  for _,entry:=range entries{
   if strings.HasPrefix(entry.Name(),".release-open-"){continue}
   // The USN lane separately validates its exact native admission
   // proof before rollover. Neither the independent nor bounded proof
   // is a checkpoint release or grants eligibility to a batch.
   switch entry.Name(){
   case "native-source-attestation.json","bounded-native-source-attestation.json":
    continue
   }
   if !strings.HasPrefix(entry.Name(),"release-")||!strings.HasSuffix(entry.Name(),".json"){
    return nil,fmt.Errorf("unexpected FI release artifact %q",entry.Name())
   }
   raw,err:=readReleaseFile(filepath.Join(dir,entry.Name()))
   if err!=nil{return nil,err}
   var group checkpointRelease
   dec:=json.NewDecoder(strings.NewReader(string(raw)));dec.DisallowUnknownFields()
   if err:=dec.Decode(&group);err!=nil{return nil,err}
   expected,name,err:=releaseEncoding(group.Members)
   if err!=nil{return nil,err}
   if group.Version!=checkpointReleaseVersion||name!=entry.Name()||string(expected)!=string(raw){
    return nil,errors.New("FI release group identity/bytes differ")
   }
   for _,m:=range group.Members{
    key:=strings.ToLower(m.BatchID)
    if prior,ok:=out[key];ok&&prior!=m{return nil,errors.New("FI release batch identity conflict")}
    out[key]=m
   }
  }
  if readErr==io.EOF{return out,nil}
  if readErr!=nil{return nil,readErr}
 }
}

// ConfiguredCheckpointRelease is deliberately inactive for the installed
// legacy single-spool policy. Independent runtime must configure an
// explicitly verified release directory before any producer starts.
func ConfiguredCheckpointRelease(members []ReleasedBatch)error{
 if accountedLaneMode(){return errors.New("FI bounded checkpoint release requires explicit source-volume lane")}
 p,ok:=currentPolicy()
 if !ok||p.ReleaseDirectory==""{return nil}
 for len(members)>0{
  n:=len(members);if n>MaxCheckpointReleaseMembers{n=MaxCheckpointReleaseMembers}
  if err:=PublishCheckpointRelease(p.ReleaseDirectory,members[:n]);err!=nil{return err}
  members=members[n:]
 }
 return nil
}
func CheckpointReleaseEnabled()bool{
 if accountedLaneMode(){return true}
 p,ok:=currentPolicy()
 return ok&&p.ReleaseDirectory!=""
}

// CheckpointReleaseForSpool binds release to the same admitted source
// directory used by the writer. In bounded mode a missing or foreign
// route is a hard error, including when membership is empty.
func CheckpointReleaseForSpool(dir string,members []ReleasedBatch)error{
 if lane,active:=configuredAccountedLane(dir);active{
  if lane==nil{return ErrBatchCapacityAuthority}
  return lane.PublishRelease(members)
 }
 // Preserve legacy callers with a single configured policy, without
 // admitting an alternate spool as a source of release membership.
 p,ok:=currentPolicy()
 if !ok||p.ReleaseDirectory==""{return nil}
 if !filepath.IsAbs(dir)||(!strings.EqualFold(filepath.Clean(dir),filepath.Clean(p.Directory))){
  physical,err:=PhysicalSpoolDir(p.Directory)
  if err!=nil||!filepath.IsAbs(dir)||!strings.EqualFold(filepath.Clean(dir),physical){return ErrBatchCapacityAuthority}
 }
 return ConfiguredCheckpointRelease(members)
}

// CheckpointReleaseIdentity derives the exact canonical release file from
// verified checkpoint membership without opening or creating any file.
func CheckpointReleaseIdentity(members []ReleasedBatch)(name,sha string,size uint64,err error){
 raw,name,err:=releaseEncoding(members)
 if err!=nil{return "","",0,err}
 h:=sha256.Sum256(raw)
 return name,hex.EncodeToString(h[:]),uint64(len(raw)),nil
}


// ReadExactCheckpointRelease reads one canonical release object by its
// content-addressed filename. It never scans or mutates the catalog.
func ReadExactCheckpointRelease(dir,name string)([]ReleasedBatch,string,uint64,error){
 if err:=verifyReleaseDirectory(dir);err!=nil{return nil,"",0,err}
 if filepath.Base(name)!=name||len(name)!=len("release-")+64+len(".json")||!strings.HasPrefix(name,"release-")||!strings.HasSuffix(name,".json"){return nil,"",0,errors.New("FI invalid exact release name")}
 raw,err:=readReleaseFile(filepath.Join(dir,name))
 if err!=nil{return nil,"",0,err}
 var group checkpointRelease
 d:=json.NewDecoder(strings.NewReader(string(raw)));d.DisallowUnknownFields()
 if err:=d.Decode(&group);err!=nil{return nil,"",0,err}
 expected,actualName,err:=releaseEncoding(group.Members)
 if err!=nil||group.Version!=checkpointReleaseVersion||actualName!=name||string(expected)!=string(raw){return nil,"",0,errors.Join(err,errors.New("FI exact release content differs"))}
 sum:=sha256.Sum256(raw)
 return group.Members,hex.EncodeToString(sum[:]),uint64(len(raw)),nil
}
