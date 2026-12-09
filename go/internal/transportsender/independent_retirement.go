// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/filewitness"
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

type independentRetirementArtifact struct{
 original,retired string
 originalInfo os.FileInfo
}
func prepareIndependentRetirementArtifact(original,retired,digest string,bytes uint64)(independentRetirementArtifact,error){
 a:=independentRetirementArtifact{original:original,retired:retired}
 src,err:=inspectRetirementFile(original,"independent source artifact")
 if err!=nil{return a,err}
 dst,err:=inspectRetirementFile(retired,"independent retired artifact")
 if err!=nil{return a,err}
 if src.exists==dst.exists{
  return a,errors.New("independent retirement requires exactly one original or retired artifact")
 }
 path,info:=original,src.info
 if dst.exists{path,info=retired,dst.info}
 if bytes==0{err=verifyRetirementManifest(path,info,digest)}else{err=verifyRetirementData(path,info,bytes,digest)}
 if err!=nil{return a,err}
 if src.exists{a.originalInfo=src.info}
 return a,nil
}
func publishIndependentRetirementArtifact(a independentRetirementArtifact)error{
 if a.originalInfo==nil{return nil}
 current,err:=filewitness.Lstat(a.original)
 if err!=nil{return err}
 if !current.Mode().IsRegular()||!os.SameFile(a.originalInfo,current)||
  current.Size()!=a.originalInfo.Size()||!current.ModTime().Equal(a.originalInfo.ModTime()){
  return errors.New("independent source artifact changed after retirement verification")
 }
 if _,err:=os.Lstat(a.retired);!errors.Is(err,os.ErrNotExist){
  return errors.New("independent retirement target already exists or is unproven")
 }
 return publishGenerationDirectory(a.original,a.retired)
}

// CompleteIndependentClaim retires ONLY the exact original spool members
// covered by a durable matching receiver acknowledgement. The active claim,
// signed bytes, and post-ACK source artifacts remain available for replay.
// Raw USN capture custody and producer checkpoints are never touched.
// The native installer must prove the sender's private root and per-producer
// spool/lock ACLs and same-volume identity before enabling this operation.
func CompleteIndependentClaim(ctx context.Context,source,root,sourceID string)(string,error){
 if ctx==nil{return "",errors.New("FI retirement requires context")}
 c,err:=loadIndependentClaimIntent(independentClaimDir(root))
 if err!=nil{return "",err}
 return completeIndependentClaimWithSealed(ctx,source,root,sourceID,filepath.Join(independentClaimDir(root),"sealed","generation-"+c.GenerationID))
}

func completeIndependentClaimWithSealed(ctx context.Context,source,root,sourceID,sealedPath string)(string,error){
 if ctx==nil{return "",errors.New("FI retirement requires context")}
 if err:=ctx.Err();err!=nil{return "",err}
 if err:=verifyIndependentClaimRoots(source,root);err!=nil{return "",err}
 dir:=independentClaimDir(root)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return "",err}
 if c.SourceID!=sourceID{return "",errors.New("FI retirement source ID differs")}
 if err:=verifyIndependentClaimSource(c,source);err!=nil{return "",err}
 d,err:=readIndependentDelivery(dir,c)
 if err!=nil{return "",fmt.Errorf("no exact durable independent acknowledgement: %w",err)}
 if filepath.Base(sealedPath)!="generation-"+c.GenerationID{return "",errors.New("FI retirement sealed generation identity differs")}
 sealed,err:=transportgeneration.LoadSealedGeneration(sealedPath)
 if err!=nil{return "",err}
 transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,sealed)
 if err!=nil{return "",err}
 if transfer!=d.Transfer{return "",errors.New("FI retirement signed object differs from acknowledged transfer")}
 if err:=verifyIndependentSealedMembership(ctx,c,sealed);err!=nil{return "",err}
 retired:=filepath.Join(dir,"retired-source")
 if err:=os.MkdirAll(retired,0700);err!=nil{return "",err}
 info,err:=os.Lstat(retired)
 if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return "",errors.New("FI retirement private directory unavailable")}
 for _,m:=range c.Members{
  if err:=ctx.Err();err!=nil{return "",err}
  manifest:="batch-"+m.BatchID+".manifest.json"
  data:="batch-"+m.BatchID+".jsonl"
  // Verify both artifacts outside the publication boundary. Released
  // batches are immutable by contract; the lock protects namespace
  // transitions against producer recovery, not bulk hashing.
  ma,err:=prepareIndependentRetirementArtifact(filepath.Join(source,manifest),filepath.Join(retired,manifest),m.ManifestSHA256,0)
  if err!=nil{return "",err}
  da,err:=prepareIndependentRetirementArtifact(filepath.Join(source,data),filepath.Join(retired,data),m.DataSHA256,uint64(m.DataBytes))
  if err!=nil{return "",err}
  guard,err:=spool.AcquirePublishBoundaryContext(ctx,source)
  if err!=nil{return "",err}
  err=func()error{
   // Remove the manifest from producer visibility first. A crash after
   // either write-through move resumes the same acknowledged claim.
   if err:=publishIndependentRetirementArtifact(ma);err!=nil{return err}
   return publishIndependentRetirementArtifact(da)
  }()
  if err:=errors.Join(err,guard.Close());err!=nil{return "",err}
 }
 completed:=filepath.Join(root,"completed-"+c.GenerationID)
 if _,err:=os.Lstat(completed);!errors.Is(err,os.ErrNotExist){return "",errors.New("FI completed claim identity already exists or is unproven")}
 if err:=publishGenerationDirectory(dir,completed);err!=nil{return "",err}
 return completed,nil
}
