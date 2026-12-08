// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "os"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// MeasureSharedPoolInventory partitions the admitted native sender pool
// into ordinary delivery and exact per-source-lane spillover domains.
// Every file is measured once, and all domains share the same pool limit.
// The caller must quiesce all writers for the entire measurement. This
// is deliberately not selected by the existing startup path until the
// full native install/grants/recovery contract is integrated.
func MeasureSharedPoolInventory(ctx context.Context,p BoundedPlacement,w BoundedRootWitness,s IndependentWriterSIDs,maxNodes uint64)([]AccountedRoot,error){
 if ctx==nil||maxNodes<2||w.Spec!=p.SenderPool{return nil,ErrAccountingAccess}
 partitions,err:=PlanSpilloverPartitions(p)
 if err!=nil{return nil,err}
 admitted,err:=AdmitSharedPoolRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(admitted.Identity,w.Identity){return nil,ErrReclamationProof}
 h,root,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{return nil,err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(root,w.Identity,w.Identity.FinalPath)||root.FileIndex!=w.Identity.FileIndex{return nil,ErrReclamationProof}
 parentPath:=filepath.Join(w.Spec.Path,SpilloverDirectoryName)
 parent,acl,err:=inspectIndependentPath(w.Spec.Path,parentPath,true)
 if err!=nil{return nil,err}
 want,err:=SpilloverParentACL(s)
 if err!=nil{return nil,err}
 if err:=exactRetirementACL(acl,want);err!=nil{return nil,err}
 ph,pinned,err:=openIndependentObject(parentPath,true,false)
 if err!=nil{return nil,err}
 defer windows.CloseHandle(ph)
 if pinned.FileIndex!=parent.FileIndex||!nativePathMatch(pinned,root,parent.FinalPath){return nil,ErrReclamationProof}
 poolID:=strings.ToLower(root.FinalPath)
 volume:=strings.ToLower(w.VolumeGUID)
 makeRoot:=func(id string,bytes uint64)AccountedRoot{
  return AccountedRoot{ID:id,VolumeID:volume,SharedPoolID:poolID,LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes,UsedBytes:bytes}
 }
 // Root and spillover container are directories, not charged payload.
 nodes:=uint64(2)
 entries,err:=os.ReadDir(w.Spec.Path)
 if err!=nil{return nil,err}
 var ordinary uint64
 found:=false
 for _,e:=range entries{
  if strings.EqualFold(e.Name(),SpilloverDirectoryName){
   if found||e.Name()!=SpilloverDirectoryName||!e.IsDir()||e.Type()&os.ModeSymlink!=0{return nil,ErrReclamationProof}
   found=true
   continue
  }
  if nodes>=maxNodes{return nil,ErrReclamationProof}
  m:=nativeOccupancy{maxNodes:maxNodes-nodes}
  if err:=m.measureNativeTree(ctx,filepath.Join(w.Spec.Path,e.Name()),strings.TrimRight(root.FinalPath,"\\")+"\\"+e.Name(),root,e.IsDir(),1);err!=nil{return nil,err}
  if m.bytes>^uint64(0)-ordinary{return nil,ErrReclamationProof}
  ordinary+=m.bytes
  nodes+=m.nodes
 }
 if !found{return nil,ErrReclamationProof}
 children,err:=os.ReadDir(parentPath)
 if err!=nil{return nil,err}
 expected:=map[string]SpilloverPartition{}
 for _,part:=range partitions{expected[filepath.Base(part.Path)]=part}
 if len(children)!=len(expected){return nil,ErrReclamationProof}
 out:=[]AccountedRoot{makeRoot(poolID,ordinary)}
 seen:=map[uint64]bool{root.FileIndex:true,parent.FileIndex:true}
 for _,e:=range children{
  part,ok:=expected[e.Name()]
  if !ok||!e.IsDir()||e.Type()&os.ModeSymlink!=0||nodes>=maxNodes{return nil,ErrReclamationProof}
  delete(expected,e.Name())
  before,acl,err:=inspectIndependentPath(w.Spec.Path,part.Path,true)
  if err!=nil{return nil,err}
  want,err:=SpilloverPartitionACL(s,part.Lane.Producer.ID)
  if err!=nil{return nil,err}
  if err:=exactRetirementACL(acl,want);err!=nil{return nil,err}
  if seen[before.FileIndex]||!nativePathMatch(before,root,strings.TrimRight(parent.FinalPath,"\\")+"\\"+e.Name()){return nil,ErrReclamationProof}
  seen[before.FileIndex]=true
  lh,lane,err:=openIndependentObject(part.Path,true,false)
  if err!=nil{return nil,err}
  if lane.FileIndex!=before.FileIndex||!nativePathMatch(lane,root,before.FinalPath){windows.CloseHandle(lh);return nil,ErrReclamationProof}
  // The archive is a protected subdirectory of the same charged USN
  // partition, not a second independent pool allowance. Validate its
  // boundary before inventory and recheck while the lane remains pinned.
  var archiveBefore IndependentObjectWitness
  var archivePath string
  verifyArchive:=func()(IndependentObjectWitness,error){
   path:=filepath.Join(part.Path,ProtectedUSNArchiveDirectoryName)
   got,acl,err:=inspectIndependentPath(w.Spec.Path,path,true)
   if err!=nil{return got,err}
   want,err:=ProtectedUSNArchiveACL(s)
   if err!=nil{return got,err}
   if err:=exactRetirementACL(acl,want);err!=nil{return got,err}
   if got.FileIndex==0||seen[got.FileIndex]||!nativePathMatch(got,root,strings.TrimRight(before.FinalPath,"\\")+"\\"+ProtectedUSNArchiveDirectoryName){return got,ErrReclamationProof}
   return got,nil
  }
  if part.Lane.Producer.ID==USNProducer{
   archivePath=filepath.Join(part.Path,ProtectedUSNArchiveDirectoryName)
   archiveBefore,err=verifyArchive()
   if err!=nil{windows.CloseHandle(lh);return nil,err}
   ah,pinned,err:=openIndependentObject(archivePath,true,false)
   if err!=nil{windows.CloseHandle(lh);return nil,err}
   // A FILE_READ_ATTRIBUTES handle has no ACL digest. Compare its
   // native identity, then independently re-read the exact ACL below.
   if pinned.FileIndex!=archiveBefore.FileIndex||!nativePathMatch(pinned,archiveBefore,archiveBefore.FinalPath){windows.CloseHandle(ah);windows.CloseHandle(lh);return nil,ErrReclamationProof}
   // Keep the protected boundary pinned during the full native walk.
   defer windows.CloseHandle(ah)
  }
  m:=nativeOccupancy{maxNodes:maxNodes-nodes}
  err=m.measureNativeTree(ctx,part.Path,before.FinalPath,root,true,2)
  if err==nil&&archivePath!=""{
   after,e:=verifyArchive()
   if e!=nil{err=e}else if !sameBoundedIdentity(after,archiveBefore){err=ErrReclamationProof}
  }
  if err==nil{
   var after IndependentObjectWitness
   after,_,err=inspectIndependentPath(w.Spec.Path,part.Path,true)
   if err==nil&&!sameBoundedIdentity(before,after){err=ErrReclamationProof}
  }
  windows.CloseHandle(lh)
  if err!=nil{return nil,err}
  nodes+=m.nodes
  out=append(out,makeRoot(strings.ToLower(before.FinalPath),m.bytes))
 }
 if len(expected)!=0{return nil,ErrReclamationProof}
 afterParent,_,err:=inspectIndependentPath(w.Spec.Path,parentPath,true)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(parent,afterParent){return nil,ErrReclamationProof}
 after,err:=AdmitSharedPoolRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(after.Identity,w.Identity){return nil,ErrReclamationProof}
 return out,nil
}


// MeasureQuiescentSpilloverPartition measures a single installed shared
// pool partition, including both producer originals and sender receipts.
// Other pool partitions may continue operating. The authority must stop
// this producer and sender, fence their accounting sessions and hold the
// source volume cleanup guard throughout measurement and ledger commit.
func MeasureQuiescentSpilloverPartition(ctx context.Context,p BoundedPlacement,w BoundedRootWitness,s IndependentWriterSIDs,lane BoundedProducerLane,maxNodes uint64)(AccountedRoot,error){
 var out AccountedRoot
 if ctx==nil||maxNodes<2||w.Spec!=p.SenderPool{return out,ErrAccountingAccess}
 err:=withPinnedSenderSpilloverClaim(p,s,lane,w.VolumeGUID,func(a SenderSpilloverWitness)error{
  if !sameBoundedIdentity(a.Partition.Pool.Identity,w.Identity){return ErrReclamationProof}
  partition:=a.Partition.Partition
  path:=filepath.Dir(a.SpoolPath)
  measure:=func()error{
   m:=nativeOccupancy{maxNodes:maxNodes}
   if err:=m.measureNativeTree(ctx,path,partition.FinalPath,w.Identity,true,0);err!=nil{return err}
   out=AccountedRoot{ID:strings.ToLower(partition.FinalPath),VolumeID:strings.ToLower(w.VolumeGUID),SharedPoolID:strings.ToLower(w.Identity.FinalPath),LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes,UsedBytes:m.bytes}
   return ctx.Err()
  }
  if lane.Producer.ID==USNProducer{
   // Preserve the protected archive boundary, even when empty.
   return WithPinnedProtectedUSNArchiveDirectory(p,s,lane,w.VolumeGUID,func(_ string,_ IndependentObjectWitness)error{return measure()})
  }
  return measure()
 })
 if err!=nil{return AccountedRoot{},err}
 return out,nil
}
