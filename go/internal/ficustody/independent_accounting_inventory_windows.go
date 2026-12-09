// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// MeasureIndependentProducerInventory walks each owned subtree once,
// under its native admitted working root. Authority and sender metadata
// stay in a separate accounting domain; they are never charged to a
// producer or credited to one by metadata replacement. The existing
// configured volume limit is retained ONLY as a metadata safety bound.
// Caller must quiesce every writer before invoking this measurement.
func MeasureIndependentProducerInventory(ctx context.Context,p BoundedPlacement,roots []BoundedRootWitness,policies ProducerCapacityPolicies,maxNodes uint64)([]AccountedRoot,error){
 return measureIndependentProducerInventory(ctx,p,roots,policies,IndependentWriterSIDs{},false,maxNodes)
}

// MeasureSharedProducerInventory replaces the normal single pool scan
// with one partitioned scan. Working domains and metadata are measured
// by the original implementation, never charged a second time.
func MeasureSharedProducerInventory(ctx context.Context,p BoundedPlacement,roots []BoundedRootWitness,policies ProducerCapacityPolicies,s IndependentWriterSIDs,maxNodes uint64)([]AccountedRoot,error){
 return measureIndependentProducerInventory(ctx,p,roots,policies,s,true,maxNodes)
}

func measureIndependentProducerInventory(ctx context.Context,p BoundedPlacement,roots []BoundedRootWitness,policies ProducerCapacityPolicies,s IndependentWriterSIDs,shared bool,maxNodes uint64)([]AccountedRoot,error){
 if ctx==nil||maxNodes==0||len(roots)!=len(p.Working)+1{return nil,ErrAccountingAccess}
 if err:=validateBoundedPlacement(p);err!=nil{return nil,err}
 plan,err:=PlanProducerCapacity(p,policies)
 if err!=nil{return nil,err}
 byDrive:=map[string]map[string]ProducerLaneCapacity{}
 for _,lane:=range plan{
  if byDrive[lane.Lane.Drive]==nil{byDrive[lane.Lane.Drive]=map[string]ProducerLaneCapacity{}}
  byDrive[lane.Lane.Drive][string(lane.Lane.Producer.ID)]=lane
 }
 var out []AccountedRoot
 seen:=map[string]bool{}
 for _,w:=range roots{
  key:=strings.ToLower(w.Spec.Path)
  if seen[key]||w.Spec.MaxBytes==0||w.Spec.MinFreeBytes==0{return nil,ErrAccountingAccess}
  seen[key]=true
  if w.Spec.Role==BoundedSenderPool{
   if w.Spec!=p.SenderPool{return nil,ErrAccountingAccess}
   var items []AccountedRoot
   var err error
   if shared{
    items,err=MeasureSharedPoolInventory(ctx,p,w,s,maxNodes)
   }else{
    // An older ledger must never collapse installed spillover into
    // sender-owned delivery or silently adopt the newer layout.
    if _,e:=os.Lstat(filepath.Join(w.Spec.Path,SpilloverDirectoryName));!errors.Is(e,os.ErrNotExist){
     if e!=nil{return nil,e}
     return nil,ErrAccountingAccess
    }
    items,err=MeasureBoundedRootInventory(ctx,[]BoundedRootWitness{w},maxNodes)
   }
   if err!=nil{return nil,err}
   out=append(out,items...)
   continue
  }
  if w.Spec.Role!=BoundedWorkingRoot{return nil,ErrAccountingAccess}
  match:=false
  for _,spec:=range p.Working{if spec==w.Spec{match=true;break}}
  if !match||len(byDrive[w.Spec.Drive])==0{return nil,ErrAccountingAccess}
  items,err:=measureIndependentWorkingRoot(ctx,w,byDrive[w.Spec.Drive],strings.EqualFold(w.Spec.Path,p.Anchor),maxNodes)
  if err!=nil{return nil,fmt.Errorf("FI independent inventory %s: %w",w.Spec.Path,err)}
  out=append(out,items...)
 }
 expected:=len(plan)+len(roots)+1
 if shared{expected+=len(p.Lanes)}
 if len(out)!=expected{return nil,ErrAccountingAccess}
 return out,nil
}

func measureIndependentWorkingRoot(ctx context.Context,w BoundedRootWitness,lanes map[string]ProducerLaneCapacity,anchor bool,maxNodes uint64)([]AccountedRoot,error){
 current,_,guid,err:=openBoundedRoot(w.Spec.Path)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(current,w.Identity)||!strings.EqualFold(guid,w.VolumeGUID){return nil,ErrReclamationProof}
 h,root,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{return nil,err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(root,current,current.FinalPath)||root.FileIndex!=current.FileIndex{return nil,ErrReclamationProof}
 entries,err:=os.ReadDir(w.Spec.Path)
 if err!=nil{return nil,err}
 seen:=map[string]bool{}
 volume:=strings.ToLower(w.VolumeGUID)
 metadata:=AccountedRoot{ID:strings.ToLower(root.FinalPath),VolumeID:volume,LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes}
 var out []AccountedRoot
 var nodes uint64=1
 for _,e:=range entries{
  name:=strings.ToLower(e.Name())
  if seen[name]||!e.IsDir()||nodes>=maxNodes{return nil,ErrReclamationProof}
  seen[name]=true
  lane,isProducer:=lanes[name]
  if !isProducer&&name!=BoundedRetirementDirectoryName&&!(anchor&&name=="sender"){
   return nil,fmt.Errorf("unclassified FI working namespace %q",e.Name())
  }
  // Only measured occupancy and its partition are consumed here.
  m:=nativeOccupancy{maxNodes:maxNodes-nodes}
  if isProducer{m=producerOccupancy(lane,maxNodes-nodes)}
  if err:=m.measureNativeTree(ctx,filepath.Join(w.Spec.Path,e.Name()),strings.TrimRight(root.FinalPath,"\\")+"\\"+e.Name(),root,true,1);err!=nil{return nil,err}
  nodes+=m.nodes
  if isProducer{
   partition,err:=accountProducerOccupancy(w,root,lane,m)
   if err!=nil{return nil,err}
   if partition.SenderReceiptBytes>^uint64(0)-metadata.UsedBytes{return nil,ErrReclamationProof}
   metadata.UsedBytes+=partition.SenderReceiptBytes
   if partition.Continuity!=nil{out=append(out,*partition.Continuity)}
   out=append(out,partition.Payload)
  }else{
   if m.bytes>^uint64(0)-metadata.UsedBytes{return nil,ErrReclamationProof}
   metadata.UsedBytes+=m.bytes
  }
 }
 for name:=range lanes{if !seen[name]{return nil,errors.New("FI admitted producer namespace missing")}}
 if !seen[BoundedRetirementDirectoryName]||anchor&&!seen["sender"]{return nil,ErrReclamationProof}
 after,_,guid,err:=openBoundedRoot(w.Spec.Path)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(after,w.Identity)||!strings.EqualFold(guid,w.VolumeGUID){return nil,ErrReclamationProof}
 return append(out,metadata),nil
}

// The direct sender owns receipt writes under its frozen claim tree.
// Only exact direct children of the active, staged-intent or closed claim
// are metadata. Raw/snapshot/sealed subtrees remain producer payload.
func isDirectSenderReceipt(frozen,path string)bool{
 rel,err:=filepath.Rel(frozen,path)
 if err!=nil||!filepath.IsLocal(rel){return false}
 parts:=strings.Split(strings.ToLower(filepath.ToSlash(rel)),"/")
 if len(parts)!=2{return false}
 claim,name:=parts[0],parts[1]
 if strings.HasPrefix(claim,".claim-intent-"){
  return len(claim)>len(".claim-intent-")&&name=="intent.json"
 }
 closed:=strings.HasPrefix(claim,"pool-closed-")&&validReclamationObjectID(strings.TrimPrefix(claim,"pool-closed-"))
 nativeClosed:=strings.HasPrefix(claim,"rolling-closed-")&&validReclamationObjectID(strings.TrimPrefix(claim,"rolling-closed-"))&&!strings.HasSuffix(claim,".")
 if nativeClosed{
  switch name{case "intent.json","rolling-active-inventory.json","rolling-pool-handoff.json","rolling-acknowledgement.json":return true}
  return strings.HasPrefix(name,".rolling-acknowledgement-open-")&&len(name)>len(".rolling-acknowledgement-open-")
 }
 nativeRetired:=strings.HasPrefix(claim,"rolling-retired-")&&validReclamationObjectID(strings.TrimPrefix(claim,"rolling-retired-"))&&!strings.HasSuffix(claim,".")
 if nativeRetired{
  switch name{case "intent.json","rolling-active-inventory.json","rolling-acknowledgement.json":return true}
  return false
 }
 if claim!="active-claim"&&!closed{return false}
 if claim=="active-claim"{
  switch name{case "rolling-active-inventory.json","rolling-acknowledgement.json","rolling-pool-handoff.json":return true}
  for _,prefix:=range []string{".rolling-active-inventory-open-",".rolling-acknowledgement-open-",".rolling-pool-handoff-open-"}{
   if strings.HasPrefix(name,prefix)&&len(name)>len(prefix){return true}
  }
 }
 if closed{
  switch name{case "rolling-inventory.json","rolling-acknowledgement.json":return true}
  for _,prefix:=range []string{".rolling-inventory-open-",".rolling-acknowledgement-open-"}{
   if strings.HasPrefix(name,prefix)&&len(name)>len(prefix){return true}
  }
 }
 switch name{
 case "intent.json","pool-handoff.json","pool-source-retired.json":return true
 case "acknowledgement.json":return closed
 }
 if strings.HasPrefix(name,".pool-receipt-open-")&&len(name)>len(".pool-receipt-open-"){return !closed}
 return closed&&strings.HasPrefix(name,".acknowledgement-open-")&&len(name)>len(".acknowledgement-open-")
}
