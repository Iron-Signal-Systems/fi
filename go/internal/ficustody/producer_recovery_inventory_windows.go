// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "context"
 "strings"

 "golang.org/x/sys/windows"
)

// ProducerRecoveryInventory uses the same partition policy as full
// startup. SenderReceiptBytes is a contribution to the volume-wide
// metadata root, NOT a complete measurement of that root.
type ProducerRecoveryInventory struct{
 Payload AccountedRoot
 Continuity *AccountedRoot
 SenderReceiptBytes uint64
}

func producerOccupancy(lane ProducerLaneCapacity,maxNodes uint64)nativeOccupancy{
 p:=lane.Lane.Producer
 m:=nativeOccupancy{maxNodes:maxNodes,metadataFile:func(path string)bool{return isDirectSenderReceipt(p.FrozenRaw,path)}}
 if p.ID==SecurityProducer{
  m.continuityFile=func(path string)bool{return IsSecurityContinuityFile(p.State,path)||IsSecurityReleaseFile(p.Release,path)}
 }
 return m
}

func accountProducerOccupancy(w BoundedRootWitness,root IndependentObjectWitness,lane ProducerLaneCapacity,m nativeOccupancy)(ProducerRecoveryInventory,error){
 var out ProducerRecoveryInventory
 if m.metadataBytes>m.bytes||m.continuityBytes>m.bytes-m.metadataBytes{return out,ErrReclamationProof}
 id,err:=ProducerAccountingRootID(root.FinalPath,lane.Lane.Producer.ID)
 if err!=nil{return out,err}
 volume:=strings.ToLower(w.VolumeGUID)
 out.Payload=AccountedRoot{ID:id,VolumeID:volume,ProducerID:lane.Lane.Producer.ID,LimitBytes:lane.LimitBytes,MinFreeBytes:w.Spec.MinFreeBytes,UsedBytes:m.bytes-m.metadataBytes-m.continuityBytes,TransactionHeadroomBytes:lane.TransactionHeadroomBytes,ProcessingHeadroomBytes:lane.ProcessingHeadroomBytes}
 out.SenderReceiptBytes=m.metadataBytes
 if lane.Lane.Producer.ID==SecurityProducer{
  continuityID,err:=SecurityContinuityRootID(root.FinalPath)
  if err!=nil{return ProducerRecoveryInventory{},err}
  out.Continuity=&AccountedRoot{ID:continuityID,VolumeID:volume,LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes,UsedBytes:m.continuityBytes}
 }else if m.continuityBytes!=0{return ProducerRecoveryInventory{},ErrReclamationProof}
 return out,nil
}

// MeasureQuiescentProducerPartition is a native authority-only recovery
// measurement, not recovery orchestration. The caller MUST stop all
// writers to the selected subtree (including sender), fence their
// accounting sessions, and hold the exclusive native cleanup guard
// through measurement AND ledger commitment. The installed placement
// and original admitted root witness select the exact namespace. No
// arbitrary paths, partial metadata credit, or filesystem writes.
func MeasureQuiescentProducerPartition(ctx context.Context,p BoundedPlacement,w BoundedRootWitness,writers IndependentWriterSIDs,policies ProducerCapacityPolicies,id ProducerID,maxNodes uint64)(ProducerRecoveryInventory,error){
 var zero ProducerRecoveryInventory
 if ctx==nil||maxNodes<=1||w.Spec.Role!=BoundedWorkingRoot{return zero,ErrAccountingAccess}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=validateBoundedPlacement(p);err!=nil{return zero,err}
 matched:=false
 for _,spec:=range p.Working{if spec==w.Spec{matched=true;break}}
 if !matched{return zero,ErrAccountingAccess}
 plan,err:=PlanProducerCapacity(p,policies)
 if err!=nil{return zero,err}
 var selected *ProducerLaneCapacity
 for i:=range plan{
  if plan[i].Lane.Drive==w.Spec.Drive&&plan[i].Lane.Producer.ID==id{
   if selected!=nil{return zero,ErrAccountingAccess}
   selected=&plan[i]
  }
 }
 if selected==nil||selected.Lane.WorkingRoot!=w.Spec.Path{return zero,ErrAccountingAccess}
 admitted,err:=AdmitBoundedAccountingRoot(w.Spec,writers,w.VolumeGUID)
 if err!=nil{return zero,err}
 if !sameBoundedIdentity(admitted.Identity,w.Identity){return zero,ErrReclamationProof}
 h,root,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{return zero,err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(root,w.Identity,w.Identity.FinalPath)||root.FileIndex!=w.Identity.FileIndex{return zero,ErrReclamationProof}
 layout,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if writers.GovernedObservation!=""{layout,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return zero,err}
 parent,err:=InspectIndependentParent(layout,writers,id,ACLProducerParent)
 if err!=nil{return zero,err}
 path:=selected.Lane.Producer.Root
 expected:=strings.TrimRight(root.FinalPath,"\\")+"\\"+string(id)
 ph,pinned,err:=openIndependentObject(path,true,false)
 if err!=nil{return zero,err}
 defer windows.CloseHandle(ph)
 if !nativePathMatch(pinned,root,expected)||pinned.FileIndex!=parent.FileIndex||!nativePathMatch(parent,root,expected){return zero,ErrReclamationProof}
 m:=producerOccupancy(*selected,maxNodes-1)
 if err:=m.measureNativeTree(ctx,path,expected,root,true,1);err!=nil{return zero,err}
 after,err:=InspectIndependentParent(layout,writers,id,ACLProducerParent)
 if err!=nil{return zero,err}
 if !sameBoundedIdentity(after,parent){return zero,ErrReclamationProof}
 final,err:=AdmitBoundedAccountingRoot(w.Spec,writers,w.VolumeGUID)
 if err!=nil{return zero,err}
 if !sameBoundedIdentity(final.Identity,w.Identity){return zero,ErrReclamationProof}
 if err:=ctx.Err();err!=nil{return zero,err}
 return accountProducerOccupancy(w,root,*selected,m)
}
