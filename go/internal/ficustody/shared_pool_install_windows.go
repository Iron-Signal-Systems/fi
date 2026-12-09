// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "fmt"
 "path/filepath"
 "strings"
)

// SharedPoolInstallPlan is the full ordered fresh installer inventory.
// It extends the existing plan without altering working roots or moving
// existing sender generations. All writers must remain stopped.
func SharedPoolInstallPlan(p BoundedPlacement,s IndependentWriterSIDs)([]BoundedInstallObject,error){
 base,err:=BoundedInstallPlan(p,s)
 if err!=nil{return nil,err}
 extra,err:=SpilloverInstallPlan(p,s)
 if err!=nil{return nil,err}
 poolSDDL,err:=SharedPoolSDDL(s)
 if err!=nil{return nil,err}
 seen:=map[string]bool{}
 replaced:=0
 for i,item:=range base{
  seen[strings.ToLower(item.Object.Path)]=true
  if item.Root==p.SenderPool&&item.Object.Path==p.SenderPool.Path{
   base[i].Object.SDDL=poolSDDL
   replaced++
  }
 }
 if replaced!=1{return nil,ErrAccountingAccess}
 for _,item:=range extra{
  key:=strings.ToLower(item.Object.Path)
  if seen[key]{return nil,ErrAccountingAccess}
  seen[key]=true
 }
 telemetry,err:=TelemetryPublicationInstallPlan(p,s)
 if err!=nil{return nil,err}
 for _,item:=range telemetry{
  key:=strings.ToLower(item.Object.Path)
  if seen[key]{return nil,ErrAccountingAccess}
  seen[key]=true
 }
 return append(append(base,extra...),telemetry...),nil
}

// VerifySharedPoolInstalledPlacement returns witnesses in the identical
// order as SharedPoolInstallPlan. This static readback does not traverse
// dynamic payload or require empty partitions after startup.
func VerifySharedPoolInstalledPlacement(p BoundedPlacement,s IndependentWriterSIDs,sourceGUIDs map[string]string)([]IndependentObjectWitness,error){
 plan,err:=SpilloverInstallPlan(p,s)
 if err!=nil{return nil,err}
 base,err:=BoundedInstallPlan(p,s)
 if err!=nil{return nil,err}
 out,err:=VerifyBoundedInstalledPlacement(p,s,sourceGUIDs)
 if err!=nil{return nil,err}
 if len(base)!=len(out){return nil,ErrAccountingAccess}
 poolIndex:=-1
 for i,item:=range base{
  if item.Root==p.SenderPool&&item.Object.Path==p.SenderPool.Path{poolIndex=i}
 }
 if poolIndex<0{return nil,ErrAccountingAccess}
 pool:=out[poolIndex]
 strict,err:=AdmitSharedPoolRoot(p.SenderPool,s,sourceGUIDs[p.SenderPool.Drive])
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(pool,strict.Identity){return nil,ErrReclamationProof}
 if pool.FileIndex==0||pool.FinalPath==""{return nil,ErrAccountingAccess}
 seen:=map[uint64]bool{}
 for _,w:=range out{
  if w.VolumeSerial==pool.VolumeSerial&&strings.HasPrefix(strings.ToLower(w.FinalPath),strings.ToLower(pool.FinalPath[:strings.LastIndex(pool.FinalPath,"}")+1])+"\\"){seen[w.FileIndex]=true}
 }
 for i,item:=range plan{
  o:=item.Object
  w,acl,err:=inspectIndependentPath(p.SenderPool.Path,o.Path,o.Directory)
  if err!=nil{return nil,err}
  var want CustodyACLWitness
  if i==0{
   want,err=SpilloverParentACL(s)
  }else if o.LeafRole!=""{
   want,err=BoundedLeafACL(s,o.Producer,o.LeafRole)
  }else if filepath.Base(o.Path)==ProtectedUSNArchiveDirectoryName{
   if o.Producer!=USNProducer{return nil,ErrAccountingAccess}
   want,err=ProtectedUSNArchiveACL(s)
  }else{
   want,err=SpilloverPartitionACL(s,o.Producer)
  }
  if err!=nil{return nil,err}
  if err:=exactRetirementACL(acl,want);err!=nil{return nil,fmt.Errorf("FI spillover object ACL %s: %w",o.Path,err)}
  relative:=strings.TrimPrefix(strings.ToLower(o.Path),strings.ToLower(p.SenderPool.Path))
  if !strings.HasPrefix(relative,"\\")||!nativePathMatch(w,pool,strings.TrimRight(pool.FinalPath,"\\")+relative)||seen[w.FileIndex]{return nil,ErrReclamationProof}
  seen[w.FileIndex]=true
  out=append(out,w)
 }
 current,_,_,err:=openBoundedRoot(p.SenderPool.Path)
 if err!=nil{return nil,err}
 if !sameBoundedIdentity(pool,current){return nil,ErrReclamationProof}
 // The sender telemetry namespace belongs to the anchor working root,
 // not the pool partition inventory. Preserve the exact install order.
 anchor,_,err:=PlanTelemetryPublication(p)
 if err!=nil{return nil,err}
 var anchorWitness BoundedRootWitness
 for _,w:=range p.Working{
  if w!=anchor{continue}
  anchorWitness,err=AdmitBoundedAccountingRoot(w,s,sourceGUIDs[w.Drive])
  if err!=nil{return nil,err}
 }
 if anchorWitness.Identity.FileIndex==0{return nil,ErrAccountingAccess}
 _,telemetry,err:=InspectTelemetryPublication(p,s,anchorWitness)
 if err!=nil{return nil,err}
 for _,w:=range telemetry{
  for _,prior:=range out{
   if prior.VolumeSerial==w.VolumeSerial&&prior.FileIndex==w.FileIndex&&strings.HasPrefix(strings.ToLower(prior.FinalPath),strings.ToLower(anchorWitness.VolumeGUID)){return nil,ErrReclamationProof}
  }
  out=append(out,w)
 }
 return out,nil
}
