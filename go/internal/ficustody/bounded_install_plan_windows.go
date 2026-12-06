// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "errors"
 "fmt"
 "reflect"
 "path/filepath"
 "strings"
)

// BoundedInstallObject binds each exact ACL to its containing working
// root or the single sender pool. No child is inferred from a runtime
// request. Fresh installation must provision these in order, with every
// writer stopped, and verify native identity before enabling a service.
type BoundedInstallObject struct{
 Root BoundedRootSpec
 Object IndependentInstallObject
}

func validateBoundedPlacement(p BoundedPlacement)error{
 var sources,governed []string
 five:=false
 for _,lane:=range p.Lanes{
  switch lane.Producer.ID{
  case ServerProducer:sources=append(sources,lane.Drive)
  case GovernedProducer:governed=append(governed,lane.Drive)
  case GovernedObservationProducer:five=true
  }
 }
 exact,err:=PlanBoundedPlacement(p.Anchor,p.Working,p.SenderPool,sources,governed)
 if five{exact,err=PlanFiveProducerBoundedPlacement(p.Anchor,p.Working,p.SenderPool,sources,governed)}
 if err!=nil{return err}
 if !reflect.DeepEqual(exact,p){return errors.New("FI bounded placement differs from canonical producer inventory")}
 return nil
}

// BoundedInstallPlan provisions only the admitted lanes on each source
// volume, one sender state directory on the anchor, and one sender pool.
// No legacy sender stage is created. Each lane retains its own protected
// state, work, spool, release, frozen namespace and publication lock.
func BoundedInstallPlan(p BoundedPlacement,s IndependentWriterSIDs)([]BoundedInstallObject,error){
 if err:=validateBoundedPlacement(p);err!=nil{return nil,err}
 five:=false
 for _,lane:=range p.Lanes{if lane.Producer.ID==GovernedObservationProducer{five=true}}
 if five!=(s.GovernedObservation!=""){return nil,ErrAccountingAccess}
 roots,err:=BoundedRootInstallPlan(p.Working,p.SenderPool,s)
 if err!=nil{return nil,err}
 var out []BoundedInstallObject
 seen:=map[string]bool{}
 add:=func(root BoundedRootSpec,o IndependentInstallObject)error{
  key:=strings.ToLower(o.Path)
  prefix:=strings.ToLower(root.Path)
  if key==""||seen[key]||(key!=prefix&&!strings.HasPrefix(key,prefix+"\\")){return errors.New("FI bounded install object duplicate or outside root")}
  seen[key]=true
  out=append(out,BoundedInstallObject{Root:root,Object:o})
  return nil
 }
 parent:=func(root BoundedRootSpec,l IndependentLayout,id ProducerID,role IndependentParentRole)error{
  path,err:=independentParentPath(l,id,role);if err!=nil{return err}
  sddl,err:=IndependentParentSDDL(s,id,role);if err!=nil{return err}
  return add(root,IndependentInstallObject{Path:path,Directory:true,SDDL:sddl,Producer:id,ParentRole:role})
 }
 for _,r:=range roots{
  root:=r.Spec
  if root.Role==BoundedSenderPool{
   if err:=add(root,IndependentInstallObject{Path:root.Path,Directory:true,SDDL:r.SDDL,Producer:ServerProducer,LeafRole:ACLSenderStage});err!=nil{return nil,err}
   continue
  }
  l,err:=NewFourProducerWindowsLayout(root.Path)
  if five{l,err=NewFiveProducerWindowsLayout(root.Path)}
  if err!=nil{return nil,err}
  if err:=s.validateForLayout(l);err!=nil{return nil,err}
  if err:=parent(root,l,"",ACLAnchorParent);err!=nil{return nil,err}
  retirementSDDL,err:=BoundedRetirementStateSDDL(s)
  if err!=nil{return nil,err}
  if err:=add(root,IndependentInstallObject{Path:filepath.Join(root.Path,BoundedRetirementDirectoryName),Directory:true,SDDL:retirementSDDL,LeafRole:ACLBoundedRetirementState});err!=nil{return nil,err}
  lockSDDL,err:=BoundedCleanupLockSDDL(s)
  if err!=nil{return nil,err}
  if err:=add(root,IndependentInstallObject{Path:filepath.Join(root.Path,BoundedRetirementDirectoryName,BoundedCleanupLockName),SDDL:lockSDDL,LeafRole:ACLBoundedCleanupLock});err!=nil{return nil,err}
  if strings.EqualFold(root.Path,p.Anchor){
   for _,role:=range []IndependentParentRole{ACLSenderParent,ACLSenderState}{
    if err:=parent(root,l,"",role);err!=nil{return nil,err}
   }
  }
  for _,lane:=range p.Lanes{
   if lane.Drive!=root.Drive{continue}
   id:=lane.Producer.ID
   if err:=parent(root,l,id,ACLProducerParent);err!=nil{return nil,err}
   roles:=[]IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLSenderFrozen,ACLPublicationLock}
   if id==USNProducer||id==SecurityProducer{roles=append(roles,ACLProducerCapture)}
   for _,role:=range roles{
    path,dir,err:=independentLeafPath(lane.Producer,role);if err!=nil{return nil,err}
    sddl,err:=BoundedLeafSDDL(s,id,role);if err!=nil{return nil,err}
    if err:=add(root,IndependentInstallObject{Path:path,Directory:dir,SDDL:sddl,Producer:id,LeafRole:role});err!=nil{return nil,err}
   }
  }
 }
 return out,nil
}

// VerifyBoundedInstalledPlacement binds every installed object to its
// physical root and source volume. SourceGUIDs must originate from native
// source inventory, not drive-letter configuration. No USN exclusion
// authority is created by this readback alone.
func VerifyBoundedInstalledPlacement(p BoundedPlacement,s IndependentWriterSIDs,sourceGUIDs map[string]string)([]IndependentObjectWitness,error){
 objects,err:=BoundedInstallPlan(p,s);if err!=nil{return nil,err}
 roots,err:=InspectBoundedRootInventory(p.Working,p.SenderPool,s);if err!=nil{return nil,err}
 byPath:=map[string]BoundedRootWitness{}
 for _,r:=range roots{byPath[strings.ToLower(r.Spec.Path)]=r}
 expectedSources:=map[string]bool{}
 for _,lane:=range p.Lanes{
  expectedSources[lane.Drive]=true
  root:=byPath[strings.ToLower(lane.WorkingRoot)]
  if sourceGUIDs[lane.Drive]==""||!strings.EqualFold(root.VolumeGUID,sourceGUIDs[lane.Drive]){
   return nil,fmt.Errorf("FI working root differs from native source volume %s",lane.Drive)
  }
 }
 if len(expectedSources)!=len(sourceGUIDs){return nil,errors.New("FI bounded source inventory differs from native inventory")}
 type nativeID struct{volume string;index uint64}
 seen:=map[nativeID]bool{}
 out:=make([]IndependentObjectWitness,0,len(objects))
 for _,entry:=range objects{
  o:=entry.Object
  root:=byPath[strings.ToLower(entry.Root.Path)]
  var w IndependentObjectWitness
  if strings.EqualFold(o.Path,root.Spec.Path){w=root.Identity}else{
   var acl CustodyACLWitness
   w,acl,err=inspectIndependentPath(root.Spec.Path,o.Path,o.Directory)
   if err!=nil{return nil,err}
   if o.LeafRole==ACLBoundedCleanupLock{err=ValidateBoundedCleanupLockACL(acl,s)}else if o.LeafRole==ACLBoundedRetirementState{err=ValidateBoundedRetirementStateACL(acl,s)}else if o.ParentRole!=""{err=ValidateIndependentParentACL(acl,s,o.Producer,o.ParentRole)}else{err=ValidateBoundedLeafACL(acl,s,o.Producer,o.LeafRole)}
   if err!=nil{return nil,fmt.Errorf("FI bounded object ACL %s: %w",o.Path,err)}
  }
  key:=nativeID{strings.ToLower(root.VolumeGUID),w.FileIndex}
  if w.FileIndex==0||seen[key]||w.VolumeSerial!=root.Identity.VolumeSerial||!strings.HasPrefix(strings.ToLower(w.FinalPath),key.volume){
   return nil,fmt.Errorf("FI bounded object aliased or on wrong volume: %s",o.Path)
  }
  seen[key]=true
  out=append(out,w)
 }
 return out,nil
}
