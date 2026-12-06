// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "errors"
 "fmt"
 "strings"
)

type BoundedRuntimeLaneWitness struct{
 Lane BoundedProducerLane
 Root BoundedRootWitness
 Objects []IndependentObjectWitness
}
type boundedRuntimeChecks struct{
 identity func(IndependentWriterSIDs,ProducerID,bool)error
 root func(BoundedRootSpec,IndependentWriterSIDs,string)(BoundedRootWitness,error)
 parent func(IndependentLayout,IndependentWriterSIDs,ProducerID,IndependentParentRole)(IndependentObjectWitness,error)
 leaf func(IndependentLayout,IndependentWriterSIDs,ProducerID,IndependentACLRole)(IndependentObjectWitness,error)
}

// AdmitBoundedRuntimeLane verifies only the selected producer's native
// namespace and containing working root. Sender admission does not
// consult private capture/work/state or require a legacy stage directory.
// The separately installed source seed must still authorize USN exclusion.
func AdmitBoundedRuntimeLane(p BoundedPlacement,s IndependentWriterSIDs,drive string,role IndependentRuntimeRole,sourceGUID string)(BoundedRuntimeLaneWitness,error){
 return admitBoundedRuntimeLane(p,s,drive,role,sourceGUID,boundedRuntimeChecks{
  identity:VerifyIndependentWriterIdentity,root:AdmitBoundedAccountingRoot,
  parent:InspectIndependentParent,leaf:InspectBoundedLeaf,
 })
}
func admitBoundedRuntimeLane(p BoundedPlacement,s IndependentWriterSIDs,drive string,role IndependentRuntimeRole,sourceGUID string,c boundedRuntimeChecks)(BoundedRuntimeLaneWitness,error){
 var out BoundedRuntimeLaneWitness
 if err:=validateBoundedPlacement(p);err!=nil{return out,err}
 if err:=s.validate();err!=nil{return out,err}
 if s.Security==""||sourceGUID==""||c.identity==nil||c.root==nil||c.parent==nil||c.leaf==nil{return out,ErrAccountingAccess}
 lane,err:=p.Lane(drive,role.Producer)
 if err!=nil{return out,err}
 tokenRole:=role.Producer
 if role.Sender{tokenRole=""}
 if err:=c.identity(s,tokenRole,role.Sender);err!=nil{return out,fmt.Errorf("verify native writer token: %w",err)}
 var spec BoundedRootSpec
 for _,w:=range p.Working{if w.Drive==drive{spec=w;break}}
 if spec.Path!=lane.WorkingRoot||spec.Role!=BoundedWorkingRoot{return out,ErrAccountingAccess}
 root,err:=c.root(spec,s,sourceGUID)
 if err!=nil{return out,fmt.Errorf("inspect native working root %s: %w",spec.Path,err)}
 if root.Spec!=spec||!strings.EqualFold(root.VolumeGUID,sourceGUID)||root.Identity.FileIndex==0||len(root.Identity.ACLSHA256)!=64||!strings.HasPrefix(strings.ToLower(root.Identity.FinalPath),strings.ToLower(root.VolumeGUID)){return out,ErrAccountingAccess}
 l,err:=NewFourProducerWindowsLayout(spec.Path)
 if s.GovernedObservation!=""{l,err=NewFiveProducerWindowsLayout(spec.Path)}
 if err!=nil{return out,err}
 if err:=s.validateForLayout(l);err!=nil{return out,err}
 out=BoundedRuntimeLaneWitness{Lane:lane,Root:root}
 seen:=map[uint64]bool{root.Identity.FileIndex:true}
 accept:=func(w IndependentObjectWitness,err error)error{
  if err!=nil{return err}
  if w.FileIndex==0||seen[w.FileIndex]||w.VolumeSerial!=root.Identity.VolumeSerial||len(w.ACLSHA256)!=64||!strings.HasPrefix(strings.ToLower(w.FinalPath),strings.ToLower(root.Identity.FinalPath)+"\\"){
   return errors.New("FI bounded runtime native object alias or escaped working root")
  }
  seen[w.FileIndex]=true
  out.Objects=append(out.Objects,w)
  return nil
 }
 if err:=accept(c.parent(l,s,role.Producer,ACLProducerParent));err!=nil{return BoundedRuntimeLaneWitness{},fmt.Errorf("verify native producer parent %s/%s: %w",drive,role.Producer,err)}
 leaves:=[]IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLPublicationLock}
 if role.Sender{
  leaves=[]IndependentACLRole{ACLProducerSpool,ACLProducerRelease,ACLPublicationLock,ACLSenderFrozen}
 }else if role.Producer==USNProducer||role.Producer==SecurityProducer{
  leaves=append(leaves,ACLProducerCapture)
 }
 for _,leaf:=range leaves{
  if err:=accept(c.leaf(l,s,role.Producer,leaf));err!=nil{return BoundedRuntimeLaneWitness{},fmt.Errorf("FI bounded runtime %s/%s/%s: %w",drive,role.Producer,leaf,err)}
 }
 return out,nil
}

// AdmitBoundedSenderState verifies only host-wide sender metadata under
// the anchor. The shared pool has a separate native root witness, and
// need not be on the anchor volume.
func AdmitBoundedSenderState(p BoundedPlacement,s IndependentWriterSIDs,anchorGUID string)(BoundedRootWitness,error){
 var zero BoundedRootWitness
 if err:=validateBoundedPlacement(p);err!=nil{return zero,err}
 if err:=VerifyIndependentWriterIdentity(s,"",true);err!=nil{return zero,err}
 var spec BoundedRootSpec
 for _,w:=range p.Working{if w.Path==p.Anchor{spec=w;break}}
 root,err:=AdmitBoundedAccountingRoot(spec,s,anchorGUID)
 if err!=nil{return zero,err}
 l,err:=NewFourProducerWindowsLayout(spec.Path)
 if s.GovernedObservation!=""{l,err=NewFiveProducerWindowsLayout(spec.Path)}
 if err!=nil{return zero,err}
 if err:=s.validateForLayout(l);err!=nil{return zero,err}
 seen:=map[uint64]bool{root.Identity.FileIndex:true}
 for _,role:=range []IndependentParentRole{ACLSenderParent,ACLSenderState}{
  w,err:=InspectIndependentParent(l,s,"",role)
  if err!=nil{return zero,err}
  if w.FileIndex==0||seen[w.FileIndex]||w.VolumeSerial!=root.Identity.VolumeSerial||len(w.ACLSHA256)!=64||!strings.HasPrefix(strings.ToLower(w.FinalPath),strings.ToLower(root.Identity.FinalPath)+"\\"){return zero,ErrAccountingAccess}
  seen[w.FileIndex]=true
 }
 return root,nil
}
