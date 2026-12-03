// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "errors"
 "fmt"
 "strings"
 "testing"
)
func TestBoundedRuntimeAdmissionDoesNotInspectPeerOrLegacyStage(t *testing.T){
 working,pool:=placementFixture()
 p,err:=PlanBoundedPlacement(`C:\FI\custody`,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 guid:=`\\?\volume{11111111-1111-1111-1111-111111111111}\`
 for _,lane:=range p.Lanes{
  for _,sender:=range []bool{false,true}{
   var index uint64
   anchor:=guid+"root"
   witness:=func()IndependentObjectWitness{
    index++
    path:=anchor
    if index>1{path+=fmt.Sprintf("\\leaf-%d",index)}
    return IndependentObjectWitness{FileIndex:index,VolumeSerial:7,FinalPath:path,ACLSHA256:strings.Repeat("a",64)}
   }
   c:=boundedRuntimeChecks{
    identity:func(_ IndependentWriterSIDs,id ProducerID,isSender bool)error{
     if isSender!=sender||(sender&&id!="")||(!sender&&id!=lane.Producer.ID){t.Fatal("wrong primary token scope")};return nil
    },
    root:func(spec BoundedRootSpec,_ IndependentWriterSIDs,g string)(BoundedRootWitness,error){
     if spec.Path!=lane.WorkingRoot||g!=guid{t.Fatal("wrong physical root")}
     return BoundedRootWitness{Spec:spec,Identity:witness(),VolumeGUID:g},nil
    },
    parent:func(l IndependentLayout,_ IndependentWriterSIDs,id ProducerID,role IndependentParentRole)(IndependentObjectWitness,error){
     if l.Root()!=lane.WorkingRoot||id!=lane.Producer.ID||role!=ACLProducerParent{t.Fatal("peer or legacy parent consulted")};return witness(),nil
    },
    leaf:func(l IndependentLayout,_ IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(IndependentObjectWitness,error){
     if l.Root()!=lane.WorkingRoot||id!=lane.Producer.ID||role==ACLSenderStage{t.Fatal("peer or legacy stage consulted")}
     if sender&&(role==ACLProducerState||role==ACLProducerWork||role==ACLProducerCapture){t.Fatal("sender consulted private producer namespace")}
     if !sender&&role==ACLSenderFrozen{t.Fatal("producer consulted sender-only frozen namespace")}
     return witness(),nil
    },
   }
   role:=IndependentRuntimeRole{Producer:lane.Producer.ID,Sender:sender}
   w,err:=admitBoundedRuntimeLane(p,s,lane.Drive,role,guid,c)
   if err!=nil||w.Lane!=lane||len(w.Objects)==0{t.Fatalf("admission: %+v %v",w,err)}
   c.identity=func(IndependentWriterSIDs,ProducerID,bool)error{return errors.New("wrong token")}
   if _,err:=admitBoundedRuntimeLane(p,s,lane.Drive,role,guid,c);err==nil{t.Fatal("wrong token admitted")}
  }
 }
}
