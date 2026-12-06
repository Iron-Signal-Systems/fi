// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "testing"

 "golang.org/x/sys/windows"
)

func independentACLFixture()IndependentWriterSIDs{
 return IndependentWriterSIDs{
  Server:"S-1-5-21-111111111-222222222-333333333-1001",
  Governed:"S-1-5-21-111111111-222222222-333333333-1002",
  USN:"S-1-5-21-111111111-222222222-333333333-1003",
  Sender:"S-1-5-21-111111111-222222222-333333333-1004",
 }
}
func TestIndependentLeafACLExactAuthority(t *testing.T){
 s:=independentACLFixture()
 for _,id:=range ProducerIDs(){
  for _,role:=range []IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLSenderFrozen,ACLSenderStage,ACLPublicationLock}{
   w,err:=IndependentLeafACL(s,id,role)
   if err!=nil{t.Fatal(err)}
   if err:=ValidateIndependentLeafACL(w,s,id,role);err!=nil{t.Fatal(err)}
   text,err:=IndependentLeafSDDL(s,id,role)
   if err!=nil{t.Fatal(err)}
   if _,err:=windows.SecurityDescriptorFromString(text);err!=nil{t.Fatalf("native SDDL rejected: %v",err)}
   owner,_:=s.forProducer(id)
   for _,ace:=range w.Entries{
    if ace.Mask&uint32(windows.WRITE_DAC|windows.WRITE_OWNER)!=0{t.Fatal("ACL administration granted")}
    if ace.Mask&custodyMutationMask==0{continue}
    allowed:=false
    switch role{
    case ACLProducerState,ACLProducerWork,ACLProducerRelease:allowed=ace.SID==owner
    case ACLProducerSpool,ACLPublicationLock:allowed=ace.SID==owner||ace.SID==s.Sender
    case ACLSenderFrozen,ACLSenderStage:allowed=ace.SID==s.Sender
    }
    if !allowed{t.Fatalf("foreign writer %s in %s/%s",ace.SID,id,role)}
   }
  }
 }
 if _,err:=IndependentLeafACL(s,ServerProducer,ACLProducerCapture);err==nil{t.Fatal("server granted USN capture")}
 if _,err:=IndependentLeafACL(s,USNProducer,ACLProducerCapture);err!=nil{t.Fatal(err)}
}
func TestIndependentLeafACLRejectsSharedOrForeignAuthorities(t *testing.T){
 s:=independentACLFixture()
 bad:=s;bad.Sender=bad.Server
 if _,err:=IndependentLeafACL(bad,ServerProducer,ACLProducerSpool);err==nil{t.Fatal("shared primary account accepted")}
 bad=s;bad.USN=localSystemSID
 if _,err:=IndependentLeafACL(bad,USNProducer,ACLProducerCapture);err==nil{t.Fatal("SYSTEM source owner accepted")}
 good,err:=IndependentLeafACL(s,GovernedProducer,ACLProducerState)
 if err!=nil{t.Fatal(err)}
 for _,change:=range []func(*CustodyACLWitness){
  func(v *CustodyACLWitness){v.OwnerSID=s.Server},
  func(v *CustodyACLWitness){v.Protected=false},
  func(v *CustodyACLWitness){v.Entries[0].Mask|=uint32(windows.GENERIC_WRITE)},
  func(v *CustodyACLWitness){v.Entries[0].Flags|=windows.INHERITED_ACE},
  func(v *CustodyACLWitness){v.Entries[2].Mask|=uint32(windows.WRITE_DAC)},
  func(v *CustodyACLWitness){v.Entries=append(v.Entries,CustodyACLEntry{SID:s.Server,Mask:producerModifyMask})},
  func(v *CustodyACLWitness){v.Entries=append(v.Entries,CustodyACLEntry{SID:s.Sender,Mask:producerModifyMask})},
  func(v *CustodyACLWitness){v.Entries[2]=v.Entries[0]},
 }{
  v:=good;v.Entries=append([]CustodyACLEntry(nil),good.Entries...);change(&v)
  if err:=ValidateIndependentLeafACL(v,s,GovernedProducer,ACLProducerState);err==nil{t.Fatal("foreign or broadened leaf ACL accepted")}
 }
}

func TestIndependentSenderStateTraversalDoesNotInherit(t *testing.T){
 s:=independentACLFixture()
 for _,id:=range ProducerIDs(){
  w,err:=IndependentLeafACL(s,id,ACLProducerState)
  if err!=nil{t.Fatal(err)}
  var found bool
  for _,ace:=range w.Entries{
   if ace.SID!=s.Sender{continue}
   found=true
   if ace.Flags!=0||ace.Mask!=0x001000A0||ace.Mask&custodyMutationMask!=0{
    t.Fatal("sender can access producer private state beyond directory traversal")
   }
  }
  if !found{t.Fatal("sender cannot traverse to publication lock")}
 }
}

func TestGovernedObservationOnlyReadsOriginalCapture(t *testing.T){
 s:=independentACLFixture()
 for _,role:=range []IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLProducerCapture,ACLSenderFrozen,ACLSenderStage,ACLPublicationLock}{
  w,err:=IndependentLeafACL(s,USNProducer,role)
  if err!=nil{t.Fatal(err)}
  found:=false
  for _,a:=range w.Entries{
   if a.SID==s.Governed{
    found=true
    if role!=ACLProducerCapture||a.Mask!=producerReadMask||a.Flags!=producerInheritFlags||a.Mask&custodyMutationMask!=0{
     t.Fatal("governed reader has unrelated USN authority")
    }
   }
  }
  if found!=(role==ACLProducerCapture){t.Fatal("incorrect governed source read admission")}
 }
}

func TestFiveProducerObservationACLIsolation(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 s.GovernedObservation="S-1-5-21-111111111-222222222-333333333-1006"
 for _,id:=range []ProducerID{GovernedProducer,GovernedObservationProducer,USNProducer,SecurityProducer,ServerProducer}{
  roles:=[]IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLSenderFrozen,ACLPublicationLock}
  if id==USNProducer||id==SecurityProducer{roles=append(roles,ACLProducerCapture)}
  for _,role:=range roles{
   w,err:=IndependentLeafACL(s,id,role);if err!=nil{t.Fatal(err)}
   if err:=ValidateIndependentLeafACL(w,s,id,role);err!=nil{t.Fatal(err)}
   found:=false
   for _,ace:=range w.Entries{
    if id!=GovernedProducer&&ace.SID==s.Governed{t.Fatal("baseline has peer access")}
    if ace.SID!=s.GovernedObservation{continue}
    found=true
    if id==USNProducer&&role==ACLProducerCapture{
     if ace.Mask!=producerReadMask||ace.Flags!=producerInheritFlags{t.Fatal("source capture is not strictly read-only")}
    }else if id!=GovernedObservationProducer{t.Fatal("observation reader has unrelated peer access")}
   }
   want:=id==USNProducer&&role==ACLProducerCapture||id==GovernedObservationProducer&&role!=ACLSenderFrozen
   if found!=want{t.Fatalf("wrong observation rights %s/%s",id,role)}
  }
 }
 w,err:=IndependentParentACL(s,USNProducer,ACLProducerParent);if err!=nil{t.Fatal(err)}
 for _,ace:=range w.Entries{
  if ace.SID==s.Governed{t.Fatal("baseline can traverse USN parent")}
  if ace.SID==s.GovernedObservation&&(ace.Mask!=producerReadMask||ace.Flags!=0){t.Fatal("broadened traversal")}
 }
 w,err=BoundedCleanupLockACL(s);if err!=nil{t.Fatal(err)}
 for _,ace:=range w.Entries{if ace.SID==s.GovernedObservation&&(ace.Mask!=producerReadMask||ace.Flags!=0){t.Fatal("observation can mutate cleanup lock")}}
}
