// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "strings"
 "testing"

 "golang.org/x/sys/windows"
)

func TestSpilloverInstallPlanExactLaneIsolation(t *testing.T){
 working,pool:=placementFixture()
 p,err:=PlanFiveProducerBoundedPlacement(`C:\FI\custody`,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 s.GovernedObservation="S-1-5-21-111111111-222222222-333333333-1006"
 items,err:=SpilloverInstallPlan(p,s)
 if err!=nil{t.Fatal(err)}
 usnLanes:=0
 for _,lane:=range p.Lanes{if lane.Producer.ID==USNProducer{usnLanes++}}
 if len(items)!=7*len(p.Lanes)+1+usnLanes{t.Fatal("missing spillover partitions or protected archive directories")}
 seen:=map[string]bool{}
 for _,o:=range items{
  if o.Root!=p.SenderPool||(!o.Object.Directory&&o.Object.LeafRole!=ACLPublicationLock)||!strings.HasPrefix(strings.ToLower(o.Object.Path),strings.ToLower(pool.Path+`\.fi-spillover`)){t.Fatalf("foreign partition %+v",o)}
  key:=strings.ToLower(o.Object.Path)
  if seen[key]{t.Fatal("duplicate partition")}
  seen[key]=true
  if _,err:=windows.SecurityDescriptorFromString(o.Object.SDDL);err!=nil{t.Fatal(err)}
 }
 for _,lane:=range p.Lanes{
  w,err:=SpilloverPartitionACL(s,lane.Producer.ID)
  if err!=nil{t.Fatal(err)}
  owner,_:=s.forProducer(lane.Producer.ID)
  foundRoot,foundChildren:=false,false
  for _,ace:=range w.Entries{
   if ace.SID==s.Sender&&(ace.Mask!=sharedPoolTraversalMask||ace.Flags!=0){t.Fatal("sender granted raw spillover access")}
   if ace.SID==s.GovernedObservation&&owner!=s.GovernedObservation{
    if lane.Producer.ID!=USNProducer||ace.Mask!=producerReadMask||ace.Flags!=producerInheritFlags{t.Fatal("observation peer access widened")}
   }
   if ace.SID!=owner&&ace.Mask&0x00000002!=0{t.Fatal("peer granted write")}
   if ace.SID==owner{
    if ace.Flags==0&&ace.Mask&0x00010000==0{foundRoot=true}
    if ace.Flags&windows.INHERIT_ONLY_ACE!=0&&ace.Mask==producerModifyMask{foundChildren=true}
   }
  }
  if !w.Protected||!foundRoot||!foundChildren{t.Fatal("invalid owner boundary")}
 }
 p.Lanes[0].Producer.Root=p.Lanes[1].Producer.Root
 if _,err:=SpilloverInstallPlan(p,s);err==nil{t.Fatal("tampered layout accepted")}
}

func TestSpilloverRequiresDedicatedObservationAccount(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 if _,err:=SpilloverParentACL(s);err==nil{t.Fatal("incomplete producer identity accepted")}
 s.GovernedObservation=s.Governed
 if _,err:=SpilloverPartitionACL(s,USNProducer);err==nil{t.Fatal("shared identity accepted")}
}


func TestProtectedUSNArchiveCannotBeModifiedByProducers(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 s.GovernedObservation="S-1-5-21-111111111-222222222-333333333-1006"
 parent,err:=SpilloverPartitionACL(s,USNProducer)
 if err!=nil{t.Fatal(err)}
 for _,ace:=range parent.Entries{
  if ace.SID==s.USN&&ace.Flags==0&&ace.Mask&(0x40|0x10000|0x40000|0x80000)!=0{t.Fatal("producer could remove protected child or change parent ACL")}
 }
 w,err:=ProtectedUSNArchiveACL(s)
 if err!=nil||!w.Protected||w.OwnerSID!=localAdminSID{t.Fatal(w,err)}
 owner,observer,authority:=false,false,false
 for _,ace:=range w.Entries{
  if ace.SID==s.USN{owner=true}
  if ace.SID==s.GovernedObservation{observer=true}
  if ace.SID==StorageAuthorityServiceSID{
   if ace.Flags==0&&ace.Mask&0x10000!=0{t.Fatal("authority could delete archive directory")}
   if ace.Flags&windows.INHERIT_ONLY_ACE!=0&&ace.Mask==producerModifyMask{authority=true}
  }else if ace.Mask&(0x2|0x4|0x40|0x10000|0x40000|0x80000)!=0{t.Fatal("non-authority archive mutation granted")}
  if ace.SID==s.Sender{t.Fatal("sender granted archive access")}
 }
 if !owner||!observer||!authority{t.Fatal("missing archive custody roles")}
 if _,err:=windows.SecurityDescriptorFromString(spilloverSDDL(w));err!=nil{t.Fatal(err)}
}
