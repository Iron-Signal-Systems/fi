// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "testing"
 "golang.org/x/sys/windows"
)
func TestBoundedFrozenAuthorityGrantDoesNotExtendToProducerStorage(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 for _,role:=range []IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLProducerCapture,ACLPublicationLock,ACLSenderFrozen}{
  raw,err:=BoundedLeafSDDL(s,USNProducer,role)
  if err!=nil{t.Fatal(err)}
  sd,err:=windows.SecurityDescriptorFromString(raw)
  if err!=nil{t.Fatal(err)}
  w,_,err:=decodeCustodyACLWitness(sd)
  if err!=nil{t.Fatal(err)}
  if err:=ValidateBoundedLeafACL(w,s,USNProducer,role);err!=nil{t.Fatal(err)}
  count:=0
  for _,a:=range w.Entries{
   if a.SID!=StorageAuthorityServiceSID{continue}
   count++
   if role!=ACLSenderFrozen||a.Flags&windows.INHERIT_ONLY_ACE==0||a.Mask!=0x10000&&a.Mask!=0x40{t.Fatalf("excess grant: %+v",a)}
  }
  if role==ACLSenderFrozen&&count!=2{t.Fatal("missing retirement grants")}
  if role!=ACLSenderFrozen&&count!=0{t.Fatal("authority granted producer access")}
 }
}

func TestSecurityWorkingCleanupGrantIsDirectChildOnly(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 for _,role:=range []IndependentACLRole{ACLProducerState,ACLProducerCapture,ACLProducerSpool}{
  w,err:=BoundedLeafACL(s,SecurityProducer,role)
  if err!=nil{t.Fatal(err)}
  n:=0
  for _,a:=range w.Entries{if a.SID==StorageAuthorityServiceSID{
   n++
   if role==ACLProducerCapture&&a.Flags==0&&a.Mask==0x40{continue}
   if role==ACLProducerState&&a.Flags==(windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE)&&a.Mask==0x10000{continue}
   t.Fatal("excess Security authority grant")
  }}
  if (role==ACLProducerCapture||role==ACLProducerState)&&n!=1||role==ACLProducerSpool&&n!=0{t.Fatal("unexpected grant inventory")}
  if err:=ValidateBoundedLeafACL(w,s,SecurityProducer,role);err!=nil{t.Fatal(err)}
 }
 for _,name:=range []string{"segment-00000000000000000001.json","segment-00000000000000000001.json.gz"}{if !validSecurityWorkingName(name){t.Fatal(name)}}
 for _,name:=range []string{"anchor.json","segment-00000000000000000000.json","../segment-00000000000000000001.json","segment-00000000000000000001.json:ads"}{if validSecurityWorkingName(name){t.Fatal("unapproved file name",name)}}
}

func TestSecurityReleaseRetirementACL(t *testing.T){
 s:=independentACLFixture();s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 for _,role:=range []IndependentACLRole{ACLProducerRelease,ACLPublicationLock}{
  raw,err:=BoundedLeafSDDL(s,SecurityProducer,role);if err!=nil{t.Fatal(err)}
  sd,err:=windows.SecurityDescriptorFromString(raw);if err!=nil{t.Fatal(err)}
  w,_,err:=decodeCustodyACLWitness(sd);if err!=nil{t.Fatal(err)}
  if err:=ValidateBoundedLeafACL(w,s,SecurityProducer,role);err!=nil{t.Fatal(err)}
  count:=0
  for _,a:=range w.Entries{
   if a.SID!=StorageAuthorityServiceSID{continue};count++
   if role==ACLProducerRelease&&(a.Flags!=windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE||a.Mask!=0x10000){t.Fatal("excess release permission",a)}
   if role==ACLPublicationLock&&(a.Flags!=0||a.Mask!=producerLockMask){t.Fatal("excess lock permission",a)}
  }
  if count!=1{t.Fatal("missing exact release cleanup grant")}
 }
}
