// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "testing"
 "golang.org/x/sys/windows"
)

func TestBoundedRootPlanUsesExactSeparateACLs(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 working:=[]BoundedRootSpec{{Role:BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30}}
 pool:=BoundedRootSpec{Role:BoundedSenderPool,Drive:"G",Path:`G:\FI-Sender`,MaxBytes:50<<30,MinFreeBytes:8<<30}
 plan,err:=BoundedRootInstallPlan(working,pool,s)
 if err!=nil||len(plan)!=2{t.Fatalf("plan: %v",err)}
 for _,o:=range plan{if _,err:=windows.SecurityDescriptorFromString(o.SDDL);err!=nil{t.Fatal(err)}}
 anchor,err:=IndependentParentSDDL(s,"",ACLAnchorParent)
 if err!=nil||plan[0].SDDL!=anchor{t.Fatal("working root changed parent ACL")}
 want,err:=BoundedPoolSDDL(s)
 if err!=nil||plan[1].SDDL!=want{t.Fatal("pool changed sender-only ACL")}
 w,err:=BoundedPoolACL(s)
 if err!=nil{t.Fatal(err)}
 for _,ace:=range w.Entries{
  if ace.Mask&uint32(windows.WRITE_DAC|windows.WRITE_OWNER)!=0{t.Fatal("pool granted ACL administration")}
  if ace.Mask&custodyMutationMask!=0&&ace.SID!=s.Sender&&ace.SID!=StorageAuthorityServiceSID{t.Fatal("pool granted foreign mutation")}
 }
 s.Security=""
 if _,err:=BoundedRootInstallPlan(working,pool,s);err==nil{t.Fatal("legacy identity inventory accepted")}
}

func TestBoundedPoolAuthorityRightsAreExactAndDoNotChangeLegacy(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 legacy,err:=IndependentLeafACL(s,ServerProducer,ACLSenderStage)
 if err!=nil{t.Fatal(err)}
 for _,ace:=range legacy.Entries{if ace.SID==StorageAuthorityServiceSID{t.Fatal("legacy ACL modified")}}
 raw,err:=BoundedPoolSDDL(s)
 if err!=nil{t.Fatal(err)}
 sd,err:=windows.SecurityDescriptorFromString(raw)
 if err!=nil{t.Fatal(err)}
 w,_,err:=decodeCustodyACLWitness(sd)
 if err!=nil{t.Fatal(err)}
 if err:=ValidateBoundedPoolACL(w,s);err!=nil{t.Fatal(err)}
 count:=0
 for i,ace:=range w.Entries{
  if ace.SID!=StorageAuthorityServiceSID{continue}
  count++
  if !((ace.Flags==0&&ace.Mask==4)||(ace.Flags==producerInheritFlags|0x08&&ace.Mask==0x10000)){t.Fatal("authority granted excess rights")}
  bad:=w
  bad.Entries=append([]CustodyACLEntry(nil),w.Entries...)
  bad.Entries[i].Mask|=0x00000002
  if err:=ValidateBoundedPoolACL(bad,s);err==nil{t.Fatal("authority write data admitted")}
 }
 if count!=2{t.Fatal("authority ACL incomplete")}
 if err:=ValidateBoundedPoolACL(legacy,s);err==nil{t.Fatal("legacy ACL admitted for bounded pool")}
}
