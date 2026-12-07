// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "testing"
 "golang.org/x/sys/windows"
)

func TestSharedPoolTraversalIsExactAndNonInheriting(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 s.GovernedObservation="S-1-5-21-111111111-222222222-333333333-1006"
 old,err:=BoundedPoolACL(s);if err!=nil{t.Fatal(err)}
 raw,err:=SharedPoolSDDL(s);if err!=nil{t.Fatal(err)}
 sd,err:=windows.SecurityDescriptorFromString(raw);if err!=nil{t.Fatal(err)}
 actual,_,err:=decodeCustodyACLWitness(sd);if err!=nil{t.Fatal(err)}
 if err:=ValidateSharedPoolACL(actual,s);err!=nil{t.Fatal(err)}
 if err:=ValidateBoundedPoolACL(actual,s);err==nil{t.Fatal("old descriptor confused with shared")}
 if err:=ValidateSharedPoolACL(old,s);err==nil{t.Fatal("legacy descriptor admitted to shared mode")}
 if len(actual.Entries)!=len(old.Entries)+4{t.Fatal("unexpected permissions")}
 for _,sid:=range []string{s.Server,s.Governed,s.GovernedObservation,s.Security}{
  found:=0
  for i,ace:=range actual.Entries{
   if ace.SID!=sid{continue}
   found++
   if ace.Flags!=0||ace.Mask!=sharedPoolTraversalMask||ace.Mask&0x00000001!=0{t.Fatal("producer pool listing or inheritance allowed")}
   for _,mask:=range []uint32{0x1,0x2,0x40,0x10000,0x40000,0x80000}{
    bad:=actual;bad.Entries=append([]CustodyACLEntry(nil),actual.Entries...);bad.Entries[i].Mask|=mask
    if err:=validateSupportedPoolACL(bad,s);err==nil{t.Fatal("excess access accepted",mask)}
   }
   bad:=actual;bad.Entries=append([]CustodyACLEntry(nil),actual.Entries...);bad.Entries[i].Flags=producerInheritFlags
   if err:=validateSupportedPoolACL(bad,s);err==nil{t.Fatal("inheriting access accepted")}
  }
  if found!=1{t.Fatal("missing or duplicate producer traversal")}
 }
 for _,ace:=range old.Entries{
  found:=false
  for _,a:=range actual.Entries{if a==ace{found=true;break}}
  if !found{t.Fatal("existing sender/authority access changed")}
 }
}
