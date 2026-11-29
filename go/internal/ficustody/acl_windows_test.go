// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "strings"
 "testing"

 "golang.org/x/sys/windows"
)

const fixtureWriterSID="S-1-5-21-111111111-222222222-333333333-4040"
func nativeProtectedACLFixture()CustodyACLWitness{
 return CustodyACLWitness{
  OwnerSID:"S-1-5-18",Protected:true,
  Entries:[]CustodyACLEntry{
   {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:windows.FILE_GENERIC_READ,SID:"S-1-5-18"},
   {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:windows.FILE_GENERIC_READ,SID:"S-1-5-32-544"},
   {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:windows.GENERIC_ALL,SID:fixtureWriterSID},
  },
 }
}
func TestNativeProtectedCustodyACLRequiresOnlyTrustedWriterSIDs(t *testing.T){
 good:=nativeProtectedACLFixture()
 if err:=ValidateExclusiveCustodyACL(good,fixtureWriterSID);err!=nil{t.Fatal(err)}
 variants:=map[string]func(*CustodyACLWitness){
  "inherited-root":func(v *CustodyACLWitness){v.Protected=false},
  "untrusted-owner":func(v *CustodyACLWitness){v.OwnerSID="S-1-1-0"},
  "everyone-write":func(v *CustodyACLWitness){
    v.Entries=append(v.Entries,CustodyACLEntry{
      Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:windows.GENERIC_ALL,SID:"S-1-1-0"})
  },
  "authenticated-users-read":func(v *CustodyACLWitness){
    v.Entries=append(v.Entries,CustodyACLEntry{
      Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:windows.FILE_GENERIC_READ,SID:"S-1-5-11"})
  },
  "inherited-ace":func(v *CustodyACLWitness){v.Entries[0].Flags=windows.INHERITED_ACE},
  "system-can-write":func(v *CustodyACLWitness){v.Entries[0].Mask=windows.GENERIC_ALL},
  "admin-can-write":func(v *CustodyACLWitness){v.Entries[1].Mask=windows.GENERIC_ALL},
  "missing-writer":func(v *CustodyACLWitness){v.Entries=v.Entries[:2]},
  "deny-only-writer":func(v *CustodyACLWitness){v.Entries[2].Type=windows.ACCESS_DENIED_ACE_TYPE},
  "unsupported-ace":func(v *CustodyACLWitness){v.Entries[0].Type=255},
  "zero-ace":func(v *CustodyACLWitness){v.Entries=nil},
 }
 for name,mutate:=range variants{
  t.Run(name,func(t *testing.T){
    v:=good
    v.Entries=append([]CustodyACLEntry(nil),good.Entries...)
    mutate(&v)
    if err:=ValidateExclusiveCustodyACL(v,fixtureWriterSID);err==nil{
      t.Fatal("untrusted FI NTFS owner or ACL could authorize original USN exclusions")
    }
  })
 }
 if err:=ValidateExclusiveCustodyACL(good,"bad-gmsa-SID");err==nil{
  t.Fatal("unresolvable sender/collector writer SID was accepted")
 }
 if isOwnedCustodyACL(good,strings.Repeat("x",64)){
  t.Fatal("string-only writer identity accepted instead of native SID")
 }
}
