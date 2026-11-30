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


func reviewedRotatingSpoolACLFixture()CustodyACLWitness{
 const flags=uint8(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE)
 return CustodyACLWitness{
  OwnerSID:fixtureWriterSID,Protected:true,
  Entries:[]CustodyACLEntry{
   {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:rotatingSpoolReadExecuteMask,SID:localAdminSID},
   {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:rotatingSpoolReadExecuteMask,SID:localSystemSID},
   {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:rotatingSpoolModifyMask,SID:rotatingOwnerRightsSID},
  },
 }
}

func TestFIOriginalOrRotatingSpoolACLReviewBoundary(t *testing.T){
 initial:=nativeProtectedACLFixture()
 // Existing initial spool is allowed ONLY while its original seed hash
 // matches; the original ACL contract still excludes unknown principals.
 if err:=ValidateOriginalOrRotatingSpoolACL(initial,fixtureWriterSID,"initial","initial");err!=nil{
  t.Fatalf("original trusted spool denied: %v",err)
 }
 if err:=ValidateOriginalOrRotatingSpoolACL(initial,fixtureWriterSID,"initial","changed");err==nil{
  t.Fatal("changed initial ACL passed without a legitimate rotating contract")
 }
 rotating:=reviewedRotatingSpoolACLFixture()
 if err:=ValidateRotatingSpoolACL(rotating,fixtureWriterSID);err!=nil{
  t.Fatalf("FI sender-owned protected replacement spool rejected: %v",err)
 }
 if err:=ValidateOriginalOrRotatingSpoolACL(rotating,fixtureWriterSID,"original-seed","new-rotation");err!=nil{
  t.Fatalf("exact FI sender rotation incorrectly rejected: %v",err)
 }
 if err:=ValidateExclusiveCustodyACL(rotating,fixtureWriterSID);err==nil{
  t.Fatal("rotating-only ACL passed the non-spool exclusive-custody policy")
 }
 for name,mutate:=range map[string]func(*CustodyACLWitness){
  "foreign-owner":func(w *CustodyACLWitness){w.OwnerSID=localAdminSID},
  "unprotected":func(w *CustodyACLWitness){w.Protected=false},
  "extra-principal":func(w *CustodyACLWitness){
   w.Entries=append(w.Entries,CustodyACLEntry{
    Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:rotatingSpoolReadExecuteMask,
    SID:"S-1-5-11",
   })
  },
  "admin-mutation":func(w *CustodyACLWitness){w.Entries[0].Mask=rotatingSpoolModifyMask},
  "system-mutation":func(w *CustodyACLWitness){w.Entries[1].Mask=rotatingSpoolModifyMask},
  "owner-write-dac":func(w *CustodyACLWitness){w.Entries[2].Mask|=uint32(windows.WRITE_DAC)},
  "owner-write-owner":func(w *CustodyACLWitness){w.Entries[2].Mask|=uint32(windows.WRITE_OWNER)},
  "owner-generic-all":func(w *CustodyACLWitness){w.Entries[2].Mask=uint32(windows.GENERIC_ALL)},
  "direct-writer":func(w *CustodyACLWitness){w.Entries[2].SID=fixtureWriterSID},
  "inherited":func(w *CustodyACLWitness){w.Entries[0].Flags|=windows.INHERITED_ACE},
  "missing-inheritance":func(w *CustodyACLWitness){w.Entries[0].Flags=0},
  "deny-ace":func(w *CustodyACLWitness){w.Entries[2].Type=windows.ACCESS_DENIED_ACE_TYPE},
  "duplicate-owner-rights":func(w *CustodyACLWitness){w.Entries[1]=w.Entries[2]},
  "missing-owner-rights":func(w *CustodyACLWitness){w.Entries=w.Entries[:2]},
 }{
  t.Run(name,func(t *testing.T){
   bad:=rotating
   bad.Entries=append([]CustodyACLEntry(nil),rotating.Entries...)
   mutate(&bad)
   if err:=ValidateOriginalOrRotatingSpoolACL(bad,fixtureWriterSID,"initial","new-rotation");err==nil{
    t.Fatal("untrusted rotating-spool ACL authorized FI native source exclusion")
   }
  })
 }
 if err:=ValidateOriginalOrRotatingSpoolACL(rotating,fixtureWriterSID,"","anything");err==nil{
  t.Fatal("missing original source ACL hash accepted")
 }
 if err:=ValidateOriginalOrRotatingSpoolACL(rotating,fixtureWriterSID,"original","");err==nil{
  t.Fatal("missing current source ACL hash accepted")
 }
 if err:=ValidateOriginalOrRotatingSpoolACL(rotating,"S-1-5-18","original","new-rotation");err==nil{
  t.Fatal("different writer SID accepted an FI rotating spool")
 }
}
