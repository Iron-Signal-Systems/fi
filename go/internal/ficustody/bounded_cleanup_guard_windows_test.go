// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "testing"
 "golang.org/x/sys/windows"
)
func TestBoundedCleanupLockACL(t *testing.T){
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 w,err:=BoundedCleanupLockACL(s)
 if err!=nil{t.Fatal(err)}
 for _,a:=range w.Entries{
  if a.Flags!=0||a.Mask&0x10000!=0{t.Fatal("inheritance or delete granted on cleanup lock")}
  if a.SID==StorageAuthorityServiceSID{
   if a.Mask!=producerLockMask{t.Fatal("authority lock rights differ")}
  }else if a.Mask&2!=0{t.Fatal("producer can write cleanup lock")}
 }
 if err:=ValidateBoundedCleanupLockACL(w,s);err!=nil{t.Fatal(err)}
 raw,err:=BoundedCleanupLockSDDL(s)
 if err!=nil{t.Fatal(err)}
 if _,err:=windows.SecurityDescriptorFromString(raw);err!=nil{t.Fatal(err)}
}
