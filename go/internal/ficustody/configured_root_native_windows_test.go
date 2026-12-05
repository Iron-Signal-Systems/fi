// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "testing"
 "golang.org/x/sys/windows"
)

func TestConfiguredWriterACLRequiresExactExclusiveBoundary(t *testing.T){
 writer:="S-1-5-21-1-2-3-1001"
 flags:=uint8(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE)
 a:=CustodyACLWitness{OwnerSID:localAdminSID,Protected:true,Entries:[]CustodyACLEntry{
  {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:0x001200A9,SID:localAdminSID},
  {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:0x001200A9,SID:localSystemSID},
  {Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:0x001301BF,SID:writer},
 }}
 if err:=validateConfiguredWriterACL(a,writer);err!=nil{t.Fatal(err)}
 for name,modify:=range map[string]func(*CustodyACLWitness){
  "administrator write":func(w *CustodyACLWitness){w.Entries[0].Mask=0x001F01FF},
  "system write":func(w *CustodyACLWitness){w.Entries[1].Mask=0x001F01FF},
  "writer ACL admin":func(w *CustodyACLWitness){w.Entries[2].Mask|=0x40000},
  "foreign writer":func(w *CustodyACLWitness){w.Entries[2].SID="S-1-5-21-1-2-3-1002"},
  "inherited":func(w *CustodyACLWitness){w.Entries[2].Flags|=windows.INHERITED_ACE},
  "unprotected":func(w *CustodyACLWitness){w.Protected=false},
 }{
  t.Run(name,func(t *testing.T){bad:=a;bad.Entries=append([]CustodyACLEntry(nil),a.Entries...);modify(&bad);if err:=validateConfiguredWriterACL(bad,writer);err==nil{t.Fatal("nonexclusive writer ACL admitted")}})
 }
}
