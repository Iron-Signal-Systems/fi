// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "testing"
 "golang.org/x/sys/windows"
)

func TestStoragePipeClientRightsExcludeInstanceCreation(t *testing.T){
 if clientAccess&windows.FILE_APPEND_DATA!=0||clientAccess&windows.WRITE_DAC!=0||clientAccess&windows.WRITE_OWNER!=0{t.Fatal("client can create or administer pipe instances")}
 if clientAccess&windows.FILE_READ_DATA==0||clientAccess&windows.FILE_WRITE_DATA==0||clientAccess&windows.FILE_READ_ATTRIBUTES==0{t.Fatal("missing duplex or read-only metadata access")}
 sid,err:=windows.StringToSid("S-1-5-80-1-2-3-4-5");if err!=nil{t.Fatal(err)}
 if _,err:=pipeSecurity(map[string]*windows.SID{sid.String():sid});err!=nil{t.Fatal(err)}
 if _,err:=pipeSecurity(map[string]*windows.SID{"wrong":sid});err==nil{t.Fatal("mismatched identity accepted")}
 if validClientService("FIUSNReader")||validClientService("Administrator"){t.Fatal("unapproved service role")}
}
