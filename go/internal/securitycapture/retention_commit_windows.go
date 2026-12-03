// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package securitycapture

import (
 "fmt"
 "syscall"
 "unsafe"
)

func replaceRetentionFloor(from,to string)error{
 a,err:=syscall.UTF16PtrFromString(from);if err!=nil{return err}
 b,err:=syscall.UTF16PtrFromString(to);if err!=nil{return err}
 // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
 ok,_,callErr:=moveNew.Call(uintptr(unsafe.Pointer(a)),uintptr(unsafe.Pointer(b)),9)
 if ok==0{return fmt.Errorf("commit Security retention floor: %w",callErr)}
 return nil
}
