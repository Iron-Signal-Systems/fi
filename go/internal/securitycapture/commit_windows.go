// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securitycapture

import (
	"fmt"
	"syscall"
	"unsafe"
)

var moveNew = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

func commitNew(from,to string)error{
	a,err:=syscall.UTF16PtrFromString(from)
	if err!=nil{return err}
	b,err:=syscall.UTF16PtrFromString(to)
	if err!=nil{return err}
	// MOVEFILE_WRITE_THROUGH, deliberately no REPLACE_EXISTING.
	ok,_,callErr:=moveNew.Call(uintptr(unsafe.Pointer(a)),uintptr(unsafe.Pointer(b)),8)
	if ok==0{return fmt.Errorf("commit immutable Security capture: %w",callErr)}
	return nil
}
