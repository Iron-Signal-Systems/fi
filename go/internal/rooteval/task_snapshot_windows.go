// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package rooteval

import(
 "os"
 "golang.org/x/sys/windows"
)

func openTaskSnapshot(path string)(*os.File,error){
 wide,err:=windows.UTF16PtrFromString(path);if err!=nil{return nil,err}
 h,err:=windows.CreateFile(wide,windows.GENERIC_READ,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{return nil,err}
 f:=os.NewFile(uintptr(h),path)
 if f==nil{_ =windows.CloseHandle(h);return nil,os.ErrInvalid}
 return f,nil
}
