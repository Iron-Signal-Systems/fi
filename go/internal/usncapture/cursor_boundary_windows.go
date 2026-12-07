// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usncapture

import (
 "errors"
 "fmt"
 "path/filepath"
 "time"

 "golang.org/x/sys/windows"
)

func sourceCursorPath(path string)bool{
 name:=filepath.Base(path)
 return name==captureName||name==processedName
}

// The original source owner holds byte zero for its lifetime. Byte one
// coordinates short checkpoint read and replacement boundaries across the
// independent USN, governed and retirement processes. No checkpoint reader
// can retain a file handle across a cooperating replacement. The lock file
// is already owned by the native queue; readers never create or modify it.
// Initial seed creation before source activation does not have an owner
// file yet. Normal runtime must acquire CaptureOwner before using Store.
func lockSourceCursorBoundary(path string,exclusive bool)(func(),error){
 name,err:=windows.UTF16PtrFromString(filepath.Join(filepath.Dir(path),captureOwnerFile))
 if err!=nil{return nil,err}
 access:=uint32(windows.GENERIC_READ)
 flags:=uint32(captureOwnerLockNonblocking)
 if exclusive{access|=windows.GENERIC_WRITE;flags|=captureOwnerLockExclusive}
 h,err:=windows.CreateFile(name,access,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if errors.Is(err,windows.ERROR_FILE_NOT_FOUND){return func(){},nil}
 if err!=nil{return nil,fmt.Errorf("open USN checkpoint boundary: %w",err)}
 fail:=func(err error)(func(),error){_ =windows.CloseHandle(h);return nil,err}
 var info windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return fail(err)}
 if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT)!=0||info.NumberOfLinks!=1||info.FileSizeHigh!=0||info.FileSizeLow!=0{return fail(ErrCorrupt)}
 overlap:=windows.Overlapped{Offset:1}
 deadline:=time.Now().Add(2*time.Second)
 for {
  err=windows.LockFileEx(h,flags,0,1,0,&overlap)
  if err==nil{
   return func(){_ =windows.UnlockFileEx(h,0,1,0,&overlap);_ =windows.CloseHandle(h)},nil
  }
  if !errors.Is(err,windows.ERROR_LOCK_VIOLATION)||!time.Now().Before(deadline){return fail(fmt.Errorf("USN checkpoint boundary: %w",err))}
  time.Sleep(5*time.Millisecond)
 }
}
