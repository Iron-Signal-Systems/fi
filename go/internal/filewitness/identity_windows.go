// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package filewitness

import (
 "errors"
 "os"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// Lstat captures file identity immediately, from a native non-following
// handle. The returned os.FileInfo has its volume serial and file index
// populated by File.Stat, rather than depending on a later lazy reopen by
// os.SameFile. Share attributes access with existing readers and writers;
// this is an identity witness, not a substitute for custody exclusion.
func Lstat(path string)(os.FileInfo,error){
 fail:=func(err error)(os.FileInfo,error){return nil,&os.PathError{Op:"FI native identity",Path:path,Err:err}}
 absolute,err:=filepath.Abs(path)
 if err!=nil{return fail(err)}
 // Explicit long-path spelling also covers AdminBox's deeply nested
 // isolated worktree/test directories. Do not resolve reparse targets.
 if strings.HasPrefix(absolute,"\\\\.\\"){return fail(errors.New("FI device path is not a file identity"))}
 if !strings.HasPrefix(absolute,"\\\\?\\"){
  if strings.HasPrefix(absolute,"\\\\"){absolute="\\\\?\\UNC\\"+strings.TrimPrefix(absolute,"\\\\")}else{absolute="\\\\?\\"+absolute}
 }
 wide,err:=windows.UTF16PtrFromString(absolute)
 if err!=nil{return fail(err)}
 h,err:=windows.CreateFile(wide,windows.FILE_READ_ATTRIBUTES,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,0)
 if err!=nil{return fail(err)}
 var native windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&native);err!=nil{_ =windows.CloseHandle(h);return fail(err)}
 if native.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0||native.FileIndexHigh==0&&native.FileIndexLow==0{
  _ =windows.CloseHandle(h)
  return fail(errors.New("FI file identity is reparse or missing native index"))
 }
 f:=os.NewFile(uintptr(h),absolute)
 if f==nil{_ =windows.CloseHandle(h);return fail(errors.New("FI native file handle unavailable"))}
 info,err:=f.Stat()
 closeErr:=f.Close()
 if err!=nil||closeErr!=nil{return fail(errors.Join(err,closeErr))}
 return info,nil
}
