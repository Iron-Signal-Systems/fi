// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usncapture

import (
 "errors"
 "io"
 "os"
 "time"

 "golang.org/x/sys/windows"
)

// Capture and processing checkpoints are atomically replaced by their
// single owner. Readers must not deny delete sharing or retain the handle
// between observations. A short rename window is not a source gap.
func readCursorSnapshot(path string) ([]byte,error) {
 if sourceCursorPath(path) {
  unlock,err:=lockSourceCursorBoundary(path,false)
  if err!=nil{return nil,err}
  defer unlock()
 }
 p,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return nil,err}
 const attempts=20
 for i:=0;i<attempts;i++{
  h,e:=windows.CreateFile(p,windows.GENERIC_READ,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,windows.OPEN_EXISTING,windows.FILE_ATTRIBUTE_NORMAL,0)
  if e==nil{
   f:=os.NewFile(uintptr(h),path)
   if f==nil{_ = windows.CloseHandle(h);return nil,errors.New("FI cursor snapshot handle unavailable")}
   raw,readErr:=io.ReadAll(io.LimitReader(f, maxEnvelopeBytes+1))
   closeErr:=f.Close()
   if readErr!=nil||closeErr!=nil{return nil,errors.Join(readErr,closeErr)}
   if int64(len(raw))>maxEnvelopeBytes{return nil,ErrCorrupt}
   return raw,nil
  }
  err=&os.PathError{Op:"open",Path:path,Err:e}
  if !errors.Is(e,windows.ERROR_SHARING_VIOLATION)&&!errors.Is(e,windows.ERROR_LOCK_VIOLATION){return nil,err}
  if i+1<attempts{time.Sleep(5*time.Millisecond)}
 }
 return nil,err
}
