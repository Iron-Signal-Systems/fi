// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "context"
 "errors"
 "fmt"
 "io"
 "path/filepath"
 "strings"
 "time"

 "golang.org/x/sys/windows"
)

const BoundedCleanupLockName="cleanup.lock"
const ACLBoundedCleanupLock IndependentACLRole="bounded-cleanup-lock"
var ErrCleanupBusy=errors.New("FI working cleanup guard busy")

// A static, empty lock file in the protected per-volume authority state.
// Only the authority can take the exclusive cleanup lease. Producer
// startup readers use a shared lease; normal collection needs neither.
func BoundedCleanupLockACL(s IndependentWriterSIDs)(CustodyACLWitness,error){
 w,err:=BoundedRetirementStateACL(s)
 if err!=nil{return w,err}
 for i:=range w.Entries{
  w.Entries[i].Flags=0
  if w.Entries[i].SID==StorageAuthorityServiceSID{w.Entries[i].Mask=producerLockMask}
 }
 return w,nil
}
func BoundedCleanupLockSDDL(s IndependentWriterSIDs)(string,error){
 w,err:=BoundedCleanupLockACL(s)
 if err!=nil{return "",err}
 var b strings.Builder
 b.WriteString("O:BAD:P")
 for _,a:=range w.Entries{fmt.Fprintf(&b,"(A;;0x%08X;;;%s)",a.Mask,a.SID)}
 return b.String(),nil
}
func ValidateBoundedCleanupLockACL(actual CustodyACLWitness,s IndependentWriterSIDs)error{
 want,err:=BoundedCleanupLockACL(s)
 if err!=nil{return err}
 return exactRetirementACL(actual,want)
}

type boundedCleanupGuard struct{
 handle windows.Handle
 overlap windows.Overlapped
}
func(g *boundedCleanupGuard)Close()error{
 if g==nil||g.handle==windows.InvalidHandle{return nil}
 h:=g.handle
 g.handle=windows.InvalidHandle
 return errors.Join(windows.UnlockFileEx(h,0,1,0,&g.overlap),windows.CloseHandle(h))
}

// TryBoundedCleanupGuard never creates the lock file, follows a reparse
// point or grants write access to a producer. A lock conflict is a normal
// scheduling result, not a reason to poison storage or block raw capture.
func TryBoundedCleanupGuard(w BoundedRootWitness,s IndependentWriterSIDs,exclusive bool)(io.Closer,error){
 var result *boundedCleanupGuard
 err:=WithPinnedBoundedRetirementState(w,s,func(dir string)error{
  path:=filepath.Join(dir,BoundedCleanupLockName)
  witness,acl,err:=inspectIndependentPath(w.Spec.Path,path,false)
  if err!=nil{return err}
  if err:=ValidateBoundedCleanupLockACL(acl,s);err!=nil{return err}
  wide,err:=windows.UTF16PtrFromString(path)
  if err!=nil{return err}
  access:=uint32(windows.GENERIC_READ)
  if exclusive{
   // Only an actual authority token may obtain write access.
   access|=windows.GENERIC_WRITE
  }
  h,err:=windows.CreateFile(wide,access,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
  if err!=nil{return err}
  g:=&boundedCleanupGuard{handle:h}
  fail:=func(e error)error{_ =windows.CloseHandle(h);return e}
  var info windows.ByHandleFileInformation
  if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return fail(err)}
  if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT)!=0||info.NumberOfLinks!=1||info.FileSizeHigh!=0||info.FileSizeLow!=0||info.VolumeSerialNumber!=witness.VolumeSerial||uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)!=witness.FileIndex{return fail(ErrReclamationProof)}
  buf:=make([]uint16,32768)
  n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
  if err!=nil||n==0||n>=uint32(len(buf))||!strings.EqualFold(windows.UTF16ToString(buf[:n]),witness.FinalPath){return fail(errors.Join(err,ErrReclamationProof))}
  flags:=uint32(1) // LOCKFILE_FAIL_IMMEDIATELY
  if exclusive{flags|=2}
  if err:=windows.LockFileEx(h,flags,0,1,0,&g.overlap);err!=nil{
   if errors.Is(err,windows.ERROR_LOCK_VIOLATION){return fail(ErrCleanupBusy)}
   return fail(err)
  }
  result=g
  return nil
 })
 if err!=nil{if result!=nil{_ =result.Close()};return nil,err}
 return result,nil
}

// Startup may wait for the current small cleanup transaction, never for
// an unrelated volume or producer. Cancellation is checked on every retry.
func AcquireBoundedCleanupReadGuard(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs)(io.Closer,error){
 if ctx==nil{return nil,ErrAccountingAccess}
 ticker:=time.NewTicker(100*time.Millisecond)
 defer ticker.Stop()
 for{
  if err:=ctx.Err();err!=nil{return nil,err}
  g,err:=TryBoundedCleanupGuard(w,s,false)
  if !errors.Is(err,ErrCleanupBusy){return g,err}
  select{case <-ctx.Done():return nil,ctx.Err();case <-ticker.C:}
 }
}
