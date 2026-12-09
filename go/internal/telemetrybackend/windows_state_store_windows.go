// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package telemetrybackend

import(
 "bytes"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "golang.org/x/sys/windows"
)

// A previously present stage blocks only this telemetry publisher.
// Actual uncertain mutations still poison the authenticated root.
var ErrPublisherStagePending=errors.New("FI telemetry: uncommitted stage requires authority recovery")

// The caller supplies a native pin for the installed sender state and
// its authenticated accounting capability. No arbitrary path argument
// is accepted by Load or Persist. A single sender worker owns each slot.
type AccountedWindowsPublisherStore struct{
 host,service string
 capacity capturecapacity.Authority
 pin func(func(string)error)error
 createStage func(string)(*os.File,error)
}
func NewAccountedWindowsPublisherStore(host,service string,a capturecapacity.Authority,pin func(func(string)error)error)(*AccountedWindowsPublisherStore,error){
 if !telemetryIdentity(host)||!validTelemetryService(service)||!a.Valid()||pin==nil{return nil,capturecapacity.ErrAuthority}
 return &AccountedWindowsPublisherStore{host:host,service:service,capacity:a,pin:pin,createStage:func(path string)(*os.File,error){return os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)}},nil
}
// NewNativeAccountedWindowsPublisherStore selects the installed
// stage-file ACL creation capability before any state mutation.
func NewNativeAccountedWindowsPublisherStore(host,service string,a capturecapacity.Authority,pin func(func(string)error)error,create func(string)(*os.File,error))(*AccountedWindowsPublisherStore,error){
 if create==nil{return nil,capturecapacity.ErrAuthority}
 s,err:=NewAccountedWindowsPublisherStore(host,service,a,pin)
 if err!=nil{return nil,err}
 s.createStage=create
 return s,nil
}

// VerifyCommittedWindowsPublisherSlot checks the committed checkpoint
// independently of its uncommitted temporary replacement.
func VerifyCommittedWindowsPublisherSlot(dir,host,service string)error{
 if !filepath.IsAbs(dir)||!telemetryIdentity(host)||!validTelemetryService(service){return capturecapacity.ErrAuthority}
 path:=filepath.Join(dir,"telemetry-"+strings.ToLower(service)+".state")
 raw,err:=readPublisherSlotNative(path)
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 _,err=decodePublisherSlot(raw,host,service)
 return err
}
func(s *AccountedWindowsPublisherStore)paths(dir string)(string,string,error){
 if !filepath.IsAbs(dir){return "","",capturecapacity.ErrAuthority}
 name:="telemetry-"+strings.ToLower(s.service)+".state"
 path:=filepath.Join(dir,name)
 return path,path+".stage",nil
}
func readPublisherSlotNative(path string)([]byte,error){
 wide,err:=windows.UTF16PtrFromString(path);if err!=nil{return nil,err}
 h,err:=windows.CreateFile(wide,windows.GENERIC_READ,windows.FILE_SHARE_READ,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{return nil,err}
 f:=os.NewFile(uintptr(h),path)
 if f==nil{windows.CloseHandle(h);return nil,capturecapacity.ErrAuthority}
 defer f.Close()
 var info windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return nil,err}
 if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY)!=0||info.NumberOfLinks!=1||uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)!=WindowsPublisherSlotBytes{return nil,capturecapacity.ErrAuthority}
 raw,err:=io.ReadAll(io.LimitReader(f,WindowsPublisherSlotBytes+1))
 if err!=nil||len(raw)!=WindowsPublisherSlotBytes{return nil,errors.Join(err,capturecapacity.ErrAuthority)}
 return raw,nil
}
func(s *AccountedWindowsPublisherStore)Load()(WindowsPublisherState,error){
 var out WindowsPublisherState
 if s==nil{return out,capturecapacity.ErrAuthority}
 err:=s.pin(func(dir string)error{
  path,stage,err:=s.paths(dir);if err!=nil{return err}
  // An interrupted replacement must be reconciled by the authority.
  // Never discard a potentially measured temporary file or reset state.
  if _,err:=os.Lstat(stage);!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrPublisherStagePending)}
  raw,err:=readPublisherSlotNative(path)
  if errors.Is(err,os.ErrNotExist){
   out=WindowsPublisherState{Version:WindowsPublisherStateVersion,Host:s.host,Service:s.service}
   return nil
  }
  if err!=nil{return err}
  out,err=decodePublisherSlot(raw,s.host,s.service)
  return err
 })
 return out,err
}
func(s *AccountedWindowsPublisherStore)Persist(value WindowsPublisherState)error{
 if s==nil{return capturecapacity.ErrAuthority}
 if err:=validatePublisherState(value,s.host,s.service);err!=nil{return err}
 raw,err:=encodePublisherSlot(value);if err!=nil{return err}
 return s.pin(func(dir string)error{
  path,stage,err:=s.paths(dir);if err!=nil{return err}
  if _,err:=os.Lstat(stage);!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrPublisherStagePending)}
  old,err:=readPublisherSlotNative(path)
  exists:=err==nil
  if exists{
   if _,err:=decodePublisherSlot(old,s.host,s.service);err!=nil{return err}
   if bytes.Equal(raw,old){return nil}
  }else if !errors.Is(err,os.ErrNotExist){return err}
  finish,err:=s.capacity.Begin(WindowsPublisherSlotBytes)
  if err!=nil{return err}
  f,err:=s.createStage(stage)
  if err!=nil{return s.capacity.Fail(err)}
  n,err:=f.Write(raw)
  if err:=errors.Join(err,f.Sync(),f.Close());err!=nil{return s.capacity.Fail(err)}
  if n!=len(raw){return s.capacity.Fail(io.ErrShortWrite)}
  from,err:=windows.UTF16PtrFromString(stage);if err!=nil{return s.capacity.Fail(err)}
  to,err:=windows.UTF16PtrFromString(path);if err!=nil{return s.capacity.Fail(err)}
  flags:=uint32(windows.MOVEFILE_WRITE_THROUGH)
  if exists{flags|=windows.MOVEFILE_REPLACE_EXISTING}
  if err:=windows.MoveFileEx(from,to,flags);err!=nil{return s.capacity.Fail(err)}
  actual,err:=readPublisherSlotNative(path)
  if err!=nil||!bytes.Equal(actual,raw){return s.capacity.Fail(errors.Join(err,capturecapacity.ErrAuthority))}
  growth:=uint64(WindowsPublisherSlotBytes)
  if exists{growth=0}
  if err:=finish(growth);err!=nil{return s.capacity.Fail(err)}
  return nil
 })
}
