// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package objbroker

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "strconv"
 "syscall"
 "time"
 "unsafe"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/scopeidentity"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
)

// Separate nonprivileged endpoint. Never use FIObjReader's backup authority
// here; the dedicated collector performs the same direct File-ID observation.
const governedPipePath = `\\.\pipe\FI-GOVERNED-OBSERVATION`
const governedServiceName = "FIGovernedRootCollector"
const (
 governedOutside uint32 = 0xF1000001
 governedMissing uint32 = 0xF1000002
 governedSourceError uint32 = 0xF1000003
)
var ErrGovernedObservationHandoff=errors.New("FI governed observation handoff unavailable or unverified")
var (
 governedKernel=windows.NewLazySystemDLL("kernel32.dll")
 governedServerPID=governedKernel.NewProc("GetNamedPipeServerProcessId")
 governedClientPID=governedKernel.NewProc("GetNamedPipeClientProcessId")
)
func governedHandoffError(err error)error{return fmt.Errorf("%w: %v",ErrGovernedObservationHandoff,err)}

// A fixed single outstanding operation owns its OVERLAPPED and event until
// Windows signals completion, including cancellation. No goroutine retains
// a pointer after cancellation or after a pipe handle has been closed.
func governedOverlapped(ctx context.Context,h windows.Handle,issue func(*windows.Overlapped,*uint32)error)(uint32,error){
 if err:=ctx.Err();err!=nil{return 0,err}
 event,err:=windows.CreateEvent(nil,1,0,nil)
 if err!=nil{return 0,err}
 defer windows.CloseHandle(event)
 ov:=windows.Overlapped{HEvent:event}
 var n uint32
 err=issue(&ov,&n)
 if !errors.Is(err,windows.ERROR_IO_PENDING){return n,err}
 for{
  status,waitErr:=windows.WaitForSingleObject(event,100)
  if waitErr!=nil||ctx.Err()!=nil{
   _=windows.CancelIoEx(h,&ov)
   _=windows.GetOverlappedResult(h,&ov,&n,true)
   if ctx.Err()!=nil{return 0,ctx.Err()}
   return 0,waitErr
  }
  if status==windows.WAIT_OBJECT_0{
   err=windows.GetOverlappedResult(h,&ov,&n,false)
   return n,err
  }
  if status!=uint32(windows.WAIT_TIMEOUT){
   _=windows.CancelIoEx(h,&ov)
   _=windows.GetOverlappedResult(h,&ov,&n,true)
   return 0,fmt.Errorf("unexpected FI pipe wait state %d",status)
  }
 }
}
type governedPipeIO struct{ctx context.Context;h windows.Handle}
func(s governedPipeIO)Read(b []byte)(int,error){
 if len(b)==0{return 0,nil}
 n,err:=governedOverlapped(s.ctx,s.h,func(ov *windows.Overlapped,n *uint32)error{return windows.ReadFile(s.h,b,n,ov)})
 if errors.Is(err,windows.ERROR_BROKEN_PIPE){return int(n),io.EOF}
 return int(n),err
}
func(s governedPipeIO)Write(b []byte)(int,error){
 if len(b)==0{return 0,nil}
 n,err:=governedOverlapped(s.ctx,s.h,func(ov *windows.Overlapped,n *uint32)error{return windows.WriteFile(s.h,b,n,ov)})
 return int(n),err
}

// Check the actual connected pipe endpoint against the SCM's running PID,
// not its caller-provided name or shared gMSA. First-instance creation and
// the DACL restrict local endpoints; SCM identity is required in both directions.
func verifyGovernedPipePeer(h windows.Handle,server bool,service string)error{
 var pid uint32
 proc:=governedClientPID
 if server{proc=governedServerPID}
 ok,_,err:=proc.Call(uintptr(h),uintptr(unsafe.Pointer(&pid)))
 if ok==0||pid==0{return fmt.Errorf("FI pipe peer process unavailable: %v",err)}
 scm,e:=windows.OpenSCManager(nil,nil,windows.SC_MANAGER_CONNECT)
 if e!=nil{return e}
 defer windows.CloseServiceHandle(scm)
 name,e:=windows.UTF16PtrFromString(service);if e!=nil{return e}
 sh,e:=windows.OpenService(scm,name,windows.SERVICE_QUERY_STATUS);if e!=nil{return e}
 defer windows.CloseServiceHandle(sh)
 var status windows.SERVICE_STATUS_PROCESS
 var needed uint32
 if e=windows.QueryServiceStatusEx(sh,0,(*byte)(unsafe.Pointer(&status)),uint32(unsafe.Sizeof(status)),&needed);e!=nil{return e}
 if status.CurrentState!=uint32(svc.Running)||status.ProcessId!=pid{return errors.New("FI pipe peer does not match running SCM service")}
 return nil
}

func ServeGovernedObservation(ctx context.Context,roots []string)error{
 if ctx==nil{return errors.New("FI governed endpoint requires context")}
 authority,err:=newAuthoritySnapshot(roots);if err!=nil{return err}
 clientSID,_,_,err:=windows.LookupSID("",`NT SERVICE\`+CollectorServiceName);if err!=nil{return err}
 serverSID,_,_,err:=windows.LookupSID("",`NT SERVICE\`+governedServiceName);if err!=nil{return err}
 acl,err:=pipeSecurityAttributes(clientSID,serverSID);if err!=nil{return err}
 path,err:=windows.UTF16PtrFromString(governedPipePath);if err!=nil{return err}
 h,err:=windows.CreateNamedPipe(path,pipeAccessDuplex|fileFlagFirstPipeInstance|windows.FILE_FLAG_OVERLAPPED,pipeRejectRemoteClients,1,pipeBufferSize,pipeBufferSize,0,acl)
 if err!=nil{return err}
 defer windows.CloseHandle(h)
 for ctx.Err()==nil{
  _,err=governedOverlapped(ctx,h,func(ov *windows.Overlapped,_ *uint32)error{return windows.ConnectNamedPipe(h,ov)})
  if err!=nil&&!errors.Is(err,windows.ERROR_PIPE_CONNECTED){
   if ctx.Err()!=nil{return nil};return err
  }
  if ctx.Err()==nil&&verifyGovernedPipePeer(h,false,CollectorServiceName)==nil{
   // Keep request framing and source authority independent. Disconnection
   // before response means no original source receipt has been committed.
   stream:=governedPipeIO{ctx,h}
   if err:=handleGovernedObservation(ctx,stream,authority);err==nil{
    // DisconnectNamedPipe discards unread bytes. Wait for the client to
    // confirm full response consumption, with cancellation on SCM stop.
    var ack [1]byte
    _,_=io.ReadFull(stream,ack[:])
   }
  }
  _=windows.DisconnectNamedPipe(h)
 }
 return nil
}

func handleGovernedObservation(ctx context.Context,stream governedPipeIO,authority authoritySnapshot)error{
 value,err:=readRequest(stream);if err!=nil{return err}
 bound,ok:=authority.resolveGovernedRoot(value.GovernedRoot)
 if !ok{return errors.New("FI governed observation requested an unauthorized root")}
 id:=records.NTFSObjectIdentity{MethodVersion:ntfs.IdentityMethodVersion,FileReferenceNumber:strconv.FormatUint(value.FileReferenceNumber,10),SequenceNumber:strconv.FormatUint(uint64(value.SequenceNumber),10)}
 if err:=records.ValidateNTFSObjectIdentity(id);err!=nil{return err}
 o,err:=ntfs.CollectFileReference(ctx,bound.ScopeID,bound.GovernedRoot,id)
 if ctx.Err()!=nil{return ctx.Err()}
 if err!=nil{
  code:=governedSourceError
  var stage *ntfs.Error
  if errors.Is(err,ntfs.ErrOutsideGovernedRoot){code=governedOutside}else if errors.As(err,&stage)&&stage.Stage==ntfs.StageOpen&&stage.Op=="OpenFileById"&&(errors.Is(err,syscall.ERROR_FILE_NOT_FOUND)||errors.Is(err,syscall.ERROR_PATH_NOT_FOUND)||errors.Is(err,syscall.Errno(87))){code=governedMissing}
  return writeResponse(stream,response{ErrorCode:code,Error:boundedError(err)})
 }
 if err:=ntfs.ValidateObservation(o);err!=nil{return err}
 if o.ObjectIdentity!=id||o.GovernedRoot.ScopeID!=bound.ScopeID{return errors.New("FI governed endpoint returned conflicting original object identity")}
 raw,err:=json.Marshal(o);if err!=nil{return err}
 return writeResponse(stream,response{Data:raw})
}

func ObserveThroughGovernedCollector(ctx context.Context,scope,root string,id records.NTFSObjectIdentity)(ntfs.Observation,error){
 var zero ntfs.Observation
 if ctx==nil||scope!=scopeidentity.GovernedRootScopeID(root)||id.MethodVersion!=ntfs.IdentityMethodVersion{return zero,governedHandoffError(errors.New("invalid governed source authority"))}
 if err:=records.ValidateNTFSObjectIdentity(id);err!=nil{return zero,governedHandoffError(err)}
 ref,err:=strconv.ParseUint(id.FileReferenceNumber,10,64);if err!=nil{return zero,governedHandoffError(err)}
 seq,err:=strconv.ParseUint(id.SequenceNumber,10,16);if err!=nil{return zero,governedHandoffError(err)}
 path,err:=windows.UTF16PtrFromString(governedPipePath);if err!=nil{return zero,governedHandoffError(err)}
 var h windows.Handle
 for i:=0;i<connectAttempts;i++{
  if err:=ctx.Err();err!=nil{return zero,governedHandoffError(err)}
  h,err=windows.CreateFile(path,windows.GENERIC_READ|windows.GENERIC_WRITE,0,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OVERLAPPED,0)
  if err==nil{break}
  if !errors.Is(err,windows.ERROR_PIPE_BUSY)&&!errors.Is(err,windows.ERROR_FILE_NOT_FOUND){return zero,governedHandoffError(err)}
  timer:=time.NewTimer(connectDelay)
  select{case <-ctx.Done():timer.Stop();return zero,governedHandoffError(ctx.Err());case <-timer.C:}
 }
 if err!=nil{return zero,governedHandoffError(err)}
 defer windows.CloseHandle(h)
 if err:=verifyGovernedPipePeer(h,true,governedServiceName);err!=nil{return zero,governedHandoffError(err)}
 stream:=governedPipeIO{ctx,h}
 if err:=writeRequest(stream,request{Operation:operationObserveObject,GovernedRoot:root,FileReferenceNumber:ref,SequenceNumber:uint16(seq)});err!=nil{return zero,governedHandoffError(err)}
 result,err:=readResponse(stream);if err!=nil{return zero,governedHandoffError(err)}
 if err:=writeAll(stream,[]byte{0xA5});err!=nil{return zero,governedHandoffError(err)}
 if result.Error!=""{
  switch result.ErrorCode{
  case governedOutside:return zero,fmt.Errorf("%w: %s",ntfs.ErrOutsideGovernedRoot,result.Error)
  case governedMissing:return zero,&ntfs.Error{Stage:ntfs.StageOpen,Op:"OpenFileById",Err:syscall.ERROR_FILE_NOT_FOUND}
  case governedSourceError:return zero,errors.New(result.Error)
  default:return zero,governedHandoffError(errors.New("unrecognized governed result disposition"))
  }
 }
 var o ntfs.Observation
 if result.ErrorCode!=0||len(result.Data)==0{return zero,governedHandoffError(errors.New("invalid governed response"))}
 if err:=json.Unmarshal(result.Data,&o);err!=nil{return zero,governedHandoffError(err)}
 if err:=ntfs.ValidateObservation(o);err!=nil{return zero,governedHandoffError(err)}
 if o.ObjectIdentity!=id||o.GovernedRoot.ScopeID!=scope{return zero,governedHandoffError(errors.New("governed response identity mismatch"))}
 return o,nil
}
