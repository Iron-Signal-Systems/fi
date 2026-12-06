// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

// Package storagebroker carries only storage accounting control messages.
// The installer must separately admit roots and install the authority service.
package storagebroker

import (
 "context"
 "errors"
 "fmt"
 "io"
 "runtime"
 "sync"
 "syscall"
 "time"
 "unsafe"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

const PipePath = `\\.\pipe\FIStorageAccountingV1`
const maxClients=32
const pipeBuffer=8192
const pipeRejectRemote=0x8
const firstInstance=0x00080000
// Read-only metadata is needed for native pipe identity queries. Never
// include FILE_APPEND_DATA (FILE_CREATE_PIPE_INSTANCE) or GENERIC_WRITE.
const clientAccess=windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE
const clientSQOS=0x00110000 // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
const ioBudget=30*time.Minute
const connectBudget=10*time.Second

var impersonate=windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")
var serverPID=windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNamedPipeServerProcessId")

// Only exact installed FI services are admitted. The native runtime must
// supply the subset with configured roots, not names received over IPC.
func validClientService(name string)bool{
 switch name{
 case "FICollector","FIGovernedRootCollector","FIUSNEngine","FISecurityEngine","FISender",observationWriterRole:return true
 default:return false
 }
}

func serviceStatus(name string)(windows.SERVICE_STATUS_PROCESS,error){
 var status windows.SERVICE_STATUS_PROCESS
 manager,err:=windows.OpenSCManager(nil,nil,windows.SC_MANAGER_CONNECT)
 if err!=nil{return status,err}
 defer windows.CloseServiceHandle(manager)
 n,err:=windows.UTF16PtrFromString(name);if err!=nil{return status,err}
 service,err:=windows.OpenService(manager,n,windows.SERVICE_QUERY_STATUS)
 if err!=nil{return status,err}
 defer windows.CloseServiceHandle(service)
 var needed uint32
 err=windows.QueryServiceStatusEx(service,windows.SC_STATUS_PROCESS_INFO,(*byte)(unsafe.Pointer(&status)),uint32(unsafe.Sizeof(status)),&needed)
 return status,err
}

func resolveClients(names []string)(map[string]*windows.SID,error){
 if len(names)==0||len(names)>len(storageWriterRoles)+1{return nil,ficustody.ErrAccountingAccess}
 out:=map[string]*windows.SID{}
 for _,name:=range names{
  if !validClientService(name){return nil,ficustody.ErrAccountingAccess}
  if _,err:=serviceStatus(name);err!=nil{return nil,err}
  sid,_,_,err:=windows.LookupSID("",`NT SERVICE\`+name)
  if err!=nil{return nil,err}
  if sid==nil||!sid.IsValid()||out[sid.String()]!=nil{return nil,ficustody.ErrAccountingAccess}
  out[sid.String()]=sid
 }
 return out,nil
}

// FILE_APPEND_DATA is also FILE_CREATE_PIPE_INSTANCE. Never grant clients
// GENERIC_WRITE, which includes that bit. Only SY and BA manage instances.
func pipeSecurity(clients map[string]*windows.SID)(*windows.SecurityAttributes,error){
 if len(clients)==0||len(clients)>len(storageWriterRoles)+1{return nil,ficustody.ErrAccountingAccess}
 sddl:="D:P(A;;GA;;;SY)(A;;GA;;;BA)"
 for key,sid:=range clients{
  if sid==nil||!sid.IsValid()||key!=sid.String(){return nil,ficustody.ErrAccountingAccess}
  sddl+=fmt.Sprintf("(A;;0x%08x;;;%s)",uint32(clientAccess),key)
 }
 sd,err:=windows.SecurityDescriptorFromString(sddl);if err!=nil{return nil,err}
 return &windows.SecurityAttributes{Length:uint32(unsafe.Sizeof(windows.SecurityAttributes{})),SecurityDescriptor:sd},nil
}

func createPipe(sa *windows.SecurityAttributes,first bool)(windows.Handle,error){
 name,err:=windows.UTF16PtrFromString(PipePath);if err!=nil{return windows.InvalidHandle,err}
 mode:=uint32(3|windows.FILE_FLAG_OVERLAPPED)
 if first{mode|=firstInstance}
 return windows.CreateNamedPipe(name,mode,pipeRejectRemote,maxClients+1,pipeBuffer,pipeBuffer,0,sa)
}

// Each pending operation owns an event and OVERLAPPED until completion,
// including cancellation. Never return while the kernel may still access
// the Go buffer or OVERLAPPED. The caller exclusively owns its pipe handle.
func overlapped(ctx context.Context,h windows.Handle,budget time.Duration,start func(*windows.Overlapped)(uint32,error))(uint32,error){
 if err:=ctx.Err();err!=nil{return 0,err}
 event,err:=windows.CreateEvent(nil,1,0,nil);if err!=nil{return 0,err}
 defer windows.CloseHandle(event)
 ov:=windows.Overlapped{HEvent:event}
 n,err:=start(&ov)
 if !errors.Is(err,windows.ERROR_IO_PENDING){return n,err}
 deadline:=time.Now().Add(budget)
 var cause error
 for{
  if e:=ctx.Err();e!=nil{cause=e;break}
  if budget>0&&time.Now().After(deadline){cause=context.DeadlineExceeded;break}
  state,e:=windows.WaitForSingleObject(event,100)
  if e!=nil{cause=e;break}
  if state==windows.WAIT_OBJECT_0{
   e=windows.GetOverlappedResult(h,&ov,&n,false)
   return n,e
  }
  if state!=uint32(windows.WAIT_TIMEOUT){cause=errors.New("unexpected FI pipe wait result");break}
 }
 cancelErr:=windows.CancelIoEx(h,&ov)
 if errors.Is(cancelErr,windows.ERROR_NOT_FOUND){cancelErr=nil}
 // Drain even if cancellation raced with successful completion.
 drainErr:=windows.GetOverlappedResult(h,&ov,&n,true)
 return n,errors.Join(cause,cancelErr,drainErr)
}

type stream struct{
 ctx context.Context
 h windows.Handle
}
func(s *stream) Read(b []byte)(int,error){return s.readBudget(b,ioBudget)}
func(s *stream) readBudget(b []byte,budget time.Duration)(int,error){
 n,err:=overlapped(s.ctx,s.h,budget,func(ov *windows.Overlapped)(uint32,error){
  var n uint32;err:=windows.ReadFile(s.h,b,&n,ov);return n,err
 })
 runtime.KeepAlive(b)
 if errors.Is(err,windows.ERROR_BROKEN_PIPE){return int(n),io.EOF}
 return int(n),err
}
// ReadIdleAccountingHeader is called only by the authenticated server
// between settled requests. One byte may wait for the service lifetime;
// once it arrives the normal finite I/O budget applies to the remainder.
// No timer-driven disconnect of an otherwise healthy idle service.
func(s *stream) ReadIdleAccountingHeader(b []byte)error{
 if len(b)!=4{return ficustody.ErrAccountingWire}
 n,err:=s.readBudget(b[:1],0)
 if err!=nil{return err}
 if n!=1{return io.ErrUnexpectedEOF}
 _,err=io.ReadFull(s,b[1:])
 return err
}
func(s *stream) Write(b []byte)(int,error){
 n,err:=overlapped(s.ctx,s.h,ioBudget,func(ov *windows.Overlapped)(uint32,error){
  var n uint32;err:=windows.WriteFile(s.h,b,&n,ov);return n,err
 })
 runtime.KeepAlive(b)
 return int(n),err
}
func(s *stream) Close()error{return windows.CloseHandle(s.h)}

type authResult struct{principal string;err error}
func authenticate(h windows.Handle,clients map[string]*windows.SID)(string,error){
 // Use a disposable locked goroutine. A failed revert cannot return a
 // contaminated thread to the Go pool or run ledger operations on it.
 result:=make(chan authResult,1)
 go func(){
  runtime.LockOSThread()
  reusable:=true
  defer func(){if reusable{runtime.UnlockOSThread()}}()
  ok,_,err:=impersonate.Call(uintptr(h))
  if ok==0{if err==nil||err==syscall.Errno(0){err=windows.ERROR_ACCESS_DENIED};result<-authResult{err:err};return}
  principal,authErr:=func()(string,error){
   var token windows.Token
   if err:=windows.OpenThreadToken(windows.CurrentThread(),windows.TOKEN_QUERY,true,&token);err!=nil{return "",err}
   defer token.Close()
   groups,err:=token.GetTokenGroups();if err!=nil{return "",err}
   found:=""
   for _,g:=range groups.AllGroups(){
    if g.Sid==nil||g.Attributes&windows.SE_GROUP_ENABLED==0||g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY!=0{continue}
    if clients[g.Sid.String()]!=nil{
     if found!=""&&found!=g.Sid.String(){return "",ficustody.ErrAccountingAccess}
     found=g.Sid.String()
    }
   }
   if found==""{return "",ficustody.ErrAccountingAccess}
   return found,nil
  }()
  if err:=windows.RevertToSelf();err!=nil{reusable=false;result<-authResult{err:err};return}
  result<-authResult{principal,authErr}
 }()
 r:=<-result
 return r.principal,r.err
}

// Serve maintains exclusive pipe-name ownership, bounds concurrent clients,
// and shuts down all pending reads on context cancellation. The authority
// must already have completed exclusive measured startup reconciliation.
// Grants must use the exact SID strings resolved from the installed roles.
func Serve(ctx context.Context,b *ficustody.AccountingSessions,roles []string,ready func())error{
 return serveWithReclamation(ctx,b,roles,ready,nil,nil)
}

// Keep handler activation explicit. The caller must have verified the
// dedicated authority's native deletion permissions and installed scopes.
func serveWithReclamation(ctx context.Context,b *ficustody.AccountingSessions,roles []string,ready func(),pool,working ficustody.PoolReclamationHandler)error{
 if ctx==nil||b==nil{return ficustody.ErrAccountingAccess}
 clients,err:=resolveClients(roles);if err!=nil{return err}
 sa,err:=pipeSecurity(clients);if err!=nil{return err}
 ctx,cancel:=context.WithCancel(ctx)
 var active sync.WaitGroup
 defer func(){cancel();active.Wait()}()
 listener,err:=createPipe(sa,true);if err!=nil{return err}
 defer func(){if listener!=windows.InvalidHandle{_ =windows.CloseHandle(listener)}}()
 slots:=make(chan struct{},maxClients)
 if ready!=nil{ready()}
 for{
  select{case <-ctx.Done():return ctx.Err();case slots<-struct{}{}:}
  _,err:=overlapped(ctx,listener,0,func(ov *windows.Overlapped)(uint32,error){return 0,windows.ConnectNamedPipe(listener,ov)})
  if err!=nil&&!errors.Is(err,windows.ERROR_PIPE_CONNECTED){<-slots;return err}
  next,err:=createPipe(sa,false);if err!=nil{<-slots;return err}
  client:=listener
  listener=next
  active.Add(1)
  go func(){
   defer active.Done()
   defer func(){<-slots}()
   defer windows.CloseHandle(client)
   // No FlushFileBuffers: it can block indefinitely on an unresponsive
   // peer. The synchronous protocol reads each response before proceeding.
   _=ficustody.ServeAccountingConnectionWithReclamation(&stream{ctx:ctx,h:client},b,func()(string,error){return authenticate(client,clients)},pool,working)
  }()
 }
}

// Connect authenticates the server against the SCM-registered service PID
// before issuing any accounting operation. The expected service is supplied
// by the admitted runtime configuration, not by an IPC response.
func Connect(ctx context.Context,authorityService string)(*ficustody.AccountingClient,error){
 if ctx==nil||authorityService==""{return nil,ficustody.ErrAccountingAccess}
 name,err:=windows.UTF16PtrFromString(PipePath);if err!=nil{return nil,err}
 deadline:=time.Now().Add(connectBudget)
 for{
  if err:=ctx.Err();err!=nil{return nil,err}
  h,err:=windows.CreateFile(name,clientAccess,0,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OVERLAPPED|clientSQOS,0)
  if err==nil{
   status,e:=serviceStatus(authorityService)
   var pid uint32
   ok,_,pidErr:=serverPID.Call(uintptr(h),uintptr(unsafe.Pointer(&pid)))
   if e!=nil||ok==0||pid==0||pid!=status.ProcessId||status.CurrentState!=windows.SERVICE_RUNNING{
    _=windows.CloseHandle(h)
    if ok!=0{pidErr=nil}
    return nil,fmt.Errorf("verify storage pipe server SCM PID (expected=%d observed=%d state=%d): %w",status.ProcessId,pid,status.CurrentState,errors.Join(ficustody.ErrAccountingAccess,e,pidErr))
   }
   return ficustody.NewAccountingClient(&stream{ctx:ctx,h:h})
  }
  if !errors.Is(err,windows.ERROR_PIPE_BUSY)&&!errors.Is(err,windows.ERROR_FILE_NOT_FOUND){return nil,fmt.Errorf("open storage accounting pipe %s: %w",PipePath,err)}
  if time.Now().After(deadline){return nil,context.DeadlineExceeded}
  timer:=time.NewTimer(100*time.Millisecond)
  select{case <-ctx.Done():timer.Stop();return nil,ctx.Err();case <-timer.C:}
 }
}
