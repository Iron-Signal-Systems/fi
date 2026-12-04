// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usnbroker

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/serverbaseline"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usnraw"
 "golang.org/x/sys/windows"
)

const serverBaselinePrivilegedAuditVersion="fi-server-baseline-privileged-sacl/1"

// A bounded group is durably synced as one append. Per-request privilege
// ordering is unchanged: callers cannot perform a read or return its result
// until their respective audit append has been synced.
const (
 serverBaselineAuditGroupMax = 32
 serverBaselineAuditGroupDelay = 2 * time.Millisecond
)
type serverBaselineAuditAppend struct {
 item serverBaselinePrivilegedAccessAudit
 done chan error
}
var (
 serverBaselineAuditOnce sync.Once
 serverBaselineAuditQueue chan serverBaselineAuditAppend
)

func serverBaselineAuditDispatcher() chan serverBaselineAuditAppend {
 serverBaselineAuditOnce.Do(func(){
  serverBaselineAuditQueue=make(chan serverBaselineAuditAppend,128)
  go runServerBaselineAuditDispatcher(serverBaselineAuditQueue,flushServerBaselineAuditGroup)
 })
 return serverBaselineAuditQueue
}

func runServerBaselineAuditDispatcher(queue <-chan serverBaselineAuditAppend,
 flush func([]serverBaselinePrivilegedAccessAudit)error) {
 for first := range queue {
  group:=[]serverBaselineAuditAppend{first}
  timer:=time.NewTimer(serverBaselineAuditGroupDelay)
 collect:
  for len(group)<serverBaselineAuditGroupMax {
   select {
   case item,ok:=<-queue:
    if !ok {break collect}
    group=append(group,item)
   case <-timer.C:
    break collect
   }
  }
  if !timer.Stop() {
   select {case <-timer.C: default:}
  }
  values:=make([]serverBaselinePrivilegedAccessAudit,len(group))
  for i,item:=range group {values[i]=item.item}
  err:=flush(values)
  for _,item:=range group {item.done<-err}
 }
}


// A source baseline is NOT a governed-root SACL read. Only exact, frozen,
// locally inventoried NTFS volume roots are accepted; an active durable
// server-baseline attempt for that source is required on EVERY request.
func (authority authoritySnapshot) authorizeServerBaselineSACL(stateRoot string,value request)(serverbaseline.Source,error){
 if value.Operation!=operationServerBaselineSACL{
  return serverbaseline.Source{},errors.New("not a server-baseline privileged operation")
 }
 if value.GovernedRoot==""||len(value.GovernedRoot)>512||value.FileReferenceNumber>=1<<48{
  return serverbaseline.Source{},errors.New("invalid server-baseline NTFS object authority")
 }
 drive,err:=usnraw.DriveForRoot(value.GovernedRoot)
 if err!=nil{return serverbaseline.Source{},err}
 source,exists:=authority.serverSources[strings.ToUpper(drive)]
 if !exists||!strings.EqualFold(source.Root,value.GovernedRoot){
  return serverbaseline.Source{},errors.New("server-baseline SACL requires exact inventoried local NTFS volume root")
 }
 if source.CaptureScopeID!=value.BaselineScopeID||
    !validBaselineBrokerToken(value.BaselineRunID){
  return serverbaseline.Source{},errors.New("server-baseline privileged source/run identity mismatch")
 }
 if authority.serverStateRoots!=nil{
  stateRoot=authority.serverStateRoots[strings.ToUpper(drive)]
  if stateRoot==""{return serverbaseline.Source{},errors.New("FI bounded server-baseline authority has no route for source volume")}
 }
 if err:=serverbaseline.VerifyActiveReadAuthority(stateRoot,source,value.BaselineRunID);err!=nil{
  return serverbaseline.Source{},fmt.Errorf("original server-baseline run not authorized: %w",err)
 }
 return source,nil
}

type serverBaselinePrivilegedAccessAudit struct{
 Version string `json:"version"`
 ObservedUTC string `json:"observed_utc"`
 Operation string `json:"operation"`
 AuthorizedClient string `json:"authorized_client"`
 PrivilegedHelper string `json:"privileged_helper"`
 Outcome string `json:"outcome"`
 SourceScopeID string `json:"source_scope_id"`
 VolumeRoot string `json:"volume_root"`
 RunID string `json:"run_id"`
 FileReferenceNumber uint64 `json:"file_reference_number"`
 SequenceNumber uint16 `json:"sequence_number"`
 ResultBytes int `json:"result_bytes"`
 ResultSHA256 string `json:"result_sha256,omitempty"`
 Error string `json:"error,omitempty"`
}

// This audit is a separate FIUSNReader-owned stream, outside the
// collector-only original-source custody tree. The installer must provision
// an exact protected directory for the helper gMSA; the helper never creates
// or repairs that directory, and never writes into collector custody.
// A request is durably logged BEFORE the privileged read. Failure to sync
// the request denies the read; failure to sync the result withholds evidence.
func appendServerBaselinePrivilegedAccessAudit(item serverBaselinePrivilegedAccessAudit)error{
 done:=make(chan error,1)
 serverBaselineAuditDispatcher()<-serverBaselineAuditAppend{item:item,done:done}
 return <-done
}

// A sync failure denies every caller in the group. Validation and bounds
// are checked before the stream is opened, and no caller is acknowledged
// before os.File.Sync and Close have both succeeded.
func flushServerBaselineAuditGroup(items []serverBaselinePrivilegedAccessAudit)error{
 if len(items)==0||len(items)>serverBaselineAuditGroupMax {
  return errors.New("invalid FI privileged SACL audit group size")
 }
 path,err:=privilegedaudit.File()
 if err!=nil{return err}
 dir:=filepath.Dir(path)
 info,err:=os.Lstat(dir)
 if err!=nil{return fmt.Errorf("FI privileged helper audit directory was not provisioned: %w",err)}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{
  return errors.New("FI privileged helper audit directory is not a normal directory")
 }
 wide,err:=windows.UTF16PtrFromString(dir)
 if err!=nil{return err}
 attrs,err:=windows.GetFileAttributes(wide)
 if err!=nil{return err}
 if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{
  return errors.New("FI privileged helper audit directory is a reparse point")
 }
 if prior,statErr:=os.Lstat(path);statErr==nil{
  if !prior.Mode().IsRegular()||prior.Mode()&os.ModeSymlink!=0{
   return errors.New("FI privileged helper audit file is not a regular file")
  }
 }else if !errors.Is(statErr,os.ErrNotExist){return statErr}
 encoded:=make([]byte,0,len(items)*512)
 for _,item:=range items {
  payload,err:=json.Marshal(item)
  if err!=nil{return err}
  if len(payload)>4096{return errors.New("FI privileged audit record exceeded bound")}
  encoded=append(encoded,payload...)
  encoded=append(encoded,'\n')
 }
 file,err:=os.OpenFile(path,os.O_CREATE|os.O_APPEND|os.O_WRONLY,0600)
 if err!=nil{return err}
 n,err:=file.Write(encoded)
 if err!=nil{_ =file.Close();return err}
 if n!=len(encoded){_ =file.Close();return io.ErrShortWrite}
 if err=file.Sync();err!=nil{_ =file.Close();return err}
 return file.Close()
}

func serveServerBaselineSACL(stream handleIO,authority authoritySnapshot,stateRoot string,value request)error{
 audit:=serverBaselinePrivilegedAccessAudit{
  Version:serverBaselinePrivilegedAuditVersion,
  Operation:"ServerBaselineReadSACL",AuthorizedClient:"NT SERVICE\\FICollector",
  PrivilegedHelper:"NT SERVICE\\FIUSNReader",SourceScopeID:value.BaselineScopeID,
  VolumeRoot:value.GovernedRoot,RunID:value.BaselineRunID,
  FileReferenceNumber:value.FileReferenceNumber,SequenceNumber:value.SequenceNumber,
 }
 record:=func(outcome string,resultBytes int,digest string,problem error)error{
  audit.ObservedUTC=time.Now().UTC().Format(time.RFC3339Nano)
  audit.Outcome=outcome
  audit.ResultBytes=resultBytes
  audit.ResultSHA256=digest
  audit.Error=""
  if problem!=nil{audit.Error=boundedError(problem)}
  return appendServerBaselinePrivilegedAccessAudit(audit)
 }
 if err:=record("Requested",0,"",nil);err!=nil{
  return writeFailure(stream,fmt.Errorf("FI privileged SACL denied: cannot durably audit request: %w",err))
 }
 _,err:=authority.authorizeServerBaselineSACL(stateRoot,value)
 if err!=nil{
  if auditErr:=record("Denied",0,"",err);auditErr!=nil{
   return writeFailure(stream,fmt.Errorf("FI privileged SACL denied and final audit unavailable: %w",auditErr))
  }
  return writeFailureCode(stream,uint32(windows.ERROR_ACCESS_DENIED),"FI server-baseline read is not authorized: "+boundedError(err))
 }
 data,readErr:=usnraw.ReadSACL(value.GovernedRoot,value.FileReferenceNumber,value.SequenceNumber)
 if readErr==nil&&(len(data)==0||len(data)>MaxSACLDescriptorBytes){
  readErr=errors.New("FI privileged server-baseline SACL read exceeded descriptor limit")
 }
 if readErr!=nil{
  if auditErr:=record("ReadFailed",0,"",readErr);auditErr!=nil{
   return writeFailure(stream,fmt.Errorf("FI privileged SACL read failed and final audit unavailable: %w",auditErr))
  }
  return writeFailure(stream,readErr)
 }
 digest:=sha256.Sum256(data)
 if err:=record("ReadSucceeded",len(data),hex.EncodeToString(digest[:]),nil);err!=nil{
  return writeFailure(stream,fmt.Errorf("FI privileged SACL result withheld: durable outcome audit failed: %w",err))
 }
 return writeResponse(stream,response{Data:data})
}
