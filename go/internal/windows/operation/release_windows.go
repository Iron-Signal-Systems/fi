// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package operation

import (
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "golang.org/x/sys/windows"
)

const releaseOperationVersion="fi-operation-release/1"
type releasedOperation struct{
 Version string `json:"version"`
 Finished records.OperationRecord `json:"finished"`
 Members []spool.ReleasedBatch `json:"members"`
}

func operationReleasePath(journal string)string{return journal+".release-pending.json"}
func validateReleasedOperation(t releasedOperation,scope string)error{
 if t.Version!=releaseOperationVersion||t.Finished.ScopeID!=scope||
  (t.Finished.Outcome!=records.OperationComplete&&t.Finished.Outcome!=records.OperationPartial)||
  len(t.Members)==0||len(t.Members)>spool.MaxCheckpointReleaseMembers{
  return errors.New("FI invalid operation release authority")
 }
 if err:=records.ValidateOperationRecord(t.Finished);err!=nil{return err}
 seen:=map[string]bool{}
 for _,m:=range t.Members{
  k:=strings.ToLower(m.BatchID)
  ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
  if err!=nil||ref!=m||seen[k]{return errors.New("FI invalid or duplicated operation release member")}
  seen[k]=true
 }
 return nil
}
func loadReleasedOperation(path,scope string)(releasedOperation,error){
 var t releasedOperation
 info,err:=os.Lstat(path)
 if err!=nil{return t,err}
 if !info.Mode().IsRegular()||info.Size()<1||info.Size()>4<<20{return t,errors.New("FI operation release evidence exceeds bounds")}
 f,err:=os.Open(path)
 if err!=nil{return t,err}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(info,opened){return t,errors.New("FI operation release evidence changed")}
 decoder:=json.NewDecoder(io.LimitReader(f,4<<20));decoder.DisallowUnknownFields()
 if err:=decoder.Decode(&t);err!=nil{return t,err}
 var tail any
 if decoder.Decode(&tail)!=io.EOF{return t,errors.New("FI operation release trailing data")}
 return t,validateReleasedOperation(t,scope)
}
func saveReleasedOperation(journal,scope string,t releasedOperation)error{
 return saveReleasedOperationWithCapacity(journal,scope,t,nil)
}
func saveReleasedOperationWithCapacity(journal,scope string,t releasedOperation,a *capturecapacity.Authority)error{
 if err:=validateReleasedOperation(t,scope);err!=nil{return err}
 path:=operationReleasePath(journal)
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return errors.New("FI prior operation release requires recovery")}
 if a!=nil{
  raw,err:=json.Marshal(t)
  if err!=nil||len(raw)>4<<20{return errors.Join(err,capturecapacity.ErrAuthority)}
  // Atomically publish the exact transaction after reserving the staging file.
  return publishAccountedOperationRelease(path,raw,*a)
 }
 f,err:=os.CreateTemp(filepath.Dir(journal),".fi-operation-release-")
 if err!=nil{return err}
 defer os.Remove(f.Name())
 raw,err:=json.Marshal(t)
 if err!=nil||len(raw)>4<<20{_ =f.Close();return errors.Join(err,errors.New("FI operation release encoding exceeds bound"))}
 if n,err:=f.Write(raw);err!=nil||n!=len(raw){_ =f.Close();return errors.Join(err,io.ErrShortWrite)}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 src,err:=windows.UTF16PtrFromString(f.Name())
 if err!=nil{return err}
 dst,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return err}
 return windows.MoveFileEx(src,dst,windows.MOVEFILE_WRITE_THROUGH)
}

// A release must follow a durable completed or explicitly partial
// operation. Replay uses the exact original terminal record, not a new
// observation, and never creates a second terminal entry.
func recoverReleasedOperation(journal,scope string,publish func([]spool.ReleasedBatch)error)error{
 return recoverReleasedOperationWithCapacity(journal,scope,publish,nil)
}
func recoverReleasedOperationWithCapacity(journal,scope string,publish func([]spool.ReleasedBatch)error,a *capturecapacity.Authority)error{
 t,err:=loadReleasedOperation(operationReleasePath(journal),scope)
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 entries,err:=ReadAll(journal)
 if err!=nil{return err}
 started,finished:=false,false
 for _,e:=range entries{
  if e.OperationID!=t.Finished.OperationID{continue}
  if e.ScopeID!=scope||e.Kind!=t.Finished.Kind||e.StartedAt!=t.Finished.StartedAt{
   return errors.New("FI operation release lifecycle conflict")
  }
  switch e.Event{
  case JournalStarted:
   if started||finished{return errors.New("FI operation release duplicate start")}
   started=true
  case JournalFinished:
   if !started||finished||e.FinishedAt!=t.Finished.FinishedAt||e.Outcome!=t.Finished.Outcome||e.ReasonCode!=t.Finished.ReasonCode{
    return errors.New("FI operation release terminal record conflict")
   }
   finished=true
  }
 }
 if !started{return errors.New("FI operation release lacks original durable start")}
 if !finished{if err:=appendFinished(journal,t.Finished,a);err!=nil{return err}}
 if err:=publish(t.Members);err!=nil{return fmt.Errorf("FI operation release pending: %w",err)}
 err=os.Remove(operationReleasePath(journal))
 if err!=nil&&a!=nil{return a.Fail(err)}
 // No caller-supplied credit: a removed marker remains charged until
 // independently verified authority reconciliation is available.
 return err
}

func RecoverOperationRelease(journal,scope string)error{
 if !spool.CheckpointReleaseEnabled(){return nil}
 return recoverReleasedOperation(journal,scope,spool.ConfiguredCheckpointRelease)
}

// Caller must have committed supporting SID state and completed the verified
// spool writer. This transaction is private to one serialized producer lane.
func CommitOperationRelease(journal string,record records.OperationRecord,batches []spool.FinalizedBatch)error{
 if !spool.CheckpointReleaseEnabled(){return AppendFinished(journal,record)}
 members:=make([]spool.ReleasedBatch,0,len(batches))
 for _,b:=range batches{
  r,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
  if err!=nil{return err}
  members=append(members,r)
 }
 t:=releasedOperation{Version:releaseOperationVersion,Finished:record,Members:members}
 if err:=saveReleasedOperation(journal,record.ScopeID,t);err!=nil{return err}
 return recoverReleasedOperation(journal,record.ScopeID,spool.ConfiguredCheckpointRelease)
}

func RecoverOperationReleaseAccounted(journal,scope,spoolDir string,a capturecapacity.Authority)error{
 if !a.Valid()||!filepath.IsAbs(journal)||!filepath.IsAbs(spoolDir)||!spool.CheckpointReleaseEnabled(){return capturecapacity.ErrAuthority}
 return recoverReleasedOperationWithCapacity(journal,scope,func(m []spool.ReleasedBatch)error{return spool.CheckpointReleaseForSpool(spoolDir,m)},&a)
}
func CommitOperationReleaseAccounted(journal,spoolDir string,record records.OperationRecord,batches []spool.FinalizedBatch,a capturecapacity.Authority)error{
 if !a.Valid()||!filepath.IsAbs(journal)||!filepath.IsAbs(spoolDir)||!spool.CheckpointReleaseEnabled(){return capturecapacity.ErrAuthority}
 expected,err:=os.Stat(spoolDir)
 if err!=nil{return err}
 if !expected.IsDir(){return capturecapacity.ErrAuthority}
 members:=make([]spool.ReleasedBatch,0,len(batches))
 for _,b:=range batches{
  if !filepath.IsAbs(b.ManifestPath){return capturecapacity.ErrAuthority}
  actual,err:=os.Stat(filepath.Dir(b.ManifestPath))
  if err!=nil||!os.SameFile(expected,actual){return errors.Join(err,capturecapacity.ErrAuthority)}
  r,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
  if err!=nil{return err}
  members=append(members,r)
 }
 t:=releasedOperation{Version:releaseOperationVersion,Finished:record,Members:members}
 if err:=saveReleasedOperationWithCapacity(journal,record.ScopeID,t,&a);err!=nil{return err}
 return RecoverOperationReleaseAccounted(journal,record.ScopeID,spoolDir,a)
}
