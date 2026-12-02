// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

type releaseTransaction struct{
 Version string `json:"version"`
 Before,After Checkpoint
 Members []spool.ReleasedBatch
}
const releaseTransactionVersion="fi-security-release-transaction/1"

func pendingReleasePath(path string)string{return path+".release-pending.json"}

func validateReleaseTransaction(t releaseTransaction)error{
 if t.Version!=releaseTransactionVersion||len(t.Members)==0||len(t.Members)>spool.MaxCheckpointReleaseMembers{return errors.New("invalid FI Security release transaction")}
 if err:=validateCheckpoint(t.Before);err!=nil{return err}
 if err:=validateCheckpoint(t.After);err!=nil{return err}
 seen:=map[string]bool{}
 for _,m:=range t.Members{
  ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
  if err!=nil||ref!=m||seen[m.BatchID]{return errors.New("invalid FI Security release member")}
  seen[m.BatchID]=true
 }
 return nil
}

func loadReleaseTransaction(path string)(releaseTransaction,error){
 var t releaseTransaction
 info,err:=os.Lstat(path)
 if err!=nil{return t,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>4<<20{return t,errors.New("FI Security release transaction is not bounded regular evidence")}
 f,err:=os.Open(path)
 if err!=nil{return t,err}
 defer f.Close()
 actual,err:=f.Stat()
 if err!=nil||!os.SameFile(info,actual){return t,errors.New("FI Security release transaction changed")}
 d:=json.NewDecoder(io.LimitReader(f,4<<20));d.DisallowUnknownFields()
 if err:=d.Decode(&t);err!=nil{return t,err}
 var tail any
 if d.Decode(&tail)!=io.EOF{return t,errors.New("FI Security release transaction has trailing data")}
 return t,validateReleaseTransaction(t)
}

func persistReleaseTransaction(path string,t releaseTransaction)error{
 if err:=validateReleaseTransaction(t);err!=nil{return err}
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return errors.New("FI Security prior release transaction requires recovery")}
 f,err:=os.CreateTemp(filepath.Dir(path),".fi-security-release-")
 if err!=nil{return err}
 defer os.Remove(f.Name())
 if err:=json.NewEncoder(f).Encode(t);err!=nil{_ =f.Close();return err}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 return replaceCheckpoint(f.Name(),path)
}

// Recover the exact pending verified window before reading another event.
// A transaction with an unexpected checkpoint fails closed. Replaying
// release membership is safe even after sender retirement.
func recoverReleaseTransaction(path string,publish func([]spool.ReleasedBatch)error)(Checkpoint,error){
 t,err:=loadReleaseTransaction(pendingReleasePath(path))
 if err!=nil{return Checkpoint{},err}
 current,err:=LoadCheckpoint(path)
 if err!=nil{return Checkpoint{},err}
 switch current{
 case t.Before:
  if err:=SaveCheckpoint(path,t.After);err!=nil{return Checkpoint{},err}
 case t.After:
 default:return Checkpoint{},errors.New("FI Security checkpoint differs from pending release transaction")
 }
 if err:=publish(t.Members);err!=nil{return Checkpoint{},err}
 if err:=os.Remove(pendingReleasePath(path));err!=nil{return Checkpoint{},err}
 return t.After,nil
}

func RecoverCheckpointRelease(path string)error{
 if !spool.CheckpointReleaseEnabled(){return nil}
 _,err:=os.Lstat(pendingReleasePath(path))
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 _,err=recoverReleaseTransaction(path,spool.ConfiguredCheckpointRelease)
 return err
}

// The verified membership is persisted before the checkpoint changes,
// and remains available until the immutable release publication succeeds.
func CommitCheckpointRelease(path,expected,newID string,reconcile bool,batches []spool.FinalizedBatch)(Checkpoint,error){
 if !spool.CheckpointReleaseEnabled(){
  if reconcile{return InitializeCheckpoint(path,LogState{NewestEventRecordID:newID})}
  return AdvanceCheckpoint(path,expected,newID)
 }
 current,err:=LoadCheckpoint(path)
 if err!=nil{return Checkpoint{},err}
 if current.LastEventRecordID!=expected{return Checkpoint{},errors.New("FI Security checkpoint conflict")}
 old,err:=strconv.ParseUint(expected,10,64)
 if err!=nil{return Checkpoint{},err}
 next,err:=strconv.ParseUint(newID,10,64)
 if err!=nil||strconv.FormatUint(next,10)!=newID||(!reconcile&&next<old){return Checkpoint{},errors.New("invalid FI Security release boundary")}
 after:=current
 after.LastEventRecordID=newID
 after.UpdatedAt=formatCanonicalTime(time.Now())
 members:=make([]spool.ReleasedBatch,0,len(batches))
 for _,b:=range batches{
  m,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
  if err!=nil{return Checkpoint{},fmt.Errorf("FI Security verified membership: %w",err)}
  members=append(members,m)
 }
 t:=releaseTransaction{Version:releaseTransactionVersion,Before:current,After:after,Members:members}
 if err:=persistReleaseTransaction(pendingReleasePath(path),t);err!=nil{return Checkpoint{},err}
 return recoverReleaseTransaction(path,spool.ConfiguredCheckpointRelease)
}
