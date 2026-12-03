// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "errors"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/operation"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/supportingstate"
)

type supportingRefreshStorage struct{
 journal,sidState,spool string
 capacity capturecapacity.Authority
 bounded bool
}

// Host-wide supporting refresh is owned only by the server producer.
// Its caller must select the single admitted anchor lane; there is no
// global default path or alternate volume fallback in bounded mode.
func supportingRefreshStorageForContext(ctx context.Context)(supportingRefreshStorage,error){
 if lane,ok:=baselineLaneFromContext(ctx);ok{
  if lane.producer!=ficustody.ServerProducer||!lane.capacity.Valid()||lane.volumeGUID==""||!filepath.IsAbs(lane.state)||!filepath.IsAbs(lane.spool){return supportingRefreshStorage{},ficustody.ErrAccountingAccess}
  return supportingRefreshStorage{
   journal:filepath.Join(lane.state,supportingSourceRefreshScopeID+"-operations.jsonl"),
   sidState:filepath.Join(lane.state,supportingstate.DefaultStateFileName),spool:lane.spool,
   capacity:lane.capacity,bounded:true,
  },nil
 }
 path,err:=operation.DefaultJournalPath(supportingSourceRefreshScopeID)
 return supportingRefreshStorage{journal:path},err
}
func(s supportingRefreshStorage) recoverRelease()error{
 if s.bounded{return operation.RecoverOperationReleaseAccounted(s.journal,supportingSourceRefreshScopeID,s.spool,s.capacity)}
 return operation.RecoverOperationRelease(s.journal,supportingSourceRefreshScopeID)
}
func(s supportingRefreshStorage) recoverInterrupted()([]records.OperationRecord,error){
 if s.bounded{return operation.RecoverInterruptedAccounted(s.journal,supportingSourceRefreshScopeID,s.capacity)}
 return operation.RecoverInterrupted(s.journal,supportingSourceRefreshScopeID)
}
func(s supportingRefreshStorage) appendStarted(started operation.Started)error{
 if s.bounded{return operation.AppendStartedAccounted(s.journal,started,s.capacity)}
 return operation.AppendStarted(s.journal,started)
}
func(s supportingRefreshStorage) commitRelease(record records.OperationRecord,batches []spool.FinalizedBatch)error{
 if s.bounded{return operation.CommitOperationReleaseAccounted(s.journal,s.spool,record,batches,s.capacity)}
 return operation.CommitOperationRelease(s.journal,record,batches)
}
func(s supportingRefreshStorage) finish(started operation.Started,outcome records.OperationOutcome,reason string)(*records.OperationRecord,error){
 if !s.bounded{return finishSupportingSourceRefreshOperation(s.journal,started,outcome,reason)}
 record,err:=started.Finish(outcome,reason)
 if err!=nil{return nil,err}
 if err:=operation.AppendFinishedAccounted(s.journal,record,s.capacity);err!=nil{return nil,err}
 return &record,nil
}
func(s supportingRefreshStorage) spoolDirectory()(string,error){
 if s.bounded{return s.spool,nil}
 return spool.DefaultDir()
}
func(s supportingRefreshStorage) loadSIDs(identity records.ProcessIdentityObservation,observed *observedSIDSet)(string,int,error){
 if !s.bounded{return loadSupportingSIDState(identity,observed)}
 if observed==nil||observed.overflow{return s.sidState,0,errors.New("invalid supporting SID set")}
 state,err:=supportingstate.LoadAccounted(s.sidState)
 if err!=nil{return s.sidState,0,err}
 if err:=validateSupportingSIDStateIdentity(identity,state);err!=nil{return s.sidState,0,err}
 for _,sid:=range state.RelevantSIDs{observed.add(sid)}
 if observed.overflow{return s.sidState,0,errors.New("supporting SID state candidate limit exceeded")}
 return s.sidState,len(state.RelevantSIDs),nil
}
func(s supportingRefreshStorage) saveSIDs(identity records.ProcessIdentityObservation,observed *observedSIDSet)(string,int,error){
 if !s.bounded{return saveSupportingSIDState(identity,observed)}
 if observed==nil||observed.overflow{return s.sidState,0,errors.New("invalid supporting SID set")}
 state,err:=supportingstate.LoadAccounted(s.sidState)
 if err!=nil{return s.sidState,0,err}
 if err:=validateSupportingSIDStateIdentity(identity,state);err!=nil{return s.sidState,0,err}
 merged,err:=supportingstate.MergeAccounted(s.sidState,state,currentDomainObservedSIDs(identity,observed.values),s.capacity)
 return s.sidState,len(merged.RelevantSIDs),err
}
