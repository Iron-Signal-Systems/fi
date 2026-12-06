// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "errors"
 "fmt"
 "os"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
)

const automaticRecoveryPoll=5*time.Second
const automaticRecoveryTimeout=15*time.Minute

type recoveryFaultEntry struct{
 root string
 fault ficustody.RecoveryFault
}

// Single authority-owned supervisor. An attempt is charged before any
// SCM action, per producer SERVICE rather than per volume. No failed
// attempt is retried automatically, and a repeated service fault or
// unsupported fault latches operator intervention for this uptime.
// No persistent file or client-supplied recovery decision is required.
type automaticRecoverySupervisor struct{
 attempted map[string]bool
 blocked bool
}

func(s *automaticRecoverySupervisor)step(ctx context.Context,faults []recoveryFaultEntry,selectRole func(string)(string,error),recover func(context.Context,string)error,report func(string,string,error)){
 if ctx.Err()!=nil||s.blocked||len(faults)==0{return}
 block:=func(root string,err error){
  s.blocked=true
  report("operator-required",root,err)
 }
 if len(faults)!=1||faults[0].fault!=ficustody.RecoveryRoot{
  block("",fmt.Errorf("targeted recovery requires exactly one root-only fault; observed %d accounting faults: %w",len(faults),ficustody.ErrStorageAccountingPoisoned))
  return
 }
 root:=faults[0].root
 role,err:=selectRole(root)
 if err!=nil||!validClientService(role)||role=="FISender"{
  block(root,errors.Join(err,ficustody.ErrAccountingAccess))
  return
 }
 if s.attempted==nil{s.attempted=map[string]bool{}}
 if s.attempted[role]{
  block(root,fmt.Errorf("%s already received an automatic recovery attempt this authority uptime",role))
  return
 }
 s.attempted[role]=true
 report("started",root,nil)
 attempt,cancel:=context.WithTimeout(ctx,automaticRecoveryTimeout)
 err=recover(attempt,root)
 if err==nil{err=attempt.Err()}
 cancel()
 if err!=nil{
  block(root,err)
  return
 }
 report("completed",root,nil)
}

// Scan only in-memory accounting state, never native storage, on the
// idle cadence. The recovery transaction independently rechecks the
// exact fault set, session drain and stopped processes. Running this
// worker under Start's joined context prevents orphan recovery work.
func runAutomaticProducerRecovery(ctx context.Context,a *ficustody.StorageAccounting,sessions *ficustody.AccountingSessions,c StartupConfig,roots []ficustody.BoundedRootWitness,inventory []ficustody.AccountedRoot){
 if !c.independentCapacity(){return}
 ticker:=time.NewTicker(automaticRecoveryPoll)
 defer ticker.Stop()
 var supervisor automaticRecoverySupervisor
 report:=func(phase,root string,err error){
  message:=fmt.Sprintf("FI targeted recovery phase=%s root=%q",phase,root)
  if err!=nil{message+=": "+err.Error()}
  if phase=="completed"{message+="; previously stopped services remain stopped"}
  _,_=fmt.Fprintln(os.Stderr,message)
  if err!=nil{_ =servicediag.ReportRuntimeFailure(AuthorityServiceName,message)}else{_ =servicediag.ReportRecovery(AuthorityServiceName,message)}
 }
 for{
  select{case <-ctx.Done():return;case <-ticker.C:}
  if supervisor.blocked{return}
  faults:=make([]recoveryFaultEntry,0,1)
  for _,entry:=range inventory{
   fault,err:=a.RecoveryFault(entry.ID)
   if err!=nil{report("operator-required",entry.ID,err);return}
   if fault!=ficustody.RecoveryHealthy{faults=append(faults,recoveryFaultEntry{entry.ID,fault})}
  }
  supervisor.step(ctx,faults,func(root string)(string,error){
   t,err:=selectProducerRecoveryTarget(c,roots,root)
   return t.role,err
  },func(attempt context.Context,root string)error{
   return recoverProducerPartition(attempt,a,sessions,c,roots,root)
  },report)
  if supervisor.blocked{return}
 }
}
