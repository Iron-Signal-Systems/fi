// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "errors"
 "fmt"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// recoverProducerPartition connects the reviewed components. The root ID
// originates inside the authority's admitted inventory. No IPC recovery
// command is exposed. Full recovery remains necessary for volume
// poison, shared metadata ambiguity or multiple affected accounting roots.
func recoverProducerPartition(ctx context.Context,a *ficustody.StorageAccounting,sessions *ficustody.AccountingSessions,c StartupConfig,roots []ficustody.BoundedRootWitness,rootID string)error{
 if ctx==nil||a==nil||sessions==nil{return ficustody.ErrAccountingAccess}
 target,err:=selectProducerRecoveryTarget(c,roots,rootID)
 if err!=nil{return err}
 if err:=requireSingleRecoveryFault(a,c,roots,rootID);err!=nil{return err}
 return coordinateProducerRecovery(ctx,target,func(verifyStopped func()error)error{
  // Stop completion and session-detach completion are different
  // boundaries. Wait for the authenticated server to finish closing
  // connections, but never wait forever or refund pending reservations.
  ticker:=time.NewTicker(100*time.Millisecond)
  defer ticker.Stop()
  for{
   if err:=verifyStopped();err!=nil{return err}
   blockers,err:=sessions.RootRecoveryBlockers(rootID)
   if err!=nil{return err}
   if len(blockers)==0{break}
   select{case <-ctx.Done():return ctx.Err();case <-ticker.C:}
  }
  var guardErr error
  for{
   if err:=verifyStopped();err!=nil{return err}
   guard,err:=ficustody.TryBoundedCleanupGuard(target.root,c.Writers,true)
   if errors.Is(err,ficustody.ErrCleanupBusy){
    select{case <-ctx.Done():return ctx.Err();case <-ticker.C:}
    continue
   }
   if err!=nil{return err}
   guardErr=func() (retErr error){
    defer func(){retErr=errors.Join(retErr,guard.Close())}()
    if err:=verifyStopped();err!=nil{return err}
    if err:=requireSingleRecoveryFault(a,c,roots,rootID);err!=nil{return err}
    // Unsettled shared metadata may include authority floor staging or
    // sender receipts. Its total cannot be inferred from a producer walk.
    metadataID:=strings.ToLower(target.root.Identity.FinalPath)
    u,err:=a.Usage(metadataID)
    if err!=nil{return err}
    if u.Poisoned||u.ReservedBytes!=0{return fmt.Errorf("shared metadata requires full reconciliation: %w",ficustody.ErrStorageAccountingPoisoned)}
    return sessions.ReconcilePoisonedRootAndRecover(ctx,rootID,func()(ficustody.AccountedRoot,error){
     if err:=verifyStopped();err!=nil{return ficustody.AccountedRoot{},err}
     if target.spillover!=nil{
      s:=target.spillover
      m,err:=ficustody.MeasureQuiescentSpilloverPartition(ctx,c.Placement,s.pool,c.Writers,s.lane,c.MaxInventoryNodes)
      if err!=nil{return ficustody.AccountedRoot{},err}
      if err:=verifyStopped();err!=nil{return ficustody.AccountedRoot{},err}
      if m.ID!=rootID{return ficustody.AccountedRoot{},ficustody.ErrAccountingAccess}
      return m,nil
     }
     m,err:=ficustody.MeasureQuiescentProducerPartition(ctx,c.Placement,target.root,c.Writers,c.ProducerCapacity,target.producer,c.MaxInventoryNodes)
     if err!=nil{return ficustody.AccountedRoot{},err}
     if err:=verifyStopped();err!=nil{return ficustody.AccountedRoot{},err}
     if target.continuity{
      if m.Continuity==nil||m.Continuity.ID!=rootID{return ficustody.AccountedRoot{},ficustody.ErrAccountingAccess}
      return *m.Continuity,nil
     }
     if m.Payload.ID!=rootID{return ficustody.AccountedRoot{},ficustody.ErrAccountingAccess}
     return m.Payload,nil
    },func()error{
     if err:=verifyStopped();err!=nil{return err}
     // Fresh recovery workers avoid racing live scheduling-hint state.
     // Their guarded methods reuse the original startup cleanup policy,
     // never advance new floors and never reacquire the held guard.
     switch target.producer{
     case ficustody.USNProducer:
      worker,err:=newUSNRetirementTransaction(a,c,roots,target.root.Spec.Drive)
      if err!=nil{return err}
      if err:=worker.recoverCommittedGuarded(ctx);err!=nil{return err}
     case ficustody.SecurityProducer:
      worker,err:=newSecurityWorkingCleanup(a,c,roots)
      if err!=nil{return err}
      if err:=worker.stepGuarded(ctx,true);err!=nil{return err}
     case ficustody.GovernedObservationProducer:
      // Observation has no baseline task cleanup or source deletion
      // authority. Prove its private checkpoint against the current
      // protected source floor; the owner resumes receipt publication.
      if err:=verifyObservationPartitionRecovery(ctx,c,target);err!=nil{return err}
     case ficustody.ServerProducer,ficustody.GovernedProducer:
      workers,err:=newBaselineWorkingCleanup(a,c,roots)
      if err!=nil{return err}
      found:=false
      for _,worker:=range workers{
       if worker.scope.lane.Drive!=target.root.Spec.Drive||worker.scope.lane.Producer.ID!=target.producer{continue}
       found=true
       if err:=worker.stepWithGuard(ctx,true,true);err!=nil{return err}
      }
      if !found{return ficustody.ErrAccountingAccess}
     default:return ficustody.ErrAccountingAccess
     }
     if err:=verifyStopped();err!=nil{return err}
     return requireSingleRecoveryFault(a,c,roots,"")
    })
   }()
   if guardErr!=nil{return errors.Join(guardErr,a.PoisonRoot(rootID))}
   return nil
  }
 })
}

// Deliberately restrict initial integration to a single root fault.
// An unexpected disconnect of the shared sender can quarantine several
// roots. Do not resume a sender into any known remaining poison.
func requireSingleRecoveryFault(a *ficustody.StorageAccounting,c StartupConfig,roots []ficustody.BoundedRootWitness,expected string)error{
 plan,err:=ficustody.PlanProducerCapacity(c.Placement,c.ProducerCapacity)
 if err!=nil{return err}
 seen:=false
 check:=func(id string)error{
  fault,err:=a.RecoveryFault(id)
  if err!=nil{return err}
  if id==expected{seen=true;if fault==ficustody.RecoveryRoot{return nil}}
  if fault!=ficustody.RecoveryHealthy||id==expected{return fmt.Errorf("FI recovery fault %s: %w",id,ficustody.ErrStorageAccountingPoisoned)}
  return nil
 }
 for _,w:=range roots{
  if err:=check(strings.ToLower(w.Identity.FinalPath));err!=nil{return err}
  for _,lane:=range plan{
   if lane.Lane.WorkingRoot!=w.Spec.Path{continue}
   id,err:=ficustody.ProducerAccountingRootID(w.Identity.FinalPath,lane.Lane.Producer.ID)
   if err!=nil{return err}
   if err:=check(id);err!=nil{return err}
   if lane.Lane.Producer.ID==ficustody.SecurityProducer{
    id,err:=ficustody.SecurityContinuityRootID(w.Identity.FinalPath)
    if err!=nil{return err}
    if err:=check(id);err!=nil{return err}
   }
  }
 }
 if c.SharedSpillover{
  for _,entry:=range plan{
   id,err:=ficustody.ProducerLaneID(entry.Lane)
   if err!=nil{return err}
   scope,err:=newSpilloverReclaimScope(c,roots,c.SourceID,id)
   if err!=nil{return err}
   if err:=check(scope.workingRootID());err!=nil{return err}
  }
 }
 if expected!=""&&!seen{return ficustody.ErrAccountingAccess}
 return nil
}
