// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "fmt"
 "runtime"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
 "golang.org/x/sys/windows/svc/mgr"
)

type producerRecoveryTarget struct{
 rootID string
 root ficustody.BoundedRootWitness
 producer ficustody.ProducerID
 role string
 continuity bool
 five bool
 spillover *poolReclaimScope
}

// Select only configured, independently accounted producer partitions.
// The caller supplies a poisoned native accounting ID from the authority,
// never a path or drive received from IPC. A producer-specific spillover
// root is eligible; ordinary pool and shared metadata remain full-recovery domains.
func selectProducerRecoveryTarget(c StartupConfig,roots []ficustody.BoundedRootWitness,rootID string)(producerRecoveryTarget,error){
 var target producerRecoveryTarget
 if !c.independentCapacity()||rootID==""||len(roots)!=len(c.Placement.Working)+1{return target,ficustody.ErrAccountingAccess}
 plan,err:=ficustody.PlanProducerCapacity(c.Placement,c.ProducerCapacity)
 if err!=nil{return target,err}
 count:=0
 for _,entry:=range plan{
  lane:=entry.Lane
  for _,w:=range roots{
   if w.Spec.Role!=ficustody.BoundedWorkingRoot||w.Spec.Drive!=lane.Drive||w.Spec.Path!=lane.WorkingRoot{continue}
   if c.SourceGUIDs[lane.Drive]==""||!strings.EqualFold(c.SourceGUIDs[lane.Drive],w.VolumeGUID){return producerRecoveryTarget{},ficustody.ErrAccountingAccess}
   id,err:=ficustody.ProducerAccountingRootID(w.Identity.FinalPath,lane.Producer.ID)
   if err!=nil{return producerRecoveryTarget{},err}
   continuity:=false
   if lane.Producer.ID==ficustody.SecurityProducer{
    state,err:=ficustody.SecurityContinuityRootID(w.Identity.FinalPath)
    if err!=nil{return producerRecoveryTarget{},err}
    continuity=state==rootID
   }
   if rootID!=id&&!continuity{continue}
   role:=roleForProducer(lane.Producer.ID)
   if role==""{return producerRecoveryTarget{},ficustody.ErrAccountingAccess}
   count++
   target=producerRecoveryTarget{rootID:rootID,root:w,producer:lane.Producer.ID,role:role,continuity:continuity,five:c.Writers.GovernedObservation!=""}
  }
 }
 if c.SharedSpillover{
  for _,entry:=range plan{
   lane:=entry.Lane
   primary,err:=ficustody.ProducerLaneID(lane)
   if err!=nil{return producerRecoveryTarget{},err}
   scope,err:=newSpilloverReclaimScope(c,roots,c.SourceID,primary)
   if err!=nil{return producerRecoveryTarget{},err}
   if scope.workingRootID()!=rootID{continue}
   count++
   target=producerRecoveryTarget{rootID:rootID,root:scope.working,producer:lane.Producer.ID,role:roleForProducer(lane.Producer.ID),five:c.Writers.GovernedObservation!="",spillover:&scope}
  }
 }
 if count!=1{return producerRecoveryTarget{},ficustody.ErrAccountingAccess}
 return target,nil
}

type targetedSCMOps struct{
 status func(string)(windows.SERVICE_STATUS_PROCESS,error)
 stop func(string)error
 start func(string)error
 verifyAuthority func()error
}

// Preserve the preflight running set. Never auto-start an already stopped
// service: its intended administrative state cannot be inferred from SCM
// status alone. No restart follows an uncertain stop or failed recovery.
func runTargetedWriterSequence(ctx context.Context,role string,ops targetedSCMOps,reconcile func(verifyStopped func()error)error)error{
 if ctx==nil||!validClientService(role)||role=="FISender"||ops.status==nil||ops.stop==nil||ops.start==nil||ops.verifyAuthority==nil||reconcile==nil{return ficustody.ErrAccountingAccess}
 if err:=ctx.Err();err!=nil{return err}
 if err:=ops.verifyAuthority();err!=nil{return err}
 order:=[]string{"FISender",role}
 running:=map[string]bool{}
 for _,name:=range order{
  status,err:=ops.status(name)
  if err!=nil{return err}
  switch status.CurrentState{
  case windows.SERVICE_RUNNING:
   if status.ProcessId==0{return ficustody.ErrAccountingAccess}
   running[name]=true
  case windows.SERVICE_STOPPED:
   if status.ProcessId!=0{return ficustody.ErrAccountingAccess}
  default:return fmt.Errorf("FI targeted recovery: %s has pending SCM state %d",name,status.CurrentState)
  }
 }
 verifyStopped:=func()error{
  if err:=ctx.Err();err!=nil{return err}
  if err:=ops.verifyAuthority();err!=nil{return err}
  for _,name:=range order{
   status,err:=ops.status(name)
   if err!=nil{return err}
   if status.CurrentState!=windows.SERVICE_STOPPED||status.ProcessId!=0{return fmt.Errorf("FI targeted recovery requires %s stopped with no process",name)}
  }
  return nil
 }
 for _,name:=range order{
  if err:=ctx.Err();err!=nil{return err}
  if running[name]{if err:=ops.stop(name);err!=nil{return fmt.Errorf("stop %s: %w",name,err)}}
 }
 if err:=verifyStopped();err!=nil{return err}
 if err:=reconcile(verifyStopped);err!=nil{return fmt.Errorf("reconcile affected producer: %w",err)}
 if err:=verifyStopped();err!=nil{return err}
 for i:=len(order)-1;i>=0;i--{
  name:=order[i]
  if !running[name]{continue}
  if err:=ctx.Err();err!=nil{return err}
  if err:=ops.verifyAuthority();err!=nil{return err}
  status,err:=ops.status(name)
  if err!=nil{return err}
  if status.CurrentState!=windows.SERVICE_STOPPED||status.ProcessId!=0{return ficustody.ErrAccountingRecoveryBusy}
  if err:=ops.start(name);err!=nil{return fmt.Errorf("resume %s: %w",name,err)}
 }
 return nil
}

// coordinateProducerRecovery is an internal authority-owned coordinator.
// The bound reconciliation callback must
// establish the authenticated session fence, native exclusive cleanup
// guard, exact measurement, committed cleanup recovery and ledger proof
// before returning success. It must invoke verifyStopped during that
// protected operation, not merely rely on the preflight check.
func coordinateProducerRecovery(ctx context.Context,target producerRecoveryTarget,reconcile func(func()error)error)error{
 if ctx==nil||target.rootID==""||target.role!=roleForProducer(target.producer)||target.role==""||reconcile==nil{return ficustody.ErrAccountingAccess}
 if err:=verifyAuthorityProcessState(windows.SERVICE_RUNNING);err!=nil{return err}
 name,err:=windows.UTF16PtrFromString(`Global\ISS-FI-Storage-Recovery`)
 if err!=nil{return err}
 lock,err:=windows.CreateMutex(nil,false,name)
 if err!=nil{return err}
 defer windows.CloseHandle(lock)
 runtime.LockOSThread()
 defer runtime.UnlockOSThread()
 result,err:=windows.WaitForSingleObject(lock,0)
 if err!=nil{return err}
 if result!=windows.WAIT_OBJECT_0&&result!=windows.WAIT_ABANDONED{return ficustody.ErrAccountingRecoveryBusy}
 defer windows.ReleaseMutex(lock)
 roles:=append([]string(nil),storageWriterRoles[:]...)
 if target.five{roles=append(roles,observationWriterRole)}
 if err:=verifyInstalledStorageSCMRoles(roles);err!=nil{return err}
 m,err:=mgr.Connect()
 if err!=nil{return err}
 defer m.Disconnect()
 services:=map[string]*mgr.Service{}
 for _,role:=range []string{"FISender",target.role}{
  service,err:=m.OpenService(role)
  if err!=nil{return err}
  defer service.Close()
  services[role]=service
 }
 return runTargetedWriterSequence(ctx,target.role,nativeTargetedWriterOps(ctx,services,serviceStatus,func()error{return verifyAuthorityProcessState(windows.SERVICE_RUNNING)}),reconcile)
}

// Native operations shared by the installed coordinator and disposable SCM
// acceptance fixture. A stopped SCM record alone is not process-exit proof:
// pin the running process before issuing Stop and wait for that exact handle.
func nativeTargetedWriterOps(ctx context.Context,services map[string]*mgr.Service,status func(string)(windows.SERVICE_STATUS_PROCESS,error),verifyAuthority func()error)targetedSCMOps{
 wait:=func(role string,state uint32)error{
  ticker:=time.NewTicker(250*time.Millisecond)
  defer ticker.Stop()
  for{
   if err:=ctx.Err();err!=nil{return err}
   s,err:=status(role)
   if err!=nil{return err}
   if s.CurrentState==state&&((state==windows.SERVICE_STOPPED&&s.ProcessId==0)||(state==windows.SERVICE_RUNNING&&s.ProcessId!=0)){return nil}
   if state==windows.SERVICE_RUNNING&&s.CurrentState==windows.SERVICE_STOPPED{return fmt.Errorf("%s stopped before readiness",role)}
   select{case <-ctx.Done():return ctx.Err();case <-ticker.C:}
  }
 }
 return targetedSCMOps{
  status:status,
  verifyAuthority:verifyAuthority,
  stop:func(role string)error{
   if err:=ctx.Err();err!=nil{return err}
   before,err:=status(role)
   if err!=nil{return err}
   if before.CurrentState!=windows.SERVICE_RUNNING||before.ProcessId==0{return ficustody.ErrAccountingRecoveryBusy}
   service:=services[role]
   if service==nil{return ficustody.ErrAccountingAccess}
   process,err:=windows.OpenProcess(windows.SYNCHRONIZE,false,before.ProcessId)
   if err!=nil{return fmt.Errorf("pin %s process: %w",role,err)}
   defer windows.CloseHandle(process)
   again,err:=status(role)
   if err!=nil{return err}
   if again.CurrentState!=windows.SERVICE_RUNNING||again.ProcessId!=before.ProcessId{return ficustody.ErrAccountingRecoveryBusy}
   state,err:=windows.WaitForSingleObject(process,0)
   if err!=nil{return err}
   if state!=uint32(windows.WAIT_TIMEOUT){return ficustody.ErrAccountingRecoveryBusy}
   if _,err:=service.Control(svc.Stop);err!=nil{return err}
   if err:=wait(role,windows.SERVICE_STOPPED);err!=nil{return err}
   for{
    if err:=ctx.Err();err!=nil{return err}
    state,err:=windows.WaitForSingleObject(process,100)
    if err!=nil{return err}
    if state==windows.WAIT_OBJECT_0{break}
    if state!=uint32(windows.WAIT_TIMEOUT){return fmt.Errorf("unexpected %s process wait result: %d",role,state)}
   }
   // A concurrent start must not pass the stopped-process boundary.
   final,err:=status(role)
   if err!=nil{return err}
   if final.CurrentState!=windows.SERVICE_STOPPED||final.ProcessId!=0{return ficustody.ErrAccountingRecoveryBusy}
   return nil
  },
  start:func(role string)error{
   if err:=ctx.Err();err!=nil{return err}
   service:=services[role]
   if service==nil{return ficustody.ErrAccountingAccess}
   if err:=service.Start();err!=nil{return err}
   return wait(role,windows.SERVICE_RUNNING)
  },
 }
}
