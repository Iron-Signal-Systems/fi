// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/securityevent"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
 "golang.org/x/sys/windows/svc"
)

func runBoundedSecurityEngineService(base config.Config)error{
 if !base.BoundedStorage.Configured()||!base.ProducerResources.Configured(){return ficustody.ErrAccountingAccess}
 // Until the accounted operational diagnostics journal is implemented,
 // do not append unbounded runtime logs inside the working root.
 report:=func(r serviceRuntimeRecord)error{
  if r.RecordKind=="IndependentSecurityEngineFailed"{return servicediag.ReportFailure("FISecurityEngine",r.Error)}
  if r.Error!=""{_ =servicediag.ReportRuntimeFailure("FISecurityEngine",fmt.Sprintf("%s scope=%s outcome=%s: %s",r.RecordKind,r.ScopeID,r.Outcome,r.Error))}
  // SCM does not guarantee a writable stderr handle.
  // Diagnostics must not veto source readiness or evidence processing.
  _,_=fmt.Fprintf(os.Stderr,"FISecurityEngine %s %s %s %s\n",r.RecordKind,r.ScopeID,r.Outcome,r.Error)
  return nil
 }
 return svc.Run(independentSecurityServiceName,&fiIndependentUSNService{
  failureKind:"IndependentSecurityEngineFailed",appendRecord:report,
  run:func(ctx context.Context,ready func())error{return runBoundedSecurityEngine(ctx,base,report,ready)},
 })
}

func runBoundedSecurityEngine(ctx context.Context,base config.Config,report serviceAppendRecordFunc,ready func())(retErr error){
 if ctx==nil||report==nil||ready==nil{return ficustody.ErrAccountingAccess}
 settings:=base.ProducerResources.Security
 if err:=settings.Validate();err!=nil{return err}
 inventory,err:=volumeinventory.Discover(ctx)
 if err!=nil{return err}
 plan,err:=volumecoverage.Build(inventory)
 if err!=nil{return err}
 startup,err:=storagebroker.StartupConfigFromSources(base,plan.Sources)
 if err!=nil{return err}
 capacityCtx,cancel:=context.WithCancel(context.WithoutCancel(ctx))
 defer cancel()
 runtime,err:=storagebroker.OpenProducerRuntime(capacityCtx,startup,ficustody.SecurityProducer,spool.ReplayLimits{
  MaxBatchRecords:base.Spool.MaxBatchRecords,MaxRecordBytes:base.Spool.MaxRecordBytes,TargetBatchBytes:base.Spool.TargetBatchBytes,
 })
 if err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,runtime.Close())}()
 drives:=runtime.Drives()
 if len(drives)!=1{return ficustody.ErrAccountingAccess}
 lane,err:=runtime.Lane(drives[0])
 if err!=nil{return err}
 if lane.Witness.Lane.WorkingRoot!=startup.Placement.Anchor{return ficustody.ErrAccountingAccess}
 paths:=lane.Witness.Lane.Producer
 // The state directory was admitted natively before acquiring this
 // zero-length exclusive ownership lock. No process-wide state override.
 owner,err:=runtimeowner.AcquirePath(filepath.Join(paths.State,runtimeowner.DefaultLockFileName))
 if err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,owner.Close())}()
 if err:=process.InstallProducerCPUJob(settings.MaxCPUPercent);err!=nil{return err}
 sampler,err:=process.NewProducerCPUSampler(settings.MaxCPUPercent)
 if err!=nil{return err}
 controller,err:=adaptivework.New(settings)
 if err!=nil{return err}
 identity,err:=runtimeidentity.CurrentExecutable()
 if err!=nil{return err}
 collector:=spool.CollectorIdentity{ExecutablePath:identity.Path,ExecutableSHA256:identity.SHA256}
 if err:=runtime.BindSpoolRouting();err!=nil{return err}
 if _,err:=lane.Spool.RecoverPrepared();err!=nil{return err}
 // The approved installer owns the original anchor. The raw store
 // inventories retained bytes but does not enforce a duplicate local
 // quota. All installed raw writes require authenticated broker admission.
 guard,err:=ficustody.AcquireBoundedCleanupReadGuard(ctx,lane.Witness.Root,startup.Writers)
 if err!=nil{return err}
 defer func(){if guard!=nil{retErr=errors.Join(retErr,guard.Close())}}()
 anchor:=securitycapture.NewAnchor(base.Source.ID,"",true)
 floor,err:=storagebroker.ReadSecurityWorkingCleanup(lane.Witness.Root,startup.Writers,paths.Capture,anchor)
 if err!=nil{return err}
 store,err:=securitycapture.OpenExistingCompressedAtWorkingCleanup(paths.Capture,anchor,lane.Capacity.LimitBytes(),floor)
 if err!=nil{return err}
 a:=capturecapacity.Authority{Reserve:lane.Capacity.Reserve,Poison:lane.Capacity.Poison}
 if err:=store.SetCapacityAuthority(a);err!=nil{return err}
 processing:=capturecapacity.Authority{Reserve:lane.Capacity.ReserveProcessing,Poison:lane.Capacity.Poison}
 if lane.Continuity==nil{return ficustody.ErrAccountingAccess}
 continuity:=processing
 if lane.Continuity!=lane.Capacity{continuity=capturecapacity.Authority{Reserve:lane.Continuity.Reserve,Poison:lane.Continuity.Poison}}
 processor,err:=securityevent.OpenSplitBudgetedCaptureProcessor(store,filepath.Join(paths.State,"security-processing.json"),store.Cursor().Sequence==0,lane.Spool,processing,continuity,lane.Capacity.ProcessingBudget())
 if err!=nil{return err}
 if err:=processor.ConfigurePublicationAge(base.ProducerResources.Publication.BatchMaxAge);err!=nil{return err}
 if err:=guard.Close();err!=nil{guard=nil;return err};guard=nil
 if err:=ctx.Err();err!=nil{return err}
 if err:=report(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"BoundedSecurityStarted",ObservedAt:serviceNow(),Outcome:serviceOutcomeComplete});err!=nil{return err}
 return superviseSecurityLanes(ctx,
  func(ctx context.Context,admitted func())error{return securityevent.CaptureBoundedSecurityToStoreReady(ctx,store,true,admitted)},
  func(ctx context.Context)error{
   scopes,err:=securityevent.ExpandGovernedScopes(configuredSecurityScopes(base.GovernedRoots))
   if err!=nil{return err}
   ctx=securityevent.WithConfiguredSelfReads(ctx,base)
   return runIndependentSecurityProcessing(ctx,processor,controller,sampler.Sample,scopes,collector,base.Collector.WindowsSecurityEvery,func(ctx context.Context,next func()(bool,error))(bool,error){
    g,err:=ficustody.AcquireBoundedCleanupReadGuard(ctx,lane.Witness.Root,startup.Writers)
    if err!=nil{return false,err}
    f,err:=storagebroker.ReadSecurityWorkingCleanup(lane.Witness.Root,startup.Writers,paths.Capture,anchor)
    if err==nil&&f!=nil{err=store.AdoptWorkingCleanup(*f,processor.Cursor())}
    if err!=nil{return false,errors.Join(err,g.Close())}
    worked,err:=next()
    return worked,errors.Join(err,g.Close())
   })
  },report,ready)
}
