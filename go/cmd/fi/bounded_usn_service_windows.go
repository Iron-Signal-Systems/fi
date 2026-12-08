// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
 "golang.org/x/sys/windows/svc"
)

type boundedUSNRuntimeBundle struct{
 route boundedUSNSourceRoute
 seed usncapture.BoundedSourceSeed
 auditWitness string
 lane storagebroker.ProducerRuntimeLane
 store *usncapture.Store
 history *usncapture.DirectoryHistoryIndex
 deferred *ficustody.DeferredCapture
 roots []usncapture.GovernedProcessingPlan
}

func runBoundedUSNEngineService(base config.Config,path string)error{
 if !base.BoundedStorage.Configured()||!base.ProducerResources.Configured(){return ficustody.ErrAccountingAccess}
 // Match the other bounded services: no unaccounted append-only
 // diagnostic file in a working root. Persistent operational health
 // reporting still requires its own reviewed bounded policy.
 report:=func(r serviceRuntimeRecord)error{
  if r.RecordKind=="BoundedUSNEngineFailed"{return servicediag.ReportFailure("FIUSNEngine",r.Error)}
  if r.Error!=""{_ =servicediag.ReportRuntimeFailure("FIUSNEngine",fmt.Sprintf("%s scope=%s outcome=%s: %s",r.RecordKind,r.ScopeID,r.Outcome,r.Error))}
  // SCM does not guarantee a writable stderr handle.
  // Diagnostics must not veto source readiness or evidence processing.
  _,_=fmt.Fprintf(os.Stderr,"FIUSNEngine %s %s %s %s\n",r.RecordKind,r.ScopeID,r.Outcome,r.Error)
  return nil
 }
 return svc.Run(independentUSNServiceName,&fiIndependentUSNService{
  appendRecord:report,failureKind:"BoundedUSNEngineFailed",
  run:func(ctx context.Context,ready func())error{return runBoundedUSNEngine(ctx,base,serviceSnapshot(base,path),report,ready)},
 })
}

func runBoundedUSNEngine(ctx context.Context,base config.Config,snapshot serviceOperationalSnapshot,report serviceAppendRecordFunc,ready func())(retErr error){
 if err:=config.ResolvePublicationSettings(&base);err!=nil{return err}
 if ctx==nil||report==nil||ready==nil||snapshot.USNCaptureEvery<=0||snapshot.USNProcessingEvery<=0||
  snapshot.USNCaptureMaxBytes==0||base.Collector.USNMode!="volume-source-v1"{return ficustody.ErrAccountingAccess}
 started:=time.Now()
 phase:=started
 mark:=func(name,scope string){
  now:=time.Now()
  _,_=fmt.Fprintf(os.Stderr,"FI_USN_STARTUP phase=%s scope=%s duration_ms=%d elapsed_ms=%d\n",name,scope,now.Sub(phase).Milliseconds(),now.Sub(started).Milliseconds())
  phase=now
 }
 settings:=base.ProducerResources.USN
 if err:=settings.Validate();err!=nil{return err}
 inventory,err:=volumeinventory.Discover(ctx)
 if err!=nil{return err}
 discovery,err:=volumecoverage.Build(inventory)
 if err!=nil{return err}
 startup,err:=storagebroker.StartupConfigFromSources(base,discovery.Sources)
 if err!=nil{return err}
 groups,gaps,err:=resolveServiceHostVolumeCaptures(ctx,base.GovernedRoots,usn.QueryJournal,func(context.Context)(volumecoverage.Plan,error){return discovery,nil})
 if err!=nil{return err}
 if err:=appendHostVolumeCoverageGaps(gaps,report);err!=nil{return err}
 routes,err:=planBoundedUSNSources(startup,groups)
 if err!=nil{return err}
 mark("source-discovery","all")
 capacityCtx,cancel:=context.WithCancel(context.WithoutCancel(ctx))
 defer cancel()
 runtime,err:=storagebroker.OpenProducerRuntime(capacityCtx,startup,ficustody.USNProducer,spool.ReplayLimits{
  MaxBatchRecords:base.Spool.MaxBatchRecords,MaxRecordBytes:base.Spool.MaxRecordBytes,TargetBatchBytes:base.Spool.TargetBatchBytes,
 })
 if err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,runtime.Close())}()
 if len(runtime.Drives())!=len(routes){return ficustody.ErrAccountingAccess}
 plan,err:=ficustody.SelectedPoolInstallPlan(startup.Placement,startup.Writers,startup.SharedSpillover)
 if err!=nil{return err}
 native,err:=ficustody.VerifySelectedPoolInstalledPlacement(startup.Placement,startup.Writers,startup.SourceGUIDs,startup.SharedSpillover)
 if err!=nil{return err}
 mark("runtime-admission","all")
 var guards []io.Closer
 defer func(){for _,g:=range guards{retErr=errors.Join(retErr,g.Close())}}()
 var owners []io.Closer
 defer func(){for i:=len(owners)-1;i>=0;i--{retErr=errors.Join(retErr,owners[i].Close())}}()
 bundles:=make([]boundedUSNRuntimeBundle,0,len(routes))
 // Prove all original markers, roots and native lane identities before
 // enabling any spool publication or capture worker. Missing markers
 // are installation failures, never an instruction to bootstrap.
 for _,route:=range routes{
  lane,err:=runtime.Lane(route.Lane.Drive)
  if err!=nil{return err}
  if lane.Witness.Lane!=route.Lane{return ficustody.ErrAccountingAccess}
  guard,err:=ficustody.AcquireBoundedCleanupReadGuard(ctx,lane.Witness.Root,startup.Writers)
  if err!=nil{return err}
  guards=append(guards,guard)
  owner,err:=runtimeowner.AcquirePath(filepath.Join(route.Lane.Producer.State,runtimeowner.DefaultLockFileName))
  if err!=nil{return err}
  owners=append(owners,owner)
  seed,err:=usncapture.ReadBoundedSourceSeed(route.QueueDir)
  if err!=nil{return err}
  if err:=verifyBoundedNativeSeedLive(ctx,route,seed,startup,plan,native);err!=nil{return err}
  auditWitness,err:=verifyBoundedAuditLive(ctx,seed,startup)
  if err!=nil{return err}
  captureOwner,err:=usncapture.AcquireCaptureOwner(route.QueueDir)
  if err!=nil{return err}
  owners=append(owners,captureOwner)
  bundles=append(bundles,boundedUSNRuntimeBundle{route:route,lane:lane,seed:seed,auditWitness:auditWitness})
 }
 mark("source-ownership","all")
 if err:=process.InstallProducerCPUJob(settings.MaxCPUPercent);err!=nil{return err}
 sampler,err:=process.NewProducerCPUSampler(settings.MaxCPUPercent)
 if err!=nil{return err}
 controller,err:=adaptivework.New(settings)
 if err!=nil{return err}
 identity,err:=runtimeidentity.CurrentExecutable()
 if err!=nil{return err}
 collector:=spool.CollectorIdentity{ExecutablePath:identity.Path,ExecutableSHA256:identity.SHA256}
 if err:=runtime.BindSpoolRouting();err!=nil{return err}
 // Recover through the exact native volume capability, not a global
 // default spool. No observation ownership is acquired by FIUSNEngine:
 // governed NTFS observation remains an independent collector lane.
 mark("resource-admission","all")
 for i:=range bundles{
  b:=&bundles[i]
  g:=b.route.Group
  a:=capturecapacity.Authority{Reserve:b.lane.Capacity.Reserve,Poison:b.lane.Capacity.Poison}
  maxBytes:=snapshot.USNCaptureMaxBytes
  if maxBytes>b.lane.Capacity.LimitBytes(){maxBytes=b.lane.Capacity.LimitBytes()}
  retired,err:=storagebroker.ReadUSNRetirementForStartup(b.lane.Witness.Root,startup.Writers,b.route.QueueDir,b.seed)
  if err!=nil{return err}
  var archive *usncapture.RawArchiveFloor
  if startup.SharedSpillover&&len(b.seed.MonitoredRoots)>1{
   if retired!=nil{return usncapture.ErrConflict}
   archive,err=storagebroker.ReadRawArchiveFloorForStartup(b.lane.Witness.Root,startup.Writers,b.route.QueueDir,b.seed)
   if err!=nil{return err}
   b.store,err=usncapture.OpenBoundedAccountedAtRawArchive(b.route.QueueDir,b.seed,maxBytes,a,archive)
  }else{
   b.store,err=usncapture.OpenBoundedAccountedAtRetirement(b.route.QueueDir,b.seed,maxBytes,a,retired)
  }
  if err!=nil{return err}
  live,err:=usn.QueryJournal(ctx,g.CaptureScopeID,g.RepresentativeRoot)
  if err!=nil{return err}
  if err:=verifyV2NativeResumeJournal(g,b.store.CaptureCursor(),live);err!=nil{return err}
  b.deferred,err=ficustody.RestoreBoundedDeferredCaptureAtStartup(b.store,b.seed,b.auditWitness)
  if err!=nil{return err}
  if startup.SharedSpillover&&len(b.seed.MonitoredRoots)>1{
   b.history,err=usncapture.OpenBoundedSourceHistoryAtRawArchive(b.route.QueueDir,b.seed,a,archive)
  }else{
   b.history,err=usncapture.OpenBoundedDirectoryHistoryAtRetirement(b.route.QueueDir,b.seed,a,false,retired)
  }
  if err!=nil{return err}
  for _,root:=range b.seed.MonitoredRoots[1:]{
   b.roots=append(b.roots,usncapture.GovernedProcessingPlan{ScopeID:root.ScopeID,RootIdentity:root.Identity,Resolve:b.history.Resolver(root.ScopeID,g.JournalID,root.Identity)})
  }
  if _,err:=b.lane.Spool.RecoverPrepared();err!=nil{return err}
  if err:=b.store.ReplayCommittedCheckpointReleases(b.lane.Spool.PublishRelease);err!=nil{return err}
  mark("source-recovery",g.CaptureScopeID)
 }
 // Repeat installed native identity checks after all recovery work.
 // Historical directory classification comes solely from the original
 // queue, never from a new scan of live custody descendants.
 native,err=ficustody.VerifySelectedPoolInstalledPlacement(startup.Placement,startup.Writers,startup.SourceGUIDs,startup.SharedSpillover)
 if err!=nil{return err}
 for _,b:=range bundles{
  if err:=verifyBoundedNativeSeedLive(ctx,b.route,b.seed,startup,plan,native);err!=nil{return err}
  liveAudit,err:=verifyBoundedAuditLive(ctx,b.seed,startup)
  if err!=nil||liveAudit!=b.auditWitness{return errors.Join(err,usncapture.ErrConflict)}
  g:=b.route.Group
  live,err:=usn.QueryJournal(ctx,g.CaptureScopeID,g.RepresentativeRoot)
  if err!=nil{return err}
  if err:=verifyV2NativeResumeJournal(g,b.store.CaptureCursor(),live);err!=nil{return err}
  a:=capturecapacity.Authority{Reserve:b.lane.Capacity.Reserve,Poison:b.lane.Capacity.Poison}
  if err:=usncapture.PublishBoundedSenderProof(filepath.Join(b.route.Lane.Producer.Release,usncapture.BoundedSenderProofName),b.store,g.VolumeIdentity.VolumeGUID,b.seed.WorkingRootSHA256,b.seed.PoolRootSHA256,a);err!=nil{return err}
 }
 mark("post-recovery-native-verification","all")
 // Release recovery guards only after every source has opened its
 // verified floor, replayed releases and published its sender proof.
 for len(guards)>0{
  guard:=guards[len(guards)-1];guards=guards[:len(guards)-1]
  if err:=guard.Close();err!=nil{return err}
 }
 if err:=ctx.Err();err!=nil{return err}
 workerCtx:=context.WithValue(ctx,usnPublicationSettingsKey{},base.ProducerResources.Publication)
 workers,stop:=context.WithCancel(context.WithValue(workerCtx,usnAdaptiveKey{},&usnAdaptiveAdmission{controller:controller,sample:sampler.Sample}))
 defer stop()
 // Sample independent live counters using the existing authenticated
 // accounting connection. Do not scan the queue, open a second sender,
 // or report inferred record counts. A missing sample is advisory.
 healthDone:=make(chan struct{})
 go func(){
  defer close(healthDone)
  ticker:=time.NewTicker(30*time.Second)
  defer ticker.Stop()
  for{
   select{case <-workers.Done():return;case <-ticker.C:}
   for _,b:=range bundles{
    usage,err:=b.lane.Capacity.Usage()
    sample:=struct{
     Version,Scope,CaptureUSN,ProcessedUSN string
     At time.Time
     PendingRawBytes uint64
     Working ficustody.StorageUsage
     Workers adaptivework.Snapshot
     UsageError string
    }{Version:"fi-local-usn-health/1",Scope:b.route.Group.CaptureScopeID,CaptureUSN:b.store.CaptureCursor().NextUSN,ProcessedUSN:b.store.ProcessingCursor().NextUSN,At:time.Now().UTC(),PendingRawBytes:b.store.PendingBytes(),Working:usage,Workers:controller.Stats()}
    if err!=nil{sample.UsageError=err.Error()}
    _=servicediag.ReportOperationalSample("FIUSNEngine",sample)
   }
  }
 }()
 defer func(){stop();<-healthDone}()
 count:=3*len(bundles)
 if count==0{return ficustody.ErrAccountingAccess}
 exits:=make(chan serviceUSNSourceWorkerExit,count)
 for _,item:=range bundles{
  b:=item
  g:=b.route.Group
  go func(){
   reader:=storagebroker.USNWorkingCleanupReader{Root:b.lane.Witness.Root,Writers:startup.Writers,Source:b.route.QueueDir,Seed:b.seed}
   ticker:=time.NewTicker(5*time.Second)
   defer ticker.Stop()
   var err error
   for workers.Err()==nil{
    select{case <-workers.Done():case <-ticker.C:}
    if workers.Err()!=nil{break}
    if startup.SharedSpillover&&len(b.seed.MonitoredRoots)>1{
     err=reader.PollRawArchive(func(f usncapture.RawArchiveFloor)error{
      if err:=b.store.AdoptCompletedRawArchiveCleanup(f);err!=nil{return err}
      return b.history.AdoptCompletedHistoryCleanup(f.History)
     })
    }else{
    err=reader.Poll(func(f usncapture.BoundedRetirementRecord)error{
     if err:=b.store.AdoptCompletedWorkingCleanup(f);err!=nil{return err}
     return b.history.AdoptCompletedHistoryCleanup(f.History)
    })
    }
    if err!=nil{break}
   }
   exits<-serviceUSNSourceWorkerExit{Name:"USNWorkingCleanup",ScopeID:g.CaptureScopeID,Err:err}
  }()
  go func(){
   err:=runUSNSourceWithRetry(workers,g.CaptureScopeID,func(c context.Context)error{
    return runServiceUSNRawCaptureDeferredStore(c,snapshot.USNCaptureEvery,g.CaptureScopeID,g.RepresentativeRoot,b.store,b.deferred,report)
   },report,func()(string,string){return b.store.CaptureCursor().NextUSN,b.store.ProcessingCursor().NextUSN})
   exits<-serviceUSNSourceWorkerExit{Name:"USNRawCapture",ScopeID:g.CaptureScopeID,Err:err}
  }()
  go func(){
   err:=runServiceUSNSourceProcessingLoop(workers,snapshot.USNProcessingEvery,b.store,b.roots,b.route.Lane.Producer.Spool,collector,g.CaptureScopeID,report,b.history)
   exits<-serviceUSNSourceWorkerExit{Name:"USNScopedProcessing",ScopeID:g.CaptureScopeID,Err:err}
  }()
 }
 // The existing supervisor joins all workers on cancellation. If it
 // exits early because reporting failed, cancel and join the remaining
 // workers before closing capacity and native ownership handles.
 mark("workers-ready","all")
 ready()
 return superviseBoundedUSNWorkers(workers,stop,count,exits,report)
}

// Forward exits to the existing health supervisor, independently count
// the actual worker completions, and always drain on early failure.
func superviseBoundedUSNWorkers(ctx context.Context,stop context.CancelFunc,count int,exits <-chan serviceUSNSourceWorkerExit,report serviceAppendRecordFunc)error{
 forwarded:=make(chan serviceUSNSourceWorkerExit,count)
 joined:=make(chan struct{})
 go func(){defer close(joined);for i:=0;i<count;i++{forwarded<- <-exits}}()
 err:=superviseUSNSourceLanes(ctx,count,forwarded,report)
 stop()
 <-joined
 return err
}
