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
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "golang.org/x/sys/windows/svc"
)

type boundedBaselineRuntime struct {
 producer ficustody.ProducerID
 startup storagebroker.StartupConfig
 discovery volumecoverage.Plan
 runtime *storagebroker.ProducerRuntime
 contexts map[string]context.Context
 owners []io.Closer
 cancel context.CancelFunc
 workers int
}

func (r *boundedBaselineRuntime) Close()error{
 var err error
 for i:=len(r.owners)-1;i>=0;i--{err=errors.Join(err,r.owners[i].Close())}
 if r.runtime!=nil{err=errors.Join(err,r.runtime.Close())}
 r.cancel()
 return err
}

// Select only the specific producer's resource contract. A separately
// admitted observation process must never inherit baseline permits.
func boundedEvaluationResources(base config.Config,id ficustody.ProducerID)(adaptivework.Settings,error){
 var settings adaptivework.Settings
 switch id{
 case ficustody.ServerProducer:settings=base.ProducerResources.Collector
 case ficustody.GovernedProducer:settings=base.ProducerResources.Governed
 case ficustody.GovernedObservationProducer:
  if !base.ProducerResources.FiveProducerConfigured()||!base.BoundedStorage.FiveProducerConfigured(){return settings,ficustody.ErrAccountingAccess}
  settings=base.ProducerResources.GovernedObservation
 default:return settings,ficustody.ErrAccountingAccess
 }
 return settings,settings.Validate()
}

// The producer owns one CPU budget and adaptive controller across its
// volume-local evaluators. No producer waits for a peer service or takes
// a peer state lock. All reservations remain valid through worker drain.
func openBoundedBaselineRuntime(ctx context.Context,base config.Config,id ficustody.ProducerID)(*boundedBaselineRuntime,error){
 if err:=config.ResolvePublicationSettings(&base);err!=nil{return nil,err}
 if ctx==nil||!base.BoundedStorage.Configured()||!base.ProducerResources.Configured(){return nil,ficustody.ErrAccountingAccess}
 settings,err:=boundedEvaluationResources(base,id)
 if err!=nil{return nil,err}
 discovery,err:=discoverServerBaselineVolumePlan(ctx)
 if err!=nil{return nil,err}
 startup,err:=storagebroker.StartupConfigFromSources(base,discovery.Sources)
 if err!=nil{return nil,err}
 capCtx,cancel:=context.WithCancel(context.WithoutCancel(ctx))
 r:=&boundedBaselineRuntime{producer:id,startup:startup,discovery:discovery,contexts:map[string]context.Context{},cancel:cancel,workers:settings.MaxWorkers}
 fail:=func(err error)(*boundedBaselineRuntime,error){return nil,errors.Join(err,r.Close())}
 r.runtime,err=storagebroker.OpenProducerRuntime(capCtx,startup,id,spool.ReplayLimits{
  MaxBatchRecords:base.Spool.MaxBatchRecords,MaxRecordBytes:base.Spool.MaxRecordBytes,TargetBatchBytes:base.Spool.TargetBatchBytes,
 })
 if err!=nil{return fail(fmt.Errorf("open bounded %s producer runtime: %w",id,err))}
 for _,drive:=range r.runtime.Drives(){
  lane,err:=r.runtime.Lane(drive)
  if err!=nil{return fail(err)}
  owner,err:=runtimeowner.AcquirePath(filepath.Join(lane.Witness.Lane.Producer.State,runtimeowner.DefaultLockFileName))
  if err!=nil{return fail(fmt.Errorf("acquire %s/%s runtime ownership: %w",id,drive,err))}
  r.owners=append(r.owners,owner)
 }
 if err:=process.InstallProducerCPUJob(settings.MaxCPUPercent);err!=nil{return fail(fmt.Errorf("install %s CPU job: %w",id,err))}
 sampler,err:=process.NewProducerCPUSampler(settings.MaxCPUPercent)
 if err!=nil{return fail(err)}
 admission,err:=newBaselineAdaptiveAdmission(settings,sampler.Sample)
 if err!=nil{return fail(err)}
 workerCtx:=context.WithValue(ctx,baselineAdmissionKey{},admission)
 if err:=r.runtime.BindSpoolRouting();err!=nil{return fail(fmt.Errorf("bind %s spool routing: %w",id,err))}
 for _,drive:=range r.runtime.Drives(){
  lane,err:=r.runtime.Lane(drive)
  if err!=nil{return fail(err)}
  local,err:=withBoundedBaselineLane(workerCtx,lane,base.ProducerResources.Publication)
  if err!=nil{return fail(err)}
  if _,err:=lane.Spool.RecoverPrepared();err!=nil{return fail(fmt.Errorf("recover %s/%s spool: %w",id,drive,err))}
  r.contexts[drive]=local
 }
 if err:=ctx.Err();err!=nil{return fail(err)}
 return r,nil
}

func boundedBaselineDrive(guids map[string]string,root,guid string)(string,error){
 if len(root)<3||root[1:3]!=`:\`||guid==""{return "",ficustody.ErrAccountingAccess}
 drive:=strings.ToUpper(root[:1])
 if !strings.EqualFold(guids[drive],guid){return "",ficustody.ErrAccountingAccess}
 return drive,nil
}

func(r *boundedBaselineRuntime) route(root,guid string)(context.Context,error){
 drive,err:=boundedBaselineDrive(r.startup.SourceGUIDs,root,guid)
 if err!=nil{return nil,err}
 local,ok:=r.contexts[drive]
 if !ok{return nil,ficustody.ErrAccountingAccess}
 if err:=verifyBaselineLaneVolume(local,r.producer,guid);err!=nil{return nil,err}
 return local,nil
}

type boundedGovernedEvaluation struct{
 root string
 ctx context.Context
}

func(r *boundedBaselineRuntime) governedRoutes(ctx context.Context,base config.Config)([]boundedGovernedEvaluation,error){
 if (r.producer!=ficustody.GovernedProducer&&r.producer!=ficustody.GovernedObservationProducer)||len(base.GovernedRoots)!=len(base.RootBaselines){return nil,ficustody.ErrAccountingAccess}
 var out []boundedGovernedEvaluation
 seen:=map[string]bool{}
 for _,root:=range base.GovernedRoots{
  key:=strings.ToLower(filepath.Clean(root))
  if seen[key]{return nil,ficustody.ErrAccountingAccess}
  seen[key]=true
  native,err:=ntfs.ResolveBaselineNamespace(ctx,root)
  if err!=nil{return nil,err}
  local,err:=r.route(root,native.Volume.VolumeGUID)
  if err!=nil{return nil,err}
  out=append(out,boundedGovernedEvaluation{root,local})
 }
 if len(out)==0{return nil,ficustody.ErrAccountingAccess}
 return out,nil
}

func runBoundedGovernedCollectorService(base config.Config,path string)error{
 report:=func(r serviceRuntimeRecord)error{
  if r.RecordKind=="BoundedGovernedCollectorFailed"{return servicediag.ReportFailure("FIGovernedRootCollector",r.Error)}
  if r.Error!=""{_ =servicediag.ReportRuntimeFailure("FIGovernedRootCollector",fmt.Sprintf("%s scope=%s outcome=%s: %s",r.RecordKind,r.ScopeID,r.Outcome,r.Error))}
  // SCM does not guarantee a writable stderr handle.
  // Diagnostics must not veto source readiness or evidence processing.
  _,_=fmt.Fprintf(os.Stderr,"FIGovernedRootCollector %s %s %s %s\n",r.RecordKind,r.ScopeID,r.Outcome,r.Error)
  return nil
 }
 return svc.Run(governedRootCollectorServiceName,&fiIndependentUSNService{
  failureKind:"BoundedGovernedCollectorFailed",appendRecord:report,
  run:func(ctx context.Context,ready func())error{return runBoundedGovernedCollector(ctx,base,path,report,ready)},
 })
}

func runBoundedGovernedCollector(ctx context.Context,base config.Config,path string,report serviceAppendRecordFunc,ready func())(retErr error){
 if report==nil||ready==nil||!filepath.IsAbs(path){return ficustody.ErrAccountingAccess}
 r,err:=openBoundedBaselineRuntime(ctx,base,ficustody.GovernedProducer)
 if err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,r.Close())}()
 routes,err:=r.governedRoutes(ctx,base)
 if err!=nil{return err}
 if err:=report(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"BoundedGovernedStarted",ObservedAt:serviceNow(),Outcome:serviceOutcomeComplete});err!=nil{return err}
 var observation func(context.Context)error
 // The installed four-producer path stays unchanged until all five
 // producer activation gates are switched together.
 if !base.ProducerResources.FiveProducerConfigured(){
  observation,err=openBoundedGovernedObservationRuntime(ctx,r,base,routes,report)
  if err!=nil{return err}
 }
 ready()
 return runGovernedCollectorLanes(ctx,func(ctx context.Context)error{
  var failures error
  for i,route:=range routes{
   if err:=ctx.Err();err!=nil{return err}
   lane,ok:=baselineLaneFromContext(route.ctx)
   if !ok{return ficustody.ErrAccountingAccess}
   rootState:=rootEvaluationStateDir(lane.state,route.root)
   meta:=base.RootBaselines[i]
   if meta.Baseline{
    failures=errors.Join(failures,verifyRootEvaluationCompletionReference(rootState,route.root,meta.BaselineDate,meta.BaselineCompletion))
    continue
   }
   if _,err:=completedGovernedRootEvaluationOutcome(rootState,route.root);err==nil{continue}
   local:=context.WithValue(context.WithValue(ctx,baselineAdmissionKey{},baselineAdmissionFromContext(route.ctx)),boundedBaselineLaneKey{},lane)
   err:=runBoundedGovernedBaselineEvaluation(local,base,path,route.root,false,r.workers)
   if err==nil{_,err=completedGovernedRootEvaluationOutcome(rootState,route.root)}
   if err!=nil{failures=errors.Join(failures,fmt.Errorf("root %q: %w",route.root,err))}
  }
  return failures
 },observation,report)
}
