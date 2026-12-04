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
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "golang.org/x/sys/windows/svc"
)

type boundedServerEvaluation struct{
 root,scope string
 ctx context.Context
}

func(r *boundedBaselineRuntime) serverRoutes()([]boundedServerEvaluation,context.Context,error){
 if r==nil||r.producer!=ficustody.ServerProducer||len(r.discovery.Sources)==0{return nil,nil,ficustody.ErrAccountingAccess}
 var routes []boundedServerEvaluation
 seen:=map[string]bool{}
 for _,source:=range r.discovery.Sources{
  drive,err:=boundedBaselineDrive(r.startup.SourceGUIDs,source.RepresentativeRoot,source.VolumeIdentity.VolumeGUID)
  if err!=nil||seen[drive]||source.CaptureScopeID==""{return nil,nil,ficustody.ErrAccountingAccess}
  local,err:=r.route(source.RepresentativeRoot,source.VolumeIdentity.VolumeGUID)
  if err!=nil{return nil,nil,err}
  seen[drive]=true
  routes=append(routes,boundedServerEvaluation{source.RepresentativeRoot,source.CaptureScopeID,local})
 }
 if len(seen)!=len(r.contexts)||len(r.startup.Placement.Anchor)<3{return nil,nil,ficustody.ErrAccountingAccess}
 anchor:=strings.ToUpper(r.startup.Placement.Anchor[:1])
 local,ok:=r.contexts[anchor]
 if !ok||!seen[anchor]{return nil,nil,ficustody.ErrAccountingAccess}
 return routes,local,nil
}

func runBoundedServerCollectorService(base config.Config)error{
 report:=func(r serviceRuntimeRecord)error{
  if r.RecordKind=="BoundedServerCollectorFailed"{return servicediag.ReportFailure("FICollector",r.Error)}
  if r.Error!=""{_ =servicediag.ReportRuntimeFailure("FICollector",fmt.Sprintf("%s scope=%s outcome=%s: %s",r.RecordKind,r.ScopeID,r.Outcome,r.Error))}
  // SCM does not guarantee a writable stderr handle.
  // Diagnostics must not veto source readiness or evidence processing.
  _,_=fmt.Fprintf(os.Stderr,"FICollector %s %s %s %s\n",r.RecordKind,r.ScopeID,r.Outcome,r.Error)
  return nil
 }
 return svc.Run(windowsServiceName,&fiIndependentUSNService{
  failureKind:"BoundedServerCollectorFailed",appendRecord:report,
  run:func(ctx context.Context,ready func())error{return runBoundedServerCollector(ctx,base,report,ready)},
 })
}

func runBoundedServerCollector(ctx context.Context,base config.Config,report serviceAppendRecordFunc,ready func())(retErr error){
 if ctx==nil||report==nil||ready==nil||base.Collector.SupportingRefreshEvery<=0{return ficustody.ErrAccountingAccess}
 r,err:=openBoundedBaselineRuntime(ctx,base,ficustody.ServerProducer)
 if err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,r.Close())}()
 routes,anchor,err:=r.serverRoutes()
 if err!=nil{return err}
 // Supporting state is created under the approved fresh-install transaction.
 // Missing state on restart must not silently discard historical SIDs.
 storage,err:=supportingRefreshStorageForContext(anchor)
 if err!=nil||!storage.bounded{return errors.Join(err,ficustody.ErrAccountingAccess)}
 identity,err:=process.CurrentIdentity()
 if err!=nil{return err}
 if _,_,err:=storage.loadSIDs(identity,newObservedSIDSet());err!=nil{return fmt.Errorf("load supporting SID seed: %w",err)}
 if err:=storage.recoverRelease();err!=nil{return fmt.Errorf("recover supporting release: %w",err)}
 if _,err:=storage.recoverInterrupted();err!=nil{return fmt.Errorf("recover supporting operations: %w",err)}
 for _,gap:=range r.discovery.Gaps{
  if err:=report(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"ServerVolumeCoverageGap",ObservedAt:serviceNow(),Outcome:serviceOutcomePartial,ScopeID:gap.NativeVolumeName,Error:gap.Code+": "+gap.Detail});err!=nil{return err}
 }
 if err:=ctx.Err();err!=nil{return err}
 if err:=report(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"BoundedServerCollectorStarted",ObservedAt:serviceNow(),Outcome:serviceOutcomeComplete});err!=nil{return err}
 // A retry on one volume does not suppress supporting refresh or another
 // volume's durable baseline. The shared adaptive controller bounds actual
 // source work across the producer, not publication or checkpoint I/O.
 return superviseIndependentServerLanes(ctx,[]independentServerLane{
  {"ServerBaseline",func(ctx context.Context)error{
   return runGovernedRootSupervisor(ctx,governedRootRetryInterval,func(ctx context.Context)error{
    var failures error
    for _,route:=range routes{
     if err:=ctx.Err();err!=nil{return err}
     err:=runBoundedServerBaselineEvaluation(route.ctx,base,route.root,false,r.workers)
     if err!=nil{
      failures=errors.Join(failures,fmt.Errorf("volume %s: %w",route.scope,err))
      if logErr:=report(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"ServerBaseline",ScopeID:route.scope,ObservedAt:serviceNow(),Outcome:serviceOutcomePartial,Error:err.Error()});logErr!=nil{return errors.Join(failures,logErr)}
     }
    }
    return failures
   },report)
  }},
  {"SupportingSources",func(context.Context)error{return runIndependentSupportingLoop(anchor,base.Collector.SupportingRefreshEvery,report)}},
 },report,ready)
}

// Only actual source collection consumes an adaptive worker permit.
// Do not hold a permit across durable storage or sender backpressure.
func collectSupportingContextAdmitted(ctx context.Context)(result supportingSourceContext,retErr error){
 if _,bounded:=baselineLaneFromContext(ctx);!bounded{return collectSupportingSourceContext(ctx)}
 admission:=baselineAdmissionFromContext(ctx)
 if admission==nil{return result,ficustody.ErrAccountingAccess}
 if err:=admission.acquire(ctx);err!=nil{return result,err}
 defer func(){retErr=errors.Join(retErr,admission.finish(1,retErr!=nil))}()
 return collectSupportingSourceContext(ctx)
}
func collectSupportingDirectoryAdmitted(ctx context.Context,s supportingSourceContext)(result directorySourceResult,retErr error){
 if _,bounded:=baselineLaneFromContext(ctx);!bounded{return collectDirectorySource(ctx,s.CollectorIdentity,s.ObservedSIDs),nil}
 admission:=baselineAdmissionFromContext(ctx)
 if admission==nil{return result,ficustody.ErrAccountingAccess}
 if err:=admission.acquire(ctx);err!=nil{return result,err}
 defer func(){retErr=errors.Join(retErr,admission.finish(uint64(len(result.Snapshots)),retErr!=nil||result.Error!=""))}()
 return collectDirectorySource(ctx,s.CollectorIdentity,s.ObservedSIDs),nil
}
