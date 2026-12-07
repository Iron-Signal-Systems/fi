// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "path/filepath"
 "time"

 "golang.org/x/sys/windows/svc"
 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/securityevent"
)

const independentSecurityServiceName="FISecurityEngine"
// Development safety bound. Raw retention/reclamation and configurable
// capacity are separate activation gates. Never advance a bookmark to
// make room or discard original source material under pressure.
const securityDevelopmentCaptureBytes=uint64(32)<<30

// Capture and processing are independent. A failed processor must not
// stop raw capture; a failed capture must not discard already captured
// source. A lane failure is durable and operator-visible, not auto-rebased.
func superviseSecurityLanes(ctx context.Context,capture func(context.Context,func())error,
 processing func(context.Context)error,appendRecord serviceAppendRecordFunc,ready func())error{
 if ctx==nil||capture==nil||processing==nil||appendRecord==nil||ready==nil{return errors.New("FI Security lane authority missing")}
 run,cancel:=context.WithCancel(ctx)
 defer cancel()
 type result struct{name string;err error}
 done:=make(chan result,2)
 admitted:=make(chan struct{},1)
 readySignal:= (<-chan struct{})(admitted)
 go func(){done<-result{"Capture",capture(run,func(){select{case admitted<-struct{}{}:default:}})}}()
 go func(){done<-result{"Processing",processing(run)}}()
 var failure error
 remaining:=2
 started:=false
 for remaining>0{
  select{
  case <-readySignal:
   if !started&&run.Err()==nil{started=true;ready()}
   readySignal=nil
  case r:=<-done:
   remaining--
   if ctx.Err()!=nil&&(r.err==nil||errors.Is(r.err,context.Canceled)){continue}
   if r.err==nil{r.err=errors.New("Security lane exited unexpectedly")}
   failure=errors.Join(failure,fmt.Errorf("FI Security %s: %w",r.name,r.err))
   // Capture admission failure must not leave SCM START_PENDING forever.
   if !started&&r.name=="Capture"{cancel()}
   if err:=appendRecord(serviceRuntimeRecord{
    Version:serviceRuntimeVersion,RecordKind:"IndependentSecurity"+r.name+"Failed",
    ObservedAt:serviceNow(),Outcome:serviceOutcomeFailed,Error:r.err.Error(),
   });err!=nil{failure=errors.Join(failure,err);cancel()}
   // A processing failure cannot manufacture native capture readiness.
   // If capture later admits, SCM can enter Running with the durable
   // degraded-processing record; otherwise startup fails.
  }
 }
 return failure
}

func runIndependentSecurityEngineService()error{
 base,_,err:=config.LoadDefault()
 if err!=nil{return err}
 if base.BoundedStorage.Configured(){return runBoundedSecurityEngineService(base)}
 if !base.ProducerResources.Configured(){return errors.New("FI Security requires explicit four-producer configuration")}
 p,err:=prepareIndependentProducerRuntime(base,ficustody.SecurityProducer)
 if err!=nil{return err}
 owner,err:=runtimeowner.Acquire()
 if err!=nil{return err}
 defer owner.Close()
 settings:=base.ProducerResources.Security
 if err:=settings.Validate();err!=nil{return err}
 if err:=process.InstallProducerCPUJob(settings.MaxCPUPercent);err!=nil{return err}
 sampler,err:=process.NewProducerCPUSampler(settings.MaxCPUPercent)
 if err!=nil{return err}
 controller,err:=adaptivework.New(settings)
 if err!=nil{return err}
 if err:=journalExecutableStart();err!=nil{return err}
 identity,err:=runtimeidentity.CurrentExecutable()
 if err!=nil{return err}
 collector:=spool.CollectorIdentity{ExecutablePath:identity.Path,ExecutableSHA256:identity.SHA256}
 appendRecord:=func(r serviceRuntimeRecord)error{return appendServiceRuntimeRecordAt(p.paths.State,r)}
 return svc.Run(independentSecurityServiceName,&fiIndependentUSNService{
  failureKind:"IndependentSecurityEngineFailed",appendRecord:appendRecord,
  run:func(ctx context.Context,ready func())error{
   if err:=recoverServiceSpoolPublications();err!=nil{return err}
   // The original anchor is preseeded by the approved fresh installer.
   // A missing original anchor is never reconstructed at service start.
   store,err:=securitycapture.OpenExistingCompressed(p.paths.Capture,securitycapture.NewAnchor(base.Source.ID,"",true),securityDevelopmentCaptureBytes)
   if err!=nil{return err}
   processor,err:=securityevent.OpenVerifiedCaptureProcessor(store,
    filepath.Join(p.paths.State,"security-processing.json"),store.Cursor().Sequence==0)
   if err!=nil{return err}
   if err:=appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"IndependentSecurityStarted",
    ObservedAt:serviceNow(),Outcome:serviceOutcomeComplete});err!=nil{return err}
   return superviseSecurityLanes(ctx,
    func(ctx context.Context,admitted func())error{return securityevent.CaptureSecurityToStoreReady(ctx,store,true,admitted)},
    func(ctx context.Context)error{
     scopes,err:=securityevent.ExpandGovernedScopes(configuredSecurityScopes(base.GovernedRoots))
     if err!=nil{return err}
     return runIndependentSecurityProcessing(ctx,processor,controller,sampler.Sample,scopes,collector,base.Collector.WindowsSecurityEvery)
    },appendRecord,ready)
  },
 })
}

func runIndependentSecurityProcessing(ctx context.Context,p *securityevent.CaptureProcessor,
 controller *adaptivework.Controller,sample adaptivework.Sample,scopes []securityevent.GovernedScope,
 collector spool.CollectorIdentity,refresh time.Duration,guard ...func(context.Context,func()(bool,error))(bool,error))error{
 if refresh<=0{return errors.New("FI Security coverage refresh interval missing")}
 var coverage records.WindowsSecurityCoverageObservation
 var sampled time.Time
 observe:=func(ctx context.Context)(records.WindowsSecurityCoverageObservation,error){
  if sampled.IsZero()||time.Since(sampled)>=refresh{
   v,err:=securityevent.AssessCoverage(ctx,scopes)
   if err!=nil{return records.WindowsSecurityCoverageObservation{},err}
   if err:=records.ValidateWindowsSecurityCoverageObservation(v);err!=nil{return records.WindowsSecurityCoverageObservation{},err}
   coverage=v
   sampled=time.Now()
  }
  return coverage,nil
 }
 // Startup and capacity retries must finish durable pending work even
 // when the raw queue does not meet a new publication threshold.
 force:=true
 for ctx.Err()==nil{
  due:=force
  if !due{
   var err error
   due,err=p.PublicationDue(time.Now())
   if err!=nil{return err}
  }
  if !due{
   timer:=time.NewTimer(250*time.Millisecond)
   select{case <-ctx.Done():timer.Stop();return nil;case <-timer.C:}
   continue
  }
  next:=func()(bool,error){return p.ProcessNextVerifiedGroup(ctx,controller,sample,scopes,configuredSecurityScopeID,collector,observe)}
  var ok bool
  var err error
  if len(guard)>0{ok,err=guard[0](ctx,next)}else{ok,err=next()}
  if err!=nil{
   // The bounded wrapper has already released the cleanup read guard.
   // Never wait with it held: authority reclamation needs the write guard.
   if len(guard)==0||!ficustody.IsCapacityDenial(err){return err}
   force=true
   if err:=ficustody.WaitCapacityRetry(ctx);err!=nil{return err}
   continue
  }
  force=false
  if ok{continue}
  cpu,valid:=sample()
  controller.Reconcile(time.Now(),cpu,valid)
  timer:=time.NewTimer(250*time.Millisecond)
  select{case <-ctx.Done():timer.Stop();return nil;case <-timer.C:}
 }
 return nil
}
