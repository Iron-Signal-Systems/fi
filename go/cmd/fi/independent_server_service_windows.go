// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
 "golang.org/x/sys/windows/svc"
)

type independentServerLane struct{
 name string
 run func(context.Context)error
}

func superviseIndependentServerLanes(ctx context.Context,lanes []independentServerLane,appendRecord serviceAppendRecordFunc,ready func())error{
 if ctx==nil||(len(lanes)!=2&&len(lanes)!=3)||appendRecord==nil||ready==nil{return errors.New("FI independent server runtime needs its complete owned lanes")}
 seen:=map[string]bool{}
 for _,l:=range lanes{
  if l.name==""||seen[l.name]||l.run==nil{return errors.New("invalid independent server lane")}
  seen[l.name]=true
 }
 type result struct{name string;err error}
 done:=make(chan result,len(lanes))
 for _,l:=range lanes{
  go func(l independentServerLane){done<-result{name:l.name,err:l.run(ctx)}}(l)
 }
 ready()
 var failures error
 for remaining:=len(lanes);remaining>0;remaining--{
  r:=<-done
  if ctx.Err()!=nil&&(r.err==nil||errors.Is(r.err,context.Canceled)){continue}
  if r.err==nil{r.err=errors.New("lane exited without shutdown")}
  failure:=fmt.Errorf("FI server lane %s: %w",r.name,r.err)
  failures=errors.Join(failures,failure,appendRecord(serviceRuntimeRecord{
   Version:serviceRuntimeVersion,RecordKind:"IndependentServerLaneStopped",
   ObservedAt:serviceNow(),Outcome:serviceOutcomeFailed,Error:failure.Error(),
  }))
 }
 return failures
}

func runIndependentSupportingLoop(ctx context.Context,interval time.Duration,appendRecord serviceAppendRecordFunc)error{
 if interval<=0{return errors.New("FI supporting interval missing")}
 for ctx.Err()==nil{
  if err:=runSupportingRefreshServiceCycle(ctx,writeSupportingSourceRefresh,appendRecord);err!=nil{return err}
  timer:=time.NewTimer(interval)
  select{case <-ctx.Done():timer.Stop();return nil;case <-timer.C:}
 }
 return nil
}

// Server collector owns server baseline, supporting facts and Security;
// none of these lanes launches a governed evaluator or a raw USN reader.
// Startup recovers only this producer's work and does not await peer SCM.
func runIndependentServerCollectorService()error{
 base,path,err:=config.LoadDefault()
 if err!=nil{return err}
 if base.BoundedStorage.Configured(){return runBoundedServerCollectorService(base)}
 p,err:=prepareIndependentProducerRuntime(base,ficustody.ServerProducer)
 if err!=nil{return err}
 owner,err:=runtimeowner.Acquire()
 if err!=nil{return err}
 defer owner.Close()
 if err:=installBaselineProducerJob(base,base.ProducerResources.Collector);err!=nil{return err}
 if err:=journalExecutableStart();err!=nil{return err}
 snapshot:=serviceSnapshot(p.operational,path)
 supporting:=base.Collector.SupportingRefreshEvery
 security,err:=resolveServiceWindowsSecurityInterval(snapshot.WindowsSecurityInterval)
 if err!=nil{return err}
 appendRecord:=func(r serviceRuntimeRecord)error{return appendServiceRuntimeRecordAt(snapshot.StateDir,r)}
 return svc.Run(windowsServiceName,&fiIndependentUSNService{
  failureKind:"IndependentServerCollectorFailed",
  appendRecord:appendRecord,
  run:func(ctx context.Context,ready func())error{
   if err:=recoverServiceSpoolPublications();err!=nil{return err}
   if err:=appendRecord(serviceRuntimeRecord{
    Version:serviceRuntimeVersion,RecordKind:"ServiceStarted",ObservedAt:serviceNow(),
    Outcome:serviceOutcomeComplete,SecurityInterval:security.String(),SupportingRefreshInterval:supporting.String(),
   });err!=nil{return err}
   lanes:=[]independentServerLane{
    {"ServerBaseline",func(ctx context.Context)error{
      launchServerVolumeBaselines(ctx,appendRecord)
      <-ctx.Done()
      return nil
    }},
    {"SupportingSources",func(ctx context.Context)error{
      return runIndependentSupportingLoop(ctx,supporting,appendRecord)
    }},
   }
   // Explicit four-producer mode has exactly one Security owner. Never
   // take over its source when that service is stopped or degraded.
   if !base.ProducerResources.Configured(){
    lanes=append(lanes,independentServerLane{"WindowsSecurity",func(ctx context.Context)error{
      return runServiceWindowsSecurityLoop(ctx,security,liveServiceWindowsSecuritySource{operationalSnapshot:snapshot},appendRecord)
    }})
   }
   err:=superviseIndependentServerLanes(ctx,lanes,appendRecord,ready)
   if ctx.Err()!=nil{return errors.Join(err,appendServiceStopped(appendRecord))}
   return err
  },
 })
}
