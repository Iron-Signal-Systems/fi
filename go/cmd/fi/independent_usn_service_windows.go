// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "sync"
 "time"

 "golang.org/x/sys/windows/svc"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
)

const independentUSNServiceName="FIUSNEngine"

// Dedicated SCM lifecycle. The production entry point must bind run to
// independent custody admission, producer-local recovery and the source-only
// runtime before registering FIUSNEngine. No SCM query of either collector.
type fiIndependentUSNService struct{
 run func(context.Context,func())error
 appendRecord serviceAppendRecordFunc
 failureKind string
}

func (s *fiIndependentUSNService) Execute(_ []string,requests <-chan svc.ChangeRequest,statuses chan<- svc.Status)(bool,uint32){
 statuses<-svc.Status{State:svc.StartPending,CheckPoint:1,WaitHint:30000}
 if s==nil||s.run==nil||s.appendRecord==nil{return false,1}
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 ready:=make(chan struct{})
 done:=make(chan error,1)
 var once sync.Once
 go func(){done<-s.run(ctx,func(){once.Do(func(){close(ready)})})}()
 interval:=time.NewTicker(5*time.Second)
 defer interval.Stop()
 checkpoint:=uint32(1)
 current:=svc.Status{State:svc.StartPending,CheckPoint:checkpoint,WaitHint:30000}
 stopping:=false
 stop:=func(){
  if stopping{return}
  stopping=true
  cancel()
  checkpoint=1
  current=svc.Status{State:svc.StopPending,CheckPoint:checkpoint,WaitHint:30000}
  statuses<-current
 }
 fail:=func(err error)(bool,uint32){
  if err==nil{err=errors.New("independent producer exited without shutdown")}
  if !stopping{stop()}
  kind:=s.failureKind
  if kind==""{kind="IndependentUSNEngineFailed"}
  if logErr:=s.appendRecord(serviceRuntimeRecord{
   Version:serviceRuntimeVersion,RecordKind:kind,
   ObservedAt:serviceNow(),Outcome:serviceOutcomeFailed,Error:err.Error(),
  });logErr!=nil{fmt.Printf("FI independent producer failure journal: %v\n",errors.Join(err,logErr))}
  return false,1
 }
 for{
  select{
  case <-ready:
   ready=nil
   if stopping{continue}
   // Do not advertise Running if source readiness and termination raced.
   select{case err:=<-done:return fail(err);default:}
   current=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
   statuses<-current
  case err:=<-done:
   if stopping&&(err==nil||errors.Is(err,context.Canceled)){return false,0}
   return fail(err)
  case req,ok:=<-requests:
   if !ok{requests=nil;stop();continue}
   switch req.Cmd{
   case svc.Interrogate:statuses<-current
   case svc.Stop,svc.Shutdown:stop()
   }
  case <-interval.C:
   if current.State==svc.StartPending||current.State==svc.StopPending{
    checkpoint++;current.CheckPoint=checkpoint;statuses<-current
   }
  }
 }
}

// The SCM entry point owns only source state and producer-local spool. Neither
// collector needs to be Running for source bootstrap, recovery or capture.
func runIndependentUSNEngineService()error{
 base,path,err:=config.LoadDefault()
 if err!=nil{return err}
 if base.BoundedStorage.Configured(){return runBoundedUSNEngineService(base,path)}
 p,err:=prepareIndependentProducerRuntime(base,ficustody.USNProducer)
 if err!=nil{return err}
 owner,err:=runtimeowner.Acquire()
 if err!=nil{return err}
 defer owner.Close()
 var admission *usnAdaptiveAdmission
 if base.ProducerResources.Configured(){
  settings:=base.ProducerResources.USN
  if err:=settings.Validate();err!=nil{return err}
  if err:=process.InstallProducerCPUJob(settings.MaxCPUPercent);err!=nil{return err}
  sampler,err:=process.NewProducerCPUSampler(settings.MaxCPUPercent)
  if err!=nil{return err}
  controller,err:=adaptivework.New(settings)
  if err!=nil{return err}
  admission=&usnAdaptiveAdmission{controller:controller,sample:sampler.Sample}
 }
 if err:=journalExecutableStart();err!=nil{return err}
 snapshot:=serviceSnapshot(p.operational,path)
 appendRecord:=func(r serviceRuntimeRecord)error{return appendServiceRuntimeRecordAt(snapshot.StateDir,r)}
 return svc.Run(independentUSNServiceName,&fiIndependentUSNService{
  appendRecord:appendRecord,
  run:func(ctx context.Context,ready func())error{
   if err:=recoverServiceSpoolPublications();err!=nil{return err}
   if err:=ensureServiceUSNVolumeSourceBootstrap(ctx,snapshot,initializeFreshUSNVolumeSources);err!=nil{return err}
   if admission!=nil{ctx=context.WithValue(ctx,usnAdaptiveKey{},admission)}
   return runIndependentUSNSourceRuntime(ctx,snapshot,appendRecord,ready)
  },
 })
}
