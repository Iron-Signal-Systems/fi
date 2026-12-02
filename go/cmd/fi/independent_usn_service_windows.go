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
)

const independentUSNServiceName="FIUSNEngine"

// Dedicated SCM lifecycle. The production entry point must bind run to
// independent custody admission, producer-local recovery and the source-only
// runtime before registering FIUSNEngine. No SCM query of either collector.
type fiIndependentUSNService struct{
 run func(context.Context,func())error
 appendRecord serviceAppendRecordFunc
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
  if err==nil{err=errors.New("independent USN engine exited without shutdown")}
  if !stopping{stop()}
  if logErr:=s.appendRecord(serviceRuntimeRecord{
   Version:serviceRuntimeVersion,RecordKind:"IndependentUSNEngineFailed",
   ObservedAt:serviceNow(),Outcome:serviceOutcomeFailed,Error:err.Error(),
  });logErr!=nil{fmt.Printf("FI USN engine failure journal: %v\n",errors.Join(err,logErr))}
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
