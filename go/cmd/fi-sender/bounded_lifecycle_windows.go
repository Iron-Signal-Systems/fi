// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "sync"
 "time"

 "golang.org/x/sys/windows/svc"
)

// A bounded sender reports Running only after the native pool, working
// root capabilities and complete scheduler inventory are admitted. The
// per-lane original-source proof is intentionally independent of this
// shared readiness, so a waiting USN lane cannot serialize its peers.
func executeBoundedSenderLifecycle(ctx context.Context,cancel context.CancelFunc,requests <-chan svc.ChangeRequest,statuses chan<- svc.Status,run func(context.Context,func())error)error{
 if ctx==nil||cancel==nil||statuses==nil||run==nil{return errors.New("FI bounded sender lifecycle incomplete")}
 ready:=make(chan struct{})
 done:=make(chan error,1)
 var once sync.Once
 go func(){done<-run(ctx,func(){once.Do(func(){close(ready)})})}()
 ticker:=time.NewTicker(5*time.Second)
 defer ticker.Stop()
 current:=svc.Status{State:svc.StartPending,CheckPoint:1,WaitHint:30000}
 stopping:=false
 stop:=func(){
  if stopping{return}
  stopping=true
  cancel()
  current=svc.Status{State:svc.StopPending,CheckPoint:1,WaitHint:30000}
  statuses<-current
 }
 for{
  select{
  case <-ready:
   ready=nil
   if !stopping&&ctx.Err()==nil{
    current=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
    statuses<-current
   }
  case err:=<-done:
   if !stopping{
    stop()
    if err==nil{return errors.New("FI bounded sender exited unexpectedly")}
   }
   return err
  case req,ok:=<-requests:
   if !ok{requests=nil;stop();continue}
   switch req.Cmd{
   case svc.Stop,svc.Shutdown:stop()
   case svc.Interrogate:statuses<-current
   }
  case <-ticker.C:
   if current.State==svc.StartPending||current.State==svc.StopPending{
    current.CheckPoint++
    statuses<-current
   }
  }
 }
}
