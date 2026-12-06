// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
 "context"
 "errors"
 "fmt"
 "sync"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
 "golang.org/x/sys/windows/svc"
)

func runStorageAuthority(ctx context.Context,ready func())error{
 // Do not bypass the installed-config admission gate by parsing a
 // Read the installed configuration, not a deployment proposal.
 c,_,err:=config.LoadDefault()
 if err!=nil{return err}
 if err:=process.InstallConfiguredServiceCPUJob(c.ProducerResources.ServiceCPU.StorageAuthority);err!=nil{return err}
 inventory,err:=volumeinventory.Discover(ctx)
 if err!=nil{return err}
 plan,err:=volumecoverage.Build(inventory)
 if err!=nil{return err}
 startup,err:=storagebroker.StartupConfigFromSources(c,plan.Sources)
 if err!=nil{return err}
 return storagebroker.Start(ctx,startup,ready)
}

type fiStorageAuthorityService struct{
 run func(context.Context,func())error
}
func(s *fiStorageAuthorityService) Execute(_ []string,requests <-chan svc.ChangeRequest,statuses chan<- svc.Status)(bool,uint32){
 current:=svc.Status{State:svc.StartPending,CheckPoint:1,WaitHint:30000}
 statuses<-current
 if s==nil||s.run==nil{return false,1}
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 ready:=make(chan struct{})
 done:=make(chan error,1)
 var once sync.Once
 go func(){done<-s.run(ctx,func(){once.Do(func(){close(ready)})})}()
 ticker:=time.NewTicker(5*time.Second)
 defer ticker.Stop()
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
   if !stopping{
    current=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
    statuses<-current
   }
  case err:=<-done:
   if !stopping{
    if err==nil{err=errors.New("FI storage authority exited unexpectedly")}
    _=servicediag.ReportFailure(storagebroker.AuthorityServiceName,err.Error())
    stop();return false,1
   }
   if err!=nil&&!errors.Is(err,context.Canceled){return false,1}
   return false,0
  case req,ok:=<-requests:
   if !ok{requests=nil;stop();continue}
   switch req.Cmd{
   case svc.Stop,svc.Shutdown:stop()
   case svc.Interrogate:statuses<-current
   }
  case <-ticker.C:
   if current.State==svc.StartPending||current.State==svc.StopPending{current.CheckPoint++;statuses<-current}
  }
 }
}

func runStorageAuthorityService()error{
 isService,err:=svc.IsWindowsService()
 if err!=nil{return err}
 if !isService{return fmt.Errorf("FI storage authority must run under SCM")}
 return svc.Run(storagebroker.AuthorityServiceName,&fiStorageAuthorityService{run:runStorageAuthority})
}
