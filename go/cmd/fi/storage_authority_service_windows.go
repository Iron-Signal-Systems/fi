// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "strings"
 "sync"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
 "golang.org/x/sys/windows/svc"
)

const storageInventoryNodeLimit=10000000

// Derive source placement from actual native discovery, never from a list
// of configured drive letters alone. Reject mounted-folder-only sources
// until the raw journal reader supports them.
func storageAuthorityStartupConfig(c config.Config,sources []volumecoverage.Source)(storagebroker.StartupConfig,error){
 var zero storagebroker.StartupConfig
 if !c.BoundedStorage.Configured()||!c.ProducerResources.Configured()||c.Storage.Layout!=config.IndependentStorageLayout||c.Collector.USNMode!="volume-source-v1"{
  return zero,errors.New("FI storage authority requires installed bounded four-producer configuration")
 }
 working,pool,err:=c.BoundedStorage.RootSpecs()
 if err!=nil{return zero,err}
 guids:=map[string]string{}
 var sourceDrives,governedDrives []string
 for _,source:=range sources{
  root:=source.RepresentativeRoot
  if len(root)!=3||root[1:]!=`:\`||source.VolumeIdentity.VolumeGUID==""{return zero,errors.New("FI storage authority requires native drive-root source inventory")}
  drive:=strings.ToUpper(root[:1])
  if guids[drive]!=""{return zero,errors.New("FI storage authority duplicate source drive")}
  guids[drive]=source.VolumeIdentity.VolumeGUID
  sourceDrives=append(sourceDrives,drive)
 }
 for _,root:=range c.GovernedRoots{
  if len(root)<3||root[1:3]!=`:\`{return zero,errors.New("FI storage authority invalid governed root")}
  governedDrives=append(governedDrives,strings.ToUpper(root[:1]))
 }
 placement,err:=ficustody.PlanBoundedPlacement(c.Storage.CustodyRoot,working,pool,sourceDrives,governedDrives)
 if err!=nil{return zero,err}
 w:=c.Storage.IndependentWriters
 if err:=w.ValidateForProducers(true);err!=nil{return zero,err}
 return storagebroker.StartupConfig{Placement:placement,SourceGUIDs:guids,MaxInventoryNodes:storageInventoryNodeLimit,Writers:ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security}},nil
}

func runStorageAuthority(ctx context.Context,ready func())error{
 // Do not bypass the installed-config admission gate by parsing a
 // deployment proposal. Until every bounded consumer is integrated,
 // config.LoadDefault deliberately rejects bounded runtime configuration.
 c,_,err:=config.LoadDefault()
 if err!=nil{return err}
 inventory,err:=volumeinventory.Discover(ctx)
 if err!=nil{return err}
 plan,err:=volumecoverage.Build(inventory)
 if err!=nil{return err}
 startup,err:=storageAuthorityStartupConfig(c,plan.Sources)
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
   if !stopping{stop();return false,1}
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
