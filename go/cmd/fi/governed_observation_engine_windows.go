// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
 "golang.org/x/sys/windows/svc"
)

const governedObservationEngineServiceName="FIGovernedObservationEngine"
const governedObservationEngineExecutable="fi-governed-observation-engine.exe"
const governedObservationEngineArgument="-governed-observation-service"

// Only the dedicated executable and exact argument can select this SCM
// service. The dedicated image cannot accidentally enter baseline/CLI modes.
func governedObservationInvocation(image string,args []string)(bool,error){
 dedicated:=strings.EqualFold(filepath.Base(image),governedObservationEngineExecutable)
 requested:=false
 for _,arg:=range args{if arg==governedObservationEngineArgument{requested=true}}
 if !dedicated&&!requested{return false,nil}
 if !dedicated||len(args)!=1||args[0]!=governedObservationEngineArgument{
  return false,errors.New("FI governed observation requires its dedicated image and exact SCM argument")
 }
 return true,nil
}

func runInstalledGovernedObservationEngineService()error{
 isService,err:=svc.IsWindowsService()
 if err!=nil{return err}
 if !isService{return errors.New("FI governed observation engine must run under SCM")}
 base,path,err:=config.LoadDefault()
 if err!=nil{return err}
 return runBoundedGovernedObservationEngineService(base,path)
}

// Exactly one producer may own observation checkpoints. The old bounded
// runtime is retained only for the staged, unactivated development build.
func governedObservationOwner(base config.Config,id ficustody.ProducerID)bool{
 if base.ProducerResources.FiveProducerConfigured()||base.BoundedStorage.FiveProducerConfigured(){
  return id==ficustody.GovernedObservationProducer&&base.ProducerResources.FiveProducerConfigured()&&base.BoundedStorage.FiveProducerConfigured()
 }
 return id==ficustody.GovernedProducer
}

// Dedicated SCM entry point. Its runtime independently owns the native
// observation lane, CPU job, worker controller and cancellation lifecycle.
// Registration and installed config activation are separate release gates.
func runBoundedGovernedObservationEngineService(base config.Config,path string)error{
 if !governedObservationOwner(base,ficustody.GovernedObservationProducer){return ficustody.ErrAccountingAccess}
 report:=func(r serviceRuntimeRecord)error{
  if r.RecordKind=="BoundedGovernedObservationEngineFailed"{return servicediag.ReportFailure(governedObservationEngineServiceName,r.Error)}
  if r.Error!=""{_ =servicediag.ReportRuntimeFailure(governedObservationEngineServiceName,fmt.Sprintf("%s scope=%s outcome=%s: %s",r.RecordKind,r.ScopeID,r.Outcome,r.Error))}
  return nil
 }
 return svc.Run(governedObservationEngineServiceName,&fiIndependentUSNService{
  failureKind:"BoundedGovernedObservationEngineFailed",appendRecord:report,
  run:func(ctx context.Context,ready func())error{return runBoundedGovernedObservationEngine(ctx,base,path,report,ready)},
 })
}

func runBoundedGovernedObservationEngine(ctx context.Context,base config.Config,path string,report serviceAppendRecordFunc,ready func())(retErr error){
 if ctx==nil||report==nil||ready==nil||!filepath.IsAbs(path)||!governedObservationOwner(base,ficustody.GovernedObservationProducer){return ficustody.ErrAccountingAccess}
 if err:=base.Storage.IndependentWriters.ValidateFiveProducers();err!=nil{return err}
 r,err:=openBoundedBaselineRuntime(ctx,base,ficustody.GovernedObservationProducer)
 if err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,r.Close())}()
 routes,err:=r.governedRoutes(ctx,base)
 if err!=nil{return err}
 run,err:=openBoundedGovernedObservationRuntime(ctx,r,base,routes,report)
 if err!=nil{return err}
 if err:=report(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"BoundedGovernedObservationEngineStarted",ObservedAt:serviceNow(),Outcome:serviceOutcomeComplete});err!=nil{return err}
 ready()
 return run(ctx)
}
