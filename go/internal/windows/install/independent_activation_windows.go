// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "errors"
 "fmt"
 "os"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "golang.org/x/sys/windows/svc"
 "golang.org/x/sys/windows/svc/mgr"
)

// This is the fresh test admission contract, not production release
// acceptance. It replaces a blanket block that prevented even the
// approved laboratory installation from ever exercising the architecture.
func validateIndependentFreshPlan(report Report,plan InstallPlan)error{
 if report.Config.Presence!=presenceAbsent||!plan.Identities.Independent||
  report.Config.StorageLayout!=config.IndependentStorageLayout||
  report.Config.USNMode!="volume-source-v1"||report.Config.BaselineMaxCPUPercent!=100{
  return errors.New("FI independent testing requires an explicit fresh independent-v1 proposal with no CPU throttling")
 }
 value,err:=approval2OperationalConfigValue(report.Config)
 if err!=nil{return err}
 if _,err:=renderDeploymentOperationalConfig(value);err!=nil{return err}
 accounts:=map[string]bool{}
 for _,id:=range desiredFIIdentityList(plan.Identities){
  account:=strings.ToUpper(id.Account)
  if account==""||accounts[account]{return errors.New("FI independent role identities missing or shared")}
  accounts[account]=true
 }
 four:=report.Config.ProducerResources.Configured()
 want:=7
 if four{want=8}
 if four!=(plan.Identities.Security.Account!="")||len(accounts)!=want{return fmt.Errorf("FI independent requires %d distinct managed identities",want)}
 contracts,err:=approval2ConfiguredServiceContracts(plan.Identities,report.Config.BoundedStorage.Configured(),report.Config.CRLAPI.Configured())
 if err!=nil{return err}
 wantContracts:=want+1
 if report.Config.BoundedStorage.Configured(){wantContracts++}
 if len(contracts)!=wantContracts{return fmt.Errorf("FI independent requires %d reviewed SCM contracts",wantContracts)}
 for _,contract:=range contracts{
  observed,ok:=findService(report.Services,contract.Name)
  if !ok||observed.Presence!=presenceAbsent{return fmt.Errorf("FI fresh independent installation requires authoritative absence of %s",contract.Name)}
  creates:=0
  for _,action:=range plan.Actions{
   if action.Authority=="SCM"&&strings.EqualFold(action.Target,contract.Name)&&planActionMutates(action.Action){
    if action.Action!=planActionCreate{return fmt.Errorf("FI fresh independent cannot reconcile existing service %s",contract.Name)}
    creates++
   }
  }
  if creates!=1{return fmt.Errorf("FI fresh independent requires exactly one SCM CREATE for %s",contract.Name)}
 }
 return nil
}

// Before starting ANY newly installed producer, independently read the
// complete native custody boundary, verify installed AD bindings, and
// check every SCM account/image/argument contract is stopped and exact.
func verifyIndependentBeforeActivation(ids DesiredFIIdentities,manager *mgr.Mgr,created map[string]approval2ServiceContract)error{
 if !ids.Independent{return errors.New("FI independent activation lacks sealed identities")}
 want:=8
 if ids.Security.Account!=""{want=9}
 installed,_,err:=config.LoadDefault()
 if err!=nil{return err}
 if installed.BoundedStorage.Configured(){want++}
 if manager==nil||len(created)!=want{return fmt.Errorf("FI independent activation requires all %d freshly created services",want)}
 if installed.Storage.Layout!=config.IndependentStorageLayout||installed.Baseline.MaxCPUPercent!=100{return errors.New("FI independent installed config changed before activation")}
 state:=ConfigState{StorageLayout:installed.Storage.Layout,CustodyRoot:installed.Storage.CustodyRoot,IndependentWriters:installed.Storage.IndependentWriters,ProducerResources:installed.ProducerResources}
 if err:=verifyInstalledIndependentWriterBinding(state,ids);err!=nil{return err}
 contracts,err:=approval2ConfiguredServiceContracts(ids,installed.BoundedStorage.Configured(),installed.CRLAPI.Configured())
 if err!=nil{return err}
 for _,contract:=range contracts{
  if _,ok:=created[contract.Name];!ok{return fmt.Errorf("FI activation missing %s",contract.Name)}
  service,err:=manager.OpenService(contract.Name)
  if err!=nil{return err}
  status,queryErr:=service.Query()
  cfg,configErr:=service.Config()
  closeErr:=service.Close()
  if err:=errors.Join(queryErr,configErr,closeErr);err!=nil{return err}
  if status.State!=svc.Stopped||status.ProcessId!=0||
    !strings.EqualFold(cfg.ServiceStartName,contract.Account)||
    !strings.EqualFold(cfg.BinaryPathName,contract.Path)||
    cfg.StartType!=contract.StartType||cfg.SidType!=contract.SIDType||!sameSCMDependencies(cfg.Dependencies,contract.Dependencies){
   return fmt.Errorf("FI independent pre-activation SCM readback differs for %s",contract.Name)
  }
  if err:=verifyApproval2ServiceStartBoundary(contract,ids);err!=nil{return err}
 }
 // Prove that every SCM process is stopped BEFORE inspecting initial
 // source state. A bounded installation cannot fall back to legacy custody.
 if installed.BoundedStorage.Configured(){
  return verifyBoundedBeforeActivation(installed)
 }
 if err:=verifyIndependentConfigCustody(state);err!=nil{return err}
 if installed.ProducerResources.Configured(){
  layout,err:=installed.IndependentProducerLayout()
  if err!=nil{return err}
  if err:=verifyFreshSecurityCaptureAnchor(layout,installed.Source.ID);err!=nil{return err}
 }
 return nil
}

// This check is deliberately read-only. An unexpected existing root
// cannot become the basis of a fresh native source epoch.
func verifyIndependentFreshRootAbsent(root string)error{
 if _,err:=os.Lstat(root);!errors.Is(err,os.ErrNotExist){
  return fmt.Errorf("FI independent fresh custody must be absent: %s (inspection=%v)",root,err)
 }
 return nil
}
