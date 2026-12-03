// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

func TestStorageStartupRequiresEveryWriterStopped(t *testing.T){
 calls:=0
 if err:=requireStoppedWriters(func(string)(windows.SERVICE_STATUS_PROCESS,error){
  calls++;return windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_STOPPED},nil
 });err!=nil||calls!=5{t.Fatalf("stopped: %d %v",calls,err)}
 for _,role:=range storageWriterRoles{
  for _,state:=range []uint32{windows.SERVICE_RUNNING,windows.SERVICE_START_PENDING,windows.SERVICE_STOP_PENDING}{
   if err:=requireStoppedWriters(func(name string)(windows.SERVICE_STATUS_PROCESS,error){
    if name==role{return windows.SERVICE_STATUS_PROCESS{CurrentState:state},nil}
    return windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_STOPPED},nil
   });err==nil{t.Fatalf("active role admitted: %s %d",role,state)}
  }
 }
 if err:=requireStoppedWriters(func(string)(windows.SERVICE_STATUS_PROCESS,error){return windows.SERVICE_STATUS_PROCESS{CurrentState:windows.SERVICE_STOPPED,ProcessId:123},nil});err==nil{t.Fatal("residual process admitted")}
 if err:=requireStoppedWriters(func(string)(windows.SERVICE_STATUS_PROCESS,error){return windows.SERVICE_STATUS_PROCESS{},errors.New("SCM inaccessible")});err==nil{t.Fatal("unknown service admitted")}
}
func TestStoragePlacementGrants(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 roots:=[]ficustody.BoundedRootWitness{
  {Spec:working[0],Identity:ficustody.IndependentObjectWitness{FinalPath:"native-c"}},
  {Spec:working[1],Identity:ficustody.IndependentObjectWitness{FinalPath:"native-g"}},
  {Spec:pool,Identity:ficustody.IndependentObjectWitness{FinalPath:"native-pool"}},
 }
 principals:=map[string]string{}
 for _,role:=range storageWriterRoles{principals[role]=role}
 grants,err:=placementGrants(p,roots,principals)
 if err!=nil{t.Fatal(err)}
 want:=map[string][]string{"FICollector":{"native-c","native-g"},"FIGovernedRootCollector":{"native-g"},"FIUSNEngine":{"native-c","native-g"},"FISecurityEngine":{"native-c"},"FISender":{"native-c","native-g","native-pool"}}
 for _,g:=range grants{
  w:=want[g.Principal]
  if len(g.Roots)!=len(w){t.Fatalf("grant %+v",g)}
  for i,id:=range g.Roots{if id!=w[i]{t.Fatalf("grant %+v",g)}}
 }
 principals["FISender"]=principals["FICollector"]
 if _,err:=placementGrants(p,roots,principals);err==nil{t.Fatal("shared SID admitted")}
}
