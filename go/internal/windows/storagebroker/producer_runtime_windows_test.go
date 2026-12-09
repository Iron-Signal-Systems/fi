// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)
func TestSelectBoundedProducerRuntimeLanes(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c:=StartupConfig{Placement:p,SourceGUIDs:map[string]string{"C":"c","G":"g"}}
 for id,want:=range map[ficustody.ProducerID]int{ficustody.ServerProducer:2,ficustody.GovernedProducer:1,ficustody.USNProducer:2,ficustody.SecurityProducer:1}{
  lanes,err:=selectProducerRuntimeLanes(c,id)
  if err!=nil||len(lanes)!=want{t.Fatalf("%s: %+v %v",id,lanes,err)}
  for _,l:=range lanes{if l.Producer.ID!=id{t.Fatal("peer route admitted")}}
 }
 delete(c.SourceGUIDs,"G")
 if _,err:=selectProducerRuntimeLanes(c,ficustody.USNProducer);err==nil{t.Fatal("missing native source admitted")}
 if _,err:=selectProducerRuntimeLanes(c,"sender");err==nil{t.Fatal("sender admitted as producer")}
 runtime:=&ProducerRuntime{lanes:map[string]ProducerRuntimeLane{"C":{}},ordered:[]string{"C"}}
 if _,err:=runtime.Lane("G");err==nil{t.Fatal("missing lane redirected")}
 if _,err:=runtime.Lane("c");err==nil{t.Fatal("noncanonical lane selected")}
 drives:=runtime.Drives();drives[0]="G"
 if runtime.Drives()[0]!="C"{t.Fatal("runtime routing mutable")}
}


func TestSpoolActivationRejectsMissingAndMismatchedRouteInventory(t *testing.T){
 p:=&ProducerRuntime{session:&CapacitySession{client:&capacityFixture{}},ordered:[]string{"G"},lanes:map[string]ProducerRuntimeLane{"G":{}}}
 if _,err:=p.spoolActivationLanes();err==nil{t.Fatal("missing native lane activated")}
 p.ordered=append(p.ordered,"G")
 if _,err:=p.spoolActivationLanes();err==nil{t.Fatal("duplicate drive activated")}
 p.ordered=[]string{"G"}
 l:=p.lanes["G"]
 l.Witness.Lane.Drive="G"
 l.Spool=&spool.AccountedLane{}
 l.Capacity=&RootCapacity{client:p.session.client,root:"primary"}
 l.Continuity=l.Capacity
 p.lanes["G"]=l
 p.sharedSpillover=true
 if _,err:=p.spoolActivationLanes();err==nil{t.Fatal("missing alternate route activated")}
 l.CustodyRoutes=&ProducerCustodyRoutes{working:l.Capacity,spillover:l.Capacity}
 p.lanes["G"]=l
 if _,err:=p.spoolActivationLanes();err==nil{t.Fatal("aliased capacities activated")}
 p.sharedSpillover=false
 if _,err:=p.spoolActivationLanes();err==nil{t.Fatal("unexpected alternate route activated")}
}
