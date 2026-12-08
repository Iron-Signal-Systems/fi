// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "fmt"
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
)
func TestSenderScheduleRoutesEachSourceVolumeWithoutLegacyStage(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 routes,err:=senderScheduleLanes(p)
 if err!=nil||len(routes)!=6{t.Fatalf("routes: %+v %v",routes,err)}
 for i,r:=range routes{
  want:=p.Lanes[i]
  if r.Spool!=want.Producer.Spool||r.ClaimRoot!=want.Producer.FrozenRaw||r.ID!=want.Drive+"-"+string(want.Producer.ID){t.Fatalf("incorrect route: %+v",r)}
  if r.ClaimRoot[:1]!=r.Spool[:1]{t.Fatal("claim crossed volume")}
 }
 p.Lanes=append(p.Lanes,p.Lanes[0])
 if _,err:=senderScheduleLanes(p);err==nil{t.Fatal("duplicate lane admitted")}
}

func TestSenderCapacityAdapterPreservesRetryClassification(t *testing.T){
 for _,err:=range []error{ficustody.ErrWorkingCapacity,ficustody.ErrVolumeReserve,fmt.Errorf("reserve: %w",ficustody.ErrWorkingCapacity),errors.Join(ficustody.ErrWorkingCapacity,ficustody.ErrVolumeReserve)}{
  got:=senderCapacityError(err)
  if !errors.Is(got,transportsender.ErrIndependentPoolCapacity){t.Fatalf("denial not normalized: %v",got)}
  wrapped,ok:=got.(interface{Unwrap()error})
  if !ok||wrapped.Unwrap()!=transportsender.ErrIndependentPoolCapacity{t.Fatalf("retry classifier cannot accept %v",got)}
 }
 for _,err:=range []error{ficustody.ErrStorageAccountingPoisoned,errors.Join(ficustody.ErrWorkingCapacity,ficustody.ErrStorageAccountingPoisoned),errors.New("lost reservation response")}{
  if got:=senderCapacityError(err);got!=err||errors.Is(got,transportsender.ErrIndependentPoolCapacity){t.Fatalf("unsafe retry classification: %v",got)}
 }
 if senderCapacityError(nil)!=nil{t.Fatal("nil became an error")}
}

func TestDirectSenderUsesReceiptDomainInsteadOfProducerPayload(t *testing.T){
 payload:=&capacityFixture{}
 metadata:=&capacityFixture{}
 runtime:=&SenderRuntime{directPool:true,Lanes:[]SenderRuntimeLane{{
  Schedule:transportsender.IndependentPoolLane{ID:"C-collector"},
  Capacity:&RootCapacity{client:payload,root:"payload",limit:1500<<20},
  ReceiptCapacity:&RootCapacity{client:metadata,root:"metadata",limit:1500<<20},
 }}}
 accounting,err:=runtime.WorkingAccounting()
 if err!=nil{t.Fatal(err)}
 a:=accounting["C-collector"]
 if !a.DirectPool||a.TransactionBudget!=8<<20{t.Fatal("direct sender retained payload headroom dependency")}
 // The actual reservation routing is independently covered by the
 // authenticated accounting grant and client capacity adapter tests.
 runtime.Lanes[0].ReceiptCapacity=runtime.Lanes[0].Capacity
 if _,err:=runtime.WorkingAccounting();err==nil{t.Fatal("receipt reservation can use producer payload root")}
}

func TestFiveProducerSenderRoutesObservationOnGovernedVolumeOnly(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanFiveProducerBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 routes,err:=senderScheduleLanes(p)
 if err!=nil||len(routes)!=7{t.Fatalf("routes: %+v %v",routes,err)}
 seen:=map[string]bool{}
 for _,r:=range routes{
  if seen[r.Spool]||seen[r.ClaimRoot]||r.Spool==r.ClaimRoot{t.Fatal("aliased route")}
  seen[r.Spool]=true;seen[r.ClaimRoot]=true
 }
 observation,err:=p.Lane("G",ficustody.GovernedObservationProducer)
 if err!=nil{t.Fatal(err)}
 baseline,err:=p.Lane("G",ficustody.GovernedProducer)
 if err!=nil{t.Fatal(err)}
 if observation.Producer.Spool==baseline.Producer.Spool||observation.Producer.FrozenRaw==baseline.Producer.FrozenRaw{t.Fatal("observation shares baseline custody")}
 found:=false
 for _,r:=range routes{
  if r.ID=="G-governed-observation"{
   found=true
   if r.Spool!=observation.Producer.Spool||r.ClaimRoot!=observation.Producer.FrozenRaw{t.Fatal("observation route differs from placement")}
  }
  if r.ID=="C-governed-observation"{t.Fatal("observation routed outside governed volume")}
 }
 if !found{t.Fatal("observation route missing")}
}

func TestSpilloverSenderReceiptsChargeExactSharedPartition(t *testing.T){
 cap:=&RootCapacity{client:&capacityFixture{},root:"partition",limit:50<<30}
 lane:=SenderRuntimeLane{Schedule:transportsender.IndependentPoolLane{ID:"G-collector-spillover"},Capacity:cap,ReceiptCapacity:cap,SpilloverReleaseSource:`G:\FI-Work\collector\spool`}
 r:=&SenderRuntime{directPool:true,Lanes:[]SenderRuntimeLane{lane}}
 a,err:=r.WorkingAccounting()
 if err!=nil||!a[lane.Schedule.ID].DirectPool||a[lane.Schedule.ID].TransactionBudget!=8<<20{t.Fatal("alternate accounting not admitted",err)}
 r.Lanes[0].SpilloverReleaseSource=""
 if _,err:=r.WorkingAccounting();err==nil{t.Fatal("ordinary lane allowed producer receipt charging")}
 r.Lanes[0]=lane
 r.Lanes[0].ReceiptCapacity=&RootCapacity{client:&capacityFixture{},root:"other",limit:50<<30}
 if _,err:=r.WorkingAccounting();err==nil{t.Fatal("alternate lane can charge a different partition")}
}
