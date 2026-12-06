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
