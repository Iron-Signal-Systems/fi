// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "errors"
 "sync"
 "sync/atomic"
 "testing"
)

func TestStorageAccountingSharedPhysicalReserve(t *testing.T){
 var free atomic.Uint64
 free.Store(1000)
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"C-working",VolumeID:"C-native",LimitBytes:500,MinFreeBytes:100,UsedBytes:100},
  {ID:"G-working",VolumeID:"G-native",LimitBytes:500,MinFreeBytes:100,UsedBytes:100},
  {ID:"G-pool",VolumeID:"G-native",LimitBytes:1000,MinFreeBytes:100,UsedBytes:200},
 },func(string)(uint64,error){return free.Load(),nil})
 if err!=nil{t.Fatal(err)}
 if _,err:=a.Reserve("G-pool","C-native",1);err==nil{t.Fatal("foreign physical volume accepted")}
 work,err:=a.Reserve("G-working","G-native",400)
 if err!=nil{t.Fatal(err)}
 if _,err:=a.Reserve("G-working","G-native",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("root cap: %v",err)}
 if _,err:=a.Reserve("G-pool","G-native",501);!errors.Is(err,ErrVolumeReserve){t.Fatalf("shared physical reserve: %v",err)}
 pool,err:=a.Reserve("G-pool","G-native",500)
 if err!=nil{t.Fatal(err)}
 independent,err:=a.Reserve("C-working","C-native",400)
 if err!=nil{t.Fatal("G reservation blocked C:",err)}
 if err:=work.Finish(350);err!=nil{t.Fatal(err)}
 if err:=work.Finish(0);err==nil{t.Fatal("double settlement accepted")}
 if err:=pool.Finish(0);err!=nil{t.Fatal(err)}
 if err:=independent.Finish(400);err!=nil{t.Fatal(err)}
 used,err:=a.Usage("G-working")
 if err!=nil||used.UsedBytes!=450||used.ReservedBytes!=0||used.VolumeReservedBytes!=0{t.Fatalf("usage: %+v %v",used,err)}
 if err:=a.CreditVerifiedReclamation("G-working",350);err!=nil{t.Fatal(err)}
 used,_=a.Usage("G-working")
 if used.UsedBytes!=100{t.Fatal("reclamation credit not applied")}
}

func TestStorageAccountingConcurrentAdmissionAndPoison(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"work",VolumeID:"native",LimitBytes:100,MinFreeBytes:10},
  {ID:"pool",VolumeID:"native",LimitBytes:100,MinFreeBytes:10},
 },func(string)(uint64,error){return 110,nil})
 if err!=nil{t.Fatal(err)}
 var wg sync.WaitGroup
 accepted:=make(chan *StorageReservation,100)
 for i:=0;i<100;i++{
  wg.Add(1)
  go func(){defer wg.Done();r,err:=a.Reserve("work","native",10);if err==nil{accepted<-r}else if !errors.Is(err,ErrWorkingCapacity)&&!errors.Is(err,ErrVolumeReserve){t.Error(err)}}()
 }
 wg.Wait();close(accepted)
 if len(accepted)!=10{t.Fatalf("accepted %d concurrent allocations",len(accepted))}
 for r:=range accepted{if err:=r.Finish(0);err!=nil{t.Fatal(err)}}
 r,err:=a.Reserve("pool","native",10)
 if err!=nil{t.Fatal(err)}
 if err:=r.Finish(11);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal("unreserved growth was accepted")}
 if _,err:=a.Reserve("work","native",1);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal("poison did not stop further allocations")}
}

func TestQuiescentMetadataReadbackOnlyReturnsMeasuredDrift(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"continuity",VolumeID:"C",LimitBytes:1000,MinFreeBytes:100,UsedBytes:900},
  {ID:"payload",VolumeID:"C",ProducerID:SecurityProducer,LimitBytes:1000,MinFreeBytes:100,UsedBytes:400},
 },func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 outstanding,err:=a.Reserve("continuity","C",20);if err!=nil{t.Fatal(err)}
 if err:=a.ReconcileQuiescentMetadata("continuity",func()(uint64,error){t.Fatal("measured active writer");return 0,nil});!errors.Is(err,ErrWorkingCapacity){t.Fatal(err)}
 if err:=outstanding.Finish(0);err!=nil{t.Fatal(err)}
 if err:=a.ReconcileQuiescentMetadata("payload",func()(uint64,error){t.Fatal("payload ledger reconciled");return 0,nil});!errors.Is(err,ErrAccountingAccess){t.Fatal(err)}
 if err:=a.ReconcileQuiescentMetadata("continuity",func()(uint64,error){
  if _,err:=a.Reserve("continuity","C",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("metadata writer admitted during readback",err)}
  peer,err:=a.Reserve("payload","C",50);if err!=nil{t.Fatal("peer stalled",err)}
  if err:=peer.Finish(50);err!=nil{t.Fatal(err)}
  return 100,nil
 });err!=nil{t.Fatal(err)}
 u,_:=a.Usage("continuity");p,_:=a.Usage("payload")
 if u.UsedBytes!=100||p.UsedBytes!=450{t.Fatal(u,p)}
 if err:=a.ReconcileQuiescentMetadata("continuity",func()(uint64,error){return 101,nil});!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal("unaccounted growth accepted",err)}
 if _,err:=a.Reserve("continuity","C",1);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal("poison cleared",err)}
 peer,err:=a.Reserve("payload","C",1);if err!=nil{t.Fatal("metadata quarantine blocked payload",err)}
 if err:=peer.Finish(0);err!=nil{t.Fatal(err)}
}

func TestBoundedRootQuarantinePreservesPeerAdmissionAndCharges(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"G-usn",VolumeID:"G",ProducerID:USNProducer,LimitBytes:1000,MinFreeBytes:100,UsedBytes:100},
  {ID:"C-usn",VolumeID:"C",ProducerID:USNProducer,LimitBytes:1000,MinFreeBytes:100,UsedBytes:100},
  {ID:"G-governed",VolumeID:"G",ProducerID:GovernedProducer,LimitBytes:1000,MinFreeBytes:100},
  {ID:"G-pool",VolumeID:"G",LimitBytes:1000,MinFreeBytes:100},
 },func(string)(uint64,error){return 1000,nil})
 if err!=nil{t.Fatal(err)}
 if _,err:=a.Reserve("G-usn","G",500);err!=nil{t.Fatal(err)}
 if err:=a.PoisonRoot("G-usn");!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal(err)}
 if _,err:=a.Reserve("G-usn","G",1);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal("failed root admitted",err)}
 if _,err:=a.Reserve("C-usn","C",301);!errors.Is(err,ErrWorkingCapacity){t.Fatal("lost shared producer reservation",err)}
 if _,err:=a.Reserve("G-pool","G",401);!errors.Is(err,ErrVolumeReserve){t.Fatal("lost physical reservation",err)}
 for _,p:=range []struct{root,volume string}{{"G-governed","G"},{"C-usn","C"},{"G-pool","G"}}{
  r,err:=a.Reserve(p.root,p.volume,100);if err!=nil{t.Fatal("peer denied",p,err)}
  if err:=r.Finish(0);err!=nil{t.Fatal(err)}
 }
 u,_:=a.Usage("G-usn");p,_:=a.Usage("G-governed")
 if !u.Poisoned||u.ReservedBytes!=500||p.Poisoned||p.VolumeReservedBytes!=500{t.Fatal(u,p)}
}


func TestLogicalDenialDoesNotProbePhysicalFreeSpace(t *testing.T){
 probes:=0
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"work",VolumeID:"native",LimitBytes:100,UsedBytes:90,MinFreeBytes:10},
 },func(string)(uint64,error){probes++;return 100,nil})
 if err!=nil{t.Fatal(err)}
 for i:=0;i<100;i++{
  if _,err:=a.Reserve("work","native",11);!errors.Is(err,ErrWorkingCapacity){t.Fatal(err)}
 }
 if probes!=0{t.Fatalf("impossible requests probed physical volume %d times",probes)}
 r,err:=a.Reserve("work","native",10)
 if err!=nil{t.Fatal(err)}
 if probes!=1{t.Fatal("admission skipped live physical check")}
 if err:=r.Finish(0);err!=nil{t.Fatal(err)}
 r,err=a.Reserve("work","native",10)
 if err!=nil{t.Fatal(err)}
 if probes!=2{t.Fatal("free-space result reused")}
 if err:=r.Finish(10);err!=nil{t.Fatal(err)}
}
