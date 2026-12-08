// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "context"
 "errors"
 "sync"
 "testing"
)

func poolFixture()[]AccountedRoot{
 return []AccountedRoot{
  {ID:"delivery",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100,UsedBytes:100},
  {ID:"usn",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100,UsedBytes:200},
  {ID:"observation",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100},
  {ID:"baseline",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100},
  {ID:"governed",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100},
  {ID:"security",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100},
  {ID:"working",VolumeID:"C",ProducerID:USNProducer,LimitBytes:500,MinFreeBytes:100},
 }
}

func TestSharedPoolConcurrentSingleBudget(t *testing.T){
 a,err:=NewStorageAccounting(poolFixture(),func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 roots:=[]string{"delivery","usn","observation","baseline","governed","security"}
 var wg sync.WaitGroup
 accepted:=make(chan *StorageReservation,100)
 for i:=0;i<100;i++{
  wg.Add(1)
  go func(root string){defer wg.Done();r,err:=a.Reserve(root,"G",10);if err==nil{accepted<-r}else if !errors.Is(err,ErrWorkingCapacity){t.Error(err)}}(roots[i%len(roots)])
 }
 wg.Wait();close(accepted)
 if len(accepted)!=70{t.Fatalf("shared pool accepted %d reservations; want 70",len(accepted))}
 u,err:=a.SharedPoolUsage("delivery")
 if err!=nil||u.UsedBytes!=300||u.ReservedBytes!=700||u.LimitBytes!=1000{t.Fatalf("aggregate %+v %v",u,err)}
 if _,err:=a.Reserve("delivery","G",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("aggregate oversubscribed",err)}
 w,err:=a.Reserve("working","C",100);if err!=nil{t.Fatal("pool blocked independent working",err)}
 if err:=w.Finish(100);err!=nil{t.Fatal(err)}
 for r:=range accepted{if err:=r.Finish(5);err!=nil{t.Fatal(err)}}
 u,_=a.SharedPoolUsage("usn")
 if u.UsedBytes!=650||u.ReservedBytes!=0{t.Fatal(u)}
 if err:=a.CreditVerifiedReclamation("delivery",100);err!=nil{t.Fatal(err)}
 u,_=a.SharedPoolUsage("observation")
 if u.UsedBytes!=550{t.Fatal(u)}
}

func TestSharedPoolPoisonAndMeasuredRecovery(t *testing.T){
 inventory:=poolFixture()
 a,err:=NewStorageAccounting(inventory,func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 old,err:=a.Reserve("usn","G",400);if err!=nil{t.Fatal(err)}
 if err:=a.PoisonRoot("usn");!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal(err)}
 if _,err:=a.Reserve("delivery","G",301);!errors.Is(err,ErrWorkingCapacity){t.Fatal("lost uncertain pool charge",err)}
 wrong:=inventory[1];wrong.SharedPoolID="other"
 if err:=a.reconcilePoisonedRoot(context.Background(),"usn",func()(AccountedRoot,error){return wrong,nil});!errors.Is(err,ErrReclamationProof){t.Fatal("changed pool identity accepted",err)}
 measured:=inventory[1];measured.UsedBytes=250
 if err:=a.reconcilePoisonedRoot(context.Background(),"usn",func()(AccountedRoot,error){return measured,nil});err!=nil{t.Fatal(err)}
 if err:=old.Finish(0);!errors.Is(err,ErrAccountingStaleReservation){t.Fatal("stale reservation accepted",err)}
 u,_:=a.SharedPoolUsage("delivery")
 if u.UsedBytes!=350||u.ReservedBytes!=0||u.Poisoned{t.Fatal(u)}
}

func TestSharedPoolRejectsInconsistentInventory(t *testing.T){
 cases:=[]func([]AccountedRoot){
  func(v []AccountedRoot){v[1].LimitBytes++},
  func(v []AccountedRoot){v[1].VolumeID="C"},
  func(v []AccountedRoot){v[1].ProducerID=USNProducer},
  func(v []AccountedRoot){v[1].ProcessingHeadroomBytes=1},
 }
 for i,change:=range cases{
  v:=poolFixture();change(v)
  if _,err:=NewStorageAccounting(v,func(string)(uint64,error){return 10000,nil});err==nil{t.Fatalf("invalid inventory %d accepted",i)}
 }
}

func TestSharedPoolPhysicalReserveStillApplies(t *testing.T){
 a,err:=NewStorageAccounting(poolFixture(),func(string)(uint64,error){return 200,nil})
 if err!=nil{t.Fatal(err)}
 r,err:=a.Reserve("usn","G",100);if err!=nil{t.Fatal(err)}
 if _,err:=a.Reserve("delivery","G",1);!errors.Is(err,ErrVolumeReserve){t.Fatal("physical reserve bypassed",err)}
 if err:=r.Finish(0);err!=nil{t.Fatal(err)}
}


// Ordinary producers leave a compression margin and receipt margin.
// Only the authenticated delivery and receipt classes can spend them;
// all three classes still share the single unchanged hard pool limit.
func TestSharedPoolProtectedDrainWorkspace(t *testing.T){
 inv:=[]AccountedRoot{
  {ID:"pool",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100,TransactionHeadroomBytes:100,ProcessingHeadroomBytes:200},
  {ID:"raw",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:100},
 }
 free:=uint64(10000)
 a,err:=NewStorageAccounting(inv,func(string)(uint64,error){return free,nil})
 if err!=nil{t.Fatal(err)}
 s,err:=NewAccountingSessions(a,[]AccountingGrant{
  {Principal:"producer",Roots:[]string{"raw"}},
  {Principal:"sender",Roots:[]string{"pool","raw"},TransactionRoots:[]string{"raw"},ProcessingRoots:[]string{"pool"}},
 })
 if err!=nil{t.Fatal(err)}
 producer,_:=s.OpenAuthenticated("producer")
 sender,_:=s.OpenAuthenticated("sender")
 id,err:=producer.Reserve("raw",700)
 if err!=nil{t.Fatal(err)}
 if err:=producer.Finish(id,700);err!=nil{t.Fatal(err)}
 if _,err:=producer.Reserve("raw",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("producer consumed protected workspace",err)}
 if _,err:=producer.ReserveProcessing("raw",1);!errors.Is(err,ErrAccountingAccess){t.Fatal("producer acquired protected grant",err)}
 // At the physical reserve boundary, both authorized drain classes
 // can spend their own remaining allowance without reserving it twice.
 free=400
 id,err=sender.ReserveProcessing("pool",200)
 if err!=nil{t.Fatal("compression margin unavailable",err)}
 if err:=sender.Finish(id,200);err!=nil{t.Fatal(err)}
 free=200
 if _,err:=sender.ReserveProcessing("pool",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("compression consumed receipt margin",err)}
 id,err=sender.Reserve("raw",100)
 if err!=nil{t.Fatal("receipt margin unavailable",err)}
 if err:=sender.Finish(id,100);err!=nil{t.Fatal(err)}
 if _,err:=sender.Reserve("raw",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("hard limit bypassed",err)}
 if err:=a.CreditVerifiedReclamation("raw",700);err!=nil{t.Fatal(err)}
 free=900
 if id,err=producer.Reserve("raw",1);err!=nil{t.Fatal("producer failed to resume",err)}else if err=producer.Finish(id,0);err!=nil{t.Fatal(err)}
 u,err:=a.SharedPoolUsage("pool")
 if err!=nil||u.UsedBytes!=300||u.LimitBytes!=1000||u.TransactionHeadroomBytes!=100||u.ProcessingHeadroomBytes!=200{t.Fatal(u,err)}
}
