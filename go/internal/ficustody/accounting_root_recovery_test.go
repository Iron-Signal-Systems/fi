// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import(
 "context"
 "errors"
 "testing"
)

func TestMeasuredRootRecoveryPreservesPeerBudgetAndRejectsStaleReservation(t *testing.T){
 target:=AccountedRoot{ID:"G-usn",VolumeID:"G",ProducerID:USNProducer,LimitBytes:1000,MinFreeBytes:100,UsedBytes:100}
 a,err:=NewStorageAccounting([]AccountedRoot{
  target,
  {ID:"C-usn",VolumeID:"C",ProducerID:USNProducer,LimitBytes:1000,MinFreeBytes:100,UsedBytes:100},
  {ID:"G-pool",VolumeID:"G",LimitBytes:2000,MinFreeBytes:100},
 },func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 b,err:=NewAccountingSessions(a,[]AccountingGrant{{Principal:"usn",Roots:[]string{"G-usn","C-usn"}},{Principal:"pool",Roots:[]string{"G-pool"}}})
 if err!=nil{t.Fatal(err)}
 stale,err:=a.Reserve("G-usn","G",300);if err!=nil{t.Fatal(err)}
 _=a.PoisonRoot("G-usn")
 outstanding,err:=a.Reserve("C-usn","C",100);if err!=nil{t.Fatal(err)}
 pool:=mustAccountingSession(t,b,"pool")
 target.UsedBytes=170
 if err:=b.ReconcilePoisonedRoot(context.Background(),target.ID,func()(AccountedRoot,error){
  if _,err:=b.OpenAuthenticated("usn");!errors.Is(err,ErrAccountingRecoveryBusy){t.Fatal("conflicting session admitted",err)}
  if err:=outstanding.Finish(80);err!=nil{t.Fatal("peer settlement blocked",err)}
  id,err:=pool.Reserve("G-pool",20);if err!=nil{t.Fatal(err)}
  if err:=pool.Finish(id,20);err!=nil{t.Fatal(err)}
  return target,nil
 });err!=nil{t.Fatal(err)}
 u,_:=a.Usage("G-usn");peer,_:=a.Usage("C-usn")
 if u.Poisoned||u.UsedBytes!=170||u.ReservedBytes!=0||u.VolumeReservedBytes!=0||peer.UsedBytes!=180{t.Fatal(u,peer)}
 if err:=stale.Finish(300);!errors.Is(err,ErrAccountingStaleReservation){t.Fatal("stale settlement accepted",err)}
 r,err:=a.Reserve("G-usn","G",650);if err!=nil{t.Fatal("shared budget did not reconcile",err)}
 if _,err:=a.Reserve("C-usn","C",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("peer shared budget lost",err)}
 if err:=r.Finish(0);err!=nil{t.Fatal(err)}
}
func TestMeasuredRootRecoveryFailsClosed(t *testing.T){
 for _,kind:=range []string{"measurement","identity","late-settlement","new-poison","volume","cancel"}{
  t.Run(kind,func(t *testing.T){
   a,b:=sessionFixture(t)
   stale,err:=a.Reserve("working","volume-a",100);if err!=nil{t.Fatal(err)}
   _=a.PoisonRoot("working")
   ctx,cancel:=context.WithCancel(context.Background());defer cancel()
   err=b.ReconcilePoisonedRoot(ctx,"working",func()(AccountedRoot,error){
    m:=AccountedRoot{ID:"working",VolumeID:"volume-a",LimitBytes:1000,MinFreeBytes:100,UsedBytes:50}
    switch kind{
    case "measurement":return m,ErrReclamationProof
    case "identity":m.VolumeID="volume-b"
    case "late-settlement":if err:=stale.Finish(1);!errors.Is(err,ErrAccountingRecoveryBusy){t.Fatal(err)}
    case "new-poison":_=a.PoisonRoot("working")
    case "volume":
     r,err:=a.Reserve("pool","volume-a",1);if err!=nil{t.Fatal(err)}
     if err:=r.Finish(2);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal(err)}
    case "cancel":cancel()
    }
    return m,nil
   })
   if err==nil{t.Fatal("uncertain recovery committed")}
   u,_:=a.Usage("working")
   if !u.Poisoned||u.UsedBytes!=0||u.ReservedBytes!=100{t.Fatal("failed recovery changed charges",u)}
  })
 }
}
func TestMeasuredOverLimitRootRetainsActualOccupancy(t *testing.T){
 a,b:=sessionFixture(t)
 _=a.PoisonRoot("working")
 if err:=b.ReconcilePoisonedRoot(context.Background(),"working",func()(AccountedRoot,error){
  return AccountedRoot{ID:"working",VolumeID:"volume-a",LimitBytes:1000,MinFreeBytes:100,UsedBytes:1200},nil
 });err!=nil{t.Fatal(err)}
 u,_:=a.Usage("working")
 if u.Poisoned||u.UsedBytes!=1200{t.Fatal(u)}
 if _,err:=a.Reserve("working","volume-a",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("over-limit growth admitted",err)}
}


func TestMeasuredRecoveryKeepsFenceThroughCommittedCleanup(t *testing.T){
 a,b:=sessionFixture(t)
 _=a.PoisonRoot("working")
 failure:=errors.New("committed cleanup failed")
 err:=b.ReconcilePoisonedRootAndRecover(context.Background(),"working",func()(AccountedRoot,error){
  return AccountedRoot{ID:"working",VolumeID:"volume-a",LimitBytes:1000,MinFreeBytes:100,UsedBytes:120},nil
 },func()error{
  if _,err:=b.OpenAuthenticated("collector");!errors.Is(err,ErrAccountingRecoveryBusy){t.Fatal("writer admitted before cleanup",err)}
  if err:=a.CreditVerifiedReclamation("working",20);err!=nil{t.Fatal(err)}
  return failure
 })
 if !errors.Is(err,failure){t.Fatal(err)}
 u,_:=a.Usage("working")
 if !u.Poisoned||u.UsedBytes!=100||u.ReservedBytes!=0{t.Fatal("measured post-cleanup charge lost",u)}
}
