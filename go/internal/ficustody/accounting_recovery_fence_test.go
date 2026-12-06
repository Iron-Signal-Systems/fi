// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import(
 "context"
 "errors"
 "reflect"
 "testing"
)

func TestRootRecoveryFenceExcludesAllGrantsButNotPeers(t *testing.T){
 a,b:=sessionFixture(t)
 c:=mustAccountingSession(t,b,"collector")
 s:=mustAccountingSession(t,b,"security")
 peer:=mustAccountingSession(t,b,"sender")
 if err:=a.PoisonRoot("working");!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal(err)}
 blockers,err:=b.RootRecoveryBlockers("working")
 if err!=nil||!reflect.DeepEqual(blockers,[]string{"collector","security"}){t.Fatalf("blockers: %v %v",blockers,err)}
 if err:=b.WithRootRecoveryFence(context.Background(),"working",func()error{t.Fatal("active writer admitted");return nil});!errors.Is(err,ErrAccountingRecoveryBusy){t.Fatal(err)}
 if err:=c.Close();err!=nil{t.Fatal(err)}
 if err:=s.Close();err!=nil{t.Fatal(err)}
 sentinel:=errors.New("fixture measurement failed")
 err=b.WithRootRecoveryFence(context.Background(),"working",func()error{
  if _,err:=b.OpenAuthenticated("collector");!errors.Is(err,ErrAccountingRecoveryBusy){t.Fatalf("fenced grant admitted: %v",err)}
  if err:=b.WithRootRecoveryFence(context.Background(),"working",func()error{t.Fatal("nested fence");return nil});!errors.Is(err,ErrAccountingRecoveryBusy){t.Fatal(err)}
  id,err:=peer.Reserve("pool",5);if err!=nil{t.Fatal("unrelated root stopped",err)}
  if err:=peer.Finish(id,5);err!=nil{t.Fatal(err)}
  other:=mustAccountingSession(t,b,"other")
  if err:=other.Close();err!=nil{t.Fatal(err)}
  return sentinel
 })
 if !errors.Is(err,sentinel){t.Fatal(err)}
 again:=mustAccountingSession(t,b,"collector")
 if _,err:=again.Reserve("working",1);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal("fence silently cleared poison",err)}
 if err:=again.Close();err!=nil{t.Fatal(err)}
}

func TestRootRecoveryFenceWaitsForLastConnectionAndRetainsCharge(t *testing.T){
 a,b:=sessionFixture(t)
 one:=mustAccountingSession(t,b,"collector")
 two:=mustAccountingSession(t,b,"collector")
 if _,err:=one.Reserve("working",100);err!=nil{t.Fatal(err)}
 if err:=one.Abort();!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal(err)}
 if err:=one.Close();err!=nil{t.Fatal(err)}
 blockers,err:=b.RootRecoveryBlockers("working")
 if err!=nil||!reflect.DeepEqual(blockers,[]string{"collector"}){t.Fatalf("remaining connection: %v %v",blockers,err)}
 if err:=two.Close();err!=nil{t.Fatal(err)}
 if err:=b.WithRootRecoveryFence(context.Background(),"working",func()error{
  u,err:=a.Usage("working")
  if err!=nil||!u.Poisoned||u.ReservedBytes!=100{t.Fatalf("unproven refund: %+v %v",u,err)}
  return nil
 });err!=nil{t.Fatal(err)}
}
func TestVolumeBreachCannotUseRootRecoveryFence(t *testing.T){
 a,b:=sessionFixture(t)
 c:=mustAccountingSession(t,b,"collector")
 id,err:=c.Reserve("working",1);if err!=nil{t.Fatal(err)}
 if err:=c.Finish(id,2);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal(err)}
 _=c.Abort()
 for _,root:=range []string{"working","pool"}{
  fault,err:=a.RecoveryFault(root)
  if err!=nil||fault!=RecoveryVolume{t.Fatalf("volume fault: %v %v",fault,err)}
  if err:=b.WithRootRecoveryFence(context.Background(),root,func()error{t.Fatal("volume breach admitted");return nil});!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatal(err)}
 }
 fault,err:=a.RecoveryFault("other")
 if err!=nil||fault!=RecoveryHealthy{t.Fatalf("peer fault: %v %v",fault,err)}
}
