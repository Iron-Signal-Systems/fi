// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "testing"
)

func TestRoutedReplayKeepsExactPhysicalMembershipAcrossRetry(t *testing.T){
 ctx:=context.Background()
 denied:=errors.New("capacity denial")
 allowPrimary:=false
 primaryCalls,alternateCalls,begins:=0,0,0
 var growth uint64
 p:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){primaryCalls++;if !allowPrimary{return nil,denied};return func(uint64)error{t.Fatal("replay moved back to primary");return nil},nil},
  Poison:func()error{t.Fatal("unexpected primary poison");return nil},
 })
 a:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){alternateCalls++;return func(actual uint64)error{if actual>n{t.Fatal("peak exceeded")};growth+=actual;return nil},nil},
  Poison:func()error{t.Fatal("unexpected alternate poison");return nil},
 })
 if err:=p.BindSpillover(a.policy.Directory,a.capacity,func(e error)bool{return e==denied});err!=nil{t.Fatal(err)}
 g:=replayFixture();g.Limits=p.ReplayLimits();g.Limits.MaxBatchRecords=2
 p.policy.MaxBatchRecords=2;p.spillover.policy.MaxBatchRecords=2
 begin:=func()error{begins++;return nil}
 got,err:=p.PublishRoutedReplayTransaction(ctx,g,begin)
 if err!=nil||primaryCalls!=1||alternateCalls!=1||begins!=1||growth==0{t.Fatal("alternate admission failed",err,primaryCalls,alternateCalls,begins,growth)}
 want,err:=ReplayGroupMembership(g);if err!=nil||!reflect.DeepEqual(got,want){t.Fatal("changed deterministic membership",err)}
 for _,m:=range got{
  name:="batch-"+m.BatchID+".manifest.json"
  if _,err:=os.Stat(filepath.Join(a.policy.Directory,name));err!=nil{t.Fatal(err)}
  if _,err:=os.Stat(filepath.Join(p.policy.Directory,name));!errors.Is(err,os.ErrNotExist){t.Fatal("duplicate primary batch")}
 }
 allowPrimary=true
 again,err:=p.PublishRoutedReplayTransaction(ctx,g,begin)
 if err!=nil||!reflect.DeepEqual(again,got)||primaryCalls!=1||alternateCalls!=1||begins!=2{t.Fatal("retry reallocated or moved",err)}
}
func TestRoutedReplayInterruptedPrimaryCannotMove(t *testing.T){
 denied:=errors.New("capacity denial")
 altCalls,poison,begins:=0,0,0
 p:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){return nil,denied},
  Poison:func()error{poison++;return ErrBatchCapacityAuthority},
 })
 a:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){altCalls++;return nil,denied},
  Poison:func()error{poison++;return ErrBatchCapacityAuthority},
 })
 if err:=p.BindSpillover(a.policy.Directory,a.capacity,func(e error)bool{return e==denied});err!=nil{t.Fatal(err)}
 g:=replayFixture();g.Limits=p.ReplayLimits()
 batches,err:=planReplayGroup(g);if err!=nil{t.Fatal(err)}
 b:=batches[0]
 if err:=os.WriteFile(filepath.Join(p.policy.Directory,b.manifest.DataFile),b.data,0600);err!=nil{t.Fatal(err)}
 begin:=func()error{begins++;return nil}
 if _,err:=p.PublishRoutedReplayTransaction(context.Background(),g,begin);err!=denied||altCalls!=0||begins!=0||poison!=0{t.Fatal("interrupted group moved or poisoned",err)}
 if err:=os.WriteFile(filepath.Join(a.policy.Directory,b.manifest.DataFile),b.data,0600);err!=nil{t.Fatal(err)}
 if _,err:=p.PublishRoutedReplayTransaction(context.Background(),g,begin);!errors.Is(err,ErrBatchCapacityAuthority)||poison!=2||altCalls!=0||begins!=0{t.Fatal("duplicate physical group accepted",err)}
}


func TestRoutedReplayIntentDenialAndAmbiguousReservation(t *testing.T){
 denied:=errors.New("clean capacity denial")
 ctx:=context.Background()
 primaryCalls,alternateCalls,begins,settlements,poisons:=0,0,0,0,0
 ambiguous:=false
 p:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){
   primaryCalls++
   finish:=func(n uint64)error{settlements++;if n!=0{t.Fatal("intent failed but payload grew")};return nil}
   if ambiguous{return finish,denied}
   return finish,nil
  },
  Poison:func()error{poisons++;return ErrBatchCapacityAuthority},
 })
 a:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){alternateCalls++;return nil,denied},
  Poison:func()error{t.Fatal("untouched alternate poisoned");return nil},
 })
 if err:=p.BindSpillover(a.policy.Directory,a.capacity,func(e error)bool{return e==denied});err!=nil{t.Fatal(err)}
 g:=replayFixture();g.Limits=p.ReplayLimits()
 begin:=func()error{begins++;return denied}
 if _,err:=p.PublishRoutedReplayTransaction(ctx,g,begin);err!=denied||primaryCalls!=1||alternateCalls!=0||settlements!=1||begins!=1||poisons!=0{t.Fatal("intent denial mutated or switched route",err)}
 for _,dir:=range []string{p.policy.Directory,a.policy.Directory}{
  entries,err:=os.ReadDir(dir);if err!=nil||len(entries)!=0{t.Fatal("denied intent left payload",entries,err)}
 }
 ambiguous=true
 if _,err:=p.PublishRoutedReplayTransaction(ctx,g,begin);!errors.Is(err,ErrBatchCapacityAuthority)||poisons!=1||alternateCalls!=0||begins!=1||settlements!=1{t.Fatal("uncertain reservation selected fallback",err)}
 if _,err:=p.ReplayOutstandingPeak(g);!errors.Is(err,ErrBatchCapacityAuthority){t.Fatal("dual-route legacy preflight admitted",err)}
 if _,err:=p.PublishReplayReserved(ctx,g,p.capacity);!errors.Is(err,ErrBatchCapacityAuthority){t.Fatal("dual-route legacy publication admitted",err)}
}
