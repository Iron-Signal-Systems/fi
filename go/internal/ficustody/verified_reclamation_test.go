// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "context"
 "errors"
 "strings"
 "sync"
 "testing"
)

func reclaimFixture(t *testing.T)*StorageAccounting{
 t.Helper()
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"working",VolumeID:"v",LimitBytes:1000,MinFreeBytes:100,UsedBytes:500},
  {ID:"pool",VolumeID:"v",LimitBytes:1000,MinFreeBytes:100,UsedBytes:200},
  {ID:"other",VolumeID:"w",LimitBytes:1000,MinFreeBytes:100},
 },func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 return a
}
func TestVerifiedReclamationExactlyOnce(t *testing.T){
 a:=reclaimFixture(t)
 footprint:=ReclamationFootprint{Identity:strings.Repeat("a",64),Bytes:200}
 present:=true
 removals:=0
 policy:=VerifiedReclamation{
  Inspect:func(_ context.Context,root,id string)(ReclamationFootprint,error){
   if root!="working"||id!="batch-1"{t.Fatal("unexpected object")}
   if !present{return ReclamationFootprint{},nil};return footprint,nil
  },
  Reclaim:func(_ context.Context,root,id string,w ReclamationFootprint)error{
   if !present||w!=footprint{t.Fatal("invalid deletion")}
   removals++;present=false;return nil
  },
 }
 var wg sync.WaitGroup
 type result struct{n uint64;err error}
 results:=make(chan result,2)
 for i:=0;i<2;i++{wg.Add(1);go func(){defer wg.Done();n,err:=a.ReclaimVerifiedObject(context.Background(),"working","batch-1",policy);results<-result{n,err}}()}
 wg.Wait();close(results)
 var credit uint64
 for r:=range results{if r.err!=nil{t.Fatal(r.err)};credit+=r.n}
 u,err:=a.Usage("working");if err!=nil||u.UsedBytes!=300||credit!=200||removals!=1{t.Fatalf("credit=%d removals=%d usage=%+v err=%v",credit,removals,u,err)}
}
func TestVerifiedReclamationDoesNotHoldAdmissionLock(t *testing.T){
 a:=reclaimFixture(t)
 removed:=false
 policy:=VerifiedReclamation{
  Inspect:func(context.Context,string,string)(ReclamationFootprint,error){
   if removed{return ReclamationFootprint{},nil}
   return ReclamationFootprint{strings.Repeat("b",64),200},nil
  },
  Reclaim:func(context.Context,string,string,ReclamationFootprint)error{
   // A normal producer and sender can both reserve during reclamation.
   for _,root:=range []string{"working","pool"}{
    r,err:=a.Reserve(root,"v",100);if err!=nil{return err}
    if err:=r.Finish(100);err!=nil{return err}
   }
   removed=true;return nil
  },
 }
 n,err:=a.ReclaimVerifiedObject(context.Background(),"working","batch-2",policy)
 u,_:=a.Usage("working");p,_:=a.Usage("pool")
 if err!=nil||n!=200||u.UsedBytes!=400||p.UsedBytes!=300{t.Fatalf("reclaim=%d %v working=%+v pool=%+v",n,err,u,p)}
}
func TestVerifiedReclamationPartialFailureQuarantinesRoot(t *testing.T){
 a:=reclaimFixture(t)
 policy:=VerifiedReclamation{
  Inspect:func(context.Context,string,string)(ReclamationFootprint,error){return ReclamationFootprint{strings.Repeat("c",64),100},nil},
  Reclaim:func(context.Context,string,string,ReclamationFootprint)error{return nil}, // object survives
 }
 n,err:=a.ReclaimVerifiedObject(context.Background(),"working","batch-3",policy)
 if n!=0||!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatalf("partial: %d %v",n,err)}
 u,_:=a.Usage("working");if u.UsedBytes!=500||!u.Poisoned{t.Fatalf("unverified credit: %+v",u)}
 if _,err:=a.Reserve("working","v",1);!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatalf("root not blocked: %v",err)}
 if _,err:=a.Reserve("pool","v",1);err!=nil{t.Fatalf("peer pool blocked: %v",err)}
 if _,err:=a.Reserve("other","w",1);err!=nil{t.Fatal(err)}
}
func TestVerifiedReclamationRejectsUntrustedObjectAndOvercredit(t *testing.T){
 a:=reclaimFixture(t)
 inspected:=0
 policy:=VerifiedReclamation{
  Inspect:func(context.Context,string,string)(ReclamationFootprint,error){inspected++;return ReclamationFootprint{strings.Repeat("d",64),501},nil},
  Reclaim:func(context.Context,string,string,ReclamationFootprint)error{t.Fatal("overcredit removal");return nil},
 }
 if _,err:=a.ReclaimVerifiedObject(context.Background(),"working","../peer",policy);!errors.Is(err,ErrReclamationProof)||inspected!=0{t.Fatalf("path accepted: %v",err)}
 if _,err:=a.ReclaimVerifiedObject(context.Background(),"working","batch-4",policy);!errors.Is(err,ErrStorageAccountingPoisoned)||inspected!=1{t.Fatalf("overcredit: %v",err)}
}

func TestVerifiedReclamationEmptyTombstoneIsNotAbsence(t *testing.T){
 a:=reclaimFixture(t)
 present:=true
 removals:=0
 witness:=ReclamationFootprint{Identity:strings.Repeat("e",64),Bytes:0}
 policy:=VerifiedReclamation{
  Inspect:func(context.Context,string,string)(ReclamationFootprint,error){
   if !present{return ReclamationFootprint{},nil};return witness,nil
  },
  Reclaim:func(_ context.Context,root,id string,w ReclamationFootprint)error{
   if !present||w!=witness{t.Fatal("incorrect empty witness")}
   present=false;removals++;return nil
  },
 }
 for i:=0;i<2;i++{
  n,err:=a.ReclaimVerifiedObject(context.Background(),"working","empty-tombstone",policy)
  if n!=0||err!=nil{t.Fatalf("empty reclaim: %d %v",n,err)}
 }
 u,err:=a.Usage("working")
 if err!=nil||u.UsedBytes!=500||u.Poisoned||removals!=1{t.Fatalf("empty object credited or replayed: %+v %d %v",u,removals,err)}
}

func TestVerifiedReclamationNativePostconditionAvoidsRepeatedContentInspection(t *testing.T){
 for _,fail:=range []bool{false,true}{
  a:=reclaimFixture(t)
  inspections,postchecks,removals:=0,0,0
  witness:=ReclamationFootprint{strings.Repeat("f",64),100}
  present:=true
  policy:=VerifiedReclamation{
   Inspect:func(context.Context,string,string)(ReclamationFootprint,error){inspections++;return witness,nil},
   Reclaim:func(_ context.Context,root,id string,before ReclamationFootprint)error{
    if before!=witness{t.Fatal("incorrect initial witness")}
    removals++
    if !fail{present=false}
    return nil
   },
   VerifyAbsent:func(_ context.Context,root,id string)error{
    postchecks++
    if root!="working"||id!="batch-native"||present{return ErrReclamationProof}
    return nil
   },
  }
  n,err:=a.ReclaimVerifiedObject(context.Background(),"working","batch-native",policy)
  u,_:=a.Usage("working")
  if inspections!=1||postchecks!=1||removals!=1{t.Fatal("content inspection repeated")}
  if fail{
   if n!=0||!errors.Is(err,ErrStorageAccountingPoisoned)||u.UsedBytes!=500||!u.Poisoned{t.Fatalf("failed postcondition credited: %d %v %+v",n,err,u)}
  }else if n!=100||err!=nil||u.UsedBytes!=400||u.Poisoned{t.Fatalf("valid postcondition rejected: %d %v %+v",n,err,u)}
 }
}
