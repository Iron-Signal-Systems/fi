// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestPoolReservationEnforcesSharedBound(t *testing.T){
 root:=t.TempDir()
 p,err:=NewPoolReservation(root,100)
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(root,"queued"),make([]byte,30),0600);err!=nil{t.Fatal(err)}
 release,err:=p.reserve(50)
 if err!=nil{t.Fatal(err)}
 if _,err:=p.reserve(21);!errors.Is(err,ErrIndependentPoolCapacity){t.Fatalf("shared reservation exceeded: %v",err)}
 release();release()
 second,err:=p.reserve(70)
 if err!=nil{t.Fatal(err)}
 second()
}

func TestPoolRolloverContinuesWhileDeliveryBlocked(t *testing.T){
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 publish:=func(i int){
  t.Helper()
  w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 }
 publish(1)
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 entered:=make(chan struct{},1)
 failures:=make(chan error,8)
 done:=make(chan error,1)
 c:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxPoolBytes:8<<20,MaxGenerationBytes:1<<20,
  RolloverInterval:100*time.Millisecond,PollInterval:10*time.Millisecond,RetryBackoff:10*time.Millisecond,DeliveryWorkers:4,Lanes:[]IndependentPoolLane{lane},
  Seal:func(ctx context.Context,l IndependentPoolLane)(TransportGeneration,error){
   return SealIndependentClaim(ctx,l.Spool,l.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
  },
  Deliver:func(ctx context.Context,w IndependentPoolWork)error{
   select{case entered<-struct{}{}:default:}
   <-ctx.Done()
   return ctx.Err()
  },Retryable:func(error)bool{return true},Report:func(_, _ string,err error){select{case failures<-err:default:}},
 }
 go func(){done<-RunIndependentPoolSchedule(ctx,c)}()
 defer func(){cancel();select{case <-done:case <-time.After(10*time.Second):t.Error("scheduler failed to stop")}}()
 select{
 case <-entered:
 case err:=<-failures:t.Fatal(err)
 case <-time.After(10*time.Second):t.Fatal("first generation did not reach delivery")
 }
 publish(2)
 deadline:=time.After(10*time.Second)
 ticker:=time.NewTicker(20*time.Millisecond);defer ticker.Stop()
 for{
  works,err:=ListIndependentPoolWork(lane.ClaimRoot,sourceID)
  if err!=nil{t.Fatal(err)}
  if len(works)==2{
   for _,w:=range works{if _,err:=ExactPoolTransfer(pool,sourceID,w);err!=nil{t.Fatal(err)}}
   break
  }
  select{case err:=<-failures:t.Fatal(err);case <-deadline:t.Fatal("blocked delivery prevented second rollover");case <-ticker.C:}
 }
}

func TestBoundedRolloverDrainsAdmittedClaimOnStop(t *testing.T){
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 outstanding:=0
 reserve:=func(n uint64)(func(uint64)error,error){
  outstanding++
  return func(growth uint64)error{outstanding--;if growth>n{t.Errorf("growth exceeded reservation")};return nil},nil
 }
 a:=&IndependentWorkingAccounting{Reserve:reserve,Poison:func()error{t.Error("controlled stop poisoned accounting");return errors.New("poison")},TransactionBudget:32<<20}
 c:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxGenerationBytes:1<<20,Working:map[string]*IndependentWorkingAccounting{lane.ID:a},
 Accounting:&IndependentPoolAccounting{Reserve:reserve,Poison:a.Poison,CreditReclamation:func(uint64)error{return nil}},
 SealBounded:func(op context.Context,l IndependentPoolLane,limit uint64)(TransportGeneration,error){
  cancel()
  if op.Err()!=nil{t.Fatal("controlled stop cancelled admitted claim")}
  return SealIndependentClaim(op,l.Spool,l.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:limit,MaxEncodedBytes:limit})
 }}
 err=rolloverIndependentPoolLane(ctx,c,lane,nil)
 if err!=context.Canceled{t.Fatalf("expected clean stop at transaction boundary: %v",err)}
 if outstanding!=0{t.Fatalf("unsettled reservations: %d",outstanding)}
 works,err:=ListIndependentPoolWork(lane.ClaimRoot,sourceID)
 if err!=nil||len(works)!=1{t.Fatalf("admitted claim not closed: %v %v",works,err)}
 if _,err:=ExactPoolTransfer(pool,sourceID,works[0]);err!=nil{t.Fatal(err)}
}

func TestPoolRolloverFreezesCompleteReleasedBacklog(t *testing.T){
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 publish:=func(i int){
  t.Helper()
  w,err:=spool.NewWriter(lane.Spool,1,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err=w.Close();err!=nil{t.Fatal(err)}
  releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 }
 for i:=0;i<3;i++{publish(i)}
 before,err:=snapshotIndependentRollover(lane.Spool)
 if err!=nil||len(before)!=3{t.Fatalf("initial released backlog: %d %v",len(before),err)}
 p,err:=NewPoolReservation(pool,8<<20)
 if err!=nil{t.Fatal(err)}
 calls:=0
 ctx:=context.Background()
 c:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxPoolBytes:8<<20,MaxGenerationBytes:1<<20,
  Seal:func(ctx context.Context,l IndependentPoolLane)(TransportGeneration,error){
   calls++
   if calls==1{publish(99)}
   return SealIndependentClaim(ctx,l.Spool,l.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
  },
 }
 if err=rolloverIndependentPoolLane(ctx,c,lane,p);err!=nil{t.Fatal(err)}
 works,err:=ListIndependentPoolWork(lane.ClaimRoot,sourceID)
 if err!=nil||len(works)!=1||calls!=1{t.Fatalf("released backlog not sealed in one generation: works=%d calls=%d err=%v",len(works),calls,err)}
 _,claim,_,err:=verifyClosedPoolWork(works[0],sourceID)
 if err!=nil{t.Fatal(err)}
 if len(claim.Members)!=len(before){t.Fatalf("closed claim membership=%d want=%d",len(claim.Members),len(before))}
 for _,m:=range claim.Members{if !before[strings.ToLower(m.BatchID)]{t.Fatal("post-boundary publication entered frozen backlog")}}
 if _,err=ExactPoolTransfer(pool,sourceID,works[0]);err!=nil{t.Fatal(err)}
 remaining,err:=snapshotIndependentRollover(lane.Spool)
 if err!=nil||len(remaining)!=1{t.Fatalf("post-boundary batch not retained: %d %v",len(remaining),err)}
 for id:=range remaining{if before[id]{t.Fatal("original backlog member remained eligible")}}
 if err=rolloverIndependentPoolLane(ctx,c,lane,p);err!=nil{t.Fatal(err)}
 works,err=ListIndependentPoolWork(lane.ClaimRoot,sourceID)
 if err!=nil||len(works)!=2||calls!=2{t.Fatalf("next rollover did not admit retained batch: works=%d calls=%d err=%v",len(works),calls,err)}
}

func TestIndependentPoolCapacityDenialDoesNotHideCustodyFailure(t *testing.T){
 capacity:=fmt.Errorf("reservation refused: %w",ErrIndependentPoolCapacity)
 poison:=errors.New("accounting settlement uncertain")
 for _,err:=range []error{ErrIndependentPoolCapacity,capacity,errors.Join(capacity,ErrIndependentPoolCapacity)}{
  if !isIndependentPoolCapacityDenial(err){t.Fatalf("ordinary backpressure rejected: %v",err)}
 }
 for _,err:=range []error{nil,poison,errors.Join(capacity,poison),fmt.Errorf("operation: %w",errors.Join(capacity,poison)),errors.Join(poison,capacity)}{
  if isIndependentPoolCapacityDenial(err){t.Fatalf("uncertain custody treated as backpressure: %v",err)}
 }
}
