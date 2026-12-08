// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "io"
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

func TestPoolRolloverCapacityRetriesWithoutWaitingForNextBoundary(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
 defer cancel()
 attempts,reports:=0,0
 err:=retryIndependentPoolCapacity(ctx,time.Millisecond,func(err error){
  reports++
  if !onlyIndependentPoolCapacity(err){t.Fatal(err)}
 },func()error{
  attempts++
  if attempts<3{return ErrIndependentPoolCapacity}
  return nil
 })
 if err!=nil||attempts!=3||reports!=2{t.Fatalf("retry results: attempts=%d reports=%d err=%v",attempts,reports,err)}
}

func TestPoolRolloverDoesNotRetryAmbiguousCapacityFailure(t *testing.T){
 fatal:=errors.Join(ErrIndependentPoolCapacity,errors.New("uncertain mutation"))
 attempts:=0
 err:=retryIndependentPoolCapacity(context.Background(),time.Millisecond,func(error){t.Fatal("ambiguous failure retried")},func()error{attempts++;return fatal})
 if err!=fatal||attempts!=1{t.Fatalf("ambiguous outcome: attempts=%d err=%v",attempts,err)}
}

func TestPoolRolloverCapacityWaitStopsOnCancellation(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 attempts:=0
 err:=retryIndependentPoolCapacity(ctx,time.Hour,func(error){cancel()},func()error{attempts++;return ErrIndependentPoolCapacity})
 if err!=context.Canceled||attempts!=1{t.Fatalf("cancel outcome: attempts=%d err=%v",attempts,err)}
}


func TestPendingPoolSnapshotRetainsHeadUntilCompletion(t *testing.T){
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 capacity,err:=NewPoolReservation(pool,8<<20);if err!=nil{t.Fatal(err)}
 cfg:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxGenerationBytes:1<<20,
  Seal:func(ctx context.Context,l IndependentPoolLane)(TransportGeneration,error){
   return SealIndependentClaim(ctx,l.Spool,l.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
  }}
 publish:=func(i int){
  w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
  if err:=rolloverIndependentPoolLane(context.Background(),cfg,lane,capacity);err!=nil{t.Fatal(err)}
 }
 publish(1);publish(2)
 var q pendingPoolQueue
 first,found,acked,err:=q.next(pool,sourceID,lane.ClaimRoot,false)
 if err!=nil||!found||acked||len(q.works)!=2{t.Fatal(first,found,acked,err)}
 second:=q.works[1]
 if err:=q.complete(second);err==nil{t.Fatal("out of order completion accepted")}
 // A new closure during a failed delivery must not replace the
 // original head or restart enumeration of the backlog.
 publish(3)
 retry,found,acked,err:=q.next(pool,sourceID,lane.ClaimRoot,false)
 if err!=nil||!found||acked||retry!=first||len(q.works)!=2{t.Fatal(retry,err)}
 // Completion is called only after successful exact reclamation by
 // the scheduler; simulate that notification here to test the cursor.
 if err:=q.complete(first);err!=nil{t.Fatal(err)}
 next,found,_,err:=q.next(pool,sourceID,lane.ClaimRoot,false)
 if err!=nil||!found||next!=second||len(q.works)!=2{t.Fatal(next,err)}
}

func TestPoolDeliveryRetryPolicyCannotOverrideUncertainCustody(t *testing.T){
 calls:=0
 retry:=func(error)bool{calls++;return true}
 mixed:=errors.Join(ErrIndependentPoolCapacity,errors.New("uncertain ACK settlement"))
 if retryableIndependentPoolDelivery(mixed,retry)||calls!=0{t.Fatal("mixed custody error reached transport retry policy")}
 if !retryableIndependentPoolDelivery(ErrIndependentPoolCapacity,retry)||calls!=0{t.Fatal("ordinary capacity denial not retried")}
 if !retryableIndependentPoolDelivery(errors.New("connection lost"),retry)||calls!=1{t.Fatal("transport retry policy not consulted")}
 if retryableIndependentPoolDelivery(nil,retry)||calls!=1{t.Fatal("nil error reached retry policy")}
}

func TestBoundedRolloverRetryCancelsBeforeClaimAdmission(t *testing.T){
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err=w.Close();err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 a:=&IndependentWorkingAccounting{
  TransactionBudget:32<<20,
  Reserve:func(uint64)(func(uint64)error,error){return nil,ErrIndependentPoolCapacity},
  Poison:func()error{return errors.New("unexpected poison")},
 }
 c:=IndependentPoolSchedule{Pool:pool,SourceID:"iss-fs-01.iss.local",MaxGenerationBytes:1<<20,RetryBackoff:time.Millisecond,
  Working:map[string]*IndependentWorkingAccounting{lane.ID:a},
  SealBounded:func(context.Context,IndependentPoolLane,uint64)(TransportGeneration,error){return TransportGeneration{},errors.New("unexpected seal")},
 }
 type locked struct{guard io.Closer;err error}
 boundary:=make(chan locked,1)
 done:=make(chan error,1)
 go func(){
  first:=true
  done<-rolloverIndependentPoolLaneRetry(ctx,c,lane,nil,func(error){
   if !first{return}
   first=false
   guard,e:=spool.AcquirePublishBoundaryContext(ctx,lane.Spool)
   boundary<-locked{guard,e}
  })
 }()
 var held locked
 select{
 case held=<-boundary:
 case err:=<-done:t.Fatalf("rollover exited before capacity retry: %v",err)
 case <-time.After(5*time.Second):t.Fatal("capacity retry not reached")
 }
 if held.err!=nil{t.Fatal(held.err)}
 defer held.guard.Close()
 // Keep the publication lock held while the next claim selection waits.
 // Cancellation must finish without requiring the lock owner to release.
 time.Sleep(100*time.Millisecond)
 cancel()
 select{
 case err:=<-done:
  if !errors.Is(err,context.Canceled){t.Fatalf("shutdown result: %v",err)}
 case <-time.After(3*time.Second):
  _=held.guard.Close()
  <-done
  t.Fatal("pre-admission retry ignored cancellation")
 }
 if _,err:=os.Lstat(independentClaimDir(lane.ClaimRoot));!errors.Is(err,os.ErrNotExist){t.Fatalf("unexpected active claim: %v",err)}
 if err:=held.guard.Close();err!=nil{t.Fatal(err)}
 remaining,err:=snapshotIndependentRollover(lane.Spool)
 if err!=nil||len(remaining)!=1{t.Fatalf("released batch not preserved: %d %v",len(remaining),err)}
}
