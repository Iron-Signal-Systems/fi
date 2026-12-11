// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// Exercise the selected runtime scheduler path. The authority callback
// is a portable fixture; actual ACLs, IPC and ledger are separate gates.
func TestNativeSchedulerOfflineRolloverAndRestart(t *testing.T){
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 var members []spool.ReleasedBatch
 publish:=func(i int){
  t.Helper()
  w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
  b:=w.FinalizedBatches()[0]
  m,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
  if err!=nil{t.Fatal(err)}
  members=append(members,m)
 }
 reserve:=func(n uint64)(func(uint64)error,error){return func(used uint64)error{if used>n{return errors.New("fixture reservation exceeded")};return nil},nil}
 a:=&IndependentWorkingAccounting{DirectPool:true,TransactionBudget:8<<20,Reserve:reserve,Poison:func()error{return errors.New("unexpected fixture accounting poison")}}
 authority:=&IndependentPoolAccounting{Reserve:reserve,Poison:a.Poison,ReclaimGeneration:func(ctx context.Context,w IndependentPoolWork)error{
  if err:=ReclaimClosedNativeWorkingOriginals(ctx,lane,pool,sourceID,w.GenerationID);err!=nil{return err}
  ack,err:=NativeClosedAcknowledgementPresent(ctx,lane,pool,sourceID,w.GenerationID)
  if err!=nil||!ack{return err}
  return ReclaimAcknowledgedNativePool(ctx,lane,pool,sourceID,w.GenerationID)
 }}
 entered:=make(chan struct{},1)
 reports:=make(chan error,16)
 cfg:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxPoolBytes:1<<30,MaxGenerationBytes:512<<20,
  RolloverInterval:100*time.Millisecond,PollInterval:10*time.Millisecond,RetryBackoff:10*time.Millisecond,DeliveryWorkers:1,
  Lanes:[]IndependentPoolLane{lane},Working:map[string]*IndependentWorkingAccounting{lane.ID:a},Accounting:authority,
  AdmitLane:func(context.Context,IndependentPoolLane)error{return nil},
  NativePrepare:func(ctx context.Context,l IndependentPoolLane,a *IndependentWorkingAccounting)error{
   _,err:=PrepareRollingActiveClaimInventory(ctx,l.Spool,l.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert},nativeMaxData,nativeMaxManifest,nativeMaxEnvelope,a)
   return err
  },
  DeliverAccounted:func(ctx context.Context,w IndependentPoolWork,a *IndependentWorkingAccounting)error{
   select{case entered<-struct{}{}:default:}
   <-ctx.Done()
   return ctx.Err()
  },
  Retryable:func(err error)bool{return errors.Is(err,io.ErrUnexpectedEOF)},
  Report:func(_, _ string,err error){select{case reports<-err:default:}},
 }
 publish(1)
 ctx,cancel:=context.WithCancel(context.Background())
 done:=make(chan error,1)
 go func(){done<-RunIndependentPoolSchedule(ctx,cfg)}()
 stopped:=false
 defer func(){cancel();if !stopped{select{case <-done:case <-time.After(10*time.Second):t.Error("scheduler did not stop")}}}()
 select{case <-entered:case err:=<-reports:t.Fatal(err);case <-time.After(10*time.Second):t.Fatal("native delivery never entered")}
 publish(2)
 deadline:=time.After(10*time.Second)
 ticker:=time.NewTicker(20*time.Millisecond);defer ticker.Stop()
 for{
  works,err:=listNativeClosedWork(lane)
  if err!=nil{t.Fatal(err)}
  if len(works)==2{
   clean:=true
   for _,w:=range works{
    if _,err:=os.Stat(filepath.Join(w.ClaimRoot,nativeClosedPrefix+w.GenerationID,rollingRetiredSource));!os.IsNotExist(err){clean=false}
   }
   if clean{break}
  }
  select{case err:=<-reports:t.Fatal(err);case <-deadline:t.Fatal("receiver outage prevented independent rollover");case <-ticker.C:}
 }
 cancel()
 select{case err:=<-done:stopped=true;if !errors.Is(err,context.Canceled){t.Fatal(err)};case <-time.After(10*time.Second):t.Fatal("native scheduler stop timed out")}
 ctx=context.Background()
 coverage,err:=VerifyPoolCheckpointCoverage(ctx,lane.Spool,lane.ClaimRoot,pool,sourceID,members)
 if err!=nil||!coverage.Complete||coverage.Generations!=2{t.Fatalf("offline coverage: %+v %v",coverage,err)}
 if err:=recoverNativeLaneWorking(ctx,cfg,lane);err!=nil{t.Fatal(err)}
 var q pendingPoolQueue
 for i:=0;i<2;i++{
  w,found,acked,err:=q.nextNative(ctx,cfg,lane)
  if err!=nil||!found||acked{t.Fatal("restart queue",found,acked,err)}
  _,_,inv,_,err:=loadClosedNativeHandoff(lane,pool,sourceID,w,nativeMaxData,nativeMaxManifest,nativeMaxEnvelope,nativeMaxWire)
  if err!=nil{t.Fatal(err)}
  session,err:=transportgeneration.NewRollingSenderSession(inv.Signed)
  if err!=nil{t.Fatal(err)}
  var replies,wire bytes.Buffer
  for j:=0;j<session.Count();j++{
   reply,err:=session.Reply(uint32(j),transportgeneration.RollingReplyAlreadyRecorded,strings.Repeat("a",64))
   if err!=nil{t.Fatal(err)}
   if err:=transportgeneration.WriteRollingBatchReply(&replies,reply);err!=nil{t.Fatal(err)}
  }
  raw:=append([]byte(nil),replies.Bytes()...)
  deliver:=func(r io.Reader)error{return DeliverClosedRollingNativePool(ctx,lane,pool,sourceID,w,rollingFixtureStream{r,&wire},nativeMaxData,nativeMaxManifest,nativeMaxEnvelope,nativeMaxWire,a)}
  if err:=deliver(bytes.NewReader(raw[:len(raw)-1]));err==nil{t.Fatal("interrupted native ACK accepted")}
  if _,err:=os.Stat(filepath.Join(pool,nativeFramePoolPrefix+w.GenerationID));err!=nil{t.Fatal("pending custody lost",err)}
  wire.Reset()
  if err:=deliver(bytes.NewReader(raw));err!=nil{t.Fatal(err)}
  if err:=authority.ReclaimGeneration(ctx,w);err!=nil{t.Fatal(err)}
  if err:=q.complete(w);err!=nil{t.Fatal(err)}
 }
 var restarted pendingPoolQueue
 if _,found,_,err:=restarted.nextNative(ctx,cfg,lane);err!=nil||found{t.Fatal("retired generation requeued",found,err)}
 after,err:=VerifyPoolCheckpointCoverage(ctx,lane.Spool,lane.ClaimRoot,pool,sourceID,members)
 if err!=nil||!after.Complete||after.ProofSHA256!=coverage.ProofSHA256{t.Fatalf("coverage changed: %+v %v",after,err)}
 cfg.Seal=func(context.Context,IndependentPoolLane)(TransportGeneration,error){return TransportGeneration{},errors.New("legacy called")}
 if err:=validateIndependentPoolSchedule(cfg);err==nil{t.Fatal("mixed FIGT/native schedule accepted")}
}

func TestNativeClaimCeilingConservative(t *testing.T){
 const capBytes=512<<20
 limit,err:=nativeClaimCeiling(capBytes,capBytes)
 if err!=nil{t.Fatal(err)}
 if limit+limit/16+uint64(independentClaimMaxMembers)*(64<<10)+uint64(rollingClosedInventoryMax)>capBytes{t.Fatal("native frame reservation can exceed configured ceiling")}
}

func TestNativeCutoverRejectsLegacyCustodyBeforeReady(t *testing.T){
 root:=t.TempDir()
 pool:=filepath.Join(root,"pool")
 lane:=IndependentPoolLane{ID:"test",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 for _,p:=range []string{pool,lane.Spool,lane.ClaimRoot}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 c:=IndependentPoolSchedule{Pool:pool,SourceID:"iss-fs-01.iss.local",Lanes:[]IndependentPoolLane{lane}}
 if err:=validateNativeCutover(c);err!=nil{t.Fatal(err)}
 for _,name:=range []string{"generation-old",".pool-stage-old-1",poolDeliveredPrefix+"old"}{
  p:=filepath.Join(pool,name)
  if err:=os.Mkdir(p,0700);err!=nil{t.Fatal(err)}
  if err:=validateNativeCutover(c);err==nil{t.Fatal("legacy pool accepted",name)}
  if _,err:=os.Stat(p);err!=nil{t.Fatal("legacy custody modified",err)}
  if err:=os.Remove(p);err!=nil{t.Fatal(err)}
 }
 p:=filepath.Join(lane.ClaimRoot,poolClosedPrefix+"old")
 if err:=os.Mkdir(p,0700);err!=nil{t.Fatal(err)}
 if err:=validateNativeCutover(c);err==nil{t.Fatal("legacy closed custody accepted")}
 if _,err:=os.Stat(p);err!=nil{t.Fatal("legacy closed custody modified",err)}
}
