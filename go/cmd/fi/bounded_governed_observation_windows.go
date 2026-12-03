// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "errors"
 "fmt"
 "sync"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/objbroker"
)

// Prepare observations without touching the spool, source cursor, or
// private publication intent. Worker output is restored to original
// selection order; adaptive permits cover NTFS source work only.
func prepareGroupedGovernedObservations(ctx context.Context,segments []usncapture.Segment,roots []usncapture.GovernedProcessingPlan,paths map[string]string,policy usncapture.ObservationPolicy,workers int,admission *baselineAdaptiveAdmission,acceptHistory func(usncapture.Segment)error,read independentNTFSReader)([]usncapture.ObservationInterval,error){
 if ctx==nil||workers<1||workers>16||paths==nil||read==nil||acceptHistory==nil||len(segments)==0||len(segments)>usncapture.MaxPublicationGroupSegments{return nil,ficustody.ErrAccountingAccess}
 result:=make([]usncapture.ObservationInterval,0,len(segments))
 total:=0
 for _,seg:=range segments{
  if err:=ctx.Err();err!=nil{return nil,err}
  if err:=acceptHistory(seg);err!=nil{return nil,err}
  selection,err:=usncapture.SelectPolicyObservations(seg,roots,policy)
  if err!=nil{return nil,err}
  n:=len(selection.Requests)
  if n>usncapture.MaxPublicationGroupRecords-total{return nil,usncapture.ErrCapacity}
  total+=n
  interval:=usncapture.ObservationInterval{Segment:seg}
  if n==0{
   interval.NoWork,err=usncapture.VerifyNoWorkObservationProof(seg,roots,policy)
   if err!=nil{return nil,err}
  }else{
   for _,req:=range selection.Requests{if paths[req.RootScopeID]==""{return nil,fmt.Errorf("missing governed observation path for scope %s",req.RootScopeID)}}
   interval.Outcomes=make([]usncapture.PublishedNTFSObservation,n)
   count:=workers
   if count>n{count=n}
   workerCtx,cancel:=context.WithCancel(ctx)
   failures:=make([]error,count)
   var wg sync.WaitGroup
   for i:=0;i<count;i++{
    wg.Add(1)
    go func(slot int){
     defer wg.Done()
     fail:=func(err error){failures[slot]=err;cancel()}
     for j:=slot;j<n;j+=count{
      if err:=workerCtx.Err();err!=nil{return}
      req:=selection.Requests[j]
      if admission!=nil{if err:=admission.acquire(workerCtx);err!=nil{fail(err);return}}
      actual,readErr:=read(workerCtx,req.RootScopeID,paths[req.RootScopeID],req.ObjectIdentity)
      if admission!=nil{if err:=admission.finish(1,readErr!=nil);err!=nil{fail(err);return}}
      if err:=workerCtx.Err();err!=nil{return}
      if errors.Is(readErr,objbroker.ErrGovernedObservationHandoff){fail(readErr);return}
      outcome,err:=makeUSNSelectiveOutcome(req,seg.Batch.VolumeIdentity,actual,readErr)
      if err!=nil{fail(err);return}
      interval.Outcomes[j]=usncapture.PublishedNTFSObservation{ScopeID:req.RootScopeID,Payload:outcome}
     }
    }(i)
   }
   wg.Wait()
   cancel()
   if err:=errors.Join(failures...);err!=nil{return nil,err}
   if err:=ctx.Err();err!=nil{return nil,err}
   for _,outcome:=range interval.Outcomes{if outcome.ScopeID==""||outcome.Payload==nil{return nil,errors.New("FI incomplete grouped observation preparation")}}
  }
  result=append(result,interval)
 }
 return result,nil
}

// The installed caller must hold its admitted governed lane ownership and
// recover exact pending releases before invoking this function. It must
// never switch to the legacy source-owned observation ledger on failure.
func processBoundedGovernedObservationGroup(ctx context.Context,checkpoint *usncapture.IndependentObservationCheckpoint,history *usncapture.DirectoryHistoryIndex,roots []usncapture.GovernedProcessingPlan,paths map[string]string,collector spool.CollectorIdentity,policy usncapture.ObservationPolicy,workers int,publish func([]spool.ReleasedBatch)error)(bool,error){
 if ctx==nil{return false,ficustody.ErrAccountingAccess}
 lane,ok:=baselineLaneFromContext(ctx)
 admission:=baselineAdmissionFromContext(ctx)
 if !ok||lane.producer!=ficustody.GovernedProducer||!lane.capacity.Valid()||admission==nil||checkpoint==nil||history==nil||publish==nil{return false,ficustody.ErrAccountingAccess}
 group,err:=checkpoint.Next()
 if err!=nil||len(group)==0{return false,err}
 prepared,err:=prepareGroupedGovernedObservations(ctx,group,roots,paths,policy,workers,admission,history.AcceptCommittedSegment,observeCurrentSelectedNTFS)
 if err!=nil{return false,err}
 hasWork:=false
 for _,interval:=range prepared{if len(interval.Outcomes)>0{hasWork=true;break}}
 if !hasWork{
  proof,err:=usncapture.VerifyIndependentObservationGroup(ctx,prepared,nil)
  if err!=nil{return false,err}
  if err:=checkpoint.Begin(group);err!=nil{return false,err}
  if err:=checkpoint.CommitAndRelease(proof,publish);err!=nil{return false,err}
  return true,nil
 }
 writer,err:=spool.NewWriter(lane.spool,spool.DefaultBatchSize,collector)
 if err!=nil{return false,err}
 if err:=checkpoint.Begin(group);err!=nil{return false,errors.Join(err,writer.Abandon())}
 for _,interval:=range prepared{
  for _,outcome:=range interval.Outcomes{
   if err:=ctx.Err();err!=nil{return false,errors.Join(err,writer.Abandon())}
   if err:=writer.Append("USNSelectiveObservation",outcome.ScopeID,outcome.Payload);err!=nil{return false,errors.Join(err,writer.Abandon())}
  }
 }
 if err:=writer.Close();err!=nil{return false,err}
 proof,err:=usncapture.VerifyIndependentObservationGroup(ctx,prepared,writer.FinalizedBatches())
 if err!=nil{return false,err}
 if err:=checkpoint.CommitAndRelease(proof,publish);err!=nil{return false,err}
 return true,nil
}
