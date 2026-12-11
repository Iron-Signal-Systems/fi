// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "sync"
)

const nativeMaxData uint64=512<<20
const nativeMaxManifest uint64=1<<20
const nativeMaxEnvelope uint64=75<<30
const nativeMaxWire uint64=1<<30

// The staging reservation includes per-frame expansion/headroom and the
// index. Fit even the maximum number of small members into the configured
// encoded ceiling instead of assuming compression ratio. Selection also
// applies its existing conservative artifact framing allowance.
func nativeClaimCeiling(encoded,pool uint64)(uint64,error){
 if pool<encoded{encoded=pool}
 if encoded>nativeMaxEnvelope{encoded=nativeMaxEnvelope}
 const fixed=uint64(rollingClosedInventoryMax)+uint64(independentClaimMaxMembers)*(64<<10)
 if encoded<=fixed+128{return 0,errors.New("FI native pool ceiling cannot contain maximum frame metadata")}
 available:=encoded-fixed
 return available-available/17-1,nil
}

func listNativeClosedWork(lane IndependentPoolLane)([]IndependentPoolWork,error){
 entries,err:=os.ReadDir(lane.ClaimRoot)
 if err!=nil{return nil,err}
 var works []IndependentPoolWork
 for _,entry:=range entries{
  name:=entry.Name()
  if strings.HasPrefix(name,poolClosedPrefix)||strings.HasPrefix(name,rollingRetiredPrefix){return nil,errors.New("FI native sender requires explicit cutover of prior closed custody")}
  if !strings.HasPrefix(name,nativeClosedPrefix){continue}
  id:=strings.TrimPrefix(name,nativeClosedPrefix)
  if !independentClaimSafeID(id)||!entry.IsDir()||entry.Type()&os.ModeSymlink!=0{return nil,errors.New("FI native closed work namespace invalid")}
  works=append(works,IndependentPoolWork{ClaimRoot:lane.ClaimRoot,GenerationID:id})
 }
 return works,nil
}

// Recover working payload from interrupted closure before permitting either
// lane loop to start. Only the trusted authority may measure and delete.
func recoverNativeLaneWorking(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane)error{
 works,err:=listNativeClosedWork(lane)
 if err!=nil{return err}
 for _,w:=range works{
  if err:=ctx.Err();err!=nil{return err}
  path:=filepath.Join(w.ClaimRoot,nativeClosedPrefix+w.GenerationID,rollingRetiredSource)
  if _,err:=os.Lstat(path);err==nil{
   if err:=c.Accounting.ReclaimGeneration(ctx,w);err!=nil{return err}
  }else if !errors.Is(err,os.ErrNotExist){return err}
 }
 return nil
}

func rolloverNativeLane(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane,mu *sync.Mutex,backpressure func(error))error{
 limit,err:=nativeClaimCeiling(c.MaxGenerationBytes,c.MaxPoolBytes)
 if err!=nil{return err}
 a:=c.Working[lane.ID]
 releaseSource:=lane.Spool
 if original:=c.SpilloverReleaseSources[lane.ID];original!=""{releaseSource=original}
 eligible,err:=snapshotIndependentRolloverFrom(ctx,lane.Spool,releaseSource)
 if err!=nil{return err}
 return retryIndependentPoolCapacity(ctx,c.RetryBackoff,backpressure,func()error{
  for ctx.Err()==nil{
   mu.Lock()
   claim,found,err:=nextIndependentClaimFrom(ctx,lane.Spool,lane.ClaimRoot,releaseSource,c.SourceID,limit,eligible,a)
   mu.Unlock()
   if err!=nil{return err}
   if !found{return nil}
   if !claim.DirectPool{return errors.New("FI native sender cannot adopt non-direct active claim")}
   op:=context.WithoutCancel(ctx)
   dir:=independentClaimDir(lane.ClaimRoot)
   // An existing handoff authorizes resumption of interrupted original
   // moves. Do not try to reopen producer originals already moved.
   if _,err:=os.Lstat(filepath.Join(dir,nativeHandoffName));errors.Is(err,os.ErrNotExist){
    if err:=c.NativePrepare(op,lane,a);err!=nil{return err}
    if err:=StageRollingNativePool(op,lane,c.Pool,c.SourceID,nativeMaxData,nativeMaxManifest,nativeMaxEnvelope,nativeMaxWire,c.Accounting);err!=nil{return err}
   }else if err!=nil{return err}
   mu.Lock()
   w,err:=CloseRollingNativePoolClaim(op,lane,c.Pool,c.SourceID,claim.GenerationID,nativeMaxData,nativeMaxManifest,nativeMaxEnvelope,nativeMaxWire,a)
   if err==nil{err=c.Accounting.ReclaimGeneration(op,w)}
   mu.Unlock()
   if err!=nil{return err}
  }
  return ctx.Err()
 })
}

// Finite snapshots retain their head through retry. Settled historical
// receipts are skipped, while acknowledged surviving payload is reclaimed
// without reopening the network. The caller holds lane namespace ownership.
func(q *pendingPoolQueue) nextNative(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane)(IndependentPoolWork,bool,bool,error){
 var zero IndependentPoolWork
 if q.offset==len(q.works){
  works,err:=listNativeClosedWork(lane)
  if err!=nil{return zero,false,false,err}
  q.works,q.offset=works,0
 }
 for q.offset<len(q.works){
  if err:=ctx.Err();err!=nil{return zero,false,false,err}
  w:=q.works[q.offset]
  ack,err:=NativeClosedAcknowledgementPresent(ctx,lane,c.Pool,c.SourceID,w.GenerationID)
  if err!=nil{return zero,false,false,err}
  if !ack{return w,true,false,nil}
  for _,path:=range []string{filepath.Join(c.Pool,nativeFramePoolPrefix+w.GenerationID),filepath.Join(w.ClaimRoot,nativeClosedPrefix+w.GenerationID,rollingRetiredSource)}{
   if _,err:=os.Lstat(path);err==nil{return w,true,true,nil}else if !errors.Is(err,os.ErrNotExist){return zero,false,false,err}
  }
  q.offset++
 }
 q.works=nil;q.offset=0
 return zero,false,false,nil
}

// Before reporting shared service readiness, reject the prior generation
// namespace. This is a structural cutover gate only; per-lane source
// proof and recovery still run independently. Never remove old custody.
func validateNativeCutover(c IndependentPoolSchedule)error{
 entries,err:=os.ReadDir(c.Pool)
 if err!=nil{return err}
 for _,e:=range entries{
  n:=e.Name()
  if strings.HasPrefix(n,"generation-")||strings.HasPrefix(n,".pool-stage-")||strings.HasPrefix(n,poolDeliveredPrefix){
   return errors.New("FI native sender requires explicit cutover of prior FIGT pool custody")
  }
 }
 for _,lane:=range c.Lanes{
  if _,err:=listNativeClosedWork(lane);err!=nil{return err}
  active:=independentClaimDir(lane.ClaimRoot)
  if _,err:=os.Lstat(active);errors.Is(err,os.ErrNotExist){continue}else if err!=nil{return err}
  claim,err:=loadIndependentClaimIntent(active)
  if err!=nil{return err}
  if !claim.DirectPool||claim.SourceID!=c.SourceID{return errors.New("FI native sender cannot adopt prior active claim")}
  if err:=verifyIndependentClaimSource(claim,lane.Spool);err!=nil{return err}
  children,err:=os.ReadDir(active)
  if err!=nil{return err}
  for _,child:=range children{
   switch child.Name(){
   case "intent.json",rollingActiveInventoryName,nativeHandoffName:
    if !child.Type().IsRegular(){return errors.New("FI native active receipt invalid")}
   case rollingRetiredSource:
    if !child.IsDir()||child.Type()&os.ModeSymlink!=0{return errors.New("FI native active retirement invalid")}
   default:return errors.New("FI native sender has legacy or interrupted active claim artifacts")
   }
  }
 }
 return nil
}
