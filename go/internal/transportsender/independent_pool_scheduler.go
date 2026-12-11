// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "sync"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// IndependentPoolLane binds one producer's admitted spool and working claim
// root. Both must be on the same native volume. The common pool may be on
// another volume. Native identity/ACL admission remains a runtime obligation.
type IndependentPoolLane struct{
 ID,Spool,ClaimRoot string
}

type IndependentPoolSchedule struct{
 Pool,SourceID string
 MaxPoolBytes,MaxGenerationBytes uint64
 RolloverInterval,PollInterval,RetryBackoff time.Duration
 DeliveryWorkers int
 Lanes []IndependentPoolLane
 // SpilloverReleaseSources maps admitted alternate lane IDs to their
 // original working spool. The durable release catalog never moves.
 SpilloverReleaseSources map[string]string
 // AdmitLane runs once per lane before either rollover or delivery can
 // read that lane. An absent USN proof may wait without blocking peers.
 AdmitLane func(context.Context,IndependentPoolLane)error
 // Ready is called only after shared scheduler admission succeeds.
 Ready func()
 // Accounting, when provided, replaces pool-local reservations with the
 // admitted physical-volume authority. Production activation must supply it.
 Accounting *IndependentPoolAccounting
 // Working is optional during development. When present, every lane
 // must have its own authority-bound claim/sealing allocation capability.
 Working map[string]*IndependentWorkingAccounting
 // NativePrepare selects ASA-1 exclusively. No FIGT sealer or recovery
 // session may be configured alongside it. It persists the signed inventory.
 NativePrepare func(context.Context,IndependentPoolLane,*IndependentWorkingAccounting)error
 // Seal owns its signing identity for this call only.
 Seal func(context.Context,IndependentPoolLane)(TransportGeneration,error)
 // Bounded runtime must enforce the exact derived ceiling on both
 // canonical and encoded streams; legacy diagnostic Seal is separate.
 SealBounded func(context.Context,IndependentPoolLane,uint64)(TransportGeneration,error)
 // SealDirect writes the signed generation directly into its admitted pool.
 // Its limit is the exact reserved encoded ceiling, not a working quota.
 SealDirect func(context.Context,IndependentPoolLane,uint64)(TransportGeneration,error)
 // Deliver must return only after exact durable ACK persistence or an error.
 Deliver func(context.Context,IndependentPoolWork)error
 // Required with Working. The runtime must use the accounted ACK path.
 DeliverAccounted func(context.Context,IndependentPoolWork,*IndependentWorkingAccounting)error
 // RecoveryMembers is zero unless the installed peer contract enables
 // multi-generation sessions. Use one existing delivery slot per session.
 RecoveryMembers int
 RecoverAccounted func(context.Context,[]IndependentPoolWork,*IndependentWorkingAccounting)(RecoverySessionResult,error)
 Retryable func(error)bool
 Report func(lane,stage string,err error)
 // Progress receives exact generation completion, not an estimate of
 // source record counts. A failure report remains a separate event.
 Progress func(lane,stage string)
}

// PoolReservation tracks conservative physical file-length occupancy and
// in-flight reservations. Only the small admission section is serialized;
// compression, copying, verification and delivery never hold this lock.
// Reservations intentionally double-count bytes already being written until
// release, avoiding optimistic admission during concurrent staging.
type PoolReservation struct{
 root string
 limit,reserved uint64
 mu sync.Mutex
}

func NewPoolReservation(root string,limit uint64)(*PoolReservation,error){
 if !filepath.IsAbs(root)||limit==0{return nil,errors.New("FI pool reservation requires absolute root and positive bound")}
 info,err:=os.Lstat(root)
 if err!=nil{return nil,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return nil,errors.New("FI pool root is not a real directory")}
 return &PoolReservation{root:root,limit:limit},nil
}

func (p *PoolReservation) reserve(bytes uint64)(func(),error){
 if bytes==0{return nil,errors.New("FI pool reservation cannot be empty")}
 p.mu.Lock()
 defer p.mu.Unlock()
 var used uint64
 err:=filepath.WalkDir(p.root,func(path string,e os.DirEntry,err error)error{
  if err!=nil{
   // An independent delivery worker may have just reclaimed this entry.
   if errors.Is(err,os.ErrNotExist)&&path!=p.root{return nil}
   return err
  }
  if e.Type()&os.ModeSymlink!=0{return errors.New("FI pool contains reparse/symlink entry")}
  if e.IsDir(){return nil}
  info,err:=e.Info()
  if errors.Is(err,os.ErrNotExist){return nil}
  if err!=nil{return err}
  if !info.Mode().IsRegular()||info.Size()<0{return errors.New("FI pool contains nonregular artifact")}
  n:=uint64(info.Size())
  if n>^uint64(0)-used{return errors.New("FI pool byte count overflow")}
  used+=n
  return nil
 })
 if err!=nil{return nil,err}
 if used>p.limit||p.reserved>p.limit-used||bytes>p.limit-used-p.reserved{return nil,ErrIndependentPoolCapacity}
 p.reserved+=bytes
 var once sync.Once
 return func(){once.Do(func(){p.mu.Lock();p.reserved-=bytes;p.mu.Unlock()})},nil
}

func poolGenerationSize(g TransportGeneration)(uint64,error){
 var n uint64
 for _,path:=range []string{g.Published.MetadataPath,g.Published.PayloadPath}{
  info,err:=os.Lstat(path)
  if err!=nil{return 0,err}
  if !info.Mode().IsRegular()||info.Size()<=0{return 0,errors.New("FI pool reservation source is not regular")}
  size:=uint64(info.Size())
  if size>^uint64(0)-n{return 0,errors.New("FI pool generation size overflow")}
  n+=size
 }
 return n,nil
}

// rolloverIndependentPoolLane snapshots the released membership once per
// invocation, drains only that membership, and splits it at the existing
// generation envelope limit. A surviving claim is always recovered first.
// Pool exhaustion defers ownership transfer without deleting source data.
func rolloverIndependentPoolLane(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane,p *PoolReservation)error{
 return rolloverIndependentPoolLaneRetry(ctx,c,lane,p,nil)
}

// A capacity-blocked rollover keeps its original eligible membership and
// retries at the delivery retry interval. It does not wait for another
// generation boundary or admit batches published after that boundary.
func rolloverIndependentPoolLaneRetry(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane,p *PoolReservation,backpressure func(error))error{
 if a:=c.Working[lane.ID];a!=nil&&a.TransactionBudget!=0{
  if a.DirectPool{
   if c.SealDirect==nil||c.Accounting==nil||a.TransactionBudget<8<<20{return errors.New("FI direct pool lane lacks bounded custody authority")}
   if c.MaxPoolBytes<=1<<20{return ErrIndependentPoolCapacity}
   if c.MaxGenerationBytes>c.MaxPoolBytes-(1<<20){c.MaxGenerationBytes=c.MaxPoolBytes-(1<<20)}
  }else{
   limit,err:=WorkingGenerationCeiling(a.TransactionBudget,c.MaxGenerationBytes)
   if err!=nil{return err}
   if c.SealBounded==nil{return errors.New("FI bounded lane has no ceiling-aware sealer")}
   c.MaxGenerationBytes=limit
  }
 }
 releaseSource:=lane.Spool
 if original:=c.SpilloverReleaseSources[lane.ID];original!=""{releaseSource=original}
 eligible,err:=snapshotIndependentRolloverFrom(ctx,lane.Spool,releaseSource)
 if err!=nil{return err}
 return retryIndependentPoolCapacity(ctx,c.RetryBackoff,backpressure,func()error{
 for ctx.Err()==nil{
  // Selection can wait on the producer publication boundary, including
  // after a capacity denial. Keep it cancellable until a durable claim
  // exists. Claim creation settles its reservation even on failure.
  claim,found,err:=nextIndependentClaimFrom(ctx,lane.Spool,lane.ClaimRoot,releaseSource,c.SourceID,c.MaxGenerationBytes,eligible,c.Working[lane.ID])
  if err!=nil{return err}
  if !found{return nil}
  // Once admitted, drain the exact claim through durable closure before
  // observing cancellation. No new admission uses this detached context.
  claimCtx:=ctx
  if c.Working[lane.ID]!=nil&&c.Working[lane.ID].TransactionBudget!=0{
   claimCtx=context.WithoutCancel(ctx)
  }
  staged:=filepath.Join(c.Pool,"generation-"+claim.GenerationID)
  if _,err:=os.Lstat(staged);errors.Is(err,os.ErrNotExist){
   if claim.DirectPool{
    if a:=c.Working[lane.ID];a==nil||!a.DirectPool{return errors.New("FI direct pool claim requires approved direct mode")}
    if err:=stageDirectAccountedPoolGeneration(claimCtx,c,lane,claim);err!=nil{return err}
   }else{
   var g TransportGeneration
   var err error
   if a:=c.Working[lane.ID];a!=nil{g,err=sealAccountedWorkingClaim(claimCtx,c,lane,claim,a)}else{g,err=c.Seal(ctx,lane)}
   if err!=nil{return err}
   if g.GenerationID!=claim.GenerationID{return errors.New("FI rollover seal changed claim identity")}
   size,err:=poolGenerationSize(g)
   if err!=nil{return err}
   if c.Accounting!=nil{
    err=stageAccountedPoolGeneration(claimCtx,c,lane,claim.GenerationID,size)
   }else{
    release,e:=p.reserve(size)
    if e!=nil{return e}
    _,err=StageIndependentPoolGeneration(ctx,lane.ClaimRoot,c.Pool,c.SourceID,size)
    release()
   }
   if err!=nil{return err}
   }
  }else if err!=nil{return err}
  if _,err:=closeIndependentPoolClaimAccounted(claimCtx,lane.Spool,lane.ClaimRoot,c.Pool,c.SourceID,c.Working[lane.ID]);err!=nil{return err}
  // Any newly published batch is excluded even if sealing crossed another
  // timer boundary. Already retired claim members cannot be selected again.
 }
 return ctx.Err()
 })
}

// Only an explicit capacity denial is a safe retry. An error that also
// contains an uncertain mutation or accounting failure must remain fatal.
func onlyIndependentPoolCapacity(err error)bool{
 if err==ErrIndependentPoolCapacity{return true}
 if multi,ok:=err.(interface{Unwrap()[]error});ok{
  children:=multi.Unwrap()
  if len(children)==0{return false}
  for _,child:=range children{if !onlyIndependentPoolCapacity(child){return false}}
  return true
 }
 if one,ok:=err.(interface{Unwrap()error});ok{return onlyIndependentPoolCapacity(one.Unwrap())}
 return false
}

// Transport retry policy cannot override an ambiguous capacity settlement.
func retryableIndependentPoolDelivery(err error,retryable func(error)bool)bool{
 if onlyIndependentPoolCapacity(err){return true}
 if err==nil||errors.Is(err,ErrIndependentPoolCapacity){return false}
 return retryable!=nil&&retryable(err)
}

func retryIndependentPoolCapacity(ctx context.Context,delay time.Duration,backpressure func(error),attempt func()error)error{
 for{
  if err:=ctx.Err();err!=nil{return err}
  err:=attempt()
  if backpressure==nil||delay<=0||!onlyIndependentPoolCapacity(err){return err}
  backpressure(err)
  if !waitPoolSchedule(ctx,delay){return ctx.Err()}
 }
}

func waitPoolSchedule(ctx context.Context,d time.Duration)bool{
 timer:=time.NewTimer(d)
 defer timer.Stop()
 select{case <-ctx.Done():return false;case <-timer.C:return true}
}

func nextPendingPoolWork(pool,sourceID,claimRoot string)(IndependentPoolWork,bool,error){
 return nextPendingPoolWorkForCompaction(pool,sourceID,claimRoot,false)
}
func nextPendingPoolWorkForCompaction(pool,sourceID,claimRoot string,compact bool)(IndependentPoolWork,bool,error){
 w,found,_,err:=nextPendingPoolWorkWithAck(pool,sourceID,claimRoot,compact)
 return w,found,err
}

// Return the verified ACK status with the selected work. The lane owns
// discovery and delivery serially; there is no second discovery read.
func nextPendingPoolWorkWithAck(pool,sourceID,claimRoot string,compact bool)(IndependentPoolWork,bool,bool,error){
 var q pendingPoolQueue
 return q.next(pool,sourceID,claimRoot,compact)
}

// The delivery owner snapshots closed claim names once per drain, not once
// per generation. Each item still receives exact claim/ACK validation before
// use, and the current item remains at the head until successful reclaim.
// New closures are discovered when the finite snapshot is exhausted.
type pendingPoolQueue struct{
 works []IndependentPoolWork
 offset int
}

func(q *pendingPoolQueue) next(pool,sourceID,claimRoot string,compact bool)(IndependentPoolWork,bool,bool,error){
 var zero IndependentPoolWork
 if q.offset==len(q.works){
  // The public discovery function remains available for complete
  // verification by callers. Here we validate each item just in time.
  works,err:=listIndependentPoolWorkNames(claimRoot,sourceID)
  if err!=nil{return zero,false,false,err}
  q.works,q.offset=works,0
 }
 for q.offset<len(q.works){
  w:=q.works[q.offset]
  pending,acked,err:=pendingPoolWorkState(pool,sourceID,w,compact)
  if err!=nil{return zero,false,false,err}
  if pending{return w,true,acked,nil}
  q.offset++
 }
 q.works=nil;q.offset=0
 return zero,false,false,nil
}
func(q *pendingPoolQueue) complete(w IndependentPoolWork)error{
 if q.offset>=len(q.works)||q.works[q.offset]!=w{return errors.New("FI pool delivery completion differs from snapshot head")}
 q.offset++
 return nil
}

// Select only a contiguous unacknowledged prefix of the current finite
// snapshot. Acknowledged or retired entries are processed by the normal
// head path, not skipped to construct a larger recovery session.
func(q *pendingPoolQueue) recoveryPrefix(pool,sourceID string,compact bool,max int)([]IndependentPoolWork,error){
 if max<2||max>transportgeneration.MaxRecoverySessionMembers{return nil,errors.New("FI recovery prefix limit")}
 var out []IndependentPoolWork
 for i:=q.offset;i<len(q.works)&&len(out)<max;i++{
  w:=q.works[i]
  pending,acked,err:=pendingPoolWorkState(pool,sourceID,w,compact)
  if err!=nil{return nil,err}
  if !pending||acked{break}
  out=append(out,w)
 }
 return out,nil
}

// Validate the entire callback result before reclaiming any member.
// No callback count or successful return alone authorizes reclamation.
func validateRecoveryCompletion(offered []IndependentPoolWork,r RecoverySessionResult,deliveryErr error)error{
 if r.Offered==0&&r.Accepted==0&&len(r.Completed)==0&&!r.Rejected&&deliveryErr!=nil{return nil}
 if r.Offered!=len(offered)||r.Accepted<0||r.Accepted==1||r.Accepted>len(offered)||len(r.Completed)>r.Accepted||
  r.Rejected!=(r.Accepted==0&&deliveryErr==nil)||deliveryErr==nil&&!r.Rejected&&len(r.Completed)!=r.Accepted{return errors.New("FI invalid recovery session completion")}
 for i,w:=range r.Completed{if w!=offered[i]{return errors.New("FI recovery session completed a foreign or out-of-order member")}}
 return nil
}
func pendingPoolWorkState(pool,sourceID string,w IndependentPoolWork,compact bool)(bool,bool,error){
 dir,c,receipt,err:=verifyClosedPoolWork(w,sourceID)
 if err!=nil{return false,false,err}
 ack,err:=readClosedPoolAcknowledgedTransfer(dir,c,receipt)
 if errors.Is(err,os.ErrNotExist){return true,false,nil}
 if err!=nil{return false,false,err}
 if ack!=receipt.Transfer{return false,false,errors.New("FI queued ACK differs from admitted transfer")}
 for _,name:=range []string{"generation-"+w.GenerationID,poolDeliveredPrefix+w.GenerationID}{
  if _,err:=os.Lstat(filepath.Join(pool,name));err==nil{return true,true,nil}else if !errors.Is(err,os.ErrNotExist){return false,false,err}
 }
 if compact{
  if _,err:=os.Lstat(filepath.Join(dir,poolHandoffName));err==nil{return true,true,nil}else if !errors.Is(err,os.ErrNotExist){return false,false,err}
 }
 return false,true,nil
}

func poolWorkHasAcknowledgement(w IndependentPoolWork,sourceID string)(bool,error){
 dir,c,receipt,err:=verifyClosedPoolWork(w,sourceID)
 if err!=nil{return false,err}
 d,err:=readClosedPoolAcknowledgedTransfer(dir,c,receipt)
 if errors.Is(err,os.ErrNotExist){return false,nil}
 if err!=nil{return false,err}
 if d!=receipt.Transfer{return false,errors.New("FI pool ACK does not match closed transfer")}
 return true,nil
}

func validateIndependentPoolSchedule(c IndependentPoolSchedule)error{
 if c.SourceID==""||c.MaxPoolBytes==0||c.MaxGenerationBytes==0||c.RolloverInterval<=0||c.PollInterval<=0||c.RetryBackoff<=0||
  c.DeliveryWorkers<1||c.DeliveryWorkers>16||len(c.Lanes)==0||(c.NativePrepare==nil&&c.Seal==nil&&c.SealBounded==nil&&c.SealDirect==nil)||(c.Working==nil&&c.Deliver==nil)||(c.Working!=nil&&c.DeliverAccounted==nil)||c.Retryable==nil||c.Report==nil{
  return errors.New("invalid FI independent pool schedule")
 }
 if c.NativePrepare!=nil{
  if c.Working==nil||c.Accounting==nil||c.Accounting.ReclaimGeneration==nil||c.AdmitLane==nil||c.DeliverAccounted==nil||c.Seal!=nil||c.SealBounded!=nil||c.SealDirect!=nil||c.Deliver!=nil||c.RecoveryMembers!=0||c.RecoverAccounted!=nil{return errors.New("FI native schedule requires exclusive native authority and delivery")}
  if _,err:=nativeClaimCeiling(c.MaxGenerationBytes,c.MaxPoolBytes);err!=nil{return err}
 }
 if c.RecoveryMembers!=0&&(c.RecoveryMembers<2||c.RecoveryMembers>transportgeneration.MaxRecoverySessionMembers||c.RecoverAccounted==nil||c.Working==nil)||c.RecoveryMembers==0&&c.RecoverAccounted!=nil{return errors.New("FI invalid accounted recovery session schedule")}
 if c.Accounting!=nil{
  if err:=c.Accounting.validate();err!=nil{return err}
 }
 if c.Working!=nil&&len(c.Working)!=len(c.Lanes){return errors.New("FI sender working accounting inventory incomplete")}
 ids,spools,claims:=map[string]bool{},map[string]bool{},map[string]bool{} 
 for _,l:=range c.Lanes{
  if l.ID==""||ids[l.ID]||spools[l.Spool]||claims[l.ClaimRoot]{return errors.New("FI duplicate or missing producer lane")}
  if c.Working!=nil{
   a:=c.Working[l.ID]
   if err:=a.validate();err!=nil{return err}
   if c.NativePrepare!=nil{
    if !a.DirectPool||a.TransactionBudget<8<<20{return errors.New("FI native schedule requires bounded direct custody")}
   }else if a.TransactionBudget!=0{
    if c.AdmitLane==nil||a.ReclaimWorking==nil||c.Accounting==nil||c.Accounting.ReclaimGeneration==nil{return errors.New("FI bounded lane requires native admission and authority reclamation")}
    if a.DirectPool{
     if c.SealDirect==nil||a.TransactionBudget<8<<20||c.MaxPoolBytes<=1<<20{return errors.New("FI direct pool lane lacks bounded seal or receipt capacity")}
    }else{
     if c.SealBounded==nil{return errors.New("FI bounded lane requires ceiling-aware sealing")}
     if _,err:=WorkingGenerationCeiling(a.TransactionBudget,c.MaxGenerationBytes);err!=nil{return err}
    }
   }else if c.Seal==nil{return errors.New("FI legacy accounted lane requires sealer")}
  }else if c.Seal==nil{return errors.New("FI legacy lane requires sealer")}
  ids[l.ID],spools[l.Spool],claims[l.ClaimRoot]=true,true,true
  if err:=verifyIndependentClaimRoots(l.Spool,l.ClaimRoot);err!=nil{return err}
  for _,local:=range []string{l.Spool,l.ClaimRoot}{if err:=verifyIndependentPoolRoots(local,c.Pool);err!=nil{return err}}
 }
 // An alternate route is legal only beside its corresponding admitted
 // working lane, and only in bounded direct-pool mode.
 for id,original:=range c.SpilloverReleaseSources{
  var alternate,primary IndependentPoolLane
  for _,l:=range c.Lanes{
   if l.ID==id{alternate=l}
   if l.Spool==original{primary=l}
  }
  a:=c.Working[id]
  if alternate.ID==""||primary.ID==""||id==primary.ID||c.SpilloverReleaseSources[primary.ID]!=""||
   a==nil||!a.DirectPool||c.Accounting==nil||c.AdmitLane==nil||
   verifySpilloverPoolLeaf(alternate.Spool,c.Pool)!=nil||verifySpilloverPoolLeaf(alternate.ClaimRoot,c.Pool)!=nil||
   filepath.Base(alternate.Spool)!="spool"||filepath.Base(alternate.ClaimRoot)!="generation-raw"||
   filepath.Dir(alternate.Spool)!=filepath.Dir(alternate.ClaimRoot)||
   filepath.Base(filepath.Dir(alternate.Spool))!=strings.ToLower(primary.ID)||
   verifyIndependentPoolRoots(primary.Spool,c.Pool)!=nil||verifySpilloverPoolLeaf(primary.Spool,c.Pool)==nil{
   return errors.New("FI alternate sender lane lacks exact original release and native custody route")
  }
 }
 for _,l:=range c.Lanes{
  if verifySpilloverPoolLeaf(l.Spool,c.Pool)==nil||verifySpilloverPoolLeaf(l.ClaimRoot,c.Pool)==nil{
   if c.SpilloverReleaseSources[l.ID]==""{return errors.New("FI spillover lane missing original release source")}
  }
 }
 return nil
}

// RunIndependentPoolSchedule gives each producer its own periodic rollover
// and ordered delivery loop. The shared semaphore caps concurrent transport
// connections but is never acquired by rollover or sealing. A failed lane
// reports its own failure and does not cancel healthy producers. The caller
// must have exclusive native sender ownership of every supplied directory.
// No installer/runtime activation is performed by this portable primitive.
func RunIndependentPoolSchedule(ctx context.Context,c IndependentPoolSchedule)error{
 if ctx==nil{return errors.New("FI pool scheduler requires context")}
 if err:=validateIndependentPoolSchedule(c);err!=nil{return err}
 var p *PoolReservation
 if c.Accounting==nil{
  var err error
  p,err=NewPoolReservation(c.Pool,c.MaxPoolBytes)
  if err!=nil{return err}
 }
 if err:=ctx.Err();err!=nil{return err}
 if c.NativePrepare!=nil{
  if err:=validateNativeCutover(c);err!=nil{return err}
 }
 if c.Ready!=nil{c.Ready()}
 slots:=make(chan struct{},c.DeliveryWorkers)
 var wg sync.WaitGroup
 // Report callbacks may be non-concurrent; never hold this lock over I/O
 // except the reporting callback itself.
 var reportMu sync.Mutex
 var shutdownErr error
 report:=func(lane,stage string,err error){
  reportMu.Lock();defer reportMu.Unlock();c.Report(lane,stage,err)
 }
 progress:=func(lane,stage string){
  if c.Progress!=nil{reportMu.Lock();defer reportMu.Unlock();c.Progress(lane,stage)}
 }
 start:=time.Now()
 for _,lane:=range c.Lanes{
  lane:=lane
  var nativeMu sync.Mutex
  var admission sync.Once
  var admissionErr error
  admit:=func()bool{
   admission.Do(func(){
    if c.AdmitLane!=nil{admissionErr=c.AdmitLane(ctx,lane)}
    if admissionErr==nil&&c.NativePrepare!=nil{admissionErr=recoverNativeLaneWorking(ctx,c,lane)}
    if admissionErr!=nil&&ctx.Err()==nil{report(lane.ID,"native admission",admissionErr)}
   })
   return admissionErr==nil&&ctx.Err()==nil
  }
  wg.Add(2)
  go func(){
   defer wg.Done()
   if !admit(){return}
   // First rollover is on the configured boundary, not a send retry.
   next:=start.Add(c.RolloverInterval)
   for ctx.Err()==nil{
    delay:=time.Until(next)
    if delay>0&&!waitPoolSchedule(ctx,delay){return}
    var err error
    backpressure:=func(err error){report(lane.ID,"rollover backpressure",err)}
    if c.NativePrepare!=nil{err=rolloverNativeLane(ctx,c,lane,&nativeMu,backpressure)}else{err=rolloverIndependentPoolLaneRetry(ctx,c,lane,p,backpressure)}
    if ctx.Err()!=nil{
     if err!=nil&&!onlyIndependentPoolCapacity(err)&&err!=ctx.Err(){
      reportMu.Lock();shutdownErr=errors.Join(shutdownErr,fmt.Errorf("FI lane %s rollover drain: %w",lane.ID,err));reportMu.Unlock()
      report(lane.ID,"rollover drain",err)
     }
     return
    }
    if err!=nil{
     report(lane.ID,"rollover",err)
     return
    }
    progress(lane.ID,"rollover")
    // Skip elapsed timer ticks; no concurrent claim owner per lane.
    next=next.Add(c.RolloverInterval)
    now:=time.Now()
    if !next.After(now){next=next.Add((now.Sub(next)/c.RolloverInterval+1)*c.RolloverInterval)}
   }
  }()
  go func(){
   defer wg.Done()
   if !admit(){return}
   var queue pendingPoolQueue
   for ctx.Err()==nil{
    a:=c.Working[lane.ID]
    compact:=a!=nil&&a.DirectPool&&c.Accounting!=nil&&c.Accounting.ReclaimGeneration!=nil
    var w IndependentPoolWork
    var found,acked bool
    var err error
    if c.NativePrepare!=nil{
     nativeMu.Lock()
     w,found,acked,err=queue.nextNative(ctx,c,lane)
     nativeMu.Unlock()
    }else{w,found,acked,err=queue.next(c.Pool,c.SourceID,lane.ClaimRoot,compact)}
    if err!=nil{report(lane.ID,"delivery discovery",err);return}
    if !found{if !waitPoolSchedule(ctx,c.PollInterval){return};continue}
    if !acked&&c.RecoveryMembers>=2{
     prefix,err:=queue.recoveryPrefix(c.Pool,c.SourceID,compact,c.RecoveryMembers)
     if err!=nil{report(lane.ID,"recovery discovery",err);return}
     if len(prefix)>=2{
      select{case <-ctx.Done():return;case slots<-struct{}{}:}
      result,deliveryErr:=c.RecoverAccounted(ctx,prefix,a)
      <-slots
      if err:=validateRecoveryCompletion(prefix,result,deliveryErr);err!=nil{report(lane.ID,"recovery completion",err);return}
      // A failed later member cannot erase durable earlier ACKs. Verify
      // all completed members independently before reclaiming any.
      for _,done:=range result.Completed{
       ok,err:=poolWorkHasAcknowledgement(done,c.SourceID)
       if err!=nil||!ok{report(lane.ID,"recovery ACK",errors.Join(err,errors.New("FI recovery lacks durable local ACK")));return}
      }
      for _,done:=range result.Completed{
       if ctx.Err()!=nil{return} // durable ACK enables restart reclamation
       var err error
       if c.Accounting!=nil{err=reclaimAccountedPoolGeneration(ctx,c,done)}else{err=ReclaimClosedPoolGeneration(ctx,c.Pool,c.SourceID,done)}
       if err!=nil{report(lane.ID,"recovery reclamation",err);return}
       if err:=queue.complete(done);err!=nil{report(lane.ID,"recovery completion",err);return}
       progress(lane.ID,"reclaimed")
      }
      if ctx.Err()!=nil{return}
      if deliveryErr!=nil{
       report(lane.ID,"recovery delivery",deliveryErr)
       if !retryableIndependentPoolDelivery(deliveryErr,c.Retryable){report(lane.ID,"terminal recovery delivery",deliveryErr);return}
       if !waitPoolSchedule(ctx,c.RetryBackoff){return}
       continue
      }
      if !result.Rejected{continue}
      // An exact negotiated refusal transfers nothing. Deliver this
      // head using the ordinary protocol, on a fresh connection.
     }
    }
    if !acked{
     select{case <-ctx.Done():return;case slots<-struct{}{}:}
     if a:=c.Working[lane.ID];a!=nil{err=c.DeliverAccounted(ctx,w,a)}else{err=c.Deliver(ctx,w)}
     <-slots
     if ctx.Err()!=nil{return}
     if err!=nil{
      report(lane.ID,"delivery",err)
      if !retryableIndependentPoolDelivery(err,c.Retryable){report(lane.ID,"terminal delivery",err);return}
      if !waitPoolSchedule(ctx,c.RetryBackoff){return}
      continue
     }
    }
    if ctx.Err()!=nil{return}
    var reclaimErr error
    if c.NativePrepare!=nil{
     nativeMu.Lock()
     ok,e:=NativeClosedAcknowledgementPresent(ctx,lane,c.Pool,c.SourceID,w.GenerationID)
     if e!=nil||!ok{reclaimErr=errors.Join(e,errors.New("FI native delivery lacks complete durable ACK"))}else{reclaimErr=c.Accounting.ReclaimGeneration(ctx,w)}
     nativeMu.Unlock()
    }else if c.Accounting!=nil{reclaimErr=reclaimAccountedPoolGeneration(ctx,c,w)}else{reclaimErr=ReclaimClosedPoolGeneration(ctx,c.Pool,c.SourceID,w)}
    if err:=reclaimErr;err!=nil{
     if ctx.Err()!=nil&&err!=ctx.Err(){
      reportMu.Lock();shutdownErr=errors.Join(shutdownErr,fmt.Errorf("FI lane %s reclamation drain: %w",lane.ID,err));reportMu.Unlock()
     }
     if ctx.Err()==nil||err!=ctx.Err(){report(lane.ID,"delivery reclamation",err)}
     return
    }
    if err:=queue.complete(w);err!=nil{report(lane.ID,"delivery completion",err);return}
    progress(lane.ID,"reclaimed")
   }
  }()
 }
 wg.Wait()
 if shutdownErr!=nil{return shutdownErr}
 if ctx.Err()!=nil{return ctx.Err()}
 return fmt.Errorf("FI independent pool scheduler: all lanes stopped")
}

// ExactPoolTransfer is useful to a runtime's transport admission tests.
// It verifies the closed payload against its persisted transfer identity
// without opening a producer spool or rebuilding a generation.
func ExactPoolTransfer(pool,sourceID string,w IndependentPoolWork)(transportgeneration.TransferResult,error){
 var zero transportgeneration.TransferResult
 _,_,receipt,err:=verifyClosedPoolWork(w,sourceID)
 if err!=nil{return zero,err}
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+w.GenerationID))
 if err!=nil{return zero,err}
 got,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
 if err!=nil{return zero,err}
 if got!=receipt.Transfer{return zero,errors.New("FI pool exact transfer mismatch")}
 return got,nil
}
