// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "sync"
 "strings"
)

// AccountedLane is an explicitly bound, independently admitted producer
// spool. A runtime may own one lane on each source volume without changing
// process-global policy or falling back to a default spool. The runtime must
// prove the exact native layout and bind capacity to that physical root.
// Create exactly one AccountedLane per producer/volume at startup.
type AccountedLane struct{
 policy Policy
 capacity BatchCapacityAuthority
 releaseCapacity *BatchCapacityAuthority
 releaseMu sync.Mutex
 streamingTargetBatchBytes int64
}

func NewAccountedLane(p Policy,a BatchCapacityAuthority,streamingTarget ...int64)(*AccountedLane,error){
 target:=p.TargetBatchBytes
 if len(streamingTarget)>1{return nil,ErrBatchCapacityAuthority}
 if len(streamingTarget)==1{
  target=streamingTarget[0]
  if target<=0||target>p.TargetBatchBytes{return nil,ErrBatchCapacityAuthority}
 }
 if p.ReleaseDirectory==""||a.Reserve==nil||a.Poison==nil{return nil,ErrBatchCapacityAuthority}
 if _,configured:=currentPolicy();configured||accountedLaneMode(){return nil,errors.New("FI explicit accounted lanes must be constructed before startup binding")}
 if err:=validatePolicy(p);err!=nil{return nil,err}
 if err:=verifyReleaseDirectory(p.Directory);err!=nil{return nil,err}
 work,err:=CollectorWorkDir(p.Directory)
 if err!=nil{return nil,err}
 if err:=verifyReleaseDirectory(work);err!=nil{return nil,err}
 state:=filepath.Join(filepath.Dir(p.Directory),"state")
 if err:=verifyReleaseDirectory(state);err!=nil{return nil,err}
 info,err:=os.Lstat(filepath.Join(state,"spool-publish-boundary.lock"))
 if err!=nil{return nil,err}
 if !info.Mode().IsRegular(){return nil,errors.New("FI explicit lane publication lock is not an installed regular file")}
 return &AccountedLane{policy:p,capacity:a,streamingTargetBatchBytes:target},nil
}

// Ordinary streaming uses the independently configured target. Frozen
// replay retains the original configured spool policy and wire partition.
func(l *AccountedLane) NewWriter(collector CollectorIdentity)(*Writer,error){
 if l==nil{return nil,ErrBatchCapacityAuthority}
 if !laneAdmitted(l){return nil,ErrBatchCapacityAuthority}
 p:=l.policy
 if l.streamingTargetBatchBytes<=0||l.streamingTargetBatchBytes>p.TargetBatchBytes{return nil,ErrBatchCapacityAuthority}
 p.TargetBatchBytes=l.streamingTargetBatchBytes
 return newWriter(p.Directory,p.MaxBatchRecords,collector,p,true,&l.capacity,true)
}
// NewTaskWriter uses the common publication target rather than the old
// streaming checkpoint-specific size. Its source coordinator controls
// durable checkpoint and finalization separately.
func(l *AccountedLane) NewTaskWriter(collector CollectorIdentity)(*Writer,error){
 if l==nil||!laneAdmitted(l){return nil,ErrBatchCapacityAuthority}
 p:=l.policy
 return newWriter(p.Directory,p.MaxBatchRecords,collector,p,true,&l.capacity,true)
}
func(l *AccountedLane) ReplayLimits()ReplayLimits{
 return ReplayLimits{l.policy.MaxBatchRecords,l.policy.MaxRecordBytes,l.policy.TargetBatchBytes}
}
func(l *AccountedLane) PublishReplay(ctx context.Context,g ReplayGroup)([]ReleasedBatch,error){
 if l==nil||ctx==nil{return nil,ErrBatchCapacityAuthority}
 if !laneAdmitted(l){return nil,ErrBatchCapacityAuthority}
 if g.Limits!=l.ReplayLimits(){return nil,errors.New("FI replay limits differ from admitted lane")}
 return publishReplayGroupAccounted(ctx,l.policy.Directory,g,&l.capacity)
}

// PublishRelease reserves the exact immutable checkpoint group bytes.
// Repeating an already durable group consumes no new capacity. A failed
// publication or settlement poisons the affected volume and retains the
// reservation; uncertain temporary files are never silently credited.
func(l *AccountedLane) PublishRelease(members []ReleasedBatch)error{
 if l==nil{return ErrBatchCapacityAuthority}
 if !laneAdmitted(l){return ErrBatchCapacityAuthority}
 l.releaseMu.Lock()
 defer l.releaseMu.Unlock()
 for len(members)>0{
  n:=len(members)
  if n>MaxCheckpointReleaseMembers{n=MaxCheckpointReleaseMembers}
  if err:=l.publishRelease(members[:n]);err!=nil{return err}
  members=members[n:]
 }
 return nil
}
// BindReleaseCapacity is a construction-time route for producers whose
// independent continuity ledger owns release metadata.
func(l *AccountedLane) BindReleaseCapacity(a BatchCapacityAuthority)error{
 if l==nil||a.Reserve==nil||a.Poison==nil||l.releaseCapacity!=nil||accountedLaneMode(){return ErrBatchCapacityAuthority}
 l.releaseCapacity=&a
 return nil
}
func(l *AccountedLane) publishRelease(members []ReleasedBatch)error{
 if l.releaseCapacity!=nil{return l.publishReleaseAccounted(members,*l.releaseCapacity)}
 return l.publishReleaseAccounted(members,l.capacity)
}
func(l *AccountedLane) publishReleaseAccounted(members []ReleasedBatch,capacity BatchCapacityAuthority)error{
 if err:=verifyReleaseDirectory(l.policy.ReleaseDirectory);err!=nil{return err}
 raw,name,err:=releaseEncoding(members)
 if err!=nil{return err}
 path:=filepath.Join(l.policy.ReleaseDirectory,name)
 if old,err:=readReleaseFile(path);err==nil{
  if string(old)!=string(raw){return errors.Join(ErrBatchCapacityAuthority,capacity.Poison())}
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 finish,err:=capacity.Reserve(uint64(len(raw)))
 if err!=nil{return err}
 fail:=func(e error)error{return errors.Join(ErrBatchCapacityAuthority,e,capacity.Poison())}
 if finish==nil{return fail(errors.New("FI release reservation missing settlement"))}
 f,err:=os.CreateTemp(l.policy.ReleaseDirectory,".release-open-")
 if err!=nil{return fail(err)}
 tmp:=f.Name()
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){return fail(errors.Join(err,io.ErrShortWrite,f.Close()))}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return fail(err)}
 if err:=durableRename(tmp,path);err!=nil{return fail(err)}
 readback,err:=readReleaseFile(path)
 if err!=nil||string(readback)!=string(raw){return fail(err)}
 if _,err:=os.Lstat(tmp);!errors.Is(err,os.ErrNotExist){return fail(err)}
 if err:=finish(uint64(len(raw)));err!=nil{return fail(err)}
 return nil
}

// RecoverPrepared is a startup-only operation before new writers or
// checkpoint release replay on this lane. It preserves private incomplete
// artifacts and never publishes a source checkpoint on its own.
func(l *AccountedLane) RecoverPrepared()(int,error){
 if l==nil{return 0,ErrBatchCapacityAuthority}
 if !laneAdmitted(l){return 0,ErrBatchCapacityAuthority}
 return recoverIndependentPreparedPairsAccounted(l.policy.Directory,&l.capacity)
}

// ConfigureAccountedLanes is a once-per-process startup bind. Ordinary
// writer calls with an explicit spool directory now route to that lane;
// unspecified or foreign paths fail closed instead of using legacy defaults.
func ConfigureAccountedLanes(lanes []*AccountedLane)error{
 if len(lanes)==0{return ErrBatchCapacityAuthority}
 next:=map[string]*AccountedLane{}
 for _,l:=range lanes{
  if l==nil||l.policy.ReleaseDirectory==""||l.capacity.Reserve==nil||l.capacity.Poison==nil{return ErrBatchCapacityAuthority}
  physical,err:=PhysicalSpoolDir(l.policy.Directory)
  if err!=nil{return err}
  for _,dir:=range []string{l.policy.Directory,physical}{
   key:=accountedLaneKey(dir)
   if prior:=next[key];prior!=nil&&prior!=l{return ErrBatchCapacityAuthority}
   next[key]=l
  }
 }
 policyMu.Lock()
 defer policyMu.Unlock()
 if policyConfigured||len(accountedLanes)!=0{return ErrBatchCapacityAuthority}
 accountedLanes=next
 return nil
}
func accountedLaneKey(dir string)string{
 if !filepath.IsAbs(dir){return ""}
 return strings.ToLower(filepath.Clean(dir))
}
func configuredAccountedLane(dir string)(*AccountedLane,bool){
 policyMu.RLock()
 defer policyMu.RUnlock()
 return accountedLanes[accountedLaneKey(dir)],len(accountedLanes)!=0
}
func accountedLaneMode()bool{
 policyMu.RLock()
 defer policyMu.RUnlock()
 return len(accountedLanes)!=0
}
func laneAdmitted(l *AccountedLane)bool{
 if l==nil{return false}
 policyMu.RLock()
 defer policyMu.RUnlock()
 if policyConfigured{return false}
 if len(accountedLanes)==0{return true}
 return accountedLanes[accountedLaneKey(l.policy.Directory)]==l
}

// ReplayOutstandingPeak measures only missing or incomplete deterministic
// batches. Already finalized exact bytes need no additional reservation.
func(l *AccountedLane) ReplayOutstandingPeak(g ReplayGroup)(uint64,error){
 if l==nil||!laneAdmitted(l)||g.Limits!=l.ReplayLimits(){return 0,ErrBatchCapacityAuthority}
 return replayOutstandingPeak(l.policy.Directory,g)
}

// PublishReplayReserved is used by a producer that has already reserved
// the complete group against this same admitted lane's authority.
func(l *AccountedLane) PublishReplayReserved(ctx context.Context,g ReplayGroup,a BatchCapacityAuthority)([]ReleasedBatch,error){
 if l==nil||ctx==nil||!laneAdmitted(l)||g.Limits!=l.ReplayLimits()||a.Reserve==nil||a.Poison==nil{return nil,ErrBatchCapacityAuthority}
 return publishReplayGroupAccounted(ctx,l.policy.Directory,g,&a)
}
