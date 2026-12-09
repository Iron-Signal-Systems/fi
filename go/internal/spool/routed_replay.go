// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import(
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
)

// The frozen source intent owns the group identity. Before release, any
// surviving deterministic artifact binds the whole group to that physical
// route, even if it is incomplete. Never choose a new destination for a
// partial publication. Zero-length objects still bind the route.
func replayRouteOccupied(dir string,batches []replayBatch)(bool,error){
 physical,err:=PhysicalSpoolDir(dir);if err!=nil{return false,err}
 work,err:=CollectorWorkDir(dir);if err!=nil{return false,err}
 work=filepath.Join(work,"replay")
 if info,err:=os.Lstat(work);err==nil{
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return false,ErrBatchCapacityAuthority}
 }else if !errors.Is(err,os.ErrNotExist){return false,err}
 occupied:=false
 for _,b:=range batches{
  m:=b.manifest
  for _,name:=range []string{m.DataFile,"batch-"+m.BatchID+".manifest.json"}{
   for _,path:=range []string{filepath.Join(work,name),filepath.Join(physical,name),filepath.Join(physical,name+".fi-publish-open")}{
    info,err:=os.Lstat(path)
    if errors.Is(err,os.ErrNotExist){continue}
    if err!=nil{return false,err}
    if !info.Mode().IsRegular(){return false,ErrBatchCapacityAuthority}
    occupied=true
   }
  }
 }
 return occupied,nil
}

// Reserve the complete outstanding sequential peak on one physical route
// before invoking the caller's original-volume intent writer. The caller
// retains source checkpoint/release ownership. No payload mutation occurs
// before begin; an ambiguous reservation or mutation cannot select fallback.
func(l *AccountedLane) PublishRoutedReplayTransaction(ctx context.Context,g ReplayGroup,begin func()error)([]ReleasedBatch,error){
 if l==nil||ctx==nil||begin==nil||!laneAdmitted(l)||g.Limits!=l.ReplayLimits(){return nil,ErrBatchCapacityAuthority}
 l.replayMu.Lock();defer l.replayMu.Unlock()
 if err:=ctx.Err();err!=nil{return nil,err}
 batches,err:=planReplayGroup(g);if err!=nil{return nil,err}
 primary,err:=replayRouteOccupied(l.policy.Directory,batches)
 if err!=nil{return nil,errors.Join(err,l.capacity.Poison())}
 alternate:=false
 if l.spillover!=nil{
  alternate,err=replayRouteOccupied(l.spillover.policy.Directory,batches)
  if err!=nil{return nil,errors.Join(err,l.spillover.capacity.Poison())}
  if primary&&alternate{return nil,errors.Join(ErrBatchCapacityAuthority,l.capacity.Poison(),l.spillover.capacity.Poison())}
 }
 selected:=l
 if alternate{selected=l.spillover}
 members,admitted,err:=selected.publishRoutedReplayOn(ctx,batches,begin)
 if !admitted&&!primary&&!alternate&&l.spillover!=nil&&err!=nil&&l.capacityDenied(err){
  members,_,err=l.spillover.publishRoutedReplayOn(ctx,batches,begin)
 }
 return members,err
}

func(l *AccountedLane) publishRoutedReplayOn(ctx context.Context,batches []replayBatch,begin func()error)(members []ReleasedBatch,admitted bool,retErr error){
 peak,err:=plannedReplayOutstandingPeak(l.policy.Directory,batches)
 if err!=nil{return nil,true,errors.Join(err,l.capacity.Poison())}
 if err:=ctx.Err();err!=nil{return nil,true,err}
 if peak==0{
  if err:=begin();err!=nil{return nil,true,err}
  members,_,err:=completedRoutedReplay(l.policy.Directory,batches)
  if err!=nil{return nil,true,errors.Join(err,l.capacity.Poison())}
  return members,true,nil
 }
 finish,err:=l.capacity.Reserve(peak)
 if err!=nil{
  if finish!=nil{return nil,true,errors.Join(err,ErrBatchCapacityAuthority,l.capacity.Poison())}
  return nil,false,err
 }
 if finish==nil{return nil,true,errors.Join(ErrBatchCapacityAuthority,l.capacity.Poison())}
 admitted=true
 var used uint64
 outstanding,poisoned:=false,false
 poison:=func()error{
  if poisoned{return ErrBatchCapacityAuthority}
  poisoned=true
  return l.capacity.Poison()
 }
 defer func(){
  if poisoned||outstanding{retErr=errors.Join(retErr,ErrBatchCapacityAuthority,poison());return}
  if err:=finish(used);err!=nil{retErr=errors.Join(retErr,err,poison())}
 }()
 local:=BatchCapacityAuthority{
  Poison:poison,
  Reserve:func(n uint64)(func(uint64)error,error){
   if poisoned||outstanding||n==0||n>peak-used{return nil,errors.Join(ErrBatchCapacityAuthority,poison())}
   outstanding=true
   settled:=false
   return func(growth uint64)error{
    if settled||!outstanding||poisoned||growth>n||growth>peak-used{return errors.Join(ErrBatchCapacityAuthority,poison())}
    used+=growth;outstanding=false;settled=true
    return nil
   },nil
  },
 }
 if err:=begin();err!=nil{return nil,true,err}
 members,err=publishPlannedReplayGroup(ctx,l.policy.Directory,batches,&local)
 return members,true,err
}

// No mutation or capacity admission is needed for a fully verified group.
func completedRoutedReplay(dir string,batches []replayBatch)([]ReleasedBatch,bool,error){
 physical,err:=PhysicalSpoolDir(dir);if err!=nil{return nil,true,err}
 work,err:=CollectorWorkDir(dir);if err!=nil{return nil,true,err}
 work=filepath.Join(work,"replay")
 members:=make([]ReleasedBatch,0,len(batches))
 for _,b:=range batches{
  raw,err:=json.Marshal(b.manifest);if err!=nil{return nil,true,err}
  m,ok,err:=verifyCompletedReplayBatch(physical,work,b,raw)
  if err!=nil||!ok{return nil,true,errors.Join(err,ErrBatchCapacityAuthority)}
  members=append(members,m)
 }
 return members,true,nil
}
