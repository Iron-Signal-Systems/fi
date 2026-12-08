// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

// Bounded group preflight is intentionally separate from frozen Security
// replay. It uses the normal verified spool writer and manifest format.
const MaxReservedGroupDataBytes = 128 << 20

var ErrReservedGroupTooLarge = errors.New("FI reserved source group exceeds bounded data size")

type reservedGroupBatch struct {
	first, end int
	dataBytes  int64
	peak       uint64
}

// Plan exact serialized lengths before any mutation. canonicalNow uses a
// fixed-width timestamp, so a later actual Append has the same byte length.
// The resulting partitions keep the configured maximum record/batch limits.
func planReservedGroup(records []ReplayRecord, p Policy, maxBytes ...int64) ([]reservedGroupBatch, uint64, error) {
	limit := int64(MaxReservedGroupDataBytes)
	if len(maxBytes) > 1 {
		return nil, 0, ErrBatchCapacityAuthority
	}
	if len(maxBytes) == 1 {
		limit = maxBytes[0]
	}
	if limit <= 0 || limit > MaxReservedGroupDataBytes {
		return nil, 0, ErrBatchCapacityAuthority
	}
	plan,peak,err:=planReservedGroupLimit(records,p,limit)
	if err==nil&&len(plan)>MaxCheckpointReleaseMembers{return nil,0,ErrReservedGroupTooLarge}
	return plan,peak,err
}

// ReservedRecordEncodedBytes measures the exact wire record size using
// the same fixed-width timestamp and serialization as reserved preflight.
// It does not create a writer, reserve capacity or publish evidence.
func ReservedRecordEncodedBytes(r ReplayRecord,maxRecordBytes int64)(int64,error){
	if r.Kind==""||r.ScopeID==""||!json.Valid(r.Payload)||maxRecordBytes<=0{return 0,ErrBatchCapacityAuthority}
	raw,err:=json.Marshal(Record{Version:RecordVersion,RecordKind:r.Kind,ScopeID:r.ScopeID,WrittenAt:canonicalNow(),Payload:r.Payload})
	if err!=nil{return 0,err}
	n:=int64(len(raw))+1
	if n>maxRecordBytes{return 0,ErrRecordTooLarge}
	return n,nil
}

// AccountedPublicationLimitsForSpool returns only the policy of the
// explicitly admitted producer lane, never a process default.
func AccountedPublicationLimitsForSpool(dir string)(ReplayLimits,error){
	lane,active:=configuredAccountedLane(dir)
	if !active||lane==nil||!laneAdmitted(lane){return ReplayLimits{},ErrBatchCapacityAuthority}
	return lane.ReplayLimits(),nil
}

// The observation transaction uses its already bounded source membership
// and exact producer admission, not the raw USN publication byte ceiling.
func planReservedGroupLimit(records []ReplayRecord,p Policy,limit int64)([]reservedGroupBatch,uint64,error){
	if len(records) == 0 || p.MaxBatchRecords < 1 || p.TargetBatchBytes < 1 || p.MaxRecordBytes < 1 || limit<=0 {
		return nil, 0, ErrBatchCapacityAuthority
	}
	var plan []reservedGroupBatch
	var first, count int
	var data, total int64
	var peak uint64
	flush := func(end int) error {
		if count == 0 {
			return nil
		}
		n, err := batchPeakBytes(uint64(data))
		if err != nil {
			return err
		}
		if n > ^uint64(0)-peak {
			return ErrReservedGroupTooLarge
		}
		peak += n
		plan = append(plan, reservedGroupBatch{first: first, end: end, dataBytes: data, peak: n})
		first = end
		count = 0
		data = 0
		return nil
	}
	boundary:=BatchBoundary{MaxRecords:p.MaxBatchRecords,TargetBytes:p.TargetBatchBytes}
	for i, r := range records {
		n,err:=ReservedRecordEncodedBytes(r,p.MaxRecordBytes)
		if err!=nil{return nil,0,err}
		if n > limit-total {
			return nil, 0, ErrReservedGroupTooLarge
		}
		if boundary.BeforeAppend(count,data,n)!=BatchRemainOpen {
			if err := flush(i); err != nil {
				return nil, 0, err
			}
		}
		count++
		data += n
		total += n
	}
	if err := flush(len(records)); err != nil {
		return nil, 0, err
	}
	return plan, peak, nil
}

func AccountedGroupPublicationEnabled() bool { return accountedLaneMode() }

// PublishReservedGroupForSpool reserves the entire bounded group's peak
// before calling begin (the caller's durable source publication intent).
// No ordinary capacity denial can occur between that intent and completion
// of the group data/manifest publication. The caller still owns proof,
// durable checkpoint and release; this never grants sender eligibility.
// attempted is false only if begin was never called, so the caller may
// reduce a never-frozen candidate on size/capacity pressure.
func PublishReservedGroupForSpool(ctx context.Context, dir string, collector CollectorIdentity, records []ReplayRecord, begin func() error, maxBytes ...int64) (batches []FinalizedBatch, attempted bool, retErr error) {
	if ctx == nil || begin == nil {
		return nil, false, ErrBatchCapacityAuthority
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	lane, active := configuredAccountedLane(dir)
	if !active || lane == nil || !laneAdmitted(lane) {
		return nil, false, ErrBatchCapacityAuthority
	}
	return lane.publishReservedGroup(ctx, collector, records, begin, maxBytes...)
}

func (lane *AccountedLane) publishReservedGroup(ctx context.Context, collector CollectorIdentity, records []ReplayRecord, begin func() error, maxBytes ...int64) (batches []FinalizedBatch, attempted bool, retErr error) {
	if ctx == nil || begin == nil || lane == nil || !laneAdmitted(lane) {
		return nil, false, ErrBatchCapacityAuthority
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	plan, peak, err := planReservedGroup(records, lane.policy, maxBytes...)
	if err != nil {
		return nil, false, err
	}
 batches,attempted,err=lane.publishReservedGroupPlan(ctx,collector,records,begin,plan,peak,lane.capacity)
 if !attempted&&err!=nil&&lane.spillover!=nil&&lane.capacityDenied(err){
  return lane.spillover.publishReservedGroupPlan(ctx,collector,records,begin,plan,peak,lane.spillover.capacity)
 }
 return batches,attempted,err
}

func(lane *AccountedLane)publishReservedGroupPlan(ctx context.Context,collector CollectorIdentity,records []ReplayRecord,begin func()error,plan []reservedGroupBatch,peak uint64,capacity BatchCapacityAuthority)(batches []FinalizedBatch,attempted bool,retErr error){
	finish, err := capacity.Reserve(peak)
	if err != nil {
		return nil, false, err
	}
	if finish == nil {
		return nil, false, errors.Join(ErrBatchCapacityAuthority, capacity.Poison())
	}
	var used uint64
	next := 0
	outstanding := false
	poisoned := false
	poison := func() error {
		if poisoned {
			return ErrBatchCapacityAuthority
		}
		poisoned = true
		return capacity.Poison()
	}
	defer func() {
		if poisoned || outstanding {
			retErr = errors.Join(retErr, ErrBatchCapacityAuthority, poison())
			return
		}
		if err := finish(used); err != nil {
			retErr = errors.Join(retErr, ErrBatchCapacityAuthority, err, poison())
		}
	}()
	// Local sub-reservations draw from the already admitted peak, not from
	// another broker reservation. Each planned batch is executed exactly once.
	local := BatchCapacityAuthority{
		Poison: poison,
		Reserve: func(n uint64) (func(uint64) error, error) {
			if poisoned || outstanding || next >= len(plan) || n != plan[next].peak {
				return nil, errors.Join(ErrBatchCapacityAuthority, poison())
			}
			outstanding = true
			settled := false
			return func(actual uint64) error {
				if settled || !outstanding || actual > n || actual > peak-used {
					return errors.Join(ErrBatchCapacityAuthority, poison())
				}
				settled = true
				used += actual
				outstanding = false
				next++
				return nil
			}, nil
		},
	}
	w, err := newWriter(lane.policy.Directory, lane.policy.MaxBatchRecords, collector, lane.policy, true, &local, true)
	if err != nil {
		return nil, false, err
	}
	closed := false
	defer func() {
		if !closed {
			if err := w.Abandon(); err != nil {
				retErr = errors.Join(retErr, err, poison())
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	attempted = true
	if err := begin(); err != nil {
		return nil, true, err
	}
	for _, b := range plan {
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		// The normal writer opens a reservation sized to targetBatchBytes. Set
		// that target to the exact preflight partition, not the policy ceiling.
		// Append finalizes on the exact final record; Flush is an invariant check.
		w.targetBatchBytes = b.dataBytes
		for _, r := range records[b.first:b.end] {
			if err := w.Append(r.Kind, r.ScopeID, r.Payload); err != nil {
				return nil, true, err
			}
		}
		if err := w.Flush(); err != nil {
			return nil, true, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, true, err
	}
	closed = true
	if next != len(plan) || outstanding {
		return nil, true, errors.Join(fmt.Errorf("FI reserved source group did not settle every partition"), poison())
	}
	return w.FinalizedBatches(), true, nil
}


// PublishReservedGroupTransactionForSpool admits all payload, checkpoint
// and release bytes before the first durable intent. The same lane-owned
// reservation supplies both existing spool publication and the caller's
// checkpoint writer. Callbacks run serially and must not retain capabilities.
// No second broker reservation occurs after begin.
func PublishReservedGroupTransactionForSpool(ctx context.Context,dir string,collector CollectorIdentity,records []ReplayRecord,checkpointBound func(int)(uint64,error),begin func(capturecapacity.Authority)error,commit func([]FinalizedBatch,capturecapacity.Authority,func([]ReleasedBatch)error)error)error{
 lane,active:=configuredAccountedLane(dir)
 if !active||lane==nil||!laneAdmitted(lane){return ErrBatchCapacityAuthority}
 return lane.publishReservedTransaction(ctx,collector,records,checkpointBound,begin,commit)
}

func(lane *AccountedLane)publishReservedTransaction(ctx context.Context,collector CollectorIdentity,records []ReplayRecord,checkpointBound func(int)(uint64,error),begin func(capturecapacity.Authority)error,commit func([]FinalizedBatch,capturecapacity.Authority,func([]ReleasedBatch)error)error)(retErr error){
 if ctx==nil||lane==nil||!laneAdmitted(lane)||checkpointBound==nil||begin==nil||commit==nil{return ErrBatchCapacityAuthority}
 if err:=ctx.Err();err!=nil{return err}
 var plan []reservedGroupBatch
 var dataPeak uint64
 if len(records)>0{
  var err error
  plan,dataPeak,err=planReservedGroupLimit(records,lane.policy,int64(^uint64(0)>>1))
  if err!=nil{return err}
  if len(plan)>MaxCheckpointReleaseMembers{return ErrReservedGroupTooLarge}
 }
 checkpointPeak,err:=checkpointBound(len(plan))
 if err!=nil{return err}
 if checkpointPeak==0{return ErrBatchCapacityAuthority}
 releasePeak,err:=releaseReservationBound(len(plan))
 if err!=nil{return err}
 if checkpointPeak>^uint64(0)-releasePeak||dataPeak>^uint64(0)-checkpointPeak-releasePeak{return ErrReservedGroupTooLarge}
 peak:=dataPeak+checkpointPeak+releasePeak
 finish,err:=lane.capacity.Reserve(peak)
 if err!=nil{
  if finish==nil&&dataPeak>0&&lane.spillover!=nil&&lane.capacityDenied(err){
   return lane.publishSpilloverTransaction(ctx,collector,records,plan,dataPeak,checkpointPeak+releasePeak,begin,commit)
  }
  return err
 }
 if finish==nil{return errors.Join(ErrBatchCapacityAuthority,lane.capacity.Poison())}
 var used uint64
 outstanding,poisoned,closed:=false,false,false
 poison:=func()error{
  if poisoned||closed{return ErrBatchCapacityAuthority}
  poisoned=true
  return lane.capacity.Poison()
 }
 local:=BatchCapacityAuthority{
  Poison:poison,
  Reserve:func(n uint64)(func(uint64)error,error){
   if closed||poisoned||outstanding||n==0||n>peak-used{return nil,errors.Join(ErrBatchCapacityAuthority,poison())}
   outstanding=true
   settled:=false
   return func(actual uint64)error{
    if closed||poisoned||settled||!outstanding||actual>n{return errors.Join(ErrBatchCapacityAuthority,poison())}
    used+=actual;settled=true;outstanding=false
    return nil
   },nil
  },
 }
 defer func(){
  if poisoned||outstanding{retErr=errors.Join(retErr,ErrBatchCapacityAuthority,poison())}else if err:=finish(used);err!=nil{retErr=errors.Join(retErr,ErrBatchCapacityAuthority,err,poison())}
  closed=true
 }()
 if err:=ctx.Err();err!=nil{return err}
 // Finish an admitted publication even during controlled service stop.
 op:=context.WithoutCancel(ctx)
 metadata:=capturecapacity.Authority{Reserve:local.Reserve,Poison:local.Poison}
 // Finish the intent's local allocation before opening the data
 // allocation. Both are covered by the same outer reservation; nested
 // local reservations would violate its single-open-allocation contract.
 if err:=begin(metadata);err!=nil{return err}
 var batches []FinalizedBatch
 if len(plan)>0{
  batches,_,err=lane.publishReservedGroupPlan(op,collector,records,func()error{return nil},plan,dataPeak,local)
  if err!=nil{return err}
 }
 release:=func(m []ReleasedBatch)error{
  if len(m)==0{return nil}
  if len(m)>MaxCheckpointReleaseMembers{return ErrReservedGroupTooLarge}
  lane.releaseMu.Lock()
  defer lane.releaseMu.Unlock()
  return lane.publishReleaseAccounted(m,local)
 }
 return commit(batches,metadata,release)
}


// Reserve both destinations before intent. Metadata remains on the
// original working authority; data must settle against the pool.
func(lane *AccountedLane)publishSpilloverTransaction(ctx context.Context,collector CollectorIdentity,records []ReplayRecord,plan []reservedGroupBatch,dataPeak,metadataPeak uint64,begin func(capturecapacity.Authority)error,commit func([]FinalizedBatch,capturecapacity.Authority,func([]ReleasedBatch)error)error)(retErr error){
 alt:=lane.spillover
 if alt==nil||dataPeak==0||metadataPeak==0{return ErrBatchCapacityAuthority}
 metadataFinish,err:=lane.capacity.Reserve(metadataPeak)
 if err!=nil{return err}
 if metadataFinish==nil{return errors.Join(ErrBatchCapacityAuthority,lane.capacity.Poison())}
 var used uint64
 var outstanding,poisoned,closed bool
 poison:=func()error{
  if poisoned||closed{return ErrBatchCapacityAuthority}
  poisoned=true
  return lane.capacity.Poison()
 }
 defer func(){
  if poisoned||outstanding{retErr=errors.Join(retErr,ErrBatchCapacityAuthority,poison())}else if err:=metadataFinish(used);err!=nil{retErr=errors.Join(retErr,ErrBatchCapacityAuthority,poison(),err)}
  closed=true
 }()
 meta:=BatchCapacityAuthority{Poison:poison,Reserve:func(n uint64)(func(uint64)error,error){
  if closed||poisoned||outstanding||n==0||n>metadataPeak-used{return nil,errors.Join(ErrBatchCapacityAuthority,poison())}
  outstanding=true
  settled:=false
  return func(actual uint64)error{
   if closed||poisoned||settled||!outstanding||actual>n{return errors.Join(ErrBatchCapacityAuthority,poison())}
   used+=actual;settled=true;outstanding=false
   return nil
  },nil
 }}
 metadata:=capturecapacity.Authority{Reserve:meta.Reserve,Poison:meta.Poison}
 batches,_,err:=alt.publishReservedGroupPlan(context.WithoutCancel(ctx),collector,records,func()error{
  if err:=ctx.Err();err!=nil{return err}
  return begin(metadata)
 },plan,dataPeak,alt.capacity)
 if err!=nil{return err}
 release:=func(m []ReleasedBatch)error{
  if len(m)==0{return nil}
  if len(m)>MaxCheckpointReleaseMembers{return ErrReservedGroupTooLarge}
  lane.releaseMu.Lock()
  defer lane.releaseMu.Unlock()
  return lane.publishReleaseAccounted(m,meta)
 }
 return commit(batches,metadata,release)
}
