// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	if len(records) == 0 || p.MaxBatchRecords < 1 || p.TargetBatchBytes < 1 || p.MaxRecordBytes < 1 {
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
	at := canonicalNow()
	for i, r := range records {
		if r.Kind == "" || r.ScopeID == "" || !json.Valid(r.Payload) {
			return nil, 0, errors.New("invalid FI reserved group record")
		}
		raw, err := json.Marshal(Record{Version: RecordVersion, RecordKind: r.Kind, ScopeID: r.ScopeID, WrittenAt: at, Payload: r.Payload})
		if err != nil {
			return nil, 0, err
		}
		n := int64(len(raw)) + 1
		if n > p.MaxRecordBytes {
			return nil, 0, ErrRecordTooLarge
		}
		if n > limit-total {
			return nil, 0, ErrReservedGroupTooLarge
		}
		if count > 0 && (count >= p.MaxBatchRecords || data > p.TargetBatchBytes-n) {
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
	finish, err := lane.capacity.Reserve(peak)
	if err != nil {
		return nil, false, err
	}
	if finish == nil {
		return nil, false, errors.Join(ErrBatchCapacityAuthority, lane.capacity.Poison())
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
		return lane.capacity.Poison()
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
