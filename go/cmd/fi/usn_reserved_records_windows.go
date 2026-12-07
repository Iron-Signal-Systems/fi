// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
	"time"
)

type usnReservedRecords struct {
	records  []spool.ReplayRecord
	bytes    int64
	maxBytes int64
	maxRecordBytes int64
}

// Preparation owns memory only; no durable object exists to abandon.
func (r *usnReservedRecords) Abandon() error { return nil }
func (r *usnReservedRecords) Append(kind, scope string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	record:=spool.ReplayRecord{Kind:kind,ScopeID:scope,Payload:raw}
	n,err:=spool.ReservedRecordEncodedBytes(record,r.maxRecordBytes)
	if err!=nil{return err}
	if r.maxBytes<=0||n>r.maxBytes-r.bytes{return spool.ErrReservedGroupTooLarge}
	r.bytes+=n
	r.records=append(r.records,record)
	return nil
}

// Each prefix ends on a complete original interval. A smaller retry
// reuses its already serialized records; no source identity is dropped.
type usnPreparedGroup struct{
 payload usnReservedRecords
 limits spool.ReplayLimits
 ends []int
}
func(g *usnPreparedGroup) admit(prepare func(*usnReservedRecords)error)(accepted,full bool,err error){
 if prepare==nil{return false,false,spool.ErrBatchCapacityAuthority}
 count,size:=len(g.payload.records),g.payload.bytes
 rollback:=func(){
  clear(g.payload.records[count:])
  g.payload.records=g.payload.records[:count]
  g.payload.bytes=size
 }
 if err:=prepare(&g.payload);err!=nil{
  rollback()
  if count>0&&errors.Is(err,spool.ErrReservedGroupTooLarge){return false,true,nil}
  return false,false,err
 }
 if len(g.payload.records)==count{return false,false,spool.ErrBatchCapacityAuthority}
 boundary:=spool.BatchBoundary{MaxRecords:g.limits.MaxBatchRecords,TargetBytes:g.limits.TargetBatchBytes}
 if count>0&&(len(g.payload.records)>boundary.MaxRecords||
  boundary.BeforeAppend(count,size,g.payload.bytes-size)!=spool.BatchRemainOpen){
  rollback()
  return false,true,nil
 }
 g.ends=append(g.ends,len(g.payload.records))
 return true,boundary.AfterAppend(len(g.payload.records),g.payload.bytes,0)!=spool.BatchRemainOpen,nil
}
func(g *usnPreparedGroup) prefix(intervals int)[]spool.ReplayRecord{
 return g.payload.records[:g.ends[intervals-1]]
}

type usnPublicationSettingsKey struct{}

func usnPublicationSettings(ctx context.Context, bounded bool) (time.Duration, int64, error) {
	if !bounded {
		return spool.IndependentPublicationInterval, spool.MaxReservedGroupDataBytes, nil
	}
	p, ok := ctx.Value(usnPublicationSettingsKey{}).(config.PublicationSettings)
	if !ok || p.USNPublicationEvery <= 0 || p.USNGroupMaxBytes <= 0 || p.USNGroupMaxBytes > spool.MaxReservedGroupDataBytes {
		return 0, 0, spool.ErrBatchCapacityAuthority
	}
	if p.BatchMaxAge<=0{return 0,0,spool.ErrBatchCapacityAuthority}
	// Retain the approved USN lead time ahead of sender rollover; never
	// allow it to exceed the shared maximum batch age.
	return min(p.USNPublicationEvery,p.BatchMaxAge), p.USNGroupMaxBytes, nil
}
