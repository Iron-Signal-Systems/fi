// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

// runServiceUSNRawCaptureDeferredStore owns the FAST volume-source-v2 lane.
// It must be called only by a supervisor holding the original per-volume
// kernel owner and having independently reverified the native protected
// custody seed. No service activation is granted by this worker definition.
//
// A FI-only source window advances only volatile state. Its journal read is
// counted but never described as a durably captured batch. A retained
// non-FI event creates one source segment with the complete exclusion
// attestation; only then does the durable NextUSN advance.
func runServiceUSNRawCaptureDeferredStore(
 ctx context.Context, interval time.Duration,
 scopeID,representativeRoot string,
 store *usncapture.Store,deferred *ficustody.DeferredCapture,
 appendRecord serviceAppendRecordFunc,
)error{
 return runServiceUSNRawCaptureDeferredWithReaders(
  ctx,interval,scopeID,representativeRoot,store,deferred,
  usn.QueryJournal,usn.ReadJournal,appendRecord,
 )
}

func runServiceUSNRawCaptureDeferredWithReaders(
 ctx context.Context,interval time.Duration,
 scopeID,root string,store *usncapture.Store,
 deferred *ficustody.DeferredCapture,
 query captureQuery,read captureRead,
 appendRecord serviceAppendRecordFunc,
)error{
 if ctx==nil||interval<=0||scopeID==""||root==""||store==nil||
    deferred==nil||query==nil||read==nil||appendRecord==nil{
  return errors.New("FI v2 raw source worker missing native owned source, reader or reporter")
 }
 cursor:=store.CaptureCursor()
 if cursor.ScopeID!=scopeID||cursor.NextUSN!=deferred.DurableUSN(){
  return fmt.Errorf("%w: native v2 worker original durable cursor mismatch",usncapture.ErrConflict)
 }
 const burst=512
 const reportEvery=10*time.Second
 ticker:=time.NewTicker(interval)
 defer ticker.Stop()
 lastReport:=time.Now().Add(-reportEvery)
 readWindows:=0
 deferredOnly:=0
 committed:=0
 captureOnce:=func(c context.Context)(bool,error){
  before:=store.CaptureCursor().NextUSN
  worked,err:=captureUSNDeferredOnceWithReaders(
   c,scopeID,root,store,deferred,query,read)
  if worked && err==nil{
   if store.CaptureCursor().NextUSN!=before{committed++
   }else{deferredOnly++}
  }
  return worked,err
 }
 for{
  if ctx.Err()!=nil{return nil}
  count,saturated,readErr:=drainUSNCapture(ctx,captureOnce,burst)
  if readErr!=nil&&ctx.Err()!=nil{return nil}
  readWindows+=count
  now:=time.Now()
  if readErr!=nil||now.Sub(lastReport)>=reportEvery{
   outcome:=serviceOutcomeComplete
   if readErr!=nil{outcome=serviceOutcomeFailed}
   record:=serviceRuntimeRecord{
    Version:serviceRuntimeVersion,
    RecordKind:"USNRawCaptureV2",
    ObservedAt:serviceNow(),
    USNInterval:interval.String(),Outcome:outcome,
    ScopeID:scopeID,
    CapturedBatches:committed,
    RawJournalReadWindows:readWindows,
    DeferredFIOnlyWindows:deferredOnly,
    CaptureNextUSN:store.CaptureCursor().NextUSN,
    VolatileNextUSN:deferred.VolatileUSN(),
    ProcessedNextUSN:store.ProcessingCursor().NextUSN,
    CaptureQueueBytes:store.PendingBytes(),
   }
   if readErr!=nil{record.Error=readErr.Error()}
   health,e:=query(ctx,scopeID,root)
   if e==nil{
    record.JournalFirstUSN=health.FirstUSN
    record.JournalNextUSN=health.NextUSN
   }else if readErr==nil{
    record.Outcome=serviceOutcomePartial
    record.Error=fmt.Sprintf("FI v2 physical USN journal health query: %v",e)
   }
   if err:=appendRecord(record);err!=nil{
    return fmt.Errorf("persist independent FI v2 raw source status: %w",err)
   }
   readWindows=0
   deferredOnly=0
   committed=0
   lastReport=now
  }
  if readErr!=nil{
   // Never adopt today's journal head after source corruption, capacity
   // exhaustion, protected-directory drift, or interrupted sender custody.
   return fmt.Errorf("native v2 original USN source failed closed: %w",readErr)
  }
  if saturated{continue}
  select{
  case <-ctx.Done():return nil
  case <-ticker.C:
  }
 }
}
