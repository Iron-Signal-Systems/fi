// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "context"
 "errors"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func TestV2RawSourceServiceDifferentiatesVolatileFIOnlyFromDurableEvidence(t *testing.T){
 store,source,journal:=nativeDeferredWindowsSource(t)
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 var reports []serviceRuntimeRecord
 query:=func(context.Context,string,string)(records.USNJournalState,error){
  return journal,nil
 }
 read:=func(_ context.Context,scope,root,start string)(records.USNReadBatch,error){
  var end string
  var events []records.USNChangeObservation
  switch start{
  case "100":
   end="140"
   events=[]records.USNChangeObservation{
    deferredWindowsChange("20","10","110"),
   }
  case "140":
   end="180"
   events=[]records.USNChangeObservation{
    deferredWindowsChange("40","1","150"),
   }
  default:
   t.Fatalf("unreviewed physical USN source cursor %q",start)
  }
  return records.USNReadBatch{
   ObservedAt:journal.ObservedAt,CollectionMethod:journal.CollectionMethod,
   ScopeID:scope,VolumeIdentity:journal.VolumeIdentity,JournalID:journal.JournalID,
   StartUSN:start,NextUSN:end,Records:events,
  },nil
 }
 err:=runServiceUSNRawCaptureDeferredWithReaders(
  ctx,time.Millisecond,journal.ScopeID,`C:\`,
  store,source,query,read,func(r serviceRuntimeRecord)error{
   reports=append(reports,r)
   cancel()
   return nil
  })
 if err!=nil{t.Fatal(err)}
 if len(reports)!=1{t.Fatalf("v2 source report count=%d",len(reports))}
 got:=reports[0]
 if got.RecordKind!="USNRawCaptureV2"||
    got.Outcome!=serviceOutcomeComplete||
    got.RawJournalReadWindows!=2||got.DeferredFIOnlyWindows!=1||
    got.CapturedBatches!=1||got.CaptureNextUSN!="180"||
    got.VolatileNextUSN!="180"||got.ProcessedNextUSN!="100"{
  t.Fatalf("FI v2 telemetry conflated an FI-only read with durable source evidence: %+v",got)
 }
 seg,ok,err:=store.Next()
 if err!=nil||!ok||seg.Exclusion==nil{
  t.Fatalf("ordinary server event did not publish original v2 exclusion custody: %v",err)
 }
 if seg.Exclusion.OriginalRecordCount!=2||
    seg.Exclusion.RetainedRecordCount!=1||
    seg.Exclusion.ExcludedRecordCount!=1{
  t.Fatalf("actual USN read conservation differs from operator report: %+v",seg.Exclusion)
 }
}

func TestV2RawSourceWorkerReportsJournalReadFailureWithoutAdvancingCursor(t *testing.T){
 store,source,journal:=nativeDeferredWindowsSource(t)
 var report serviceRuntimeRecord
 failure:=errors.New("NTFS journal broker unavailable")
 err:=runServiceUSNRawCaptureDeferredWithReaders(
  context.Background(),time.Millisecond,journal.ScopeID,`C:\`,
  store,source,
  func(context.Context,string,string)(records.USNJournalState,error){return journal,nil},
  func(context.Context,string,string,string)(records.USNReadBatch,error){
   return records.USNReadBatch{},failure
  },func(r serviceRuntimeRecord)error{report=r;return nil})
 if !errors.Is(err,failure)||report.Outcome!=serviceOutcomeFailed||
    report.RecordKind!="USNRawCaptureV2"||
    store.CaptureCursor().NextUSN!="100"||
    store.ProcessingCursor().NextUSN!="100"{
  t.Fatalf("FI v2 worker fabricated progress after broken journal read: report=%+v error=%v",report,err)
 }
}
