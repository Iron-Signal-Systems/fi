// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func testSourceServiceCollector() spool.CollectorIdentity {
    return spool.CollectorIdentity{ExecutablePath:"FICollector-test",
        ExecutableSHA256:strings.Repeat("a",64)}
}

// This is the actual service processing scheduler, NOT a second fake handler.
// No NTFS journal broker is invoked by this worker.
func TestVolumeSourceServiceProcessingDrainsDurableCapturedSegment(t *testing.T){
    store,roots:=testVolumeCaptureForProcessing(t)
    dir:=filepath.Join(t.TempDir(),"spool")
    ctx,cancel:=context.WithCancel(context.Background())
    done:=make(chan error,1)
    go func(){
        done<-runServiceUSNSourceProcessingLoopWithPolicy(ctx,5*time.Millisecond,store,roots,dir,
            testSourceServiceCollector(),store.CaptureCursor().ScopeID,
            func(serviceRuntimeRecord)error{return nil},
            usncapture.PublicationGroupLimits{MaxSegments:128,MaxRecords:16384},
            30*time.Millisecond)
    }()
    deadline:=time.NewTimer(6*time.Second)
    defer deadline.Stop()
    for store.ProcessingCursor().NextUSN!="150"{
        select{
        case err:=<-done:
            cancel()
            t.Fatalf("real FI source processing worker stopped before source publication: %v",err)
        case <-deadline.C:
            cancel()
            t.Fatal("FI independent source processing worker did not drain captured segment")
        case <-time.After(5*time.Millisecond):
        }
    }
    cancel()
    select{
    case err:=<-done:
        if err!=nil{t.Fatalf("graceful worker shutdown failed: %v",err)}
    case <-time.After(4*time.Second):t.Fatal("source processing worker did not stop")
    }
}

// An unprovable prior publication must not kill or rebase the raw volume
// capture cursor. Capture remains independent until the bounded queue fills.
func TestVolumeSourceServiceProcessingAmbiguityDoesNotStopRawCapture(t *testing.T){
    store,roots:=testVolumeCaptureForProcessing(t)
    seg,ok,err:=store.Next()
    if err!=nil||!ok{t.Fatal("missing raw journal interval",err)}
    if err:=store.BeginScopedPublication(seg);err!=nil{t.Fatal(err)}
    ctx,cancel:=context.WithCancel(context.Background())
    done:=make(chan error,1)
    warned:=make(chan serviceRuntimeRecord,1)
    dir:=filepath.Join(t.TempDir(),"spool")
    go func(){
        done<-runServiceUSNSourceProcessingLoop(ctx,5*time.Millisecond,store,roots,dir,
            testSourceServiceCollector(),store.CaptureCursor().ScopeID,
            func(r serviceRuntimeRecord)error{select{case warned<-r:default:};return nil})
    }()
    select{
    case warning:=<-warned:
        if warning.Outcome!=serviceOutcomePartial ||
            warning.RecordKind!="USNScopedProcessing"{
            cancel();t.Fatalf("ambiguous custody was not reported as partial: %+v",warning)
        }
    case err:=<-done:
        cancel();t.Fatalf("ambiguous FI source stopped independent worker: %v",err)
    case <-time.After(5*time.Second):
        cancel();t.Fatal("ambiguous FI publication was not reported")
    }
    next:=seg.Batch
    next.StartUSN="150"
    next.NextUSN="200"
    next.Records[0].USN="154"
    next.Records[0].FileIdentity.FileReferenceNumber="7"
    if err:=store.Append(next);err!=nil{
        cancel();t.Fatalf("processing ambiguity stopped independent raw capture: %v",err)
    }
    if store.CaptureCursor().NextUSN!="200" ||
        store.ProcessingCursor().NextUSN!="100"{
        cancel();t.Fatal("independent raw capture or processed cursor lost custody")
    }
    cancel()
    select{
    case err:=<-done:
        if err!=nil{t.Fatalf("graceful ambiguous worker shutdown: %v",err)}
    case <-time.After(4*time.Second):t.Fatal("source processing did not stop")
    }
}
func TestSourceServiceRefusesImplicitActivation(t *testing.T){
    err:=runServiceUSNVolumeSourceLoop(context.Background(),
        serviceOperationalSnapshot{USNMode:"legacy"},
        func(serviceRuntimeRecord)error{return nil})
    if err==nil{t.Fatal("legacy FI was allowed to start the new source worker")}
    err=runServiceUSNVolumeSourceLoop(context.Background(),
        serviceOperationalSnapshot{USNMode:"volume-source-v1"},
        func(serviceRuntimeRecord)error{return nil})
    if err==nil||errors.Is(err,context.Canceled){
        t.Fatalf("incomplete source owner/capacity preflight did not fail: %v",err)
    }
}


func TestFirstReleaseV1ServiceCannotClaimRunningWithInvalidIntervals(t *testing.T) {
    // SCM is not entered until configuration checks pass. The old
    // unconditional v1 rejection has been replaced with native admission.
    err:=runWindowsService(
      serviceOperationalSnapshot{USNMode:"volume-source-v1"},
      0,time.Second)
    if err==nil||!strings.Contains(err.Error(),"collection interval"){
        t.Fatalf("FI service skipped first-release configuration checks: %v",err)
    }
}

func TestFirstReleaseNativeSourceCannotSelectRetiredVolumeWorker(t *testing.T){
    err:=runServiceUSNVolumeSourceLoop(context.Background(),
        serviceOperationalSnapshot{
            USNMode:"volume-source-v1",
            USNCaptureDir:`C:\ProgramData\FI\custody\volumes`,
            USNCaptureMaxBytes:1<<30,
            USNCaptureMinFreeBytes:128<<20,
            USNCaptureEvery:time.Second,
            USNProcessingEvery:time.Second,
            USNObservationEvery:time.Second,
            USNObservationMaxObjectsPerSegment:128,
        },
        func(serviceRuntimeRecord)error{return nil})
    if err==nil{
        // A complete native source set plus durable custody and sender
        // acceptance is required; this test supplies none of them. It
        // cannot start the former pre-native worker by accident.
        t.Fatalf("FI v1 first-release started without native source and custody evidence: %v",err)
    }
}

// A queued successor that cannot fit MaxRecords makes the selected prefix
// publication-ready NOW, even when its own count and segment count fall short
// of the maxima. The 10-second/idle batching wait must not run once backlog
// pressure proves the group is bounded.
func TestVolumeSourceServiceDrainsRecordBoundedBacklogWithoutIdleHold(t *testing.T) {
    store, roots := testVolumeCaptureForProcessing(t)
    first, ok, err := store.Next()
    if err != nil || !ok { t.Fatalf("missing durable first interval: %v", err) }

    second := first.Batch
    second.StartUSN = "150"
    second.NextUSN = "200"
    second.Records = append([]records.USNChangeObservation(nil), first.Batch.Records...)
    second.Records[0].USN = "154"
    second.Records[0].FileIdentity.FileReferenceNumber = "7"
    additional := second.Records[0]
    additional.USN = "155"
    additional.FileIdentity.FileReferenceNumber = "8"
    second.Records = append(second.Records, additional)
    if err := store.Append(second); err != nil { t.Fatal(err) }

    limits := usncapture.PublicationGroupLimits{MaxSegments:128, MaxRecords:2}
    prefix, err := store.PendingPublicationGroup(limits)
    if err != nil || len(prefix) != 1 ||
        len(prefix[0].Batch.Records) != 1 ||
        prefix[0].Batch.NextUSN == store.CaptureCursor().NextUSN {
        t.Fatalf("fixture did not produce a record-bound prefix with captured successor: %d %v", len(prefix), err)
    }

    dir := filepath.Join(t.TempDir(), "spool")
    ctx, cancel := context.WithCancel(context.Background())
    done := make(chan error, 1)
    go func() {
        done <- runServiceUSNSourceProcessingLoopWithPolicy(
            ctx, 5*time.Millisecond, store, roots, dir,
            testSourceServiceCollector(), store.CaptureCursor().ScopeID,
            func(serviceRuntimeRecord) error { return nil },
            limits, time.Hour,
        )
    }()

    deadline := time.NewTimer(5*time.Second)
    defer deadline.Stop()
    for store.ProcessingCursor().NextUSN != "200" {
        select {
        case err := <-done:
            cancel()
            t.Fatalf("bounded backlog worker exited before draining source: %v", err)
        case <-deadline.C:
            cancel()
            t.Fatal("queued successor waited for idle batching timer instead of draining immediately")
        case <-time.After(5*time.Millisecond):
        }
    }
    cancel()
    select {
    case err := <-done:
        if err != nil { t.Fatalf("worker stop: %v", err) }
    case <-time.After(4*time.Second):
        t.Fatal("source processing worker failed to stop")
    }

    entries, err := os.ReadDir(dir)
    if err != nil { t.Fatal(err) }
    manifests := 0
    for _, entry := range entries {
        if !strings.HasSuffix(entry.Name(), ".manifest.json") { continue }
        manifests++
        verified, err := spool.VerifyManifest(filepath.Join(dir, entry.Name()))
        if err != nil || !verified.Verified {
            t.Fatalf("bounded group manifest unverified: %v", err)
        }
    }
    if manifests != 2 {
        t.Fatalf("record-limit backlog expected two independently verified grouped transport batches; got %d", manifests)
    }
}
