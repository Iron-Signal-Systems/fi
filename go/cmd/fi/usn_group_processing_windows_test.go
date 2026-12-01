// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func TestGroupedUSNSourcePublishesTwoIntervalsInOneTransportBatch(t *testing.T) {
    store,roots:=testVolumeCaptureForProcessing(t)
    first,ok,err:=store.Next()
    if err!=nil||!ok{t.Fatal("original native source not captured",err)}
    next:=first.Batch
    next.StartUSN="150"
    next.NextUSN="200"
    next.Records=append([]records.USNChangeObservation(nil),first.Batch.Records...)
    next.Records[0].USN="154"
    next.Records[0].FileIdentity.FileReferenceNumber="7"
    if err:=store.Append(next);err!=nil{t.Fatal(err)}
    group,err:=store.PendingPublicationGroup(usncapture.PublicationGroupLimits{
        MaxSegments: 16, MaxRecords: 4096,
    })
    if err!=nil||len(group)!=2{t.Fatalf("missing two original intervals: %d %v",len(group),err)}
    dir:=filepath.Join(t.TempDir(),"spool")
    collector:=spool.CollectorIdentity{
        ExecutablePath:"FICollector-test",
        ExecutableSHA256:strings.Repeat("a",64),
    }
    worked,err:=processCapturedUSNVolumeGroupWithHistory(
        context.Background(),store,group,roots,dir,collector,nil)
    if err!=nil||!worked{t.Fatalf("group processing failed: %t %v",worked,err)}
    if store.CaptureCursor().NextUSN!="200"||store.ProcessingCursor().NextUSN!="200"{
        t.Fatal("verified group did not advance original source cursor")
    }
    entries,err:=os.ReadDir(dir)
    if err!=nil{t.Fatal(err)}
    manifests:=0
    for _,e:=range entries{
        if !strings.HasSuffix(e.Name(),".manifest.json"){continue}
        manifests++
        verified,err:=spool.VerifyManifest(filepath.Join(dir,e.Name()))
        if err!=nil||!verified.Verified{t.Fatalf("published manifest unverifiable: %v",err)}
        // Each original has one header, one change and one governed
        // projection; BOTH originals remain individually identifiable.
        if verified.Manifest.RecordCount!=6{
            t.Fatalf("USN group changed original cardinality: %d",verified.Manifest.RecordCount)
        }
    }
    if manifests!=1{
        t.Fatalf("two durable USN intervals produced %d transport batches, want one",manifests)
    }
    if again,err:=store.PendingPublicationGroup(usncapture.PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    });err!=nil||len(again)!=0{
        t.Fatalf("accepted source group was made replayable: %d %v",len(again),err)
    }
}

func TestGroupedUSNSourceFailureDoesNotFabricateProcessedCursor(t *testing.T) {
    store,roots:=testVolumeCaptureForProcessing(t)
    group,err:=store.PendingPublicationGroup(usncapture.PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    })
    if err!=nil||len(group)!=1{t.Fatal(err)}
    // Broken spool location is rejected BEFORE the grouped intent or sender
    // publication, so the original capture remains safely retryable.
    dir:=filepath.Join(t.TempDir(),"not-a-directory")
    if err:=os.WriteFile(dir,[]byte("no"),0600);err!=nil{t.Fatal(err)}
    _,err=processCapturedUSNVolumeGroupWithHistory(context.Background(),store,
        group,roots,dir,spool.CollectorIdentity{
            ExecutablePath:"FICollector-test",
            ExecutableSHA256:strings.Repeat("a",64),
        },nil)
    if err==nil{t.Fatal("invalid spool was accepted")}
    if store.ProcessingCursor().NextUSN!="100"||store.CaptureCursor().NextUSN!="150"{
        t.Fatal("failed grouped source publication advanced a cursor")
    }
}
