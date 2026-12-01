// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "os"
    "path/filepath"
    "strconv"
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


// Regression coverage for the actual 22B failure mode: many short durable
// USN source intervals must NOT become an equal number of tiny transport
// batches. Every original source header, change and governed projection
// remains independently verifiable in one larger batch.
func TestGroupedUSNSourceCoalesces32IntervalsWithoutDroppingSourceFacts(t *testing.T) {
    const sourceIntervals = 32
    store, roots := testVolumeCaptureForProcessing(t)
    first, ok, err := store.Next()
    if err != nil || !ok { t.Fatal("native USN source was not captured",err) }
    for i := 1; i < sourceIntervals; i++ {
        start := 100 + i*50
        seg := first.Batch
        seg.StartUSN = strconv.Itoa(start)
        seg.NextUSN = strconv.Itoa(start+50)
        seg.Records = append([]records.USNChangeObservation(nil), first.Batch.Records...)
        seg.Records[0].USN = strconv.Itoa(start+4)
        seg.Records[0].FileIdentity.FileReferenceNumber = strconv.Itoa(7+i)
        if err := store.Append(seg); err != nil {
            t.Fatalf("capture interval %d: %v", i, err)
        }
    }
    group, err := store.PendingPublicationGroup(usncapture.PublicationGroupLimits{
        MaxSegments: 128, MaxRecords: 16384,
    })
    if err != nil || len(group) != sourceIntervals {
        t.Fatalf("expected %d separate NTFS intervals, got %d: %v",
            sourceIntervals, len(group), err)
    }
    out := filepath.Join(t.TempDir(),"spool")
    collector := spool.CollectorIdentity{
        ExecutablePath: "FICollector-test",
        ExecutableSHA256: strings.Repeat("a",64),
    }
    published, err := processCapturedUSNVolumeGroupWithHistory(
        context.Background(), store, group, roots, out, collector, nil,
    )
    if err != nil || !published { t.Fatalf("coalesced USN source publication: %v", err) }

    expectedCursor := strconv.Itoa(100+sourceIntervals*50)
    if store.CaptureCursor().NextUSN != expectedCursor ||
        store.ProcessingCursor().NextUSN != expectedCursor {
        t.Fatalf("grouped source cursor gap: capture=%s processed=%s expected=%s",
            store.CaptureCursor().NextUSN, store.ProcessingCursor().NextUSN, expectedCursor)
    }
    entries, err := os.ReadDir(out)
    if err != nil { t.Fatal(err) }
    manifests := 0
    for _,e := range entries {
        if !strings.HasSuffix(e.Name(),".manifest.json") { continue }
        manifests++
        v, err := spool.VerifyManifest(filepath.Join(out,e.Name()))
        if err != nil || !v.Verified { t.Fatalf("signed grouped batch invalid: %v",err) }
        // Each interval contains one original header, one original change,
        // and one independently governed projection.
        if v.Manifest.RecordCount != sourceIntervals*3 {
            t.Fatalf("lost original NTFS facts: %d records vs expected %d",
                v.Manifest.RecordCount, sourceIntervals*3)
        }
    }
    if manifests != 1 {
        t.Fatalf("%d short NTFS capture intervals became %d transport batches, expected one",
            sourceIntervals, manifests)
    }
}
