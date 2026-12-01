// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestGroupedPublicationIntentBlocksReplayThroughRestart(t *testing.T) {
    s, dir := exampleStore(t, DefaultMaxPendingBytes)
    for i := uint64(100); i < 300; i += 100 {
        if err := s.Append(exampleBatch(exampleAnchor(), i, i+100)); err != nil {
            t.Fatal(err)
        }
    }
    group, err := s.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments: 8, MaxRecords: 1000,
    })
    if err != nil || len(group) != 2 {
        t.Fatalf("source group not ready: %d %v", len(group), err)
    }
    if err := s.BeginGroupedPublication(group); err != nil { t.Fatal(err) }
    if s.CaptureCursor().NextUSN != "300" ||
        s.ProcessingCursor().NextUSN != "100" {
        t.Fatal("group intent was incorrectly treated as processed custody")
    }
    if _, ok, err := s.Next(); ok || !errors.Is(err, ErrAmbiguousPublication) {
        t.Fatalf("old per-segment process could republish group: %t %v", ok, err)
    }
    if _, err := s.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments: 8, MaxRecords: 1000,
    }); !errors.Is(err, ErrAmbiguousPublication) {
        t.Fatalf("group planner could republish ambiguous original group: %v", err)
    }
    if err := s.BeginScopedPublication(group[0]); !errors.Is(err, ErrAmbiguousPublication) {
        t.Fatalf("old publisher was permitted to overtake group intent: %v", err)
    }

    recovered, err := Open(dir, DefaultMaxPendingBytes)
    if err != nil { t.Fatal(err) }
    if _, ok, err := recovered.Next(); ok || !errors.Is(err, ErrAmbiguousPublication) {
        t.Fatalf("restart lost unresolved group intent: %t %v", ok, err)
    }
    if err := recovered.Append(exampleBatch(exampleAnchor(), 300, 400)); err != nil {
        t.Fatalf("independent source capture blocked by group publication: %v", err)
    }
    if recovered.CaptureCursor().NextUSN != "400" ||
        recovered.ProcessingCursor().NextUSN != "100" {
        t.Fatal("source capture or processed cursor drifted across ambiguous group")
    }
}

func TestGroupedPublicationIntentIsAtomicAndBoundToExactSource(t *testing.T) {
    s, dir := exampleStore(t, DefaultMaxPendingBytes)
    for i := uint64(100); i < 300; i += 100 {
        if err := s.Append(exampleBatch(exampleAnchor(), i, i+100)); err != nil {
            t.Fatal(err)
        }
    }
    group, err := s.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments: 8, MaxRecords: 1000,
    })
    if err != nil { t.Fatal(err) }

    forged := append([]Segment(nil), group...)
    forged[1].SHA256 = strings.Repeat("b", 64)
    if err := s.BeginGroupedPublication(forged); !errors.Is(err, ErrCorrupt) {
        t.Fatalf("unverified source digest permitted publication: %v", err)
    }
    path := groupedPublicationIntentPath(dir, group[0])
    if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
        t.Fatalf("invalid group generated an intent: %v", err)
    }

    // An unchanged checksum string cannot authorize altered in-memory
    // source content. The live queue is independently reopened.
    altered := append([]Segment(nil), group...)
    altered[1].Batch.ObservedAt = "2099-01-01T00:00:00.000000000Z"
    if err := s.BeginGroupedPublication(altered); !errors.Is(err, ErrCorrupt) {
        t.Fatalf("changed interval payload with stale digest was trusted: %v", err)
    }
    if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
        t.Fatalf("altered source created a group intent: %v", err)
    }
    if err := s.BeginGroupedPublication(group); err != nil { t.Fatal(err) }
    if err := s.BeginGroupedPublication(group); !errors.Is(err, ErrAmbiguousPublication) {
        t.Fatalf("duplicate group intent was accepted: %v", err)
    }

    // The durable intent is independently checked before allowing any
    // source publication. Tampering cannot turn it into a replay permit.
    raw, err := os.ReadFile(filepath.Join(dir, "publishing-group-"+group[0].Name))
    if err != nil { t.Fatal(err) }
    corrupted := append([]byte(nil), raw...)
    corrupted[0] = '!'
    if err := atomicWrite(path, corrupted); err != nil { t.Fatal(err) }
    if _, ok, err := s.Next(); ok || !errors.Is(err, ErrCorrupt) {
        t.Fatalf("corrupt group intent was ignored: %t %v", ok, err)
    }
}
