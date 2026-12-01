// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "errors"
    "testing"
)

func TestPendingPublicationGroupKeepsCursorsIndependent(t *testing.T) {
    store, _ := exampleStore(t, DefaultMaxPendingBytes)
    for i := uint64(100); i < 400; i += 100 {
        if err := store.Append(exampleBatch(exampleAnchor(), i, i+100)); err != nil {
            t.Fatal(err)
        }
    }
    first, err := store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments: 2, MaxRecords: 100,
    })
    if err != nil { t.Fatal(err) }
    if len(first) != 2 ||
        first[0].Batch.StartUSN != "100" ||
        first[1].Batch.NextUSN != "300" {
        t.Fatalf("incorrect bounded source group: %+v", first)
    }
    if store.CaptureCursor().NextUSN != "400" ||
        store.ProcessingCursor().NextUSN != "100" {
        t.Fatal("group planning changed capture or processed cursor")
    }

    // A second read must see the identical original prefix; planning is not
    // an implicit acknowledgement and does not retire an interval.
    again, err := store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments: 2, MaxRecords: 100,
    })
    if err != nil || len(again) != 2 ||
        again[0].SHA256 != first[0].SHA256 ||
        again[1].SHA256 != first[1].SHA256 {
        t.Fatalf("source plan was nondeterministic: %+v %v", again, err)
    }
}

func TestPendingPublicationGroupRejectsPriorUnresolvedIntent(t *testing.T) {
    store, _ := exampleStore(t, DefaultMaxPendingBytes)
    if err := store.Append(exampleBatch(exampleAnchor(), 100, 150)); err != nil {
        t.Fatal(err)
    }
    seg, ok, err := store.Next()
    if err != nil || !ok { t.Fatalf("source missing: %v", err) }
    if err := store.BeginScopedPublication(seg); err != nil { t.Fatal(err) }
    selected, err := store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments: 16, MaxRecords: 1024,
    })
    if len(selected) != 0 || !errors.Is(err, ErrAmbiguousPublication) {
        t.Fatalf("ambiguous publication was planned again: %d %v", len(selected), err)
    }
    if store.ProcessingCursor().NextUSN != "100" {
        t.Fatal("ambiguous publication advanced processed cursor")
    }
}

func TestPendingPublicationGroupNoSourceReturnsEmpty(t *testing.T) {
    store, _ := exampleStore(t, DefaultMaxPendingBytes)
    selected, err := store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments: 16, MaxRecords: 1024,
    })
    if err != nil || len(selected) != 0 {
        t.Fatalf("empty source queue produced a publication: %+v %v", selected, err)
    }
}
