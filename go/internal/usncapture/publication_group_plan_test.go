// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "errors"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func publicationPlanSegment(start, next uint64, count int) Segment {
    batch := exampleBatch(exampleAnchor(), start, next)
    batch.Records = make([]records.USNChangeObservation, count)
    return Segment{
        Name: segmentName(start),
        SHA256: strings.Repeat("a", 64),
        Batch: batch,
    }
}

func TestPublicationGroupAccumulatesIndependentSegmentsWithoutLosingEmptyIntervals(t *testing.T) {
    available := []Segment{
        publicationPlanSegment(100, 150, 2),
        publicationPlanSegment(150, 200, 0),
        publicationPlanSegment(200, 250, 3),
        publicationPlanSegment(250, 300, 4),
    }
    got, err := PlanPublicationGroup(available, PublicationGroupLimits{
        MaxSegments: 8, MaxRecords: 9,
    })
    if err != nil {
        t.Fatal(err)
    }
    if len(got) != 4 {
        t.Fatalf("selected %d of 4 contiguous source intervals", len(got))
    }
    if got[1].Batch.StartUSN != "150" || len(got[1].Batch.Records) != 0 ||
        got[3].Batch.NextUSN != "300" {
        t.Fatal("group dropped or changed immutable interval boundaries")
    }
    if available[0].Batch.StartUSN != "100" {
        t.Fatal("group planner modified caller source")
    }
}

func TestPublicationGroupBoundsWithoutSplittingSourceIntervals(t *testing.T) {
    available := []Segment{
        publicationPlanSegment(100, 150, 5),
        publicationPlanSegment(150, 200, 4),
        publicationPlanSegment(200, 250, 4),
    }
    for _, tc := range []struct{
        name string
        limits PublicationGroupLimits
        want int
    }{
        {"record-limit", PublicationGroupLimits{MaxSegments: 10, MaxRecords: 9}, 2},
        {"segment-limit", PublicationGroupLimits{MaxSegments: 2, MaxRecords: 50}, 2},
        {"single-oversize", PublicationGroupLimits{MaxSegments: 10, MaxRecords: 3}, 1},
    } {
        t.Run(tc.name, func(t *testing.T) {
            got, err := PlanPublicationGroup(available, tc.limits)
            if err != nil { t.Fatal(err) }
            if len(got) != tc.want {
                t.Fatalf("selected %d intervals; want %d", len(got), tc.want)
            }
            if got[len(got)-1].Batch.NextUSN != available[tc.want-1].Batch.NextUSN {
                t.Fatal("group split or skipped source interval")
            }
        })
    }
}

func TestPublicationGroupRefusesNoncontiguousOrForeignSource(t *testing.T) {
    first := publicationPlanSegment(100, 150, 1)
    for _, tc := range []struct{
        name string
        second Segment
    }{
        {"gap", publicationPlanSegment(160, 200, 1)},
        {"overlap", publicationPlanSegment(140, 200, 1)},
        {"foreign-journal", func() Segment {
            s := publicationPlanSegment(150, 200, 1)
            s.Batch.JournalID = "another-journal"
            return s
        }()},
        {"foreign-volume", func() Segment {
            s := publicationPlanSegment(150, 200, 1)
            s.Batch.VolumeIdentity.VolumeSerial = "another-volume"
            return s
        }()},
        {"tampered-name", func() Segment {
            s := publicationPlanSegment(150, 200, 1)
            s.Name = "batch-forged.json"
            return s
        }()},
    } {
        t.Run(tc.name, func(t *testing.T) {
            _, err := PlanPublicationGroup([]Segment{first, tc.second},
                PublicationGroupLimits{MaxSegments: 4, MaxRecords: 20})
            if err == nil {
                t.Fatal("accepted noncontiguous or foreign source interval")
            }
            if tc.name == "gap" && !errors.Is(err, ErrConflict) {
                t.Fatalf("gap was not a source continuity conflict: %v", err)
            }
        })
    }
}

func TestPublicationGroupRequiresPositiveBounds(t *testing.T) {
    for _, limits := range []PublicationGroupLimits{
        {},
        {MaxSegments: 0, MaxRecords: 10},
        {MaxSegments: 1, MaxRecords: 0},
    } {
        if _, err := PlanPublicationGroup(
            []Segment{publicationPlanSegment(100, 150, 1)}, limits,
        ); err == nil {
            t.Fatal("accepted unbounded group planner")
        }
    }
}
