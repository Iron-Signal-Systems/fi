// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "errors"
    "fmt"
    "strconv"
)

// PublicationGroupLimits bounds how many already durable NTFS source intervals
// may contribute records to one FI transport publication. These are planning
// limits, NOT source-capture intervals or limits on the spool Writer's 32 MiB
// byte-based batch finalization.
type PublicationGroupLimits struct {
    MaxSegments int
    MaxRecords int
}

// PlanPublicationGroup selects a contiguous prefix of independently captured
// NTFS source intervals. The caller still owes one durable group publication
// intent, full source-bound pre-publication verification and crash-recoverable
// checkpoint commitment; selecting a group alone never authorizes a cursor
// advance or writes a sender-visible manifest.
//
// The first segment is always included, even if it exceeds MaxRecords; no
// native source interval may be silently split or discarded.
func PlanPublicationGroup(available []Segment, limits PublicationGroupLimits) ([]Segment, error) {
    if limits.MaxSegments <= 0 || limits.MaxRecords <= 0 {
        return nil, errors.New("FI USN transport group requires positive segment and record bounds")
    }
    if len(available) == 0 {
        return nil, nil
    }

    selected := make([]Segment, 0, min(limits.MaxSegments, len(available)))
    totalRecords := 0
    var previous Segment

    for _, seg := range available {
        if len(selected) >= limits.MaxSegments {
            break
        }
        if seg.Batch.ScopeID == "" || seg.Batch.JournalID == "" ||
            !validCaptureSHA256(seg.SHA256) ||
            seg.Name != segmentNameMust(seg.Batch.StartUSN) ||
            seg.Batch.StartUSN == "" || seg.Batch.NextUSN == "" ||
            !canonicalDecimal(seg.Batch.StartUSN) ||
            !canonicalDecimal(seg.Batch.NextUSN) {
            return nil, errors.New("FI USN transport group has an invalid source interval identity")
        }
        if len(selected) > 0 {
            if seg.Batch.ScopeID != previous.Batch.ScopeID ||
                seg.Batch.JournalID != previous.Batch.JournalID ||
                seg.Batch.VolumeIdentity != previous.Batch.VolumeIdentity ||
                seg.Batch.StartUSN != previous.Batch.NextUSN {
                return nil, fmt.Errorf(
                    "%w: FI USN transport group source identity or continuity changed at %s",
                    ErrConflict, seg.Name,
                )
            }
            if len(seg.Batch.Records) > limits.MaxRecords-totalRecords {
                break
            }
        }
        startUSN, startErr := strconv.ParseUint(seg.Batch.StartUSN, 10, 64)
        nextUSN, nextErr := strconv.ParseUint(seg.Batch.NextUSN, 10, 64)
        if startErr != nil || nextErr != nil || nextUSN <= startUSN {
            return nil, fmt.Errorf("%w: non-advancing source interval %s", ErrConflict, seg.Name)
        }
        selected = append(selected, seg)
        totalRecords += len(seg.Batch.Records)
        previous = seg
    }
    return selected, nil
}
