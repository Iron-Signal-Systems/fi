// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "errors"
    "fmt"
    "os"
)

// PendingPublicationGroup reads a bounded, contiguous prefix of already
// durable original NTFS source intervals. It is a READ-ONLY planner: it does
// not create a transport batch, mark any publication intent, or advance a
// source or processing cursor.
//
// Each source segment is reopened under the brief Store lock separately so
// prolonged planning of a burst cannot lock out the independent raw capture
// worker for an entire backlog scan. The final publication phase MUST
// revalidate this exact prefix before durable publication intent.
func (s *Store) PendingPublicationGroup(limits PublicationGroupLimits) ([]Segment, error) {
    if s == nil || limits.MaxSegments <= 0 || limits.MaxRecords <= 0 {
        return nil, errors.New("FI USN source group requires a live store and positive bounds")
    }

    s.mu.Lock()
    firstUSN := s.processed.NextUSN
    capturedEndUSN := s.capture.NextUSN
    s.mu.Unlock()

    if firstUSN == capturedEndUSN {
        return nil, nil
    }

    selected := make([]Segment, 0, min(limits.MaxSegments, 16))
    nextUSN := firstUSN
    recordCount := 0
    for len(selected) < limits.MaxSegments && nextUSN != capturedEndUSN {
        name := segmentNameMust(nextUSN)
        if name == "" {
            return nil, fmt.Errorf("%w: invalid next USN for source group", ErrCorrupt)
        }

        s.mu.Lock()
        if s.processed.NextUSN != firstUSN {
            s.mu.Unlock()
            return nil, fmt.Errorf("%w: processing cursor changed during source group planning", ErrConflict)
        }
        seg, err := s.loadSegmentLocked(name)
        if err == nil {
            err = s.blockUnresolvedPublicationLocked(seg)
        }
        s.mu.Unlock()
        if errors.Is(err, os.ErrNotExist) {
            return nil, fmt.Errorf("%w: missing source interval %s", ErrGap, name)
        }
        if err != nil {
            return nil, err
        }
        if seg.Batch.StartUSN != nextUSN || seg.Name != name {
            return nil, fmt.Errorf("%w: source group segment %s diverged from cursor", ErrCorrupt, name)
        }
        if len(selected) > 0 && len(seg.Batch.Records) > limits.MaxRecords-recordCount {
            break
        }
        selected = append(selected, seg)
        recordCount += len(seg.Batch.Records)
        nextUSN = seg.Batch.NextUSN
        if recordCount >= limits.MaxRecords {
            break
        }
    }
    verified, err := PlanPublicationGroup(selected, limits)
    if err != nil {
        return nil, err
    }
    if len(verified) != len(selected) {
        return nil, fmt.Errorf("%w: planning silently shortened selected source group", ErrConflict)
    }
    s.mu.Lock()
    unchanged := s.processed.NextUSN == firstUSN
    s.mu.Unlock()
    if !unchanged {
        return nil, fmt.Errorf("%w: processed cursor changed before group plan returned", ErrConflict)
    }
    return verified, nil
}
