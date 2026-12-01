// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "bytes"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "reflect"
    "strconv"
)

const (
    groupedPublicationIntentVersion = "fi-usn-volume-group-publication-intent/1"
    maxGroupedPublicationSegments = 256
    maxGroupedPublicationIntentBytes = 128 << 10
)

type groupedPublicationMember struct {
    Name string `json:"name"`
    SourceSHA256 string `json:"source_sha256"`
    StartUSN string `json:"start_usn"`
    NextUSN string `json:"next_usn"`
}

type groupedPublicationIntent struct {
    Version string `json:"version"`
    CaptureScopeID string `json:"capture_scope_id"`
    JournalID string `json:"journal_id"`
    StartUSN string `json:"start_usn"`
    NextUSN string `json:"next_usn"`
    Members []groupedPublicationMember `json:"members"`
}

func groupedPublicationIntentPath(dir string, first Segment) string {
    return filepath.Join(dir, "publishing-group-"+first.Name)
}

// BeginGroupedPublication records the entire captured-source group in ONE
// durable atomic intent before any sender-visible manifest is written.
// This is not an authorization to advance the processed cursor. If a crash
// leaves this intent without a proven completion receipt, publication must
// be reconciled rather than replayed.
func (s *Store) BeginGroupedPublication(segments []Segment) error {
    if s == nil || len(segments) == 0 || len(segments) > maxGroupedPublicationSegments {
        return errors.New("FI USN grouped publication requires a bounded nonempty source list")
    }
    planned, err := PlanPublicationGroup(segments, PublicationGroupLimits{
        MaxSegments: len(segments), MaxRecords: int(^uint(0) >> 1),
    })
    if err != nil || len(planned) != len(segments) {
        return fmt.Errorf("%w: invalid grouped source plan: %v", ErrConflict, err)
    }

    s.mu.Lock()
    defer s.mu.Unlock()

    first := segments[0]
    if first.Batch.StartUSN != s.processed.NextUSN {
        return fmt.Errorf("%w: grouped publication does not start at processed cursor", ErrConflict)
    }
    intent := groupedPublicationIntent{
        Version: groupedPublicationIntentVersion,
        CaptureScopeID: first.Batch.ScopeID,
        JournalID: first.Batch.JournalID,
        StartUSN: first.Batch.StartUSN,
        NextUSN: segments[len(segments)-1].Batch.NextUSN,
        Members: make([]groupedPublicationMember, 0, len(segments)),
    }
    for _, seg := range segments {
        current, readErr := s.loadSegmentLocked(seg.Name)
        if readErr != nil { return readErr }
        if !reflect.DeepEqual(current, seg) {
            return fmt.Errorf("%w: grouped original source changed at %s", ErrCorrupt, seg.Name)
        }
        pending, readErr := s.readPublicationIntentLocked(current)
        if readErr != nil { return readErr }
        if pending {
            return fmt.Errorf("%w: existing per-interval intent at %s", ErrAmbiguousPublication, seg.Name)
        }
        intent.Members = append(intent.Members, groupedPublicationMember{
            Name: seg.Name, SourceSHA256: seg.SHA256,
            StartUSN: seg.Batch.StartUSN, NextUSN: seg.Batch.NextUSN,
        })
    }

    pending, err := s.readGroupedPublicationIntentLocked(first)
    if err != nil { return err }
    if pending {
        return fmt.Errorf("%w: group beginning %s already has a publication intent",
            ErrAmbiguousPublication, first.Name)
    }
    encoded, err := json.Marshal(intent)
    if err != nil { return err }
    if len(encoded) > maxGroupedPublicationIntentBytes {
        return errors.New("FI USN publication group intent exceeds durable size bound")
    }
    return atomicWrite(groupedPublicationIntentPath(s.dir, first), encoded)
}

// readGroupedPublicationIntentLocked validates the first source binding and
// the exact ordered membership envelope without requiring sender spool files.
// The Store mutex must be held. A found intent, however valid, blocks
// automatic replay until a separately verified durable completion is present.
func (s *Store) readGroupedPublicationIntentLocked(first Segment) (bool, error) {
    path := groupedPublicationIntentPath(s.dir, first)
    info, err := os.Lstat(path)
    if errors.Is(err, os.ErrNotExist) { return false, nil }
    if err != nil { return false, err }
    if !info.Mode().IsRegular() || info.Size() <= 0 ||
        info.Size() > maxGroupedPublicationIntentBytes {
        return false, fmt.Errorf("%w: malformed USN group intent file", ErrCorrupt)
    }
    raw, err := os.ReadFile(path)
    if err != nil { return false, err }
    var intent groupedPublicationIntent
    decoder := json.NewDecoder(bytes.NewReader(raw))
    decoder.DisallowUnknownFields()
    if err := decoder.Decode(&intent); err != nil {
        return false, fmt.Errorf("%w: group intent decode: %v", ErrCorrupt, err)
    }
    var extra any
    if err := decoder.Decode(&extra); err != io.EOF {
        return false, fmt.Errorf("%w: group intent trailing content", ErrCorrupt)
    }
    if intent.Version != groupedPublicationIntentVersion ||
        intent.CaptureScopeID != first.Batch.ScopeID ||
        intent.JournalID != first.Batch.JournalID ||
        intent.StartUSN != first.Batch.StartUSN ||
        len(intent.Members) == 0 ||
        len(intent.Members) > maxGroupedPublicationSegments {
        return false, fmt.Errorf("%w: group intent identity mismatch", ErrCorrupt)
    }
    cursor := intent.StartUSN
    for i, member := range intent.Members {
        start, startErr := strconv.ParseUint(cursor, 10, 64)
        next, nextErr := strconv.ParseUint(member.NextUSN, 10, 64)
        if member.Name != segmentNameMust(cursor) ||
            member.StartUSN != cursor ||
            startErr != nil || nextErr != nil || next <= start ||
            !canonicalDecimal(member.NextUSN) ||
            !validCaptureSHA256(member.SourceSHA256) {
            return false, fmt.Errorf("%w: group intent member %d is not contiguous", ErrCorrupt, i)
        }
        if i == 0 && (member.SourceSHA256 != first.SHA256 ||
            member.NextUSN != first.Batch.NextUSN) {
            return false, fmt.Errorf("%w: group intent first member changed", ErrCorrupt)
        }
        cursor = member.NextUSN
    }
    if cursor != intent.NextUSN {
        return false, fmt.Errorf("%w: group intent end differs from member chain", ErrCorrupt)
    }
    return true, nil
}
