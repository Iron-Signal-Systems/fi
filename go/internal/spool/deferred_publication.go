// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "errors"
    "fmt"
    "path/filepath"
    "reflect"
)

// PublishDeferredVerified authorizes one sender-visible handoff of an already
// closed, privately finalized group. verify must independently prove source
// conservation against the *private* batches BEFORE the first manifest becomes
// visible to the sender. commit durably publishes the source-bound group
// processing receipt AFTER all manifests are visible, while the rollover
// boundary is still locked. Both callbacks must fail closed.
//
// A crash during a partial publication is intentionally NOT automatically
// replayable: the original source group intent blocks the publisher until an
// independent custody reconciliation proves the disposition.
func (w *Writer) PublishDeferredVerified(
    verify func([]FinalizedBatch) error,
    commit func([]FinalizedBatch) error,
) (_ []FinalizedBatch, returnErr error) {
    if w == nil || !w.deferred || !w.closed ||
        w.pending != nil || w.file != nil ||
        len(w.finalized) == 0 || verify == nil || commit == nil {
        return nil, errors.New("FI deferred publication needs closed private group, independent proof and durable source receipt")
    }
    private := w.FinalizedBatches()
    for _, batch := range private {
        if filepath.Dir(batch.DataPath) != w.workDir ||
            filepath.Dir(batch.ManifestPath) != w.workDir {
            return nil, errors.New("FI deferred publication escaped private work directory")
        }
        verified, err := VerifyManifest(batch.ManifestPath)
        if err != nil || !verified.Verified || verified.DataPath != batch.DataPath ||
            !reflect.DeepEqual(verified.Manifest, batch.Manifest) {
            return nil, fmt.Errorf("FI private source publication digest mismatch: %v", err)
        }
    }
    if err := verify(private); err != nil {
        return nil, fmt.Errorf("FI private group source conservation refused: %w", err)
    }

    boundary, err := AcquirePublishBoundary(w.dir)
    if err != nil { return nil, err }
    defer func() {
        returnErr = errors.Join(returnErr, boundary.Close())
    }()

    // Never expose a partial new group merely because its earlier members
    // were already durably published. If any destination exists, fail
    // before moving the FIRST artifact.
    published := make([]FinalizedBatch, 0, len(private))
    for _, batch := range private {
        data := filepath.Join(w.dir, filepath.Base(batch.DataPath))
        manifest := filepath.Join(w.dir, filepath.Base(batch.ManifestPath))
        if err := requirePublicationPathAbsent(data); err != nil { return nil, err }
        if err := requirePublicationPathAbsent(manifest); err != nil { return nil, err }
        published = append(published, FinalizedBatch{
            DataPath: data, ManifestPath: manifest, Manifest: batch.Manifest,
        })
    }

    for i, batch := range private {
        if err := durableRename(batch.DataPath, published[i].DataPath); err != nil {
            return nil, fmt.Errorf("FI grouped batch data publication %d: %w", i, err)
        }
        if err := durableRename(batch.ManifestPath, published[i].ManifestPath); err != nil {
            return nil, fmt.Errorf("FI grouped batch manifest publication %d: %w", i, err)
        }
    }
    // Sender may take custody immediately after the lock is released.
    // commit must use the original privately verified proof and immutable
    // manifest digests; it MUST NOT attempt to reopen public spool pairs.
    if err := commit(published); err != nil {
        return nil, fmt.Errorf("FI grouped publication receipt uncertain: %w", err)
    }
    w.finalized = published
    w.deferred = false // prevent second publication
    return append([]FinalizedBatch(nil), published...), nil
}
