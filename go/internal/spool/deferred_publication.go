// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "reflect"
    "strings"
)

// PublishedGroupProof is an in-process, publication-complete capability.
// Its fields are intentionally private: no collector/cursor caller can
// manufacture this proof from a mere private manifest or source digest.
type PublishedGroupProof struct {
    manifestDigest string
    complete bool
}
func (p PublishedGroupProof) Digest() string {
    if !p.complete { return "" }
    return p.manifestDigest
}

// ManifestRosterDigest binds the original ordered batch IDs and data SHA256s.
// The private source verifier and publisher independently compute the SAME
// digest; an omitted, duplicated or re-ordered manifest cannot authorize the
// original captured USN cursor.
func ManifestRosterDigest(batches []FinalizedBatch) string {
    if len(batches)==0{return ""}
    var roster strings.Builder
    for _,batch:=range batches{
        if batch.Manifest.BatchID==""||!validSHA256(batch.Manifest.DataSHA256){
            return ""
        }
        roster.WriteString(batch.Manifest.BatchID)
        roster.WriteByte(':')
        roster.WriteString(batch.Manifest.DataSHA256)
        roster.WriteByte('\n')
    }
    sum:=sha256.Sum256([]byte(roster.String()))
    return hex.EncodeToString(sum[:])
}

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
    commit func([]FinalizedBatch, PublishedGroupProof) error,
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
        if w.deferredPublishTestHook != nil {
            if err := w.deferredPublishTestHook(i); err != nil {
                return nil, fmt.Errorf("FI injected grouped publication interruption after batch %d: %w",i,err)
            }
        }
    }
    // Sender may take custody immediately after the lock is released.
    // commit must use the original privately verified proof and immutable
    // manifest digests; it MUST NOT attempt to reopen public spool pairs.
    rosterDigest:=ManifestRosterDigest(published)
    if rosterDigest=="" {return nil,errors.New("FI grouped manifest roster cannot authorize source cursor")}
    if err := commit(published,PublishedGroupProof{
        manifestDigest:rosterDigest,complete:true,
    }); err != nil {
        return nil, fmt.Errorf("FI grouped publication receipt uncertain: %w", err)
    }
    w.finalized = published
    w.deferred = false // prevent second publication
    // Every successfully published private pair has been renamed out of
    // this UNIQUE source-group work directory. Remove the now-empty
    // directory to avoid leaving thousands of empty directories on a
    // continuously running Windows USN source.
    //
    // Cleanup is intentionally best-effort AFTER durable group completion:
    // an unexpected residual file must be retained for custody inspection,
    // and a cleanup error may not turn an already-committed group into a
    // falsely replayable failure. Interrupted groups are never cleaned here.
    _ = os.Remove(w.workDir)
    return append([]FinalizedBatch(nil), published...), nil
}
