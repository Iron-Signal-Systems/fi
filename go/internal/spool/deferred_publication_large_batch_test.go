// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "fmt"
    "path/filepath"
    "strings"
    "testing"
)

// This regression exercises the REAL 32 MiB production byte boundary,
// separately from the small 32-source-interval Windows coalescing fixture.
// It is not a throughput benchmark or a substitute for 22B acceptance.
func TestDeferredGroupedPublicationRespectsProduction32MiBByteBoundary(t *testing.T) {
    const recordCount = 140
    dir := filepath.Join(t.TempDir(), "spool")
    writer, err := NewDeferredWriter(dir, DefaultBatchSize, CollectorIdentity{
        ExecutablePath: "FICollector-test",
        ExecutableSHA256: strings.Repeat("a", 64),
    })
    if err != nil { t.Fatal(err) }

    // 140 x 256 KiB exceeds 32 MiB even before JSON record framing,
    // while each source record remains far below the 64 MiB hard ceiling.
    payload := strings.Repeat("p", 256<<10)
    for i := 0; i < recordCount; i++ {
        if err := writer.Append("USNVolumeChange", "volume-test",
            struct {
                OriginalOrdinal int `json:"original_ordinal"`
                Data string `json:"data"`
            }{OriginalOrdinal:i, Data:payload}); err != nil {
            t.Fatalf("append source ordinal %d: %v", i, err)
        }
    }
    if err := writer.Close(); err != nil { t.Fatal(err) }

    verifiedBeforePublication := false
    committed := false
    batches, err := writer.PublishDeferredVerified(
        func(private []FinalizedBatch) error {
            if len(private) != 2 {
                return fmt.Errorf("32 MiB source group yielded %d manifests, want 2", len(private))
            }
            total := 0
            for _, batch := range private {
                verified, err := VerifyManifest(batch.ManifestPath)
                if err != nil || !verified.Verified {
                    return fmt.Errorf("private batch verification failed: %v", err)
                }
                if verified.Manifest.DataBytes > DefaultTargetBatchBytes {
                    return fmt.Errorf("batch exceeded 32 MiB target: %d", verified.Manifest.DataBytes)
                }
                total += verified.Manifest.RecordCount
            }
            if total != recordCount {
                return fmt.Errorf("group lost source records: %d of %d", total, recordCount)
            }
            verifiedBeforePublication = true
            return nil
        },
        func(published []FinalizedBatch, proof PublishedGroupProof) error {
            if !verifiedBeforePublication || proof.Digest() == "" ||
                proof.Digest() != ManifestRosterDigest(published) {
                return fmt.Errorf("group reached publication without full private proof")
            }
            committed = true
            return nil
        },
    )
    if err != nil || !committed || len(batches) != 2 {
        t.Fatalf("32 MiB deferred publication failed: batches=%d committed=%t err=%v",
            len(batches), committed, err)
    }
    total := 0
    for _, batch := range batches {
        verified, err := VerifyManifest(batch.ManifestPath)
        if err != nil || !verified.Verified {
            t.Fatalf("sender-visible production-size manifest invalid: %v", err)
        }
        total += verified.Manifest.RecordCount
    }
    if total != recordCount {
        t.Fatalf("sender-visible group cardinality mismatch: %d vs %d", total, recordCount)
    }
}
