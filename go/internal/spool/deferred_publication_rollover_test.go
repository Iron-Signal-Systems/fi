// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "errors"
    "fmt"
    "path/filepath"
    "strings"
    "testing"
    "time"
)

// The grouped publisher holds the SAME Windows file lock as FI generation
// rollover through the complete group completion receipt callback. This
// tests the real AcquirePublishBoundary, not a mock lock or sleep-only gate.
func TestGroupedPublisherAndRolloverShareOneExclusivePublicationBoundary(t *testing.T) {
    spoolDir := filepath.Join(t.TempDir(), "spool")
    writer, err := NewDeferredWriter(spoolDir, DefaultBatchSize, CollectorIdentity{
        ExecutablePath: "FICollector-test",
        ExecutableSHA256: strings.Repeat("a", 64),
    })
    if err != nil { t.Fatal(err) }
    for i := 0; i < 4; i++ {
        if err := writer.Append("USNVolumeHeader", "volume-1",
            map[string]int{"source_interval": i}); err != nil { t.Fatal(err) }
    }
    if err := writer.Close(); err != nil { t.Fatal(err) }

    enteredReceipt := make(chan struct{})
    permitReceipt := make(chan struct{})
    publicationFinished := make(chan error, 1)
    go func() {
        _, err := writer.PublishDeferredVerified(
            func(private []FinalizedBatch) error {
                if len(private) != 1 { return errors.New("invalid grouped source batches") }
                verified, err := VerifyManifest(private[0].ManifestPath)
                if err != nil || !verified.Verified {
                    return fmt.Errorf("source verification failed: %v", err)
                }
                return nil
            },
            func(published []FinalizedBatch, proof PublishedGroupProof) error {
                if proof.Digest() != ManifestRosterDigest(published) {
                    return errors.New("group publication digest mismatch")
                }
                close(enteredReceipt)
                <-permitReceipt // simulate durable group receipt storage
                return nil
            },
        )
        publicationFinished <- err
    }()

    select {
    case <-enteredReceipt:
    case <-time.After(12 * time.Second):
        close(permitReceipt)
        t.Fatal("grouped publisher did not enter held-lock completion section")
    }

    rolloverAttempting := make(chan struct{})
    rolloverAcquired := make(chan error, 1)
    go func() {
        close(rolloverAttempting)
        guard, err := AcquirePublishBoundary(spoolDir)
        if err != nil { rolloverAcquired <- err; return }
        rolloverAcquired <- guard.Close()
    }()
    <-rolloverAttempting
    select {
    case err := <-rolloverAcquired:
        close(permitReceipt)
        t.Fatalf("rollover acquired publication boundary before grouped receipt finished: %v", err)
    case <-time.After(120 * time.Millisecond):
        // No rollover can pass while source proof is being committed.
    }

    close(permitReceipt)
    select {
    case err := <-publicationFinished:
        if err != nil { t.Fatalf("grouped publication failed: %v", err) }
    case <-time.After(12 * time.Second):
        t.Fatal("grouped publisher failed to finish and release publication boundary")
    }
    select {
    case err := <-rolloverAcquired:
        if err != nil { t.Fatalf("rollover failed after verified group receipt: %v", err) }
    case <-time.After(12 * time.Second):
        t.Fatal("rollover remained blocked after complete grouped source publication")
    }
}
