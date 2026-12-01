// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestDeferredGroupIsPrivateUntilVerifiedAndCommitted(t *testing.T) {
    dir := filepath.Join(t.TempDir(), "published")
    if err := os.Mkdir(dir, 0700); err != nil { t.Fatal(err) }
    identity := CollectorIdentity{
        ExecutablePath: "collector-test",
        ExecutableSHA256: strings.Repeat("a", 64),
    }
    writer, err := NewDeferredWriter(dir, DefaultBatchSize, identity)
    if err != nil { t.Fatal(err) }
    // Force multiple output batches without changing production policy.
    writer.batchSize = 2
    for i := 0; i < 5; i++ {
        if err := writer.Append("USNVolumeChange", "volume", map[string]int{"ordinal":i}); err != nil {
            t.Fatal(err)
        }
    }
    if err := writer.Close(); err != nil { t.Fatal(err) }
    private := writer.FinalizedBatches()
    if len(private) != 3 {
        t.Fatalf("expected three private batches; got %d", len(private))
    }
    if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
        t.Fatalf("writer published to sender before verification: %d %v", len(entries), err)
    }
    verified, committed := false, false
    output, err := writer.PublishDeferredVerified(
        func(p []FinalizedBatch) error {
            if len(p) != 3 { t.Fatal("verifier missed source batch") }
            for _, b := range p {
                check, err := VerifyManifest(b.ManifestPath)
                if err != nil || !check.Verified { t.Fatalf("private manifest invalid: %v", err) }
                if filepath.Dir(b.ManifestPath) == dir { t.Fatal("private batch exposed to sender") }
            }
            verified = true
            return nil
        },
        func(p []FinalizedBatch, published PublishedGroupProof) error {
            if published.Digest()!=ManifestRosterDigest(p) { t.Fatal("incomplete sender publish capability") }
            if !verified { t.Fatal("sender published before source verifier") }
            for _, b := range p {
                if _, err := os.Stat(b.ManifestPath); err != nil { t.Fatal(err) }
                if _, err := os.Stat(b.DataPath); err != nil { t.Fatal(err) }
            }
            committed = true
            return nil
        },
    )
    if err != nil || !verified || !committed || len(output) != 3 {
        t.Fatalf("group publication incomplete: batches=%d verified=%t committed=%t err=%v",len(output),verified,committed,err)
    }
    if _, err := writer.PublishDeferredVerified(func([]FinalizedBatch) error{return nil},
        func(_ []FinalizedBatch,_ PublishedGroupProof) error{return nil}); err == nil {
        t.Fatal("sender-visible group was published twice")
    }
}

func TestDeferredGroupVerifierErrorDoesNotExposeSpool(t *testing.T) {
    dir := filepath.Join(t.TempDir(), "published")
    if err := os.Mkdir(dir, 0700); err != nil { t.Fatal(err) }
    writer, err := NewDeferredWriter(dir, DefaultBatchSize, CollectorIdentity{
        ExecutablePath:"collector-test", ExecutableSHA256:strings.Repeat("a",64),
    })
    if err != nil { t.Fatal(err) }
    if err := writer.Append("USNVolumeHeader", "volume", "sample"); err != nil { t.Fatal(err) }
    if err := writer.Close(); err != nil { t.Fatal(err) }
    if _, err := writer.PublishDeferredVerified(
        func([]FinalizedBatch) error { return errors.New("source data not conserved") },
        func(_ []FinalizedBatch,_ PublishedGroupProof) error { t.Fatal("unverified publication reached commit"); return nil },
    ); err == nil {
        t.Fatal("missing independent source proof permitted publication")
    }
    if entries, err := os.ReadDir(dir); err != nil || len(entries)!=0 {
        t.Fatalf("failed verifier exposed sender batch: %d %v",len(entries),err)
    }
}
