// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

// A normal spool writer may recover a complete abandoned pair on startup.
// A USN grouped writer MUST NOT: its prepared pair is missing its required
// original-source group attestation and durable group completion receipt.
// This test exercises the REAL startup and rollover recovery entry points.
func TestUnverifiedUSNGroupIsNotPublishedByGenericStartupOrRolloverRecovery(t *testing.T) {
    spoolDir := filepath.Join(t.TempDir(), "spool")
    writer, err := NewDeferredWriter(spoolDir, DefaultBatchSize, CollectorIdentity{
        ExecutablePath: "FICollector-test",
        ExecutableSHA256: strings.Repeat("a", 64),
    })
    if err != nil { t.Fatal(err) }

    normalWorkDir, err := CollectorWorkDir(spoolDir)
    if err != nil { t.Fatal(err) }
    if filepath.Clean(writer.workDir) == filepath.Clean(normalWorkDir) ||
        filepath.Dir(writer.workDir) != filepath.Dir(normalWorkDir) {
        t.Fatalf("private grouped evidence not isolated on source volume: %q / %q", writer.workDir, normalWorkDir)
    }
    if err := writer.Append("USNVolumeHeader", "volume-1",
        map[string]string{"start_usn": "100"}); err != nil { t.Fatal(err) }
    if err := writer.Append("USNVolumeHeader", "volume-1",
        map[string]string{"start_usn": "200"}); err != nil { t.Fatal(err) }
    if err := writer.Close(); err != nil { t.Fatal(err) }

    private := writer.FinalizedBatches()
    if len(private) != 1 { t.Fatalf("expected one private batch, got %d", len(private)) }
    if check, err := VerifyManifest(private[0].ManifestPath); err != nil || !check.Verified {
        t.Fatalf("private source batch missing despite durable stage: %v", err)
    }

    recovered, err := RecoverAbandonedPublications(spoolDir)
    if err != nil || recovered != 0 {
        t.Fatalf("generic startup stole unverified FI source group: %d %v", recovered, err)
    }
    guard, err := AcquirePublishBoundary(spoolDir)
    if err != nil { t.Fatal(err) }
    rolloverRecovered, rolloverErr := RecoverInterruptedPublicationsLocked(spoolDir)
    closeErr := guard.Close()
    if rolloverErr != nil || closeErr != nil || rolloverRecovered != 0 {
        t.Fatalf("rollover recovery stole original unverified USN group: %d %v %v",
            rolloverRecovered, rolloverErr, closeErr)
    }
    entries, err := os.ReadDir(spoolDir)
    if err != nil { t.Fatal(err) }
    if len(entries) != 0 {
        t.Fatalf("unverified USN records became sender-visible after recovery: %d",len(entries))
    }
    if _, err := os.Stat(private[0].ManifestPath); err != nil {
        t.Fatalf("private group evidence disappeared on startup recovery: %v", err)
    }

    // After independent source verification, only the explicit grouped
    // publisher may move these originally private records to the spool.
    published, err := writer.PublishDeferredVerified(
        func(b []FinalizedBatch) error {
            if len(b) != 1 { return fmt.Errorf("expected one independently verified batch") }
            verified, err := VerifyManifest(b[0].ManifestPath)
            if err != nil || !verified.Verified {
                return fmt.Errorf("private batch independent verifier refused: %v", err)
            }
            return nil
        },
        func(b []FinalizedBatch, proof PublishedGroupProof) error {
            if proof.Digest() != ManifestRosterDigest(b) {
                return fmt.Errorf("group publication missing complete manifest proof")
            }
            return nil
        },
    )
    if err != nil || len(published) != 1 {
        t.Fatalf("explicit verified group publication failed: %d %v",len(published),err)
    }
    if verified, err := VerifyManifest(published[0].ManifestPath); err != nil || !verified.Verified {
        t.Fatalf("published FI USN batch no longer verifies: %v",err)
    }
    if _,err:=os.Lstat(writer.workDir); !os.IsNotExist(err) {
        t.Fatalf("completed USN source left persistent empty private directory: %v",err)
    }
}
