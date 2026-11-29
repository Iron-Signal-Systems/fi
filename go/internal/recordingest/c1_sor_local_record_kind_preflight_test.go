//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "os"
    "path/filepath"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestC1SoRReadOnlyRecordKindPreflight(t *testing.T) {
    run := func(kinds []string, tamperDigest bool) error {
        t.Helper()
        root := t.TempDir()
        path := filepath.Join(root, "batch-00000000.data")
        var raw []byte
        for _, kind := range kinds {
            raw = append(raw, canonicalDispatchFixture(kind, "{}")...)
        }
        if err := os.WriteFile(path, raw, 0600); err != nil { t.Fatal(err) }
        digest := sha256.Sum256(raw)
        sha := hex.EncodeToString(digest[:])
        if tamperDigest { sha = hex.EncodeToString(make([]byte, 32)) }
        g := &PreparedGeneration{
            Batches: []PreparedBatch{{
                DataPath: path,
                Manifest: spool.Manifest{
                    RecordCount: len(kinds),
                    DataBytes: int64(len(raw)),
                    DataSHA256: sha,
                },
            }},
            Receipt: generationrecorder.RecordedReceipt{
                BatchCount: 1,
                RecordCount: uint64(len(kinds)),
                DataBytes: uint64(len(raw)),
            },
        }
        return PreflightC1SoRLocalSignedKinds(context.Background(), g)
    }
    if err := run([]string{"USNScopedCapture", "USNSelectiveObservation", "FileObservation"}, false); err != nil {
        t.Fatalf("real C1 supported types failed pre-SQL preflight: %v", err)
    }
    if err := run([]string{"FileObservation", "NewUnknownFutureRecord"}, false); err == nil {
        t.Fatal("unknown canonical record kind crossed the no-SQL preflight gate")
    }
    if err := run([]string{"USNScopedCapture"}, true); err == nil {
        t.Fatal("modified signed-cache SHA256 crossed the no-SQL preflight gate")
    }
}
