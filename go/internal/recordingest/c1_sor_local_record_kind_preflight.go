//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

// Explicit-generation, read-only record-kind admission gate. This is NOT
// enabled in the C1 hot ingest path: it intentionally reads every canonical
// receiver-authenticated cache record before any SQL bootstrap, so an unknown
// sender kind cannot produce orphaned canonical generation headers.
package recordingest

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"
    "os"
)

// PreflightC1SoRLocalSignedKinds checks each original receiver-verified cache
// data file against its signed manifest SHA256, byte length and record count,
// then proves that every canonical kind is accepted by the actual C1 header
// dispatcher, SourceParent validator and P6 family router. It performs no
// SQL, custody, cache or staging writes. Only call after loading the exact
// recorded generation from receiver-authenticated cache.
func PreflightC1SoRLocalSignedKinds(ctx context.Context, g *PreparedGeneration) error {
    if ctx == nil || g == nil || len(g.Batches) == 0 {
        return errors.New("FI C1 record-kind preflight: missing original authenticated batch plan")
    }
    var totalRecords, totalBytes uint64
    for i, batch := range g.Batches {
        if err := ctx.Err(); err != nil { return err }
        if batch.DataPath == "" || batch.Manifest.RecordCount <= 0 ||
            batch.Manifest.DataBytes <= 0 || batch.Manifest.DataSHA256 == "" {
            return fmt.Errorf("FI C1 record-kind preflight: incomplete batch %d", i)
        }
        before, err := os.Lstat(batch.DataPath)
        if err != nil { return fmt.Errorf("FI C1 preflight batch %d: %w", i, err) }
        if !before.Mode().IsRegular() ||
            (before.Mode().Perm() != 0600 && before.Mode().Perm() != 0640) ||
            before.Size() != batch.Manifest.DataBytes {
            return fmt.Errorf("FI C1 preflight batch %d: receiver cache inode/mode/size changed", i)
        }
        file, err := os.Open(batch.DataPath)
        if err != nil { return fmt.Errorf("FI C1 preflight batch %d open: %w", i, err) }
        opened, statErr := file.Stat()
        if statErr != nil || !os.SameFile(before, opened) {
            _ = file.Close()
            return fmt.Errorf("FI C1 preflight batch %d: authenticated cache inode changed while opening: %v", i, statErr)
        }
        hash := sha256.New()
        scanned, scanErr := streamCanonicalSpoolBlocks(
            ctx, io.TeeReader(file, hash),
            privateHeaderFirstBlockBytes, privateHeaderFirstMaxRecordBytes,
            func(_ []byte, kind string, family spoolDispatchFamily) error {
                if _, ok := supportedRecordKinds[kind]; !ok {
                    return fmt.Errorf("source admission rejects canonical kind %q", kind)
                }
                p6, err := privateP6KindFamily(kind)
                if err != nil { return err }
                if family == spoolDispatchUSN && p6 != privateP6USN {
                    return fmt.Errorf("USN record kind %q misrouted from dependency lane", kind)
                }
                return nil
            },
        )
        closeErr := file.Close()
        if scanErr != nil {
            return fmt.Errorf("FI C1 preflight batch %d: %w", i, scanErr)
        }
        if closeErr != nil { return fmt.Errorf("FI C1 preflight batch %d close: %w", i, closeErr) }
        if scanned.Records != uint64(batch.Manifest.RecordCount) ||
            scanned.Bytes != uint64(batch.Manifest.DataBytes) ||
            hex.EncodeToString(hash.Sum(nil)) != batch.Manifest.DataSHA256 {
            return fmt.Errorf("FI C1 preflight batch %d: signed count, byte length or SHA256 mismatch", i)
        }
        totalRecords += scanned.Records
        totalBytes += scanned.Bytes
    }
    if totalRecords != g.Receipt.RecordCount || totalBytes != g.Receipt.DataBytes ||
        uint64(len(g.Batches)) != g.Receipt.BatchCount {
        return errors.New("FI C1 preflight: complete record-kind inventory differs from signed generation receipt")
    }
    fmt.Printf("FI C1 SOR RECORD-KIND PREFLIGHT PASS batches=%d records=%d bytes=%d all_kinds_admitted=true signed_cache_sha256_verified=true sql_writes=false\n",
        len(g.Batches), totalRecords, totalBytes)
    return nil
}
