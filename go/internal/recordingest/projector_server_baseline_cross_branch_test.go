// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"bytes"
	"os"
	"testing"
)

// CI supplies this fixture from the exact, pinned windows-usn source types.
// It verifies real inter-branch JSON and sealed-byte hashing semantics, not
// physical Windows ingestion, sender signatures or SoR completeness.
func TestPinnedWindowsBaselineIssuerToBackendWire(t *testing.T) {
	path := os.Getenv("FI_WINDOWS_BASELINE_FIXTURE")
	if path == "" {
		t.Skip("pinned Windows issuer fixture is supplied only by cross-branch native CI")
	}
	check := func(path, version string, delegated int64) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil { t.Fatal(err) }
		var p serverBaselinePublicationPayload
		if err := decodeStrictPayload(bytes.TrimSpace(raw), &p); err != nil {
			t.Fatalf("Windows issuer publication JSON does not match backend contract: %v", err)
		}
		var issued serverBaselineSealedReceipt
		if err := decodeStrictPayload(p.Receipt, &issued); err != nil {
			t.Fatalf("Windows issuer receipt JSON does not match backend contract: %v", err)
		}
		r, digest, catalog, err := validateServerBaselineReceipt(issued.Attempt.Source.CaptureScopeID, p)
		if err != nil { t.Fatalf("pinned Windows issuer rejected by FreeBSD backend: %v", err) }
		if r.Outcome != "TraversalCompleted" || !r.NotPointInTimeSnapshot ||
			r.FileObservations != 37 || r.VerifiedBatches != 13 ||
	        r.Version != version || r.DelegatedNamespaces != delegated || r.CollectionErrors != 0 ||
			len(digest) != 32 || len(catalog) != 32 {
			t.Fatalf("inter-branch receipt fields changed or lost: %+v", r)
		}
		// An independently rehashed, altered publication is NOT accepted under
		// the original SHA-256. Do not let source-branch changes bypass this check.
		p.Receipt = append(append([]byte(nil), p.Receipt...), byte(' '))
		if _, _, _, err := validateServerBaselineReceipt(issued.Attempt.Source.CaptureScopeID, p); err == nil {
			t.Fatal("backend accepted mutation of original Windows sealed receipt bytes")
		}
	}
	check(path, serverBaselineReceiptVersion, 0)
	delegatedPath := os.Getenv("FI_WINDOWS_DELEGATED_BASELINE_FIXTURE")
	if delegatedPath == "" { t.Fatal("cross-branch validation requires the delegated receipt fixture") }
	check(delegatedPath, serverBaselineDelegatedReceiptVersion, 2)
}
