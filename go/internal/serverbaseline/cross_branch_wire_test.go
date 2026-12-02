// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package serverbaseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// This test intentionally runs against the EXACT Windows source-branch Go
// types from a separately checked-out, SHA-pinned commit on the disposable
// FreeBSD CI VM. It is a wire-shape fixture, NOT evidence of an actual NTFS
// traversal, Authenticode signing, FIGT delivery or SoR completeness.
func TestExportExactWindowsBaselineWireContract(t *testing.T) {
	path := os.Getenv("FI_WINDOWS_BASELINE_FIXTURE")
	if path == "" {
		t.Skip("set FI_WINDOWS_BASELINE_FIXTURE only for the pinned cross-branch contract job")
	}
	volume := records.VolumeIdentity{
		MethodVersion: "windows-file-id-info-ntfs/0.1",
		VolumeGUID: `\\?\Volume{11111111-2222-3333-4444-555555555555}\`,
		VolumeSerial: "88888",
	}
	scope, err := usncapture.VolumeCaptureScopeID(volume)
	if err != nil { t.Fatal(err) }
	receipt := Receipt{
		Version: ReceiptVersion,
		Attempt: Attempt{
			Version: AttemptVersion,
			Source: Source{CaptureScopeID: scope, Root: `G:\`, VolumeIdentity: volume},
			RunID: "20261129T150000.000000000Z-aabbccddeeff0011",
			StartedUTC: "2026-11-29T15:00:00Z",
			Mode: "Initial",
		},
		FinishedUTC: "2026-11-29T15:30:00Z",
		Outcome: "TraversalCompleted",
		NotPointInTimeSnapshot: true,
		FileObservations: 37, TasksProcessed: 50, VerifiedBatches: 13,
		ManifestCatalogSHA256: strings.Repeat("a", 64),
		ManifestCatalogPath: `H:\FI\state\server-baselines\manifests.jsonl`,
		JournalTaskHead: 100, JournalTaskTail: 100,
	}
	writeReceipt := func(destination string, receipt Receipt) {
		t.Helper()
		original, err := json.Marshal(receipt)
		if err != nil { t.Fatal(err) }
		sealed := append(append([]byte(nil), original...), '\n')
		sum := sha256.Sum256(sealed)
		payload := Publication{
			Version: PublicationVersion,
			ReceiptSHA256: "sha256:" + hex.EncodeToString(sum[:]),
			Receipt: receipt,
		}
		if err := payload.Validate(scope); err != nil { t.Fatalf("issuer contract invalid: %v", err) }
		wire, err := json.Marshal(payload)
		if err != nil { t.Fatal(err) }
		if err := os.WriteFile(destination, append(wire, '\n'), 0600); err != nil { t.Fatal(err) }
	}
	writeReceipt(path, receipt)
	// Export the actual changed Windows type alongside immutable v1.
	if delegatedPath := os.Getenv("FI_WINDOWS_DELEGATED_BASELINE_FIXTURE"); delegatedPath != "" {
		receipt.Version = DelegatedReceiptVersion
		receipt.DelegatedNamespaces = 2
		writeReceipt(delegatedPath, receipt)
	}
}
