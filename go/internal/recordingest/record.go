// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
	"github.com/Iron-Signal-Systems/fi/go/internal/records"
)

const IngestVersion = "fi-postgresql-relational-ingest/0.2"

const SpoolRecordVersion = "fi-spool-record/0.1"

var supportedRecordKinds = map[string]struct{}{
	"CollectorIdentity":               {},
	"DirectoryPrincipalSnapshot":      {},
	"FileObservation":                 {},
	"LocalPrincipalSnapshot":          {},
	"NTFSCollectionError":             {},
	"SMBShareSnapshot":                {},
	"SupportingSourceCollectionError": {},
	"USNContinuityGap":                {},
	"USNObjectObservation":            {},
	"USNReadBoundary":                 {},
	"USNScopedCapture":               {},
    "USNCustodyExclusion":            {},
    "USNVolumeHeader":                {},
    "USNVolumeChange":                {},
    "ServerBaselineObservation":      {},
    "ServerBaselineCollectionError":  {},
    "ServerBaselineReceipt":          {},
    "USNSelectiveObservation":        {},
	"WindowsSecurityContinuityGap":    {},
	"WindowsSecurityCoverage":         {},
	"WindowsSecurityEvent":            {},
}

// SourceRecord is the validated common envelope and exact byte identity of one
// source JSONL record. PostgreSQL stores the byte count and SHA-256 lineage, not
// a second copy of these JSON bytes.
type privateFamilyP3CoverageValue struct {
    value records.WindowsSecurityCoverageObservation
    observedAt time.Time
}

type SourceRecord struct {
    privateC1ValidatedFile *validatedSourceFileObservation
    privateC1ValidatedBaseline *serverBaselineObservationPayload
    privateC1ValidatedUSNScoped *usnScopedCapturePayload
    privateC1ValidatedUSNHeader *usnVolumeHeaderPayload
    privateC1ValidatedUSNExclusion *records.USNCustodyExclusionReceipt
    privateC1ValidatedUSNChange *usnVolumeChangeCopyCandidate
    privateC1ValidatedUSNSelective *c1PreparedSelective
    PrivateFamilyP3File *fileObservationPayload
    PrivateFamilyP3Coverage *privateFamilyP3CoverageValue
    privateASA1SecurityGap *records.WindowsSecurityContinuityGapObservation
    privateASA1Support any
	Record         spool.Record
	RawRecordBytes []byte
	RecordBytes    int
	RecordSHA256   string
	// RecordDigest is the already-computed SHA-256 of the exact signed
	// JSONL record, preserving the binary bytes without a hex decode in
	// the real private and canonical ingest loops.
	RecordDigest   [32]byte
	WrittenAtUTC   time.Time
}

// PrepareSourceRecord strictly validates the stable FI spool envelope. The
// input must be exactly one LF-terminated JSON object. The SHA-256 is over the
// exact JSONL bytes, including the final LF, so source_record can be proven
// against immutable recorder custody without storing the JSON again.
func PrepareSourceRecord(raw []byte) (SourceRecord, error) {
	return prepareSourceRecord(raw, true)
}

// prepareOwnedSourceRecord is used only when the ingestion reader already
// owns a fresh immutable []byte from bufio.ReadBytes. Unlike callers of the
// exported PrepareSourceRecord, no second byte-for-byte copy is necessary.
// This retains the same strict JSON, digest, and evidence validations.
func prepareOwnedSourceRecord(raw []byte) (SourceRecord, error) {
	return prepareSourceRecord(raw, false)
}

func prepareSourceRecord(raw []byte, copyBytes bool) (SourceRecord, error) {
	if len(raw) == 0 {
		return SourceRecord{}, errors.New("FI ingest source record is empty")
	}
	if raw[len(raw)-1] != '\n' {
		return SourceRecord{}, errors.New("FI ingest source record is missing final LF")
	}
	if len(raw) == 1 {
		return SourceRecord{}, errors.New("FI ingest source record is empty")
	}

	body := raw[:len(raw)-1]
	if bytes.Contains(body, []byte{'\n'}) {
		return SourceRecord{}, errors.New("FI ingest source record contains embedded LF")
	}

	// The reader already owns the complete LF-terminated JSONL record.
	// Reuse the strict one-shot decoder; preserve raw bytes for SHA-256
	// lineage and the typed projection.
	var record spool.Record
	if err := decodeStrictPayload(json.RawMessage(body), &record); err != nil {
		return SourceRecord{}, fmt.Errorf("decode FI ingest source record: %w", err)
	}

	if record.Version != SpoolRecordVersion {
		return SourceRecord{}, fmt.Errorf("unsupported FI spool record version %q", record.Version)
	}
	if _, ok := supportedRecordKinds[record.RecordKind]; !ok {
		return SourceRecord{}, fmt.Errorf("unsupported FI source record kind %q", record.RecordKind)
	}
	if record.ScopeID == "" {
		return SourceRecord{}, errors.New("FI ingest source record scope ID is required")
	}
	if record.WrittenAt == "" {
		return SourceRecord{}, errors.New("FI ingest source record written_at is required")
	}
	// encoding/json already validated the nested json.RawMessage while
	// strictly decoding the envelope. A second json.Valid traversal over
	// every large Security payload duplicates work on the real backlog.
	if len(record.Payload) == 0 {
		return SourceRecord{}, errors.New("FI ingest source record payload JSON is required and must be valid")
	}

	writtenAt, err := time.Parse(time.RFC3339Nano, record.WrittenAt)
	if err != nil {
		return SourceRecord{}, fmt.Errorf("parse FI ingest source record written_at: %w", err)
	}

	digest := sha256.Sum256(raw)
	evidenceBytes := raw
	if copyBytes {
		evidenceBytes = append([]byte(nil), raw...)
	}

	return SourceRecord{
		Record:         record,
		RawRecordBytes: evidenceBytes,
		RecordBytes:    len(raw),
		RecordSHA256:   hex.EncodeToString(digest[:]),
		RecordDigest:   digest,
		WrittenAtUTC:   writtenAt.UTC(),
	}, nil
}

// SupportedRecordKinds returns the complete collector-emitted record-kind set
// accepted by the relational ingester. A copy is returned so callers cannot
// change the ingest contract.
func SupportedRecordKinds() []string {
	return []string{
		"CollectorIdentity",
		"DirectoryPrincipalSnapshot",
		"FileObservation",
		"LocalPrincipalSnapshot",
		"NTFSCollectionError",
		"SMBShareSnapshot",
		"SupportingSourceCollectionError",
		"USNContinuityGap",
		"USNObjectObservation",
		"USNReadBoundary",
		"USNScopedCapture",
        "USNCustodyExclusion",
        "USNVolumeHeader",
        "USNVolumeChange",
        "ServerBaselineObservation",
        "ServerBaselineCollectionError",
        "ServerBaselineReceipt",
        "USNSelectiveObservation",
		"WindowsSecurityContinuityGap",
		"WindowsSecurityCoverage",
		"WindowsSecurityEvent",
	}
}
