// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
	"github.com/jackc/pgx/v5"
)

type fileObservationPayload struct {
	NTFS          ntfs.Observation               `json:"ntfs_observation"`
	ContentHashes records.ContentHashObservation `json:"content_hashes"`
}

type ntfsCollectionErrorPayload struct {
	PathDisplay          string `json:"path_display"`
	PathUTF16LEBase64URL string `json:"path_utf16le_base64url"`
	Error                string `json:"error"`
}

type supportingSourceCollectionErrorPayload struct {
	Source string `json:"source"`
	Error  string `json:"error"`
}

type usnObjectObservationPayload struct {
	SourceBatchSHA256 string                          `json:"source_batch_sha256,omitempty"`
	FileIdentity      records.NTFSObjectIdentity      `json:"file_identity"`
	Changes           []records.USNChangeObservation  `json:"changes"`
	ScopeBasis        string                          `json:"scope_basis"`
	ScopeDetail       string                          `json:"scope_detail,omitempty"`
	Status            string                          `json:"status"`
	ReasonCode        string                          `json:"reason_code,omitempty"`
	Error             string                          `json:"error,omitempty"`
	NTFS              *ntfs.Observation               `json:"ntfs_observation,omitempty"`
	ContentHashes     *records.ContentHashObservation `json:"content_hashes,omitempty"`
}

type usnReadBoundaryPayload struct {
	SourceBatchSHA256          string                      `json:"source_batch_sha256,omitempty"`
	CorrelationSHA256          string                      `json:"correlation_sha256,omitempty"`
	RootIdentity               *records.NTFSObjectIdentity `json:"root_identity,omitempty"`
	ObservedAt                 string                      `json:"observed_at"`
	CollectionMethod           string                      `json:"collection_method"`
	VolumeIdentity             records.VolumeIdentity      `json:"volume_identity"`
	JournalID                  string                      `json:"journal_id"`
	StartUSN                   string                      `json:"start_usn"`
	NextUSN                    string                      `json:"next_usn"`
	SourceRecordCount          int                         `json:"source_record_count"`
	SourceDistinctObjectCount  int                         `json:"source_distinct_object_count"`
	SelectedRecordCount        int                         `json:"selected_record_count"`
	SelectedObjectCount        int                         `json:"selected_object_count"`
	IgnoredVolumeRecordCount   int                         `json:"ignored_volume_record_count"`
	IgnoredVolumeObjectCount   int                         `json:"ignored_volume_object_count"`
	ScopeUnresolvedObjectCount int                         `json:"scope_unresolved_object_count"`
	USNReadOperationID         string                      `json:"usn_read_operation_id"`
	ReObservationOperationID   string                      `json:"reobservation_operation_id"`
}

// ProjectSourceRecord strictly decodes one already-validated source envelope
// into the relational tables owned by that record kind. Unknown payload fields
// fail closed: PostgreSQL must never silently discard collector facts.
func ProjectSourceRecord(ctx context.Context, tx pgx.Tx, sourceID string, sourceRecordID int64, record SourceRecord) error {
	if ctx == nil || tx == nil || sourceID == "" || sourceRecordID <= 0 {
		return errors.New("FI relational projector input is incomplete")
	}

	switch record.Record.RecordKind {
	case "CollectorIdentity":
        if v,ok:=record.privateASA1Support.(*records.ProcessIdentityObservation);ok&&v!=nil{return projectCollectorIdentity(ctx,tx,sourceRecordID,*v)}
		var value records.ProcessIdentityObservation
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateProcessIdentityObservation(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectCollectorIdentity(ctx, tx, sourceRecordID, value)

	case "DirectoryPrincipalSnapshot":
        if v,ok:=record.privateASA1Support.(*records.DirectoryPrincipalSnapshot);ok&&v!=nil{return projectDirectoryPrincipalSnapshot(ctx,tx,sourceRecordID,*v)}
		var value records.DirectoryPrincipalSnapshot
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateDirectoryPrincipalSnapshot(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectDirectoryPrincipalSnapshot(ctx, tx, sourceRecordID, value)

	case "FileObservation":
		var value fileObservationPayload
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		value.NTFS.ContentHashes = &value.ContentHashes
		if err := ntfs.ValidateObservation(value.NTFS); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		if value.NTFS.GovernedRoot.ScopeID != record.Record.ScopeID {
			return projectionValidationError(record.Record.RecordKind, errors.New("governed-root scope does not match source envelope"))
		}
		return projectNTFSObservation(ctx, tx, sourceID, sourceRecordID, value.NTFS, &value.ContentHashes)

	case "LocalPrincipalSnapshot":
        if v,ok:=record.privateASA1Support.(*records.LocalPrincipalSnapshot);ok&&v!=nil{return projectLocalPrincipalSnapshot(ctx,tx,sourceRecordID,*v)}
		var value records.LocalPrincipalSnapshot
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateLocalPrincipalSnapshot(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectLocalPrincipalSnapshot(ctx, tx, sourceRecordID, value)

	case "NTFSCollectionError":
        if v,ok:=record.privateASA1Support.(*ntfsCollectionErrorPayload);ok&&v!=nil{return projectNTFSCollectionError(ctx,tx,sourceRecordID,*v)}
		var value ntfsCollectionErrorPayload
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if value.PathDisplay == "" || value.PathUTF16LEBase64URL == "" || value.Error == "" {
			return projectionValidationError(record.Record.RecordKind, errors.New("collection error fields are required"))
		}
		return projectNTFSCollectionError(ctx, tx, sourceRecordID, value)

	case "SMBShareSnapshot":
        if v,ok:=record.privateASA1Support.(*records.SMBShareSnapshot);ok&&v!=nil{return projectSMBShareSnapshot(ctx,tx,sourceRecordID,*v)}
		var value records.SMBShareSnapshot
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateSMBShareSnapshot(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectSMBShareSnapshot(ctx, tx, sourceRecordID, value)

	case "SupportingSourceCollectionError":
        if v,ok:=record.privateASA1Support.(*supportingSourceCollectionErrorPayload);ok&&v!=nil{return projectSupportingSourceCollectionError(ctx,tx,sourceRecordID,*v)}
		var value supportingSourceCollectionErrorPayload
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if value.Source == "" || value.Error == "" {
			return projectionValidationError(record.Record.RecordKind, errors.New("supporting-source error fields are required"))
		}
		return projectSupportingSourceCollectionError(ctx, tx, sourceRecordID, value)

	case "USNContinuityGap":
        if v,ok:=record.privateASA1Support.(*records.USNContinuityGapObservation);ok&&v!=nil{return projectUSNContinuityGap(ctx,tx,sourceRecordID,*v)}
		var value records.USNContinuityGapObservation
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateUSNContinuityGapObservation(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectUSNContinuityGap(ctx, tx, sourceRecordID, value)

	case "USNObjectObservation":
		var value usnObjectObservationPayload
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		return projectUSNObjectObservation(ctx, tx, sourceID, sourceRecordID, record.Record.ScopeID, value)

	case "USNSelectiveObservation":
        var value usnSelectiveObservationPayload
        if err:=decodeStrictPayload(record.Record.Payload,&value);err!=nil{
            return projectionDecodeError(record.Record.RecordKind,err)
        }
        return projectUSNSelectiveObservation(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,value)

    case "USNScopedCapture":
		var value usnScopedCapturePayload
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		return projectUSNScopedCapture(ctx, tx, sourceID, sourceRecordID, record.Record.ScopeID, value)

    case "USNCustodyExclusion":
        if p:=record.privateC1ValidatedUSNExclusion;p!=nil{
            return projectValidatedUSNCustodyExclusion(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,*p)
        }
        var value records.USNCustodyExclusionReceipt
        if err:=decodeStrictPayload(record.Record.Payload,&value);err!=nil{
            return projectionDecodeError(record.Record.RecordKind,err)
        }
        return projectUSNCustodyExclusion(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,value)

    case "USNVolumeHeader":
        var value usnVolumeHeaderPayload
        if err:=decodeStrictPayload(record.Record.Payload,&value);err!=nil{
            return projectionDecodeError(record.Record.RecordKind,err)
        }
        return projectUSNVolumeHeader(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,value)

    case "USNVolumeChange":
        var value usnVolumeChangePayload
        if err:=decodeStrictPayload(record.Record.Payload,&value);err!=nil{
            return projectionDecodeError(record.Record.RecordKind,err)
        }
        return projectUSNVolumeChange(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,value)

    case "ServerBaselineObservation":
        var value serverBaselineObservationPayload
        if err:=decodeStrictPayload(record.Record.Payload,&value);err!=nil{
            return projectionDecodeError(record.Record.RecordKind,err)
        }
        return projectServerBaselineObservation(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,value)

    case "ServerBaselineCollectionError":
        if v,ok:=record.privateASA1Support.(*serverBaselineCollectionErrorPayload);ok&&v!=nil{return writeValidatedServerBaselineError(ctx,tx,sourceRecordID,record.Record.ScopeID,*v)}
        var value serverBaselineCollectionErrorPayload
        if err:=decodeStrictPayload(record.Record.Payload,&value);err!=nil{
            return projectionDecodeError(record.Record.RecordKind,err)
        }
        return projectServerBaselineCollectionError(ctx,tx,sourceRecordID,record.Record.ScopeID,value)

    case "ServerBaselineReceipt":
        if v,ok:=record.privateASA1Support.(*asa1ValidatedBaselineReceipt);ok&&v!=nil{return writeValidatedServerBaselineReceipt(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,v.publication,v.sealed,v.digest,v.catalog)}
        var value serverBaselinePublicationPayload
        if err:=decodeStrictPayload(record.Record.Payload,&value);err!=nil{
            return projectionDecodeError(record.Record.RecordKind,err)
        }
        return projectServerBaselineReceipt(ctx,tx,sourceID,sourceRecordID,record.Record.ScopeID,value)

	case "USNReadBoundary":
		var value usnReadBoundaryPayload
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		return projectUSNReadBoundary(ctx, tx, sourceID, sourceRecordID, record.Record.ScopeID, value)

	case "WindowsSecurityContinuityGap":
        if record.privateASA1SecurityGap!=nil {
            return projectWindowsSecurityContinuityGap(ctx,tx,sourceRecordID,*record.privateASA1SecurityGap)
        }
		var value records.WindowsSecurityContinuityGapObservation
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateWindowsSecurityContinuityGapObservation(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectWindowsSecurityContinuityGap(ctx, tx, sourceRecordID, value)

	case "WindowsSecurityCoverage":
		var value records.WindowsSecurityCoverageObservation
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateWindowsSecurityCoverageObservation(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectWindowsSecurityCoverage(ctx, tx, sourceRecordID, value)

	case "WindowsSecurityEvent":
		var value records.WindowsSecurityEventObservation
		if err := decodeStrictPayload(record.Record.Payload, &value); err != nil {
			return projectionDecodeError(record.Record.RecordKind, err)
		}
		if err := records.ValidateWindowsSecurityEventObservation(value); err != nil {
			return projectionValidationError(record.Record.RecordKind, err)
		}
		return projectWindowsSecurityEvent(ctx, tx, sourceRecordID, value)

	default:
		return fmt.Errorf("FI relational projector does not support record kind %q", record.Record.RecordKind)
	}
}

func projectionDecodeError(kind string, err error) error {
	return fmt.Errorf("decode FI relational %s payload: %w", kind, err)
}

func projectionValidationError(kind string, err error) error {
	return fmt.Errorf("validate FI relational %s payload: %w", kind, err)
}

func rawPayloadForTest(value any) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}
