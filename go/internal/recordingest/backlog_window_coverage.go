// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// At each bounded private commit check only source rows from THIS window.
// The complete-generation verifier performs one full coverage scan at the end.
// Scanning all previous windows after every commit would grow quadratically
// for the 8,399-batch real signed backlog.
func verifyBacklogWindowProjectionCoverage(ctx context.Context, tx pgx.Tx,
	generationID int64, batches []PreparedBatch) error {
	if generationID <= 0 || len(batches) == 0 {
		return fmt.Errorf("FI backlog window coverage: missing generation or batches")
	}
	ids := make([]string, len(batches))
	for i, b := range batches {
		if b.BatchID == "" {
			return fmt.Errorf("FI backlog window coverage: empty batch identity")
		}
		ids[i] = b.BatchID
	}
	var missing int64
	err := tx.QueryRow(ctx, backlogWindowTypedRootCoverageSQL, generationID, ids).Scan(&missing)
	if err != nil {
		return fmt.Errorf("FI backlog window coverage: %w", err)
	}
	if missing != 0 {
		return fmt.Errorf("%w: private window missing %d typed roots", ErrSourceRecordRejected, missing)
	}
	return nil
}

// One fail-closed typed-root map for both independent B's bounded group proof
// and final whole-generation proof. A new signed P6 kind must be added here
// once, or B rejects it in both phases rather than contradicting itself.
const fiTypedRootMissingPredicateSQL = `
CASE sr.record_kind
    WHEN 'CollectorIdentity' THEN NOT EXISTS (SELECT 1 FROM fi.collector_identity x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'DirectoryPrincipalSnapshot' THEN NOT EXISTS (SELECT 1 FROM fi.directory_principal_snapshot x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'FileObservation' THEN NOT EXISTS (SELECT 1 FROM fi.file_observation x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'LocalPrincipalSnapshot' THEN NOT EXISTS (SELECT 1 FROM fi.local_principal_snapshot x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'NTFSCollectionError' THEN NOT EXISTS (SELECT 1 FROM fi.ntfs_collection_error x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'SMBShareSnapshot' THEN NOT EXISTS (SELECT 1 FROM fi.smb_share_snapshot x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'ServerBaselineObservation' THEN NOT EXISTS (SELECT 1 FROM fi.server_baseline_observation x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'ServerBaselineCollectionError' THEN NOT EXISTS (SELECT 1 FROM fi.server_baseline_collection_error x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'ServerBaselineReceipt' THEN NOT EXISTS (SELECT 1 FROM fi.server_baseline_receipt x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'SupportingSourceCollectionError' THEN NOT EXISTS (SELECT 1 FROM fi.supporting_source_collection_error x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNContinuityGap' THEN NOT EXISTS (SELECT 1 FROM fi.usn_continuity_gap x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNSelectiveObservation' THEN NOT EXISTS (SELECT 1 FROM fi.usn_selective_observation x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNScopedCapture' THEN NOT EXISTS (SELECT 1 FROM fi.usn_scoped_capture x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNObjectObservation' THEN NOT EXISTS (SELECT 1 FROM fi.usn_object_observation x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNReadBoundary' THEN NOT EXISTS (SELECT 1 FROM fi.usn_read_boundary x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNVolumeHeader' THEN NOT EXISTS (SELECT 1 FROM fi.usn_volume_header x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNVolumeChange' THEN NOT EXISTS (SELECT 1 FROM fi.usn_volume_change x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'USNCustodyExclusion' THEN NOT EXISTS (SELECT 1 FROM fi.usn_custody_exclusion x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'WindowsSecurityContinuityGap' THEN NOT EXISTS (SELECT 1 FROM fi.windows_security_continuity_gap x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'WindowsSecurityCoverage' THEN NOT EXISTS (SELECT 1 FROM fi.windows_security_coverage x WHERE x.source_record_id=sr.source_record_id)
    WHEN 'WindowsSecurityEvent' THEN NOT EXISTS (SELECT 1 FROM fi.windows_security_event x WHERE x.source_record_id=sr.source_record_id)
    ELSE true
 END
`

const generationTypedRootCoverageSQL = `
SELECT count(*)
FROM fi.source_record sr
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
WHERE sb.recorded_generation_id=$1
 AND ` + fiTypedRootMissingPredicateSQL

const backlogWindowTypedRootCoverageSQL = `
SELECT count(*)
FROM fi.source_record sr
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
WHERE sb.recorded_generation_id=$1 AND sb.batch_id=ANY($2::text[])
 AND ` + fiTypedRootMissingPredicateSQL

// Aggregate signed source totals and typed-root coverage over the same
// generation-scoped source stream. The shared CASE remains fail-closed.
const c1GroupSourceAndRootProofSQL = `
SELECT count(*),coalesce(sum(sr.record_bytes),0)::bigint,
 count(*) FILTER (WHERE ` + fiTypedRootMissingPredicateSQL + `)
FROM fi.source_record sr
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
WHERE sb.recorded_generation_id=$1 AND sb.batch_id=ANY($2::text[])
`

const c1FinalSourceAndRootProofSQL = `
SELECT (SELECT count(*) FROM fi.source_batch WHERE recorded_generation_id=$1),
 count(*),coalesce(sum(sr.record_bytes),0)::bigint,
 count(*) FILTER (WHERE ` + fiTypedRootMissingPredicateSQL + `)
FROM fi.source_record sr
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
WHERE sb.recorded_generation_id=$1
`

func verifyC1GroupSourceAndRoots(ctx context.Context,tx pgx.Tx,generationID int64,
 batches []PreparedBatch,records,bytes int64)error{
 if generationID<=0||len(batches)==0{return fmt.Errorf("FI C1 B: missing signed group identity")}
 ids:=make([]string,len(batches))
 for i,b:=range batches{
  if b.BatchID==""{return fmt.Errorf("FI C1 B: empty signed batch identity")}
  ids[i]=b.BatchID
 }
 var gotRecords,gotBytes,missing int64
 if err:=tx.QueryRow(ctx,c1GroupSourceAndRootProofSQL,generationID,ids).Scan(&gotRecords,&gotBytes,&missing);err!=nil{return err}
 if gotRecords!=records||gotBytes!=bytes{
  return fmt.Errorf("FI typed window: projected source counts %d/%d differ from receipt %d/%d",gotRecords,gotBytes,records,bytes)
 }
 if missing!=0{return fmt.Errorf("%w: private window missing %d typed roots",ErrSourceRecordRejected,missing)}
 return nil
}
