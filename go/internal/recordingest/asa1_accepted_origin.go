//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "context"
    "errors"

    "github.com/jackc/pgx/v5"
)

const asa1AcceptedOriginCandidate = `-- ASA-1 candidate: exact independent B acceptance identity.
-- This schema is not a B verifier. No runtime may insert a marker until
-- independent original-bound relational verification and readback exist.
CREATE TABLE fi.asa1_batch_acceptance (
    source_batch_id bigint PRIMARY KEY REFERENCES fi.source_batch(source_batch_id),
    receipt_sha256 bytea NOT NULL CHECK(octet_length(receipt_sha256)=32),
    inventory_sha256 bytea NOT NULL CHECK(octet_length(inventory_sha256)=32),
    records_committed bigint NOT NULL CHECK(records_committed>0),
    independent_proof_sha256 bytea NOT NULL CHECK(octet_length(independent_proof_sha256)=32),
    proof_version text NOT NULL CHECK(proof_version='fi-asa1-independent-b/1'),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE fi.asa1_batch_acceptance OWNER TO fi_owner;
REVOKE ALL ON fi.asa1_batch_acceptance FROM PUBLIC,fi_c1_writer,fi_c1_publisher;
GRANT SELECT ON fi.asa1_batch_acceptance TO fi_c1_writer;
GRANT SELECT,INSERT ON fi.asa1_batch_acceptance TO fi_c1_publisher;

-- Read-only provenance for both original transport contracts. A mere
-- registered batch or malformed/mismatched acceptance is not accepted.
CREATE VIEW fi.asa1_accepted_batch_origin AS
SELECT b.source_batch_id,b.rolling_source_id AS source_id
FROM fi.source_batch b
JOIN fi.asa1_batch_acceptance a ON a.source_batch_id=b.source_batch_id
 AND a.receipt_sha256=b.rolling_receipt_sha256
 AND a.inventory_sha256=b.rolling_inventory_sha256
 AND a.records_committed=b.record_count
WHERE b.recorded_generation_id IS NULL AND b.rolling_source_id IS NOT NULL
UNION ALL
SELECT b.source_batch_id,g.source_id
FROM fi.source_batch b
JOIN fi.recorded_generation g USING(recorded_generation_id)
WHERE (SELECT count(*) FROM fi.ingest_journal j
       WHERE j.source_id=g.source_id AND j.generation_id=g.generation_id AND j.outcome='Accepted')=1
 AND EXISTS(SELECT 1 FROM fi.ingest_journal j
       WHERE j.source_id=g.source_id AND j.generation_id=g.generation_id
       AND j.outcome='Accepted' AND j.transfer_sha256=g.transfer_sha256
       AND j.records_committed=g.record_count);
REVOKE ALL ON fi.asa1_accepted_batch_origin FROM PUBLIC,fi_c1_writer,fi_c1_publisher;
GRANT SELECT ON fi.asa1_accepted_batch_origin TO fi_c1_writer,fi_c1_publisher;
`
const asa1AcceptedOriginRollback = `-- Refuse removal of independently accepted batch evidence.
DO $rollback$
BEGIN
    IF EXISTS(SELECT 1 FROM fi.asa1_batch_acceptance) THEN
        RAISE EXCEPTION 'ASA-1 rollback refused: batch acceptance evidence exists';
    END IF;
END
$rollback$;
DROP VIEW fi.asa1_accepted_batch_origin;
DROP TABLE fi.asa1_batch_acceptance;
`

// A current batch may prove its own committed raw rows, but must never
// borrow an unaccepted row from another batch. All external origins must
// match independent B acceptance (native or exact legacy journal).
// Current identity is checked by the caller's transaction and lifecycle
// owner. B must independently prove the current batch's raw evidence.
const asa1USNHeaderProofSQL = `
SELECT count(*),coalesce(max(h.source_record_count),0)::bigint,
 NOT coalesce(bool_and(v.source_id=$1 AND v.identity_method_version=$7 AND v.volume_guid=$8 AND v.volume_serial=$9::text::numeric),true)
FROM fi.usn_volume_header h
JOIN fi.ntfs_volume v USING(ntfs_volume_id)
JOIN fi.source_record sr ON sr.source_record_id=h.source_record_id
JOIN fi.source_batch sb USING(source_batch_id)
WHERE h.source_id=$1 AND h.capture_scope_id=$2
 AND sr.record_kind='USNVolumeHeader' AND sr.scope_id=$2
 AND h.journal_id=$3::text::numeric AND h.start_usn=$4::text::numeric
 AND h.next_usn=$5::text::numeric AND h.source_batch_sha256=$6
 AND ((sb.source_batch_id=$10 AND sb.rolling_source_id=$1)
   OR EXISTS(SELECT 1 FROM fi.asa1_accepted_batch_origin a
       WHERE a.source_batch_id=sb.source_batch_id AND a.source_id=$1))
`
const asa1USNEventProofSQL = `
SELECT c.source_record_count::bigint,c.file_identity_method,c.file_reference_number::text,
       c.file_sequence_number::text,c.usn::text
FROM fi.usn_volume_change c
CROSS JOIN LATERAL (
 SELECT sr.source_batch_id FROM fi.source_record sr
 WHERE sr.source_record_id=c.source_record_id
 AND sr.record_kind='USNVolumeChange' AND sr.scope_id=$2 OFFSET 0
) sr
CROSS JOIN LATERAL (
 SELECT sb.source_batch_id,sb.rolling_source_id FROM fi.source_batch sb
 WHERE sb.source_batch_id=sr.source_batch_id OFFSET 0
) sb
WHERE c.source_id=$1 AND c.capture_scope_id=$2
 AND c.journal_id=$3::text::numeric AND c.start_usn=$4::text::numeric
 AND c.next_usn=$5::text::numeric AND c.source_batch_sha256=$6
 AND ((sb.source_batch_id=$7 AND sb.rolling_source_id=$1)
   OR EXISTS(SELECT 1 FROM fi.asa1_accepted_batch_origin a
       WHERE a.source_batch_id=sb.source_batch_id AND a.source_id=$1))
`

// One read-only, repeatable-read snapshot for a bounded interval group.
// The current batch's raw transactions must have joined before checking
// local evidence. Other in-flight batches are never eligible. Missing
// evidence returns deferred, not a writer error or automatic retry.
// Existing matcher preserves exact multiplicity and integrity failures.
// This is a dependency decision, NOT a SQL projection or B acceptance.
func asa1CheckSelectiveInterval(ctx context.Context,tx pgx.Tx,source string,batchID int64,demands []c1V1Demand)error{
    if ctx==nil||tx==nil||source==""||batchID<=0||len(demands)==0||len(demands)>c1V1SelectiveMaxRows{
        return errors.New("ASA-1 USN: invalid exact dependency request")
    }
    var origin bool
    if err:=tx.QueryRow(ctx,`SELECT EXISTS(SELECT 1 FROM fi.source_batch
      WHERE source_batch_id=$1 AND rolling_source_id=$2 AND recorded_generation_id IS NULL)`,batchID,source).Scan(&origin);err!=nil{return err}
    if !origin{return errors.New("ASA-1 USN: native current batch origin mismatch")}
    q,err:=c1V1IntervalProofQueries(ctx,tx,source,demands,batchID)
    if err!=nil{return err}
    for _,d:=range demands{
        ok,_,err:=c1V1Decide(d,q,c1V1Proof{})
        if err!=nil{return err}
        if !ok{return errC1V1DependencyDeferred}
    }
    return nil
}
