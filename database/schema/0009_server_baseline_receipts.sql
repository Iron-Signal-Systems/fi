-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the File Intelligence (FI)
-- Source Review License, Version 1.0, found in the repository root LICENSE file.
--
-- Fresh/disposable PostgreSQL SoR only. A signed baseline receipt is
-- separate from accepted baseline observations. Receipt arrival is NOT
-- proof of all evidence acceptance or a point-in-time filesystem snapshot.

BEGIN;

CREATE TABLE fi.server_baseline_receipt (
 source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
 source_id text NOT NULL CHECK(source_id<>''),
 source_volume_scope_id text NOT NULL CHECK(source_volume_scope_id LIKE 'volume-%'),
 run_id text NOT NULL CHECK(run_id<>''),
 root_path text NOT NULL CHECK(root_path<>''),
 receipt_sha256 bytea NOT NULL CHECK(octet_length(receipt_sha256)=32),
 started_utc timestamptz NOT NULL,
 finished_utc timestamptz NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('TraversalCompleted','Partial')),
 not_point_in_time_snapshot boolean NOT NULL CHECK(not_point_in_time_snapshot),
 file_observations bigint NOT NULL CHECK(file_observations>=0),
 incomplete_observations bigint NOT NULL CHECK(incomplete_observations>=0),
 collection_errors bigint NOT NULL CHECK(collection_errors>=0),
 hash_errors bigint NOT NULL CHECK(hash_errors>=0),
 tasks_processed bigint NOT NULL CHECK(tasks_processed>=0),
 verified_batches bigint NOT NULL CHECK(verified_batches>=0),
 manifest_catalog_sha256 bytea NOT NULL CHECK(octet_length(manifest_catalog_sha256)=32),
 manifest_catalog_path text NOT NULL CHECK(manifest_catalog_path<>''),
 journal_task_head bigint NOT NULL,
 journal_task_tail bigint NOT NULL,
 original_receipt jsonb NOT NULL,
 UNIQUE(source_id,source_volume_scope_id,run_id)
);
CREATE INDEX server_baseline_receipt_source_idx
 ON fi.server_baseline_receipt(source_id,source_volume_scope_id,finished_utc);

-- This is a COUNT RECONCILIATION, NOT an assertion that content was safe or
-- every manifest was accepted: independent signed custody, timestamps,
-- completeness semantics and all source gaps still require verification.
CREATE VIEW fi.server_baseline_receipt_evidence_counts AS
SELECT r.source_record_id,r.source_id,r.source_volume_scope_id,r.run_id,
       r.outcome,r.file_observations,r.collection_errors,
       COALESCE(o.accepted_observations,0)::bigint AS accepted_observations,
       COALESCE(e.accepted_errors,0)::bigint AS accepted_collection_errors,
       COALESCE(o.accepted_observations,0)=r.file_observations
       AND COALESCE(e.accepted_errors,0)=r.collection_errors
       AS accepted_count_match_only,
       FALSE AS independently_verified_complete
FROM fi.server_baseline_receipt r
LEFT JOIN (
 SELECT sr.source_id,so.source_volume_scope_id,so.run_id,
        COUNT(*)::bigint accepted_observations
 FROM fi.server_baseline_observation so
 JOIN fi.source_record s ON s.source_record_id=so.source_record_id
 JOIN fi.source_batch b ON b.source_batch_id=s.source_batch_id
 JOIN fi.recorded_generation sr ON sr.recorded_generation_id=b.recorded_generation_id
 GROUP BY sr.source_id,so.source_volume_scope_id,so.run_id
) o ON o.source_id=r.source_id AND o.source_volume_scope_id=r.source_volume_scope_id AND o.run_id=r.run_id
LEFT JOIN (
 SELECT sr.source_id,se.source_volume_scope_id,se.run_id,
        COUNT(*)::bigint accepted_errors
 FROM fi.server_baseline_collection_error se
 JOIN fi.source_record s ON s.source_record_id=se.source_record_id
 JOIN fi.source_batch b ON b.source_batch_id=s.source_batch_id
 JOIN fi.recorded_generation sr ON sr.recorded_generation_id=b.recorded_generation_id
 GROUP BY sr.source_id,se.source_volume_scope_id,se.run_id
) e ON e.source_id=r.source_id AND e.source_volume_scope_id=r.source_volume_scope_id AND e.run_id=r.run_id;

GRANT SELECT,INSERT ON fi.server_baseline_receipt TO fi_ingest;
GRANT SELECT ON fi.server_baseline_receipt_evidence_counts TO fi_ingest;

COMMIT;
