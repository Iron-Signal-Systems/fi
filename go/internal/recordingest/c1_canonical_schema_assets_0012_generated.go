//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Generated from database/schema/0012_server_baseline_delegated_coverage.sql; SHA-256 pinned.
package recordingest

const sorPostgreSQLDatabaseMigration0012Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the FI Source Review License.
-- Preserve existing signed receipt rows and legacy error semantics.
-- The error table is a legacy physical envelope; the exact v2 disposition
-- is counted independently. Count reconciliation is not coverage attestation.
BEGIN;

CREATE OR REPLACE VIEW fi.server_baseline_receipt_evidence_counts AS
SELECT r.source_record_id,r.source_id,r.source_volume_scope_id,r.run_id,
       r.outcome,r.file_observations,r.collection_errors,
       COALESCE(o.accepted_observations,0)::bigint AS accepted_observations,
       COALESCE(e.accepted_errors,0)::bigint AS accepted_collection_errors,
       COALESCE(o.accepted_observations,0)=r.file_observations
       AND COALESCE(e.accepted_errors,0)=r.collection_errors
       AND COALESCE(e.accepted_delegations,0)=COALESCE((r.original_receipt->>'delegated_namespaces')::bigint,0)
       AS accepted_count_match_only,
       FALSE AS independently_verified_complete,
       COALESCE((r.original_receipt->>'delegated_namespaces')::bigint,0) AS delegated_namespaces,
       COALESCE(e.accepted_delegations,0)::bigint AS accepted_delegated_namespaces,
       CASE WHEN r.original_receipt->>'version'='fi-server-baseline-receipt/2'
            THEN 'AssignedServerNamespaceOnly' ELSE 'LegacyReceiptScope' END AS receipt_scope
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
        COUNT(*) FILTER (WHERE se.error_text<>'GovernedNamespaceDelegatedToIndependentRootCollector')::bigint accepted_errors,
        COUNT(*) FILTER (WHERE se.error_text='GovernedNamespaceDelegatedToIndependentRootCollector')::bigint accepted_delegations
 FROM fi.server_baseline_collection_error se
 JOIN fi.source_record s ON s.source_record_id=se.source_record_id
 JOIN fi.source_batch b ON b.source_batch_id=s.source_batch_id
 JOIN fi.recorded_generation sr ON sr.recorded_generation_id=b.recorded_generation_id
 GROUP BY sr.source_id,se.source_volume_scope_id,se.run_id
) e ON e.source_id=r.source_id AND e.source_volume_scope_id=r.source_volume_scope_id AND e.run_id=r.run_id;

COMMIT;
`
