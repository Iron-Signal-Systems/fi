//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Generated from database/schema/0011_usn_source_attestation_v1.sql; SHA-256 pinned.
package recordingest

const sorPostgreSQLDatabaseMigration0011Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the FI Source Review License.
-- FI v1 development: correct the original USN source attestation view.
-- Append-only schema history: migration 0010 and signed source rows are unchanged.
-- A missing exclusion receipt is not proof that no FI events were omitted.
BEGIN;

CREATE OR REPLACE VIEW fi.usn_volume_v2_attested_coverage AS
SELECT h.source_record_id,h.source_id,h.capture_scope_id,h.ntfs_volume_id,
 h.journal_id,h.start_usn,h.next_usn,
 h.source_record_count AS retained_source_records,
 x.original_record_count AS claimed_original_records,
 x.excluded_record_count AS claimed_excluded_fi_records,
 x.policy AS exclusion_policy,
 (x.source_record_id IS NOT NULL AND cov.all_source_ordinals_present
   AND h.source_contract_version IN ('fi-usn-volume-source/1','fi-usn-volume-source/2')
   AND h.source_record_count=x.retained_record_count
   AND h.source_batch_sha256=x.retained_batch_sha256
   AND h.ntfs_volume_id=x.ntfs_volume_id
   AND h.source_id=x.source_id
   AND x.original_record_count=x.retained_record_count+x.excluded_record_count
 ) AS retained_and_exclusion_attested
FROM fi.usn_volume_header h
JOIN fi.usn_volume_interval_coverage cov
 ON cov.source_record_id=h.source_record_id
LEFT JOIN fi.usn_custody_exclusion x
 ON x.source_id=h.source_id
 AND x.capture_scope_id=h.capture_scope_id
 AND x.journal_id=h.journal_id
 AND x.start_usn=h.start_usn
 AND x.next_usn=h.next_usn
 AND x.retained_batch_sha256=h.source_batch_sha256;

-- Do not turn absence of a signed omission receipt into an unfiltered claim.
-- The v2-named compatibility view above retains its original column contract.
CREATE VIEW fi.usn_volume_source_coverage AS
SELECT a.*, h.source_contract_version,
 cov.all_source_ordinals_present AS retained_ordinals_complete,
 CASE
  WHEN NOT cov.all_source_ordinals_present THEN 'RetainedIncomplete'
  WHEN a.retained_and_exclusion_attested THEN 'RetainedCompleteReceiptAttested'
  WHEN a.claimed_original_records IS NULL THEN 'RetainedCompleteNoExclusionReceipt'
  ELSE 'ReceiptMismatch'
 END AS coverage_status
FROM fi.usn_volume_v2_attested_coverage a
JOIN fi.usn_volume_header h ON h.source_record_id=a.source_record_id
JOIN fi.usn_volume_interval_coverage cov ON cov.source_record_id=a.source_record_id;

GRANT SELECT ON fi.usn_volume_source_coverage TO fi_ingest;
COMMIT;
`
