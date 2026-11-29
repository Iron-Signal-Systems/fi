//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Generated from database/schema/0010_usn_custody_exclusion.sql; SHA-256 pinned.
package recordingest

const sorPostgreSQLDatabaseMigration0010Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the FI Source Review License.
-- DEV ONLY: fresh database, no historical state migrations.
-- Signed source receipt of intentionally excluded FI-owned NTFS USN events.
-- A digest of omitted records is a Windows-source commitment, NOT
-- independently reconstructed evidence of omitted NTFS records.
BEGIN;

ALTER TABLE fi.usn_volume_header
 ADD COLUMN source_contract_version text NOT NULL
 DEFAULT 'fi-usn-volume-source/1'
 CHECK (source_contract_version IN
  ('fi-usn-volume-source/1','fi-usn-volume-source/2'));

CREATE TABLE fi.usn_custody_exclusion (
 source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
 source_id text NOT NULL CHECK (source_id<>''),
 observed_at timestamptz NOT NULL,
 capture_scope_id text NOT NULL CHECK (capture_scope_id LIKE 'volume-%'),
 ntfs_volume_id bigint NOT NULL REFERENCES fi.ntfs_volume(ntfs_volume_id),
 journal_id numeric(20,0) NOT NULL CHECK (journal_id>=0),
 start_usn numeric(20,0) NOT NULL CHECK (start_usn>=0),
 next_usn numeric(20,0) NOT NULL CHECK (next_usn>start_usn),
 original_read_sha256 bytea NOT NULL CHECK (octet_length(original_read_sha256)=32),
 retained_batch_sha256 bytea NOT NULL CHECK (octet_length(retained_batch_sha256)=32),
 excluded_records_sha256 bytea NOT NULL CHECK (octet_length(excluded_records_sha256)=32),
 original_record_count integer NOT NULL CHECK (original_record_count>=0),
 retained_record_count integer NOT NULL CHECK (retained_record_count>=0),
 excluded_record_count integer NOT NULL CHECK (excluded_record_count>=0),
 policy text NOT NULL CHECK (policy IN ('None','VerifiedNTFSCustodyAncestryV1')),
 custody_root_identity_method text,
 custody_root_file_reference_number numeric(20,0),
 custody_root_file_sequence_number integer,
 native_witness_sha256 bytea,
 before_state_sha256 bytea,
 after_state_sha256 bytea,
 CHECK (original_record_count=retained_record_count+excluded_record_count),
 CHECK (
  (policy='None' AND excluded_record_count=0
   AND custody_root_identity_method IS NULL
   AND custody_root_file_reference_number IS NULL
   AND custody_root_file_sequence_number IS NULL
   AND native_witness_sha256 IS NULL
   AND before_state_sha256 IS NULL AND after_state_sha256 IS NULL)
  OR
  (policy='VerifiedNTFSCustodyAncestryV1' AND excluded_record_count>0
   AND custody_root_identity_method IS NOT NULL
   AND custody_root_file_reference_number IS NOT NULL
   AND custody_root_file_sequence_number IS NOT NULL
   AND octet_length(native_witness_sha256)=32
   AND octet_length(before_state_sha256)=32
   AND octet_length(after_state_sha256)=32)
 ),
 UNIQUE(source_id,capture_scope_id,journal_id,start_usn,next_usn)
);

-- B can verify every retained child ordinal and exactly one signed receipt
-- across generation boundaries. It never asserts that omitted records were
-- independently inspected by the database.
CREATE VIEW fi.usn_volume_v2_attested_coverage AS
SELECT h.source_record_id,h.source_id,h.capture_scope_id,h.ntfs_volume_id,
 h.journal_id,h.start_usn,h.next_usn,
 h.source_record_count AS retained_source_records,
 x.original_record_count AS claimed_original_records,
 x.excluded_record_count AS claimed_excluded_fi_records,
 x.policy AS exclusion_policy,
 (x.source_record_id IS NOT NULL AND cov.all_source_ordinals_present
   AND h.source_contract_version='fi-usn-volume-source/2'
   AND h.source_record_count=x.retained_record_count
   AND h.source_batch_sha256=x.retained_batch_sha256
   AND h.ntfs_volume_id=x.ntfs_volume_id
   AND h.source_id=x.source_id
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
 AND x.retained_batch_sha256=h.source_batch_sha256
WHERE h.source_contract_version='fi-usn-volume-source/2';

GRANT SELECT,INSERT ON fi.usn_custody_exclusion TO fi_ingest;
GRANT SELECT ON fi.usn_volume_v2_attested_coverage TO fi_ingest;

COMMIT;
`
