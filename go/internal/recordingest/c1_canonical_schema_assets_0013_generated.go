//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Generated from database/schema/0013_usn_multi_root_exclusion.sql; SHA-256 pinned.
package recordingest

const sorPostgreSQLDatabaseMigration0013Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the FI Source Review License.
-- Append-only schema history. Preserve signed legacy rows and existing views.
-- A second root is a signed source claim, not independently recovered evidence.
BEGIN;

ALTER TABLE fi.usn_custody_exclusion
 ADD COLUMN receipt_version text NOT NULL DEFAULT 'fi-usn-source-exclusion/1',
 ADD COLUMN sender_pool_root_identity_method text,
 ADD COLUMN sender_pool_root_file_reference_number numeric(20,0),
 ADD COLUMN sender_pool_root_file_sequence_number integer;

-- Migration 0010 used unnamed CHECK constraints. Resolve exactly its two
-- policy constraints on this relation, not guessed generated constraint names.
-- The count arithmetic and interval constraints are not touched.
DO $fi_0013$
DECLARE
  old_name text;
  matched integer := 0;
BEGIN
  FOR old_name IN
    SELECT c.conname FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid
      AND a.attname='policy' AND a.attnum=ANY(c.conkey)
    WHERE c.conrelid='fi.usn_custody_exclusion'::regclass
      AND c.contype='c' AND c.convalidated
      AND pg_catalog.pg_get_constraintdef(c.oid) LIKE '%VerifiedNTFSCustodyAncestryV1%'
    ORDER BY c.conname
  LOOP
    EXECUTE pg_catalog.format('ALTER TABLE fi.usn_custody_exclusion DROP CONSTRAINT %I',old_name);
    matched := matched+1;
  END LOOP;
  IF matched<>2 THEN
    RAISE EXCEPTION 'FI migration 0013 expected exactly two validated legacy policy constraints, got %',matched;
  END IF;
END
$fi_0013$;

ALTER TABLE fi.usn_custody_exclusion
 ADD CONSTRAINT usn_exclusion_receipt_version_policy_check CHECK ((
   (receipt_version='fi-usn-source-exclusion/1'
    AND policy IN ('None','VerifiedNTFSCustodyAncestryV1')
    AND sender_pool_root_identity_method IS NULL
    AND sender_pool_root_file_reference_number IS NULL
    AND sender_pool_root_file_sequence_number IS NULL)
   OR
   (receipt_version='fi-usn-source-exclusion/2'
    AND policy='VerifiedNTFSCustodyAncestryV2'
    AND sender_pool_root_identity_method IS NOT NULL
    AND sender_pool_root_identity_method=custody_root_identity_method
    AND sender_pool_root_file_reference_number BETWEEN 0 AND 281474976710655
    AND sender_pool_root_file_sequence_number BETWEEN 0 AND 65535
    AND sender_pool_root_file_reference_number<>custody_root_file_reference_number)
 ) IS TRUE),
 ADD CONSTRAINT usn_exclusion_verified_witness_check CHECK ((
   (policy='None' AND excluded_record_count=0
    AND custody_root_identity_method IS NULL
    AND custody_root_file_reference_number IS NULL
    AND custody_root_file_sequence_number IS NULL
    AND native_witness_sha256 IS NULL
    AND before_state_sha256 IS NULL AND after_state_sha256 IS NULL)
   OR
   (policy IN ('VerifiedNTFSCustodyAncestryV1','VerifiedNTFSCustodyAncestryV2')
    AND excluded_record_count>0
    AND custody_root_identity_method IS NOT NULL
    AND custody_root_file_reference_number IS NOT NULL
    AND custody_root_file_sequence_number IS NOT NULL
    AND octet_length(native_witness_sha256)=32
    AND octet_length(before_state_sha256)=32
    AND octet_length(after_state_sha256)=32)
 ) IS TRUE);

COMMIT;
`
