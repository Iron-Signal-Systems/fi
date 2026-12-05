//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Generated from database/schema/0014_usn_expanded_exclusion_policy.sql; SHA-256 pinned.
package recordingest

const sorPostgreSQLDatabaseMigration0014Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the FI Source Review License.
-- Extend the signed source policy only; the native witness commits the
-- expanded Windows inventory. No additional columns, tables or views.
BEGIN;

ALTER TABLE fi.usn_custody_exclusion
 DROP CONSTRAINT usn_exclusion_receipt_version_policy_check,
 DROP CONSTRAINT usn_exclusion_verified_witness_check,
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
   OR
   (receipt_version='fi-usn-source-exclusion/3'
    AND policy='VerifiedNTFSCustodyAncestryV3'
    AND (
     (sender_pool_root_identity_method IS NULL
      AND sender_pool_root_file_reference_number IS NULL
      AND sender_pool_root_file_sequence_number IS NULL)
     OR
     (sender_pool_root_identity_method IS NOT NULL
      AND sender_pool_root_identity_method=custody_root_identity_method
      AND sender_pool_root_file_reference_number BETWEEN 0 AND 281474976710655
      AND sender_pool_root_file_sequence_number BETWEEN 0 AND 65535
      AND sender_pool_root_file_reference_number<>custody_root_file_reference_number)))
 ) IS TRUE),
 ADD CONSTRAINT usn_exclusion_verified_witness_check CHECK ((
   (policy='None' AND excluded_record_count=0
    AND custody_root_identity_method IS NULL
    AND custody_root_file_reference_number IS NULL
    AND custody_root_file_sequence_number IS NULL
    AND native_witness_sha256 IS NULL
    AND before_state_sha256 IS NULL AND after_state_sha256 IS NULL)
   OR
   (policy IN ('VerifiedNTFSCustodyAncestryV1','VerifiedNTFSCustodyAncestryV2','VerifiedNTFSCustodyAncestryV3')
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
