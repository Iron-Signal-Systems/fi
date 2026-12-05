//go:build fi_c1_sor_dev

package recordingest

const sorPostgreSQLDatabaseMigration0015Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- FI v1: bind independent current NTFS observations to retained volume evidence.
-- Existing signed source records and acceptance journals are untouched.
-- Refuse migration if any previous selective row cannot satisfy the new FK.
BEGIN;

ALTER TABLE fi.usn_selective_observation
 DROP CONSTRAINT usn_selective_observation_original_capture_source_record_i_fkey,
 ADD CONSTRAINT usn_selective_original_volume_header_fk
 FOREIGN KEY (original_capture_source_record_id)
 REFERENCES fi.usn_volume_header(source_record_id);

COMMIT;
`
