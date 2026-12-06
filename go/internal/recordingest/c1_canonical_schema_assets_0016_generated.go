//go:build fi_c1_sor_dev

package recordingest

const sorPostgreSQLDatabaseMigration0016Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Remove redundant secondary indexes; retain all original uniqueness constraints.
-- Offline maintenance only. No source evidence or journal rows are modified.
BEGIN;

DROP INDEX fi.ingest_journal_attempt_idx;
DROP INDEX fi.usn_volume_change_interval_idx;

COMMIT;
`
