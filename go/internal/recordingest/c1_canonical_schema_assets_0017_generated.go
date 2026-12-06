//go:build fi_c1_sor_dev

package recordingest

const sorPostgreSQLDatabaseMigration0017Asset = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Scoped history lookup: equality keys then end boundary for append-heavy B.
-- No source rows, privileges, uniqueness or existing indexes are changed.
BEGIN;

CREATE INDEX usn_scoped_capture_history_idx
    ON fi.usn_scoped_capture(ntfs_volume_id, governed_scope_id, journal_id, next_usn, start_usn);

COMMIT;
`
