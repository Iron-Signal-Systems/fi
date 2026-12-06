-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Candidate inverse cutover. Rehydrate ALL current facts, including any
-- newly ingested origins, before restoring the legacy relation names.
-- Execute in one offline transaction. No source ledger changes.
SET LOCAL search_path=pg_catalog;
LOCK TABLE fi.usn_volume_change_rollback,fi.usn_scoped_change_rollback,
 fi.usn_normalized_interval,fi.usn_normalized_event,
 fi.usn_normalized_raw_origin,fi.usn_normalized_scoped_origin IN ACCESS EXCLUSIVE MODE;
DO $rollback$
DECLARE coverage text; unmatched text;
BEGIN
 IF EXISTS(SELECT 1 FROM fi.usn_volume_change_rollback)
 OR EXISTS(SELECT 1 FROM fi.usn_scoped_change_rollback) THEN
  RAISE EXCEPTION 'normalized rollback target not empty';
 END IF;
 INSERT INTO fi.usn_volume_change_rollback SELECT * FROM fi.usn_volume_change;
 INSERT INTO fi.usn_scoped_change_rollback SELECT * FROM fi.usn_scoped_change;
 IF (SELECT count(*) FROM fi.usn_volume_change_rollback)<>(SELECT count(*) FROM fi.usn_normalized_raw_origin)
 OR (SELECT count(*) FROM fi.usn_scoped_change_rollback)<>(SELECT count(*) FROM fi.usn_normalized_scoped_origin)
 OR EXISTS((SELECT * FROM fi.usn_volume_change_rollback EXCEPT ALL SELECT * FROM fi.usn_volume_change)
 UNION ALL (SELECT * FROM fi.usn_volume_change EXCEPT ALL SELECT * FROM fi.usn_volume_change_rollback))
 OR EXISTS((SELECT * FROM fi.usn_scoped_change_rollback EXCEPT ALL SELECT * FROM fi.usn_scoped_change)
 UNION ALL (SELECT * FROM fi.usn_scoped_change EXCEPT ALL SELECT * FROM fi.usn_scoped_change_rollback)) THEN
  RAISE EXCEPTION 'normalized rollback exact readback differs';
 END IF;
 coverage:=pg_get_viewdef('fi.usn_volume_interval_coverage'::regclass,false);
 unmatched:=pg_get_viewdef('fi.usn_volume_unmatched_changes'::regclass,false);
 ALTER VIEW fi.usn_volume_change RENAME TO usn_normalized_raw_readback;
 ALTER VIEW fi.usn_scoped_change RENAME TO usn_normalized_scoped_readback;
 ALTER TABLE fi.usn_volume_change_rollback RENAME TO usn_volume_change;
 ALTER TABLE fi.usn_scoped_change_rollback RENAME TO usn_scoped_change;
 EXECUTE 'CREATE OR REPLACE VIEW fi.usn_volume_interval_coverage AS '||coverage;
 EXECUTE 'CREATE OR REPLACE VIEW fi.usn_volume_unmatched_changes AS '||unmatched;
 DROP VIEW fi.usn_normalized_raw_readback,fi.usn_normalized_scoped_readback;
 DROP TABLE fi.usn_normalized_raw_origin,fi.usn_normalized_scoped_origin,
  fi.usn_normalized_event,fi.usn_normalized_interval;
END
$rollback$;
