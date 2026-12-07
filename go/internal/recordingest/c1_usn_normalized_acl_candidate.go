//go:build fi_c1_sor_dev

package recordingest

const normalizedUSNACLCandidate = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Normalized canonical roles: run inside the offline cutover transaction.
-- Pending retains its existing inactive development layout.
REVOKE ALL ON fi.usn_normalized_interval,fi.usn_normalized_event,
 fi.usn_normalized_raw_origin,fi.usn_normalized_scoped_origin,
 fi.usn_volume_change,fi.usn_scoped_change FROM PUBLIC,fi_c1_writer,fi_c1_publisher;
REVOKE ALL ON SEQUENCE fi.usn_normalized_interval_id_seq FROM PUBLIC,fi_c1_writer,fi_c1_publisher;
REVOKE ALL ON fi.usn_volume_change_rollback,fi.usn_scoped_change_rollback FROM PUBLIC,fi_c1_writer,fi_c1_publisher;
-- Revoke legacy grants only when the role exists; never create it.
DO $legacy_acl$
BEGIN
 IF to_regrole('fi_ingest') IS NOT NULL THEN
  REVOKE ALL ON fi.usn_normalized_interval,fi.usn_normalized_event,
   fi.usn_normalized_raw_origin,fi.usn_normalized_scoped_origin,
   fi.usn_volume_change,fi.usn_scoped_change,
   fi.usn_volume_change_rollback,fi.usn_scoped_change_rollback FROM fi_ingest;
  REVOKE ALL ON SEQUENCE fi.usn_normalized_interval_id_seq FROM fi_ingest;
 END IF;
END
$legacy_acl$;
GRANT SELECT,INSERT ON fi.usn_normalized_interval,fi.usn_normalized_event,
 fi.usn_normalized_raw_origin,fi.usn_normalized_scoped_origin TO fi_c1_writer;
GRANT SELECT ON fi.usn_volume_change,fi.usn_scoped_change TO fi_c1_writer,fi_c1_publisher;
GRANT USAGE,SELECT ON SEQUENCE fi.usn_normalized_interval_id_seq TO fi_c1_writer;
GRANT TEMPORARY ON DATABASE fi TO fi_c1_writer;
GRANT SELECT,MAINTAIN ON fi.usn_normalized_interval,fi.usn_normalized_event,
 fi.usn_normalized_raw_origin,fi.usn_normalized_scoped_origin,
 fi.usn_volume_change_rollback,fi.usn_scoped_change_rollback TO fi_c1_publisher;
DO $acl$
DECLARE rel text; who text; checked_roles text[] := ARRAY['fi_c1_writer','fi_c1_publisher'];
BEGIN
 IF to_regrole('fi_ingest') IS NOT NULL THEN
  checked_roles := array_append(checked_roles,'fi_ingest');
 END IF;
 FOREACH rel IN ARRAY ARRAY['usn_normalized_interval','usn_normalized_event','usn_normalized_raw_origin','usn_normalized_scoped_origin'] LOOP
  IF NOT has_table_privilege('fi_c1_writer',format('fi.%I',rel),'SELECT')
  OR NOT has_table_privilege('fi_c1_writer',format('fi.%I',rel),'INSERT')
  OR NOT has_table_privilege('fi_c1_publisher',format('fi.%I',rel),'MAINTAIN') THEN
   RAISE EXCEPTION 'normalized required role permission missing: %',rel;
  END IF;
  FOREACH who IN ARRAY checked_roles LOOP
   IF has_table_privilege(who,format('fi.%I',rel),'UPDATE,DELETE,TRUNCATE')
   OR (who<>'fi_c1_writer' AND has_table_privilege(who,format('fi.%I',rel),'INSERT'))
   OR (who<>'fi_c1_publisher' AND has_table_privilege(who,format('fi.%I',rel),'MAINTAIN')) THEN
    RAISE EXCEPTION 'normalized forbidden role permission: % %',who,rel;
   END IF;
  END LOOP;
 END LOOP;
 FOREACH rel IN ARRAY ARRAY['usn_volume_change_rollback','usn_scoped_change_rollback'] LOOP
  FOREACH who IN ARRAY checked_roles LOOP
   IF has_table_privilege(who,format('fi.%I',rel),'INSERT,UPDATE,DELETE,TRUNCATE') THEN
    RAISE EXCEPTION 'normalized rollback table write permission: % %',who,rel;
   END IF;
  END LOOP;
 END LOOP;
 IF NOT has_database_privilege('fi_c1_writer','fi','TEMPORARY')
 OR has_schema_privilege('fi_c1_writer','fi','CREATE')
 OR has_table_privilege('fi_c1_writer','fi.ingest_journal','INSERT')
 OR NOT has_table_privilege('fi_c1_publisher','fi.ingest_journal','INSERT') THEN
  RAISE EXCEPTION 'normalized canonical role boundary violation';
 END IF;
END
$acl$;
`
