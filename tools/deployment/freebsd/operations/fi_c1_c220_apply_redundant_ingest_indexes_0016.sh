#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 DEV: offline canonical + governed Pending redundant-index migration.
# No source data, custody, receipts, service state or configuration mutation.
set -eu
umask 077
fail(){ echo "FI V1 0016 STOP: $*" >&2; exit 1; }
ops=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
repo=$(CDPATH= cd "$ops/../../../.." && pwd -P)
migration="$repo/database/schema/0016_redundant_ingest_indexes.sql"
expected=79900a6555a4cb6832cc506f95b1cf3d698dbf0521b6fe71dc94115eb48e4900
[ -f "$migration" ] && [ ! -L "$migration" ] || fail "canonical migration missing"
if command -v sha256 >/dev/null 2>&1;then actual=$(sha256 -q "$migration");else actual=$(sha256sum "$migration" | awk '{print $1}');fi
[ "$actual" = "$expected" ] || fail "canonical migration checksum differs"
guard(){
 cat <<'SQL'
SET LOCAL search_path=pg_catalog;
DO $guard$
DECLARE
 s text;
 spec record;
 old_index record;
 keep_count integer;
BEGIN
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname='fi'
           AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
  RAISE EXCEPTION 'FI 0016 requires quiescent FI SQL clients';
 END IF;
 IF (SELECT count(*) FROM pg_constraint c
     JOIN pg_class t ON t.oid=c.conrelid
     JOIN pg_namespace n ON n.oid=t.relnamespace
     JOIN pg_class p ON p.oid=c.confrelid
     WHERE n.nspname IN ('fi','fi_c1_pending') AND t.relname='usn_selective_observation'
       AND c.conname='usn_selective_original_volume_header_fk' AND c.contype='f'
       AND c.convalidated AND p.relname='usn_volume_header' AND p.relnamespace=t.relnamespace)<>2 THEN
  RAISE EXCEPTION 'FI 0016 requires both 0015 FK graphs';
 END IF;
 FOREACH s IN ARRAY ARRAY['fi','fi_c1_pending'] LOOP
  FOR spec IN SELECT * FROM (VALUES
    ('ingest_journal','ingest_journal_attempt_idx','attempt_id, event_sequence',2,2),
    ('usn_volume_change','usn_volume_change_interval_idx','source_id, capture_scope_id, journal_id, start_usn, next_usn, source_batch_sha256',6,7)
  ) AS v(table_name,index_name,columns,key_count,unique_count) LOOP
   SELECT i.*, idx.relam INTO STRICT old_index
   FROM pg_index i JOIN pg_class idx ON idx.oid=i.indexrelid
   WHERE i.indexrelid=to_regclass(format('%I.%I',s,spec.index_name))
     AND i.indrelid=to_regclass(format('%I.%I',s,spec.table_name));
   IF old_index.indisunique OR old_index.indisprimary OR NOT old_index.indisvalid
      OR NOT old_index.indisready OR NOT old_index.indislive
      OR old_index.indnkeyatts<>spec.key_count OR old_index.indnatts<>spec.key_count
      OR pg_get_indexdef(old_index.indexrelid)<>format('CREATE INDEX %I ON %I.%I USING btree (%s)',spec.index_name,s,spec.table_name,spec.columns)
      OR EXISTS(SELECT 1 FROM pg_constraint WHERE conindid=old_index.indexrelid) THEN
    RAISE EXCEPTION 'FI 0016 unexpected index definition: %.%',s,spec.index_name;
   END IF;
   SELECT count(*) INTO keep_count
   FROM pg_index k JOIN pg_class idx ON idx.oid=k.indexrelid
   JOIN pg_constraint c ON c.conindid=k.indexrelid AND c.conrelid=k.indrelid
   WHERE k.indrelid=old_index.indrelid AND k.indisunique AND k.indisvalid
     AND k.indisready AND k.indislive AND k.indimmediate
     AND c.contype='u' AND c.convalidated AND NOT c.condeferrable
     AND k.indpred IS NULL AND k.indexprs IS NULL AND idx.relam=old_index.relam
     AND k.indnkeyatts=spec.unique_count AND k.indnatts=spec.unique_count
     AND NOT EXISTS(SELECT 1 FROM generate_series(0,spec.key_count-1) AS pos(n)
       WHERE k.indkey[pos.n]<>old_index.indkey[pos.n]
          OR k.indclass[pos.n]<>old_index.indclass[pos.n]
          OR k.indcollation[pos.n]<>old_index.indcollation[pos.n]
          OR k.indoption[pos.n]<>old_index.indoption[pos.n])
     AND (spec.unique_count=spec.key_count OR pg_get_indexdef(k.indexrelid,spec.unique_count,true)='change_ordinal');
   IF keep_count<>1 THEN
    RAISE EXCEPTION 'FI 0016 unique coverage missing or ambiguous for %.%',s,spec.index_name;
   END IF;
  END LOOP;
 END LOOP;
END
$guard$;
SQL
}
rollback_sql(){
{
 echo 'BEGIN;'
 echo "SET LOCAL lock_timeout='5s';"
 echo "SET LOCAL statement_timeout='0';"
 echo 'LOCK TABLE fi.ingest_journal,fi.usn_volume_change,fi_c1_pending.ingest_journal,fi_c1_pending.usn_volume_change IN ACCESS EXCLUSIVE MODE;'
 for s in fi fi_c1_pending;do
  printf 'CREATE INDEX ingest_journal_attempt_idx ON %s.ingest_journal(attempt_id, event_sequence);\n' "$s"
  printf 'CREATE INDEX usn_volume_change_interval_idx ON %s.usn_volume_change(source_id,capture_scope_id,journal_id,start_usn,next_usn,source_batch_sha256);\n' "$s"
 done
 echo 'COMMIT;'
}
}
apply_sql(){
{
 echo 'BEGIN;'
 echo "SET LOCAL lock_timeout='5s';"
 echo "SET LOCAL statement_timeout='60s';"
 echo 'LOCK TABLE fi.ingest_journal,fi.usn_volume_change,fi_c1_pending.ingest_journal,fi_c1_pending.usn_volume_change IN ACCESS EXCLUSIVE MODE;'
 guard
 sed '/^BEGIN;$/d;/^COMMIT;$/d' "$migration"
 sed '/^BEGIN;$/d;/^COMMIT;$/d;s/fi\./fi_c1_pending./g' "$migration"
 cat <<'SQL'
DO $verify$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending')
 AND c.relname IN ('ingest_journal_attempt_idx','usn_volume_change_interval_idx')) THEN
  RAISE EXCEPTION 'FI 0016 residual redundant index';
 END IF;
END
$verify$;
COMMIT;
SQL
}
}
# Emit the exact reviewed SQL for disposable PG18 tests; no database access.
if [ "$#" -eq 1 ];then
 case "$1" in
  --print-guard) guard; exit 0;;
  --print-apply-sql) apply_sql; exit 0;;
  --print-rollback-sql) rollback_sql; exit 0;;
 esac
fi
if [ "$#" -eq 1 ] && [ "$1" = --selftest ];then
 echo "FI V1 0016 SELFTEST PASS sha256=$actual"
 exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = --preflight ];then mode=preflight
elif [ "$#" -eq 3 ] && [ "$1" = --apply ] && [ "$2" = AUTHORIZE_FI_V1_DEV_REDUNDANT_INDEXES_0016 ];then
 mode=apply
 backup=$3
 case "$backup" in /*) ;; *) fail "absolute new private rollback directory required";; esac
 [ ! -e "$backup" ] && [ ! -L "$backup" ] || fail "rollback directory already exists"
else fail "usage: $0 --selftest|--preflight|--apply AUTHORIZE_FI_V1_DEV_REDUNDANT_INDEXES_0016 /absolute/new/rollback-dir";fi
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" -eq 0 ] || fail "physical root@c220 required"
jls -j fi-sor >/dev/null || fail "fi-sor unavailable"
pg(){ jexec -U postgres fi-sor /usr/local/bin/psql -X -w -At -v ON_ERROR_STOP=1 -P pager=off -h /var/db/fi/sor/run -p 5432 -d fi "$@"; }
[ "$(pg -c "SELECT current_database()='fi' AND current_user='postgres' AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
 AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
 AND current_setting('data_directory')='/var/db/fi/sor/postgres'
 AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)")" = t ] || fail "unexpected development database"
offline(){
 for service in fi_c1_sor_live fi_c1_sor_local;do
  if jexec fi-sor service "$service" onestatus >/dev/null 2>&1;then fail "$service running";fi
 done
 if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then fail "C1 process active";fi
}
offline
{
 echo 'BEGIN READ ONLY;'
 guard
 echo 'COMMIT;'
} | pg >/dev/null || fail "catalog preflight failed (mixed/already-applied states require review)"
echo "FI V1 0016 PREFLIGHT PASS canonical_and_pending=true unique_coverage=true sql_mutation=false"
[ "$mode" = apply ] || exit 0
# The rollback is the original, exact CREATE INDEX definitions. It is saved
# before DDL and never executed automatically; review old-binary compatibility.
mkdir -m 0700 "$backup" || fail "cannot create private rollback directory"
rollback_sql > "$backup/rollback-0016.sql"
[ -s "$backup/rollback-0016.sql" ] || fail "rollback SQL missing"
sha256 -q "$backup/rollback-0016.sql" > "$backup/rollback-0016.sha256"
offline
apply_sql | pg || fail "DDL failed or outcome uncertain; inspect both schemas; do not retry blindly"
[ "$(pg -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relname IN ('ingest_journal_attempt_idx','usn_volume_change_interval_idx')")" = 0 ] || fail "postcommit verification failed"
echo "FI V1 0016 INSTALL PASS canonical_and_pending=true indexes_only=true services_unchanged=true rollback=$backup"
