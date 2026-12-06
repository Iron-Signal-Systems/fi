#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 DEV: offline canonical + governed Pending scoped-history index.
# No source evidence, custody, service state or configuration changes.
set -eu
umask 077
fail(){ echo "FI V1 0017 STOP: $*" >&2; exit 1; }
ops=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
repo=$(CDPATH= cd "$ops/../../../.." && pwd -P)
migration="$repo/database/schema/0017_usn_scoped_history_index.sql"
expected=c86effb89ce7605b080cdeb6e05dcd392134113aed14673e73bb5cb125164dba
[ -f "$migration" ] && [ ! -L "$migration" ] || fail "canonical migration missing"
if command -v sha256 >/dev/null 2>&1;then actual=$(sha256 -q "$migration");else actual=$(sha256sum "$migration" | awk '{print $1}');fi
[ "$actual" = "$expected" ] || fail "canonical migration checksum differs"
quiescent(){
 cat <<'SQL'
SET LOCAL search_path=pg_catalog;
DO $guard$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname='fi'
 AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
  RAISE EXCEPTION 'FI 0017 requires quiescent FI SQL clients';
 END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relkind='r'
 AND c.relname IN ('ingest_journal','usn_volume_change','usn_scoped_capture'))<>6
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relname IN ('ingest_journal_attempt_idx','usn_volume_change_interval_idx')) THEN
  RAISE EXCEPTION 'FI 0017 requires both 0016 schema layouts';
 END IF;
END
$guard$;
SQL
}
absent(){
 cat <<'SQL'
DO $absent$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relname='usn_scoped_capture_history_idx') THEN
  RAISE EXCEPTION 'FI 0017 already applied or mixed state';
 END IF;
END
$absent$;
SQL
}
verify(){
 cat <<'SQL'
DO $verify$
DECLARE s text; idx record;
BEGIN
 FOREACH s IN ARRAY ARRAY['fi','fi_c1_pending'] LOOP
  SELECT i.* INTO STRICT idx FROM pg_index i
   WHERE i.indexrelid=to_regclass(format('%I.usn_scoped_capture_history_idx',s))
     AND i.indrelid=to_regclass(format('%I.usn_scoped_capture',s));
  IF idx.indisunique OR idx.indisprimary OR NOT idx.indisvalid OR NOT idx.indisready
   OR NOT idx.indislive OR idx.indnkeyatts<>5 OR idx.indnatts<>5
   OR pg_get_indexdef(idx.indexrelid)<>format('CREATE INDEX usn_scoped_capture_history_idx ON %I.usn_scoped_capture USING btree (ntfs_volume_id, governed_scope_id, journal_id, next_usn, start_usn)',s)
   OR EXISTS(SELECT 1 FROM pg_constraint WHERE conindid=idx.indexrelid) THEN
    RAISE EXCEPTION 'FI 0017 unexpected history index definition: %',s;
  END IF;
 END LOOP;
END
$verify$;
SQL
}
envelope(){
 echo 'BEGIN;'
 echo "SET LOCAL lock_timeout='5s';"
 echo "SET LOCAL statement_timeout='0';"
 echo 'LOCK TABLE fi.usn_scoped_capture,fi_c1_pending.usn_scoped_capture IN ACCESS EXCLUSIVE MODE;'
 quiescent
}
apply_sql(){
 envelope
 absent
 sed '/^BEGIN;$/d;/^COMMIT;$/d' "$migration"
 sed '/^BEGIN;$/d;/^COMMIT;$/d;s/fi\./fi_c1_pending./g' "$migration"
 verify
 echo 'COMMIT;'
}
rollback_sql(){
 envelope
 verify
 echo 'DROP INDEX fi.usn_scoped_capture_history_idx,fi_c1_pending.usn_scoped_capture_history_idx;'
 absent
 echo 'COMMIT;'
}
if [ "$#" -eq 1 ];then
 case "$1" in
  --print-apply-sql) apply_sql; exit 0;;
  --print-rollback-sql) rollback_sql; exit 0;;
  --print-verify-sql) echo 'BEGIN READ ONLY;'; echo 'SET LOCAL search_path=pg_catalog;'; verify; echo 'COMMIT;'; exit 0;;
  --selftest) echo "FI V1 0017 SELFTEST PASS sha256=$actual"; exit 0;;
 esac
fi
if [ "$#" -eq 1 ] && [ "$1" = --preflight ];then mode=preflight
elif [ "$#" -eq 3 ] && [ "$1" = --apply ] && [ "$2" = AUTHORIZE_FI_V1_DEV_SCOPED_HISTORY_0017 ];then
 mode=apply
 backup=$3
 case "$backup" in /*) ;; *) fail "absolute new private rollback directory required";; esac
 [ ! -e "$backup" ] && [ ! -L "$backup" ] || fail "rollback directory already exists"
else fail "usage: $0 --selftest|--preflight|--apply AUTHORIZE_FI_V1_DEV_SCOPED_HISTORY_0017 /absolute/new/rollback-dir";fi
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
 quiescent
 absent
 echo 'COMMIT;'
} | pg >/dev/null || fail "catalog preflight failed (mixed/already-applied states require review)"
echo "FI V1 0017 PREFLIGHT PASS canonical_and_pending=true sql_mutation=false"
[ "$mode" = apply ] || exit 0
mkdir -m 0700 "$backup" || fail "cannot create private rollback directory"
rollback_sql > "$backup/rollback-0017.sql"
[ -s "$backup/rollback-0017.sql" ] || fail "rollback SQL missing"
sha256 -q "$backup/rollback-0017.sql" > "$backup/rollback-0017.sha256"
offline
apply_sql > "$backup/apply-0017.sql" || fail "cannot generate DDL"
[ -s "$backup/apply-0017.sql" ] || fail "empty DDL"
sha256 -q "$backup/apply-0017.sql" > "$backup/apply-0017.sha256"
pg < "$backup/apply-0017.sql" || fail "DDL failed or outcome uncertain; inspect both schemas; do not retry blindly"
{ echo 'BEGIN READ ONLY;'; echo 'SET LOCAL search_path=pg_catalog;'; verify; echo 'COMMIT;'; } | pg || fail "postcommit verification failed"
echo "FI V1 0017 INSTALL PASS canonical_and_pending=true indexes_only=true services_unchanged=true rollback=$backup"
