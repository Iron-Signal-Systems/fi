#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Unreleased FI v1 DEV: atomic view-only installation, explicit operator approval.
# Never controls services, changes roles or mutates custody or source tables.
set -eu
umask 077
fail(){ echo "FI V1 BASELINE VIEW 0012 STOP: $*" >&2; exit 1; }
ops=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
repo=$(CDPATH= cd "$ops/../../../.." && pwd -P)
migration="$repo/database/schema/0012_server_baseline_delegated_coverage.sql"
expected=96946ed0713d7e6a655b9eb2acb2f79285d637f768c3962287e4d4df724cf473
token=AUTHORIZE_FI_V1_DEV_BASELINE_VIEW_0012
[ -f "$migration" ] && [ ! -L "$migration" ] || fail "missing canonical migration"
if command -v sha256 >/dev/null 2>&1;then
 actual=$(sha256 -q "$migration")
else
 actual=$(sha256sum "$migration" | awk '{print $1}')
fi
[ "$actual" = "$expected" ] || fail "migration checksum mismatch"
oldcols=source_record_id,source_id,source_volume_scope_id,run_id,outcome,file_observations,collection_errors,accepted_observations,accepted_collection_errors,accepted_count_match_only,independently_verified_complete
newcols="$oldcols,delegated_namespaces,accepted_delegated_namespaces,receipt_scope"
if [ "$#" -eq 1 ] && [ "$1" = --selftest ];then
 [ "$(grep -c '^CREATE OR REPLACE VIEW fi.server_baseline_receipt_evidence_counts AS$' "$migration")" = 1 ] || fail "unexpected view"
 [ "$(grep -c '^BEGIN;$' "$migration")" = 1 ] &&
 [ "$(grep -c '^COMMIT;$' "$migration")" = 1 ] || fail "unexpected transaction envelope"
 if grep -Eiq '^[[:space:]]*(UPDATE|DELETE|TRUNCATE|DROP|INSERT|ALTER|GRANT|REVOKE)[[:space:]]+' "$migration";then
  fail "migration must be view-only"
 fi
 echo "FI V1 0012 SELFTEST PASS sha256=$actual view_only=true"
 exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = --preflight ];then
 mode=preflight
elif [ "$#" -eq 2 ] && [ "$1" = --apply ] && [ "$2" = "$token" ];then
 mode=apply
else
 fail "usage: $0 --selftest|--preflight|--apply $token"
fi
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] &&
[ "$(id -u)" -eq 0 ] || fail "physical root@c220 required"
jls -j fi-sor >/dev/null || fail "fi-sor jail unavailable"
pg(){ jexec -U postgres fi-sor /usr/local/bin/psql -X -w -At -v ON_ERROR_STOP=1 -P pager=off -h /var/db/fi/sor/run -p 5432 -d fi "$@"; }
[ "$(pg -c "SELECT current_database()='fi' AND current_user='postgres'
 AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
 AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
 AND current_setting('data_directory')='/var/db/fi/sor/postgres'
 AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
 AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname='fi_c1_writer')
 AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname='fi_c1_publisher')
 AND NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='fi_ingest')")" = t ] ||
 fail "unexpected FI development PostgreSQL or role identity"
checkcols(){
 for schema in fi fi_c1_pending;do
  columns=$(pg -c "SELECT string_agg(column_name,',' ORDER BY ordinal_position)
   FROM information_schema.columns WHERE table_schema='$schema'
   AND table_name='server_baseline_receipt_evidence_counts'") || fail "view inventory"
  [ "$columns" = "$1" ] || fail "$schema view contract differs: $columns"
 done
}
checkcols "$oldcols"
[ "$(pg -c "SELECT
 (SELECT count(*) FROM information_schema.tables WHERE table_schema='fi' AND table_type='BASE TABLE')||':'||
 (SELECT count(*) FROM information_schema.tables WHERE table_schema='fi_c1_pending' AND table_type='BASE TABLE')")" = 59:60 ] ||
 fail "unexpected table graph"
echo "FI V1 0012 PREFLIGHT PASS source_sha256=$actual canonical_tables=59 pending_tables=60 sql_mutation=false"
[ "$mode" = apply ] || exit 0
# Require the operator to stop C1. Leave receiver and PostgreSQL untouched.
for service in fi_c1_sor_live fi_c1_sor_local;do
 if jexec fi-sor service "$service" onestatus >/dev/null 2>&1;then fail "$service running"; fi
done
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then fail "C1 process active";fi
[ "$(pg -c "SELECT count(*) FROM pg_stat_activity WHERE datname='fi' AND pid<>pg_backend_pid() AND backend_type='client backend'")" = 0 ] ||
 fail "unexpected active SQL client"
# Both views and their postconditions commit or roll back together.
{
 cat <<'SQL'
BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='60s';
DO $guard$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname='fi'
     AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
  RAISE EXCEPTION 'FI 0012 requires quiescent clients';
 END IF;
 IF (SELECT count(*) FROM pg_attribute WHERE attrelid='fi.server_baseline_receipt_evidence_counts'::regclass AND attnum>0 AND NOT attisdropped)<>11
 OR (SELECT count(*) FROM pg_attribute WHERE attrelid='fi_c1_pending.server_baseline_receipt_evidence_counts'::regclass AND attnum>0 AND NOT attisdropped)<>11 THEN
  RAISE EXCEPTION 'FI 0012 prior view contract changed';
 END IF;
END
$guard$;
SQL
 sed '/^BEGIN;$/d;/^COMMIT;$/d' "$migration"
 sed '/^BEGIN;$/d;/^COMMIT;$/d;s/fi\./fi_c1_pending./g' "$migration"
 cat <<'SQL'
DO $verify$
BEGIN
 IF (SELECT count(*) FROM pg_attribute WHERE attrelid='fi.server_baseline_receipt_evidence_counts'::regclass AND attnum>0 AND NOT attisdropped)<>14
 OR (SELECT count(*) FROM pg_attribute WHERE attrelid='fi_c1_pending.server_baseline_receipt_evidence_counts'::regclass AND attnum>0 AND NOT attisdropped)<>14 THEN
  RAISE EXCEPTION 'FI 0012 new view contract missing';
 END IF;
END
$verify$;
COMMIT;
SQL
} | pg || fail "transaction failed or outcome uncertain; inspect both views before retry"
checkcols "$newcols"
echo "FI V1 0012 INSTALL PASS view_only=true canonical_and_pending=true services_unchanged=true original_rows_unchanged=true"
