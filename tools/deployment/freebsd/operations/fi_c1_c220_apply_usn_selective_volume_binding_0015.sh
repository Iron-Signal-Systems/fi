#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 DEV: replace the selective observation FK; never rewrite evidence.
set -eu
umask 077
fail(){ echo "FI V1 USN 0015 STOP: $*" >&2; exit 1; }
ops=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
repo=$(CDPATH= cd "$ops/../../../.." && pwd -P)
migration="$repo/database/schema/0015_usn_selective_volume_binding.sql"
expected=a1a83df03b77e5eb7d3cbf9a5281513aac7c3750a00fe0e77b59b8d4881ee4b2
token=AUTHORIZE_FI_V1_DEV_USN_VOLUME_BINDING_0015
[ -f "$migration" ] && [ ! -L "$migration" ] || fail "missing canonical migration"
if command -v sha256 >/dev/null 2>&1;then actual=$(sha256 -q "$migration");else actual=$(sha256sum "$migration" | awk '{print $1}');fi
[ "$actual" = "$expected" ] || fail "migration checksum mismatch"
if [ "$#" -eq 1 ] && [ "$1" = --selftest ];then
 [ "$(grep -c '^ALTER TABLE fi.usn_selective_observation$' "$migration")" = 1 ] || fail "unexpected relation"
 [ "$(grep -c '^BEGIN;$' "$migration")" = 1 ] && [ "$(grep -c '^COMMIT;$' "$migration")" = 1 ] || fail "unexpected transaction envelope"
 if grep -Eiq '^[[:space:]]*(UPDATE|DELETE|TRUNCATE|INSERT|GRANT|REVOKE|DROP[[:space:]]+TABLE|DROP[[:space:]]+SCHEMA)[[:space:]]+' "$migration";then fail "migration must be FK-only";fi
 echo "FI V1 0015 SELFTEST PASS sha256=$actual fk_only=true"
 exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = --preflight ];then mode=preflight
elif [ "$#" -eq 2 ] && [ "$1" = --apply ] && [ "$2" = "$token" ];then mode=apply
else fail "usage: $0 --selftest|--preflight|--apply $token";fi
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" -eq 0 ] || fail "physical root@c220 required"
jls -j fi-sor >/dev/null || fail "fi-sor jail unavailable"
pg(){ jexec -U postgres fi-sor /usr/local/bin/psql -X -w -At -v ON_ERROR_STOP=1 -P pager=off -h /var/db/fi/sor/run -p 5432 -d fi "$@"; }
[ "$(pg -c "SELECT current_database()='fi' AND current_user='postgres' AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
 AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
 AND current_setting('data_directory')='/var/db/fi/sor/postgres'
 AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
 AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname='fi_c1_writer')
 AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname='fi_c1_publisher')")" = t ] || fail "unexpected FI development database"
for service in fi_c1_sor_live fi_c1_sor_local;do
 if jexec fi-sor service "$service" onestatus >/dev/null 2>&1;then fail "$service running";fi
done
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then fail "C1 process active";fi
old=usn_selective_observation_original_capture_source_record_i_fkey
new=usn_selective_original_volume_header_fk
state(){
 pg -c "SELECT count(*) FROM pg_constraint c
 JOIN pg_class child ON child.oid=c.conrelid JOIN pg_namespace n ON n.oid=child.relnamespace
 JOIN pg_class parent ON parent.oid=c.confrelid
 WHERE c.contype='f' AND c.convalidated AND n.nspname IN ('fi','fi_c1_pending')
 AND child.relname='usn_selective_observation' AND c.conname='$1' AND parent.relname='$2'
 AND parent.relnamespace=child.relnamespace"
}
[ "$(state "$old" usn_scoped_capture)" = 2 ] || fail "prior FK graph differs in canonical/pending"
[ "$(state "$new" usn_volume_header)" = 0 ] || fail "new FK already present"
[ "$(pg -c "SELECT (SELECT count(*) FROM fi.usn_selective_observation)+(SELECT count(*) FROM fi_c1_pending.usn_selective_observation)")" = 0 ] || fail "existing selective evidence requires explicit review, never rewrite"
echo "FI V1 0015 PREFLIGHT PASS canonical_and_pending=true fk_only=true sql_mutation=false"
[ "$mode" = apply ] || exit 0
{
 cat <<'SQL'
BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='60s';
LOCK TABLE fi.usn_selective_observation,fi_c1_pending.usn_selective_observation IN ACCESS EXCLUSIVE MODE;
DO $guard$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname='fi'
     AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
  RAISE EXCEPTION 'FI 0015 requires quiescent SQL clients';
 END IF;
 IF EXISTS(SELECT 1 FROM fi.usn_selective_observation)
 OR EXISTS(SELECT 1 FROM fi_c1_pending.usn_selective_observation) THEN
  RAISE EXCEPTION 'FI 0015 will not reinterpret existing selective evidence';
 END IF;
END
$guard$;
SQL
 sed '/^BEGIN;$/d;/^COMMIT;$/d' "$migration"
 sed '/^BEGIN;$/d;/^COMMIT;$/d;s/fi\./fi_c1_pending./g' "$migration"
 cat <<'SQL'
DO $verify$
BEGIN
 IF (SELECT count(*) FROM pg_constraint c
 JOIN pg_class child ON child.oid=c.conrelid JOIN pg_namespace n ON n.oid=child.relnamespace
 JOIN pg_class parent ON parent.oid=c.confrelid
 WHERE c.contype='f' AND c.convalidated AND n.nspname IN ('fi','fi_c1_pending')
 AND child.relname='usn_selective_observation'
 AND c.conname='usn_selective_original_volume_header_fk'
 AND parent.relname='usn_volume_header' AND parent.relnamespace=child.relnamespace)<>2 THEN
  RAISE EXCEPTION 'FI 0015 exact new FK graph missing';
 END IF;
END
$verify$;
COMMIT;
SQL
} | pg || fail "transaction failed or outcome uncertain; inspect both schemas"
[ "$(state "$new" usn_volume_header)" = 2 ] && [ "$(state "$old" usn_scoped_capture)" = 0 ] || fail "postcommit FK verification failed"
echo "FI V1 0015 INSTALL PASS fk_only=true canonical_and_pending=true original_rows_unchanged=true services_unchanged=true"
