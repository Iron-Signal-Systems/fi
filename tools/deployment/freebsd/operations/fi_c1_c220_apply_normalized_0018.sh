#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Explicit offline 0018 canonical conversion. No custody or database reset.
set -eu
umask 077
fail(){ echo "FI 0018 STOP: $*" >&2; exit 1; }
ops=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
root=$(CDPATH= cd "$ops/../../../.." && pwd -P)
sql="$root/database/candidates"
for part in storage backfill cutover rollback acl;do
 f="$sql/0018_usn_normalized_$part.sql"
 [ -f "$f" ] && [ ! -L "$f" ] || fail "missing exact migration component $part"
done
guard(){
 cat <<'SQL'
DO $offline$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
 AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
 RAISE EXCEPTION 'FI 0018 requires quiescent SQL clients'; END IF;
END
$offline$;
SQL
}
apply_sql(){
 echo 'BEGIN;'
 echo "SET LOCAL lock_timeout='5s';"
 guard
 for part in storage backfill cutover acl;do cat "$sql/0018_usn_normalized_$part.sql";done
 echo 'COMMIT;'
}
rollback_sql(){
 echo 'BEGIN;'
 echo "SET LOCAL lock_timeout='5s';"
 guard
 cat "$sql/0018_usn_normalized_rollback.sql"
 echo 'GRANT SELECT,INSERT ON fi.usn_volume_change,fi.usn_scoped_change TO fi_c1_writer;'
 echo 'GRANT SELECT,MAINTAIN ON fi.usn_volume_change,fi.usn_scoped_change TO fi_c1_publisher;'
 echo 'COMMIT;'
}
[ "$#" -ge 1 ] || fail "usage: --print-apply-sql | --print-rollback-sql | --apply AUTHORIZE_FI_DEV_NORMALIZED_0018 /absolute/new/rollback-dir"
case "$1" in
 --print-apply-sql) [ "$#" -eq 1 ] || fail "unexpected args"; apply_sql;exit 0;;
 --print-rollback-sql) [ "$#" -eq 1 ] || fail "unexpected args"; rollback_sql;exit 0;;
 --apply) [ "$#" -eq 3 ] && [ "$2" = AUTHORIZE_FI_DEV_NORMALIZED_0018 ] || fail "explicit authorization required";;
 *) fail "unknown operation";;
esac
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" -eq 0 ] || fail "physical root@c220 required"
backup=$3
case "$backup" in /*) ;; *) fail "absolute rollback directory required";; esac
[ ! -e "$backup" ] && [ ! -L "$backup" ] || fail "rollback directory already exists"
for spec in "fi-receiver fi_receiver" "fi-sor fi_c1_sor_live" "fi-sor fi_c1_sor_local";do
 set -- $spec
 jls -j "$1" >/dev/null || fail "missing jail $1"
 if jexec "$1" service "$2" onestatus >/dev/null 2>&1;then fail "$2 running";fi
done
if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1 ||
 jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then fail "backend still active";fi
pg(){ jexec -U postgres fi-sor /usr/local/bin/psql -X -w -At -v ON_ERROR_STOP=1 -P pager=off -h /var/db/fi/sor/run -p 5432 -d fi "$@"; }
[ "$(pg -c "SELECT current_database()='fi' AND current_user='postgres' AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery() AND current_setting('server_version_num')::int BETWEEN 180000 AND 189999 AND current_setting('data_directory')='/var/db/fi/sor/postgres'")" = t ] || fail "unexpected database"
sh "$ops/fi_c1_c220_apply_scoped_history_0017.sh" --print-verify-sql | pg >/dev/null || fail "0017 required"
mkdir -m 0700 "$backup"
apply_sql > "$backup/apply-0018.sql"
rollback_sql > "$backup/rollback-0018.sql"
sha256 -q "$backup/apply-0018.sql" > "$backup/apply-0018.sha256"
sha256 -q "$backup/rollback-0018.sql" > "$backup/rollback-0018.sha256"
pg < "$backup/apply-0018.sql" || fail "apply failed or uncertain; inspect catalog before retry"
echo "FI 0018 APPLY PASS rollback=$backup services_started=false custody_unchanged=true"
