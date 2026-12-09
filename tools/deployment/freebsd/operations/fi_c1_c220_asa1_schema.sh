#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Render exact reviewed candidate SQL. This tool never connects to PostgreSQL.
set -eu
root=$(CDPATH= cd "$(dirname "$0")/../../../.." && pwd -P)
sql="$root/database/candidates"
[ "$#" -eq 1 ] || { echo "usage: --print-apply-sql | --print-rollback-sql" >&2; exit 1; }
for name in 0019_asa1_batch_origin 0020_asa1_accepted_origin; do
 for suffix in '' _rollback; do
    [ -f "$sql/$name$suffix.sql" ] && [ ! -L "$sql/$name$suffix.sql" ] || exit 1
 done
done
case "$1" in --print-apply-sql|--print-rollback-sql) ;; *) exit 1;; esac
cat <<'SQL'
BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL synchronous_commit=on;
DO $offline$
BEGIN
 IF current_database()<>'fi' OR current_user<>'postgres'
 OR pg_is_in_recovery() OR inet_server_addr() IS NOT NULL
 OR current_setting('server_version_num')::int NOT BETWEEN 180000 AND 189999
 OR current_setting('data_directory')<>'/var/db/fi/sor/postgres' THEN
  RAISE EXCEPTION 'ASA-1 requires reviewed local C220 PostgreSQL 18';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
 AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
  RAISE EXCEPTION 'ASA-1 requires quiescent fi SQL clients';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('fi.usn_volume_change') AND relkind='v')
 OR NOT EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('fi.usn_scoped_change') AND relkind='v')
 OR to_regclass('fi.usn_normalized_raw_origin') IS NULL
 OR to_regclass('fi.usn_normalized_scoped_origin') IS NULL THEN
  RAISE EXCEPTION 'ASA-1 requires completed normalized 0018 cutover';
 END IF;
END
$offline$;
SQL
case "$1" in
 --print-apply-sql)
    cat "$sql/0019_asa1_batch_origin.sql" "$sql/0020_asa1_accepted_origin.sql"
    ;;
 --print-rollback-sql)
    cat "$sql/0020_asa1_accepted_origin_rollback.sql" "$sql/0019_asa1_batch_origin_rollback.sql"
    ;;
esac
printf '\nCOMMIT;\n'
