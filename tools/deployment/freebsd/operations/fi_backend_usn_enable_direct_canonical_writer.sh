#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the File Intelligence (FI)
# Source Review License, Version 1.0, found in the repository root LICENSE file.
#
# Explicit development-only activation of the DIRECT CANONICAL C1 SQL ACL.
# Must run on physical root@c220 AFTER clean canonical + Pending install,
# BEFORE enabling either fi-receiver or continuous fi-c1-sor-live.
# Worker: SELECT/INSERT on the 57 canonical data tables, no INSERT journal,
# no UPDATE/DELETE/TRUNCATE/MAINTAIN or schema CREATE.
# Publisher: SELECT/MAINTAIN canonical, INSERT on Accepted journal ONLY.
# This operation never touches custody, data, schema, other databases,
# host services, the cluster, or PostgreSQL user passwords.
# --preflight is read-only; --execute requires explicit authorization.
set -eu
umask 077
fail() { echo "FI DIRECT ACL STOP: $*" >&2; exit 1; }
[ "$#" -eq 1 ] || fail "usage: sh $0 --preflight|--execute"
case "$1" in
  --preflight) MODE=preflight ;;
  --execute)
    [ "${FI_DEV_DIRECT_ACL_APPROVED:-}" = "AUTHORIZE_FI_DEV_0009_DIRECT_ACL" ] ||
      fail "explicit FI_DEV_DIRECT_ACL_APPROVED=AUTHORIZE_FI_DEV_0009_DIRECT_ACL required"
    MODE=execute ;;
  *) fail "usage: sh $0 --preflight|--execute" ;;
esac
mark() { echo "===== $* ====="; }
[ "$(id -u)" = 0 ] || fail "requires root@c220"
[ "$(hostname -s)" = c220 ] || fail "wrong host"

pg() {
    jexec -U postgres fi-sor psql -X -w -v ON_ERROR_STOP=1 \
        -P pager=off -h /var/db/fi/sor/run -p 5432 "$@"
}
scalar() { pg -At -d fi -c "$1"; }

mark "FI SERVICES MUST BE OFFLINE"
jls -j fi-receiver >/dev/null && jls -j fi-sor >/dev/null ||
    fail "missing required jail"
if jexec fi-receiver service fi_receiver status >/dev/null 2>&1; then
    fail "fi_receiver is still running"
fi
if jexec fi-sor service fi_c1_sor_live status >/dev/null 2>&1; then
    fail "fi_c1_sor_live is still running"
fi
if jexec fi-sor service fi_c1_sor_local status >/dev/null 2>&1; then
    fail "fi_c1_sor_local is still running"
fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1; then
    fail "a fi-sor C1 worker process is still running"
fi

mark "VERIFY EXACT FI POSTGRESQL 18 CLUSTER AND ZERO DATA"
[ "$(scalar 'SHOW data_directory')" = /var/db/fi/sor/postgres ] ||
    fail "unexpected PostgreSQL data directory"
[ "$(scalar "SELECT current_setting('server_version_num')::integer BETWEEN 180000 AND 189999")" = t ] ||
    fail "not PostgreSQL 18"
[ "$(scalar "SELECT count(*) FROM information_schema.tables WHERE table_schema='fi' AND table_type='BASE TABLE'")" = 58 ] ||
    fail "canonical schema is not exactly 53 tables"
[ "$(scalar "SELECT count(*) FROM information_schema.tables WHERE table_schema='fi_c1_pending' AND table_type='BASE TABLE'")" = 59 ] ||
    fail "Pending schema is not exactly 54 tables"
[ "$(scalar "SELECT count(*) FROM fi.recorded_generation")" = 0 ] ||
    fail "canonical FI has existing generations"
[ "$(scalar "SELECT count(*) FROM fi.ingest_journal")" = 0 ] ||
    fail "canonical FI journal is not empty"
[ "$(scalar "SELECT count(*) FROM fi_c1_pending.generation_control")" = 0 ] ||
    fail "Pending control is not empty"
[ "$(scalar "SELECT count(*) FROM pg_stat_activity WHERE datname='fi' AND pid<>pg_backend_pid()")" = 0 ] ||
    fail "unexpected connections to fi"
for schema in fi fi_c1_pending; do
  [ "$(scalar "SELECT count(*) FROM information_schema.views WHERE table_schema='$schema'")" = 3 ] ||
    fail "expected exactly 3 evidence views in $schema"
done
[ "$(scalar "SELECT count(*) FROM fi.source_batch")" = 0 ] || fail "canonical batches exist"
[ "$(scalar "SELECT count(*) FROM fi.source_record")" = 0 ] || fail "canonical source records exist"
for name in fi_ingest fi_c1_publisher; do
    [ "$(scalar "SELECT count(*) FROM pg_roles WHERE rolname='$name' AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)")" = 1 ] ||
        fail "role $name missing or privileged"
done

mark "VERIFY DIRECT C1 BINARY"
FILE=/fast/jails/roots/fi-sor/usr/local/sbin/fi-c1-sor-usn-ebfaf195
[ -f "$FILE" ] && [ "$(sha256 -q "$FILE")" = 6772cdbce64671888896716fbe53ecf06d922c66c4559c8834d6db63f23145f0 ] ||
    fail "unexpected C1 worker binary"

if [ "$MODE" = preflight ]; then
  echo "FI BACKEND-USN 0009 DIRECT ACL PREFLIGHT PASS destructive=false"
  exit 0
fi

mark "ATOMIC DIRECT CANONICAL ROLE CUTOVER"
pg -d fi <<'SQL'
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $guard$
DECLARE n bigint;
BEGIN
  IF current_database() <> 'fi'
     OR current_setting('data_directory') <> '/var/db/fi/sor/postgres'
     OR current_user <> 'postgres' THEN
    RAISE EXCEPTION 'direct C1 ACL: unexpected DB, cluster or admin';
  END IF;
  SELECT count(*) INTO n FROM fi.recorded_generation;
  IF n <> 0 THEN RAISE EXCEPTION 'direct C1 ACL: canonical data exists'; END IF;
  SELECT count(*) INTO n FROM fi.ingest_journal;
  IF n <> 0 THEN RAISE EXCEPTION 'direct C1 ACL: journal data exists'; END IF;
  SELECT count(*) INTO n FROM fi_c1_pending.generation_control;
  IF n <> 0 THEN RAISE EXCEPTION 'direct C1 ACL: Pending generation exists'; END IF;
  SELECT count(*) INTO n FROM pg_class c JOIN pg_namespace s ON s.oid=c.relnamespace
    WHERE s.nspname='fi' AND c.relkind IN ('r','p') AND NOT c.relispartition;
  IF n <> 58 THEN RAISE EXCEPTION 'direct C1 ACL: unexpected canonical relation count %',n; END IF;
END
$guard$;

-- An explicit, narrow direct-C1 worker authorization. This is NOT the
-- Pending SQL writer's privilege model, which cannot write canonical.
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA fi TO fi_ingest;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA fi TO fi_ingest;
REVOKE INSERT ON fi.ingest_journal FROM fi_ingest;
REVOKE UPDATE, DELETE, TRUNCATE, MAINTAIN ON ALL TABLES IN SCHEMA fi FROM fi_ingest;

-- Publisher only appends independent-B-authorized Accepted journal events.
-- It can lock/read canonical tables but cannot synthesize data-family rows.
REVOKE INSERT ON ALL TABLES IN SCHEMA fi FROM fi_c1_publisher;
GRANT SELECT, MAINTAIN ON ALL TABLES IN SCHEMA fi TO fi_c1_publisher;
GRANT INSERT ON fi.ingest_journal TO fi_c1_publisher;
ALTER DEFAULT PRIVILEGES FOR ROLE fi_owner IN SCHEMA fi
    REVOKE INSERT ON TABLES FROM fi_c1_publisher;

DO $verify$
DECLARE n bigint; disallowed bigint;
BEGIN
  SELECT count(*) FILTER (
    WHERE c.relname<>'ingest_journal' AND NOT
       (has_table_privilege('fi_ingest',c.oid,'SELECT') AND
        has_table_privilege('fi_ingest',c.oid,'INSERT')))
    INTO n
    FROM pg_class c JOIN pg_namespace s ON s.oid=c.relnamespace
    WHERE s.nspname='fi' AND c.relkind IN ('r','p') AND NOT c.relispartition;
  IF n<>0 THEN RAISE EXCEPTION 'direct C1 ACL: % worker data tables denied',n; END IF;
  SELECT count(*) INTO disallowed
    FROM pg_class c JOIN pg_namespace s ON s.oid=c.relnamespace
    WHERE s.nspname='fi' AND c.relkind IN ('r','p') AND NOT c.relispartition
      AND (has_table_privilege('fi_ingest',c.oid,'UPDATE')
        OR has_table_privilege('fi_ingest',c.oid,'DELETE')
        OR has_table_privilege('fi_ingest',c.oid,'TRUNCATE')
        OR has_table_privilege('fi_ingest',c.oid,'MAINTAIN'));
  IF disallowed<>0 THEN RAISE EXCEPTION 'direct C1 ACL: worker has forbidden modifications'; END IF;
  IF has_table_privilege('fi_ingest','fi.ingest_journal','INSERT')
     OR has_schema_privilege('fi_ingest','fi','CREATE')
     OR NOT has_table_privilege('fi_c1_publisher','fi.ingest_journal','INSERT')
     OR NOT has_table_privilege('fi_c1_publisher','fi.source_record','MAINTAIN')
     OR has_table_privilege('fi_c1_publisher','fi.source_record','INSERT')
     OR has_table_privilege('fi_c1_publisher','fi.source_record','UPDATE') THEN
    RAISE EXCEPTION 'direct C1 ACL: unsafe worker or publisher authority';
  END IF;
END
$verify$;
COMMIT;
SQL

mark "VERIFY IN-SERVICE DIRECT-C1 READ-ONLY PREFLIGHT"
jexec -U fi-sor fi-sor /usr/local/sbin/fi-c1-sor-usn-ebfaf195 \
    -sources iss-fs-22b.iss.local \
    -ready-root /var/db/fi/custody/ready \
    -ready-batch-size 16 \
    -custody-root /var/db/fi/custody/generation \
    -recorded-root /var/db/fi/custody/recorded \
    -receiver-verified-cache-root /var/db/fi/verified-cache \
    -postgres-local 'host=/var/db/fi/sor/run port=5432 dbname=fi user=fi_ingest' \
    -postgres-publisher-local 'host=/var/db/fi/sor/run port=5432 dbname=fi user=fi_c1_publisher' \
    -sql-workers-max 32 \
    -staging-root /var/tmp/fi-c1-sor-local-scratch \
    -preflight ||
    fail "direct C1 preflight failed after SQL cutover; leave both FI services stopped"

mark "VERIFY FI CANONICAL STILL EMPTY"
pg -d fi -c "
SELECT (SELECT count(*) FROM fi.recorded_generation) AS generations,
       (SELECT count(*) FROM fi.source_record) AS source_records,
       (SELECT count(*) FROM fi.ingest_journal) AS journal_events,
       (SELECT count(*) FROM fi_c1_pending.generation_control) AS pending;"
echo "FI BACKEND-USN 0009 DIRECT CANONICAL ROLE CUTOVER PASS journal_authority_separate=true"
echo "FI SERVICES REMAIN STOPPED; historical READY requires explicit test isolation"
