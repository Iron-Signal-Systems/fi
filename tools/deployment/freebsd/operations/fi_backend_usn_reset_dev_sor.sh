#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the File Intelligence (FI)
# Source Review License, Version 1.0, found in the repository root LICENSE file.
#
# Development-only, intentionally DESTRUCTIVE reset of the isolated FI database.
# Run as root ON THE C220 HOST, with FI receiver and all C1 workers stopped.
# Exact SHA-pinned 0009 backend only. --preflight is read-only; --execute
# requires explicit reset authorization and makes a FI-only logical backup.
# Does not reset the PG cluster, other databases, signed receiver custody,
# verified cache, benchmark clusters, Pathfinder, or any other service.
# This script remains fail-closed and never starts FI services.
set -eu
umask 077

fail() { echo "FI BACKEND-USN RESET STOP: $*" >&2; exit 1; }
say() { echo "===== $* ====="; }
[ "$#" -eq 1 ] || fail "usage: sh $0 --preflight|--execute"
case "$1" in
    --preflight) MODE=preflight ;;
    --execute)
        [ "${FI_DEV_RESET_APPROVED:-}" = "DROP_ONLY_FI_DEV_FOR_BACKEND_0009" ] ||
            fail "explicit FI_DEV_RESET_APPROVED=DROP_ONLY_FI_DEV_FOR_BACKEND_0009 required"
        MODE=execute ;;
    *) fail "unknown mode: $1" ;;
esac

[ "$(id -u)" = 0 ] || fail "requires C220 root"
[ "$(hostname -s)" = c220 ] || fail "wrong host; requires c220"

COMPILED_COMMIT=ebfaf19518ea6f5655a8721b1d78dc15b10d7919
SRC_HOST=/fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-test.ooM1p2Xc/source
SRC_DEV=/home/jwood/fi-backend-usn-test.ooM1p2Xc/source
STAGE=/fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-test.ooM1p2Xc/binaries-ebfaf195
SOR=/fast/jails/roots/fi-sor/usr/local/sbin/fi-c1-sor-usn-ebfaf195
ADMIN=/fast/jails/roots/fi-sor/usr/local/sbin/fi-c1-private-schema-usn-ebfaf195
DATASET=fast/data/fi/sor/pgdata
SNAP="$DATASET@fi-backend-usn-pre-0008-20261129T163957Z"
PGDATA_HOST=/fast/data/fi/sor/pgdata
PGDATA_JAIL=/fast/jails/roots/fi-sor/var/db/fi/sor/postgres

pg() {
    jexec -U postgres fi-sor psql -X -w -v ON_ERROR_STOP=1 \
        -P pager=off -h /var/db/fi/sor/run -p 5432 "$@"
}
scalar() { pg -d postgres -At -c "$1"; }
hash_is() {
    [ -f "$1" ] && [ "$(sha256 -q "$1")" = "$2" ] ||
        fail "SHA-256 check failed for $1"
}

say "REQUIRED JAILS AND STOPPED SERVICES"
jls -j fi-dev >/dev/null || fail "fi-dev jail not running"
jls -j fi-receiver >/dev/null || fail "fi-receiver jail not running"
jls -j fi-sor >/dev/null || fail "fi-sor jail not running"
if jexec fi-receiver service fi_receiver status >/dev/null 2>&1; then
    fail "receiver service still running"
fi
if jexec fi-sor service fi_c1_sor_live status >/dev/null 2>&1; then
    fail "SoR live worker still running"
fi
if jexec fi-sor service fi_c1_sor_local status >/dev/null 2>&1; then
    fail "SoR local worker still running"
fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1; then
    fail "FI C1 worker process still running"
fi
if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1; then
    fail "receiver process still running"
fi

say "EXACT INSTALLED BINARIES"
hash_is "$SOR" 6772cdbce64671888896716fbe53ecf06d922c66c4559c8834d6db63f23145f0
hash_is "$ADMIN" e42352315c6e4c4fc06deec2c421e52675282fde30d382f026d7cbeb4ec0fe7e
hash_is "$STAGE/fi-c1-sor-local" 6772cdbce64671888896716fbe53ecf06d922c66c4559c8834d6db63f23145f0
hash_is "$STAGE/fi-c1-private-schema" e42352315c6e4c4fc06deec2c421e52675282fde30d382f026d7cbeb4ec0fe7e
grep -qx "FI_BACKEND_COMMIT=$COMPILED_COMMIT" "$STAGE/BUILD-MANIFEST.txt" ||
    fail "compiled binary manifest mismatch"

say "GIT CHECK INSIDE FI-DEV (NOT C220 HOST)"
BRANCH=$(jexec -U jwood fi-dev git -C "$SRC_DEV" branch --show-current) ||
    fail "cannot identify fi-dev checkout"
[ "$BRANCH" = backend-usn ] || fail "checkout is not backend-usn"
jexec -U jwood fi-dev git -C "$SRC_DEV" merge-base --is-ancestor \
    "$COMPILED_COMMIT" HEAD || fail "pinned binary commit is not an ancestor of the operations checkout"
DRIFT=$(jexec -U jwood fi-dev git -C "$SRC_DEV" diff --name-only "$COMPILED_COMMIT" HEAD -- go database/schema) ||
    fail "cannot check backend source drift against binary commit"
[ -z "$DRIFT" ] || fail "backend Go or SQL changed since accepted binary commit; refuse reset"
CLEAN=$(jexec -U jwood fi-dev git -C "$SRC_DEV" status --porcelain) ||
    fail "cannot check fi-dev worktree"
[ -z "$CLEAN" ] || fail "source checkout contains uncommitted changes"
echo "SOURCE_BRANCH=$BRANCH"
echo "SOURCE_HEAD=$(jexec -U jwood fi-dev git -C "$SRC_DEV" rev-parse HEAD)"
echo "COMPILED_COMMIT=$COMPILED_COMMIT"

say "VERIFY IMMUTABLE MIGRATION CONTENTS"
SCHEMA="$SRC_HOST/database/schema"
hash_is "$SCHEMA/0001_relational.sql" f83ffb7754e22eef6230300b38ff6d1cf039791fd08f356c77efa2e30b462ebf
hash_is "$SCHEMA/0002_source_families.sql" 82050818f1424b7870a1b992b182abeb5497fe52c5a6f84d08fdefc76c496439
hash_is "$SCHEMA/0003_usn_relational_identity.sql" 906dccf64eaf13a0a008bc870801beefb2d372f71574d10fe40ae5f1ba5a174c
hash_is "$SCHEMA/0004_security_field_name_index.sql" 9a2a54875828e82eed9dbbb36ddaa0b6886bdc43789f1a220f41bf40cd1460dc
hash_is "$SCHEMA/0005_usn_capture_binding.sql" 687f45c9229e7c3cfd9edca51b565e17b8c3f3b9ca3d674a44787b632d438fab
hash_is "$SCHEMA/0006_usn_scoped_capture.sql" 0afc7fb2229062bbf91c8d749f1956cdc3f40f2257a314c8605d52f12f3d953e
hash_is "$SCHEMA/0007_usn_selective_observation.sql" 1285c6e9f4aacfcf2c1d68f89182ca096c7a75d1e23f355857b5c148baf5a3d3
hash_is "$SCHEMA/0008_serverwide_ntfs_evidence.sql" 57ffbd5b4878bb444805570d2323ea8067f4fe2890a21c59d874d02ec1a4d2b0
hash_is "$SCHEMA/0009_server_baseline_receipts.sql" 855e14be3924bea29cfcb6bb1580241673e42e6e84cc263e86d34770427dff76

say "VERIFY ZFS BOUNDARY AND EXISTING ROLLBACK POINT"
zfs list -H -t snapshot "$SNAP" >/dev/null || fail "required C220 rollback snapshot absent"
mount -p | awk -v src="$PGDATA_HOST" -v dst="$PGDATA_JAIL" '
    $1==src && $2==dst && $3=="nullfs" { found=1 }
    END { exit !found }
' || fail "expected PGDATA nullfs mapping absent"
echo "ROLLBACK_SNAPSHOT=$SNAP"
echo "NOTICE: ZFS rollback would rewind the ENTIRE PG cluster, including fi_telemetry."
say "VERIFY EXACT POSTGRESQL CLUSTER AND FI DATABASE"
PGDATA=$(scalar "SHOW data_directory")
[ "$PGDATA" = /var/db/fi/sor/postgres ] ||
    fail "unexpected data_directory: $PGDATA"
[ "$(scalar "SELECT current_setting('server_version_num')::integer >= 180000 AND current_setting('server_version_num')::integer < 190000")" = t ] ||
    fail "expected PostgreSQL 18"
[ "$(scalar "SELECT count(*) FROM pg_stat_activity WHERE datname='fi'")" = 0 ] ||
    fail "active connections to fi database"
[ "$(scalar "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='fi'")" = fi_owner ] ||
    fail "unexpected FI database owner"
[ "$(scalar "SELECT pg_encoding_to_char(encoding)||'|'||datcollate||'|'||datctype FROM pg_database WHERE datname='fi'")" = 'UTF8|C.UTF-8|C.UTF-8' ] ||
    fail "unexpected FI database encoding/locale"
 [ "$(scalar "SELECT count(*) FROM pg_database WHERE datname='fi_telemetry' AND pg_get_userbyid(datdba)='postgres'")" = 1 ] ||
    fail "unexpected telemetry database; FI-only scope cannot be proved"
for role in fi_owner fi_ingest fi_c1_publisher; do
    [ "$(scalar "SELECT count(*) FROM pg_roles WHERE rolname='$role' AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)")" = 1 ] ||
        fail "missing or privileged role: $role"
done

say "CHECK PUBLISHER DEPENDENCIES OUTSIDE FI"
OTHER_DEPS=$(scalar "
SELECT count(*) FROM pg_shdepend s
WHERE s.refobjid=(SELECT oid FROM pg_roles WHERE rolname='fi_c1_publisher')
AND NOT (
  s.dbid=(SELECT oid FROM pg_database WHERE datname='fi')
  OR (s.dbid=0 AND s.classid='pg_database'::regclass
      AND s.objid=(SELECT oid FROM pg_database WHERE datname='fi'))
)") || fail "publisher dependency preflight failed"
[ "$OTHER_DEPS" = 0 ] ||
    fail "fi_c1_publisher has $OTHER_DEPS dependencies outside FI"

[ "$(pg -d fi -At -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='fi' AND table_type='BASE TABLE'")" = 53 ] ||
    fail "unexpected original FI schema; refusing reset"
[ "$(pg -d fi -At -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='fi_c1_pending' AND table_type='BASE TABLE'")" = 54 ] ||
    fail "unexpected original pending schema; refusing reset"
[ "$(pg -d fi -At -c "SELECT count(*) FROM fi_c1_pending.generation_control")" = 0 ] ||
    fail "unresolved pending FI work"
if [ "$MODE" = preflight ]; then
    echo "FI BACKEND-USN 0009 RESET PREFLIGHT PASS destructive=false"
    exit 0
fi

say "BACK UP FI DATABASE ONLY OUTSIDE PGDATA"
BACKUP_BASE=/home/jwood/fi-dev-sor-backups
[ ! -L "$BACKUP_BASE" ] || fail "backup parent is symlink"
mkdir -p -m 0700 "$BACKUP_BASE" || fail "cannot create FI-only backup directory"
chmod 0700 "$BACKUP_BASE" || fail "cannot secure backup directory"
BACKUP_DIR=$(mktemp -d "$BACKUP_BASE/fi-before-0009.XXXXXXXX") ||
    fail "cannot create unique FI backup directory"
BACKUP="$BACKUP_DIR/fi.dump"
jexec -U postgres fi-sor pg_dump -Fc -h /var/db/fi/sor/run -p 5432 -d fi > "$BACKUP" ||
    fail "FI pg_dump failed; original FI database unchanged"
[ -s "$BACKUP" ] || fail "FI pg_dump is empty"
# PostgreSQL 18 pg_restore reads stdin when its archive filename is omitted.
# A literal "-" would be interpreted as a path, not standard input.
jexec -U postgres fi-sor pg_restore -l < "$BACKUP" > "$BACKUP_DIR/fi-archive-list.txt" ||
    fail "FI pg_restore archive catalogue verification failed"
[ -s "$BACKUP_DIR/fi-archive-list.txt" ] ||
    fail "FI pg_restore returned an empty archive catalogue"
# Fully walk/decompress the archive into /dev/null; do not restore into SQL.
jexec -U postgres fi-sor pg_restore -f /dev/null < "$BACKUP" ||
    fail "FI pg_restore archive payload verification failed"
echo "FI_LOGICAL_BACKUP=$BACKUP"
echo "FI_LOGICAL_BACKUP_SHA256=$(sha256 -q "$BACKUP")"
echo "BACKUP VERIFIED: original FI unchanged, fi_telemetry unchanged"

say "RECHECK ACTIVE FI CONNECTIONS BEFORE DESTRUCTIVE GATE"
[ "$(scalar "SELECT count(*) FROM pg_stat_activity WHERE datname='fi'")" = 0 ] ||
    fail "FI database connection appeared during backup"
say "STAGE MIGRATIONS IN FI-SOR ONLY"
DST=$(mktemp -d /fast/jails/roots/fi-sor/var/tmp/fi-usn-schema.XXXXXXXX) ||
    fail "cannot create FI-only SQL staging directory"
# The physical C220 host may NOT have a named postgres group/user:
# resolve the numeric IDs inside fi-sor, then chown by number on the host.
POSTGRES_UID=$(jexec -U postgres fi-sor id -u) ||
    fail "cannot resolve fi-sor postgres UID"
POSTGRES_GID=$(jexec -U postgres fi-sor id -g) ||
    fail "cannot resolve fi-sor postgres GID"
case "$POSTGRES_UID:$POSTGRES_GID" in
    *[!0-9:]*|:*|*:) fail "invalid fi-sor postgres numeric owner IDs" ;;
esac
chmod 0750 "$DST"
chown "$POSTGRES_UID:$POSTGRES_GID" "$DST" ||
    fail "cannot set fi-sor postgres directory owner"
for name in \
    0001_relational.sql \
    0002_source_families.sql \
    0003_usn_relational_identity.sql \
    0004_security_field_name_index.sql \
    0005_usn_capture_binding.sql \
    0006_usn_scoped_capture.sql \
    0007_usn_selective_observation.sql \
    0008_serverwide_ntfs_evidence.sql \
    0009_server_baseline_receipts.sql
do
    cp "$SCHEMA/$name" "$DST/$name" || fail "cannot stage $name"
    chmod 0644 "$DST/$name"
done
JAIL_DST="/var/tmp/$(basename "$DST")"
echo "MIGRATIONS_STAGED=$JAIL_DST"

# DESTRUCTIVE FI-ONLY SECTION: services remain stopped throughout.
say "DROP DISPOSABLE FI DATABASE ONLY"
pg -d postgres -c 'DROP DATABASE fi'

say "DROP OBSOLETE FI PUBLISHER ROLE"
[ "$(scalar "SELECT count(*) FROM pg_shdepend WHERE refobjid=(SELECT oid FROM pg_roles WHERE rolname='fi_c1_publisher')")" = 0 ] ||
    fail "publisher still has dependencies after dropping fi; DO NOT rerun"
pg -d postgres -c 'DROP ROLE fi_c1_publisher'

say "CREATE EMPTY FI DATABASE"
pg -d postgres -c "CREATE DATABASE fi WITH OWNER=fi_owner TEMPLATE=template0 ENCODING='UTF8' LC_COLLATE='C.UTF-8' LC_CTYPE='C.UTF-8'"

say "INSTALL EXACT NINE SHA256-PINNED CANONICAL MIGRATIONS AS FI OWNER"
# One psql session: SET ROLE remains active for each -f. Migration 0004
# deliberately uses DROP INDEX CONCURRENTLY outside any transaction.
pg -d fi -c 'SET ROLE fi_owner' \
    -f "$JAIL_DST/0001_relational.sql" \
    -f "$JAIL_DST/0002_source_families.sql" \
    -f "$JAIL_DST/0003_usn_relational_identity.sql" \
    -f "$JAIL_DST/0004_security_field_name_index.sql" \
    -f "$JAIL_DST/0005_usn_capture_binding.sql" \
    -f "$JAIL_DST/0006_usn_scoped_capture.sql" \
    -f "$JAIL_DST/0007_usn_selective_observation.sql" \
    -f "$JAIL_DST/0008_serverwide_ntfs_evidence.sql" \
    -f "$JAIL_DST/0009_server_baseline_receipts.sql"

CANONICAL=$(pg -d fi -At -c "
SELECT count(*) FROM information_schema.tables
WHERE table_schema='fi' AND table_type='BASE TABLE'")
[ "$CANONICAL" = 58 ] ||
    fail "unexpected canonical table count: $CANONICAL; DO NOT rerun"

say "INSTALL GOVERNED PENDING AND RESTRICTED PUBLISHER ROLE"
jexec -U postgres fi-sor env \
    FI_C1_GOVERNED_PENDING_INSTALL_APPROVED=OFFLINE_EXISTING_FI_PENDING_AND_SQL_ROLES \
    /usr/local/sbin/fi-c1-private-schema-usn-ebfaf195 \
    -governed-pending \
    -postgres-admin-local \
    'host=/var/db/fi/sor/run port=5432 dbname=fi user=postgres' ||
    fail "Pending SQL installer failed; leave services stopped; DO NOT rerun"

say "FINAL FI-ONLY ACCEPTANCE"
pg -d fi -c "
SELECT table_schema, count(*) AS tables
FROM information_schema.tables
WHERE table_schema IN ('fi','fi_c1_pending')
  AND table_type='BASE TABLE'
GROUP BY table_schema ORDER BY table_schema;
SELECT (SELECT count(*) FROM fi.recorded_generation) AS recorded_generations,
       (SELECT count(*) FROM fi.ingest_journal WHERE outcome='Accepted') AS accepted,
       (SELECT count(*) FROM fi_c1_pending.generation_control) AS pending;
"
PENDING=$(pg -d fi -At -c "
SELECT count(*) FROM information_schema.tables
WHERE table_schema='fi_c1_pending' AND table_type='BASE TABLE'")
[ "$PENDING" = 59 ] || fail "unexpected Pending table count: $PENDING"
[ "$(pg -d fi -At -c "SELECT count(*) FROM fi.recorded_generation")" = 0 ] ||
    fail "new canonical database contains generations"
[ "$(pg -d fi -At -c "SELECT count(*) FROM fi_c1_pending.generation_control")" = 0 ] ||
    fail "new Pending schema contains generations"
[ "$(pg -d fi -At -c "SELECT count(*) FROM information_schema.views WHERE table_schema='fi'")" = 3 ] ||
    fail "expected exactly three canonical evidence views"
[ "$(pg -d fi -At -c "SELECT count(*) FROM information_schema.views WHERE table_schema='fi_c1_pending'")" = 3 ] ||
    fail "expected exactly three pending evidence views"
[ "$(pg -d fi -At -c "SELECT count(*) FROM pg_database WHERE datname='fi_telemetry' AND pg_get_userbyid(datdba)='postgres'")" = 1 ] ||
    fail "fi_telemetry database identity changed"
echo "FI BACKEND-USN RESET PASS canonical=58 pending=59 views=3+3"
echo "FI SERVICES STOPPED; DO NOT RESTART BEFORE CUSTODY/READY REPLAY CHECK"
