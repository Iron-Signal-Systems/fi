#!/bin/sh
# C1 isolated FreeBSD 15.1 / PostgreSQL 18 acceptance fixture.
# Only the disposable GitHub VM is authorized. NEVER C220.
# Initializes a new private PostgreSQL cluster in mktemp and executes
# existing signed-replay and 49-table atomic DDL/rollback Go test gates.
set -eu
umask 077
fail(){ echo "FI C1 FREEBSD NATIVE PG18 BLOCKED: $*" >&2; exit 1; }
[ "$(uname -s)" = FreeBSD ] || fail "FreeBSD kernel required"
[ "${GITHUB_ACTIONS:-}" = true ] || fail "explicit disposable VM authorization required"
[ "$(hostname -s)" != c220 ] || fail "physical C220 forbidden"
[ "$(id -u)" -eq 0 ] || fail "disposable FreeBSD VM root required"
command -v go >/dev/null 2>&1 || fail "native Go compiler missing"
[ -x /usr/local/bin/initdb ] || fail "PostgreSQL 18 initdb binary missing"
[ -x /usr/local/bin/pg_ctl ] || fail "PostgreSQL 18 pg_ctl binary missing"
[ -x /usr/local/bin/psql ] || fail "PostgreSQL 18 psql binary missing"
id postgres >/dev/null 2>&1 || fail "PostgreSQL system account missing"
base=$(mktemp -d /var/tmp/fi-c1-pg18-vm.XXXXXXXX) ||
  fail "cannot allocate disposable PG18 source"
# The PostgreSQL service user needs traversal of this disposable root
# for PGDATA and its WAL/error log; the directory stays mode 0700.
chown postgres:postgres "$base"
data="$base/pgdata"
log="$base/postgresql.log"
mkdir -m 0700 "$data"
chown postgres:postgres "$data"
started=0
offline_started=0
cleanup(){
    if [ "$offline_started" -eq 1 ];then
        su -m postgres -c "/usr/local/bin/pg_ctl -D '$offline_data' -m immediate -w stop" || :
    fi
    if [ "$started" -eq 1 ];then
        su -m postgres -c "/usr/local/bin/pg_ctl -D '$data' -m immediate -w stop" || :
    fi
    rm -rf "$base"
}
trap cleanup EXIT HUP INT TERM
su -m postgres -c "/usr/local/bin/initdb -D '$data' -A trust --locale=C --encoding=UTF8 --no-instructions" ||
  fail "cannot create disposable PostgreSQL 18 cluster"
su -m postgres -c "/usr/local/bin/pg_ctl -D '$data' -l '$log' -o '-h 127.0.0.1 -p 5432 -c fsync=on -c synchronous_commit=on -c full_page_writes=on' -w start" ||
  { cat "$log" >&2 || :; fail "disposable PostgreSQL 18 server startup"; }
started=1
version=$(psql -X -w -h 127.0.0.1 -p 5432 -U postgres -d postgres -At -v ON_ERROR_STOP=1 -c 'SHOW server_version_num') ||
  fail "cannot query local PostgreSQL identity"
case "$version" in
18????) : ;;
*) fail "unexpected PostgreSQL version $version; PostgreSQL 18 required" ;;
esac
# Every statement is sent through the normal PostgreSQL protocol.
# Keep the HERE-DOC terminator on its own line; a shell "|| fail" must
# never be interpreted as SQL fixture input.
psql -X -w -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE fi_c1_test WITH LOGIN;
CREATE DATABASE fi_c1_replay_integration OWNER fi_c1_test;
-- Disposable VM only: this role must match the PostgreSQL Docker
-- POSTGRES_USER fixture's administrative capabilities for offline DDL.
CREATE ROLE fi_c1_schema_test WITH LOGIN SUPERUSER;
CREATE DATABASE fi OWNER fi_c1_schema_test;
SQL
# Verify both disposable DB identities and admin capability before
# downloading Go modules; role creation mistakes fail within seconds.
for role in fi_c1_test fi_c1_schema_test;do
  [ "$(psql -X -w -h 127.0.0.1 -p 5432 -U postgres -d postgres -At \
      -v ON_ERROR_STOP=1 \
      -c "SELECT count(*) FROM pg_roles WHERE rolname='$role'")" = 1 ] ||
      fail "disposable PostgreSQL missing fixture role $role"
done
[ "$(psql -X -w -h 127.0.0.1 -p 5432 -U postgres -d postgres -At \
    -v ON_ERROR_STOP=1 \
    -c "SELECT rolsuper FROM pg_roles WHERE rolname='fi_c1_schema_test'")" = t ] ||
    fail "isolated private-schema admin is not a PostgreSQL SUPERUSER"
for db in fi fi_c1_replay_integration;do
  [ "$(psql -X -w -h 127.0.0.1 -p 5432 -U postgres -d postgres -At \
      -v ON_ERROR_STOP=1 \
      -c "SELECT count(*) FROM pg_database WHERE datname='$db'")" = 1 ] ||
      fail "disposable PostgreSQL missing fixture database $db"
done

cd go
# Cache input must match the genuine receiver-signed fixture on FreeBSD.
go test -tags 'fi_c1_sor_dev' -count=1 \
  -run '^TestC1SoRBenchmarkVerifiedCacheMatchesSignedReceiver$' \
  -v ./internal/recordingest ||
  fail "C1 native FreeBSD verified-cache replay and safety regression"
export GITHUB_ACTIONS=true
export FI_C1_REPLAY_CI_ALLOW_ISOLATED_WRITES=1
export FI_C1_REPLAY_PG_DSN='host=127.0.0.1 port=5432 user=fi_c1_test dbname=fi_c1_replay_integration sslmode=disable'
go test -tags 'fi_c1_sor_dev fi_c1_replay_pg_integration' -count=1 \
  -run '^TestC1RecoveredSourceParentAndTypedRootPostgres18$' \
  -v ./internal/recordingest ||
  fail "actual FreeBSD PostgreSQL 18 partial SourceParent/typed recovery proof"
unset FI_C1_REPLAY_CI_ALLOW_ISOLATED_WRITES FI_C1_REPLAY_PG_DSN
export FI_C1_SCHEMA_CI_ALLOW_DISPOSABLE=1
export FI_C1_SCHEMA_CI_ADMIN_DSN='host=127.0.0.1 port=5432 user=fi_c1_schema_test dbname=fi sslmode=disable'
go test -tags 'fi_c1_sor_dev fi_c1_schema_pg_integration' -count=1 \
  -run '^TestC1PrivateSchemaRealPostgres18AtomicDDL$' \
  -v ./internal/recordingest ||
  fail "actual FreeBSD PostgreSQL 18 atomic private DDL/rollback proof"

# A completely separate Go process writes a REAL receiver-signed generation
# and commits its SourceParent, leaving typed SQL and canonical Accepted
# absent. The shell then kills THIS DISPOSABLE CLUSTER with pg_ctl immediate;
# the next Go process cannot use any in-memory worker state.
export FI_C1_CI_CRASH_ROOT="$base/signed-crash"
export FI_C1_CI_CRASH_PHASE=before
go test -tags 'fi_c1_sor_dev fi_c1_schema_pg_integration' -count=1 \
  -run '^TestC1SignedPostgres18ImmediateCrashRecovery$' -v ./internal/recordingest ||
  fail "original signed SourceParent failed before actual PostgreSQL crash"
unset FI_C1_CI_CRASH_PHASE
su -m postgres -c "/usr/local/bin/pg_ctl -D '$data' -m immediate -w stop" ||
  fail "disposable PostgreSQL 18 immediate-stop failed"
started=0
su -m postgres -c "/usr/local/bin/pg_ctl -D '$data' -l '$log' -o '-h 127.0.0.1 -p 5432 -c fsync=on -c synchronous_commit=on -c full_page_writes=on' -w start" ||
  { cat "$log" >&2 || :; fail "disposable PostgreSQL18 WAL crash recovery failed"; }
started=1
for setting in fsync synchronous_commit full_page_writes;do
  value=$(psql -X -w -h 127.0.0.1 -p 5432 -U postgres -d fi -At -v ON_ERROR_STOP=1 -c "SHOW $setting") ||
    fail "read $setting after PostgreSQL crash recovery"
  [ "$value" = on ] || fail "recovered PostgreSQL durability setting $setting not on"
done
export FI_C1_CI_CRASH_PHASE=after
go test -tags 'fi_c1_sor_dev fi_c1_schema_pg_integration' -count=1 \
  -run '^TestC1SignedPostgres18ImmediateCrashRecovery$' -v ./internal/recordingest ||
  fail "real signed C1 PostgreSQL WAL crash recovery, typed replay and exact Accepted"
unset FI_C1_CI_CRASH_ROOT FI_C1_CI_CRASH_PHASE

# Two real PostgreSQL transactions insert the same NTFS identities in
# opposite order. Require actual 40P01, ACKed rollback, bounded retry and
# exactly two final identities. No source/typed Accepted manipulation.
go test -tags 'fi_c1_sor_dev fi_c1_schema_pg_integration' -count=1 -run '^TestC1RollbackConfirmedNativeNTFSIdentityDeadlock$' -v ./internal/recordingest ||
  fail "real PostgreSQL18 simultaneous NTFS object insertion deadlock recovery"

# Run the shared File/Other deterministic prefetch against independent,
# concurrently active PostgreSQL18 connections and reverse source traversal.
# This must execute, not merely compile, before any C220 candidate cutover.
go test -tags 'fi_c1_sor_dev fi_c1_schema_pg_integration' -count=1 \
  -run '^TestC1SortedNTFSIdentityBatchNativeContention$' -v ./internal/recordingest ||
  fail "real PostgreSQL18 sorted shared File/Other identity contention regression"

# Independently signed receiver generation: source rows fully committed,
# only one of three baseline typed rows committed. Require exact typed-only
# repair, signed complete coverage and zero Accepted. No production SQL.
go test -tags 'fi_c1_sor_dev fi_c1_schema_pg_integration' -count=1 \
  -run '^TestC1DirectInterruptedServerBaselineTypedRepairPostgres18$' -v ./internal/recordingest ||
  fail "signed interrupted C1 ServerBaseline typed-only repair or strict coverage proof"

# Dedicated second PostgreSQL18 cluster, not a schema inside the first
# test cluster. Its FI database starts with just the genuine canonical
# migration graph; the one-shot C1 governed offline installer must prove
# full atomic rollback, then installation and a rejected repeated install.
offline_data="$base/offline-pgdata"
offline_socket="$base/offline-socket"
offline_log="$base/offline-postgres.log"
mkdir -m 0700 "$offline_data" "$offline_socket" ||
  fail "allocate separate disposable offline governed SQL cluster"
chown postgres:postgres "$offline_data" "$offline_socket"
su -m postgres -c "/usr/local/bin/initdb -D '$offline_data' -A trust --locale=C --encoding=UTF8 --no-instructions" ||
  fail "initialize separate offline governed SQL database"
su -m postgres -c "/usr/local/bin/pg_ctl -D '$offline_data' -l '$offline_log' -o '-h 127.0.0.1 -k $offline_socket -p 5434 -c fsync=on -c synchronous_commit=on -c full_page_writes=on' -w start" ||
  { cat "$offline_log" >&2 || :; fail "start separate offline governed SQL PostgreSQL18"; }
offline_started=1
psql -X -w -h "$offline_socket" -p 5434 -U postgres -d postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE fi_c1_schema_test WITH LOGIN SUPERUSER;
CREATE DATABASE fi OWNER fi_c1_schema_test;
SQL

# Exercise exactly the archive-verification shape used by the C220 FI-only
# reset in a DISPOSABLE FreeBSD PostgreSQL 18 fixture (no C220 access).
archive="$base/fi-stdin-archive.dump"
list="$base/fi-stdin-archive.list"
pg_dump -Fc -h "$offline_socket" -p 5434 -U postgres -d fi > "$archive" ||
  fail "create disposable FI-only archive for reset backup regression"
[ -s "$archive" ] || fail "disposable FI-only archive empty"
pg_restore -l < "$archive" > "$list" ||
  fail "pg_restore stdin catalogue regression"
[ -s "$list" ] || fail "pg_restore stdin catalogue empty"
pg_restore -f /dev/null < "$archive" ||
  fail "pg_restore stdin payload verification regression"

export FI_C1_CI_OFFLINE_INSTALL_APPROVED=ISOLATED_SECOND_PG18_CLUSTER_ONLY
export FI_C1_CI_OFFLINE_INSTALL_DSN="host=$offline_socket port=5434 dbname=fi user=fi_c1_schema_test sslmode=disable"
go test -tags 'fi_c1_sor_dev fi_c1_schema_pg_integration' -count=1 \
  -run '^TestC1GovernedPendingOfflineInstallerFreshPostgres18$' \
  -v ./internal/recordingest ||
  fail "governed existing-SoR offline Pending and publisher role install, rollback or idempotence"
unset FI_C1_CI_OFFLINE_INSTALL_APPROVED FI_C1_CI_OFFLINE_INSTALL_DSN

# Exercise the exact C220 0016 transaction SQL, never its physical-host
# execution path. The fixture above contains original canonical evidence.
# Reconstruct its 0015 index layout, apply 0016, test rejected mixed/drifted
# states, restore the old indexes, and compare evidence and constraints.
[ "$offline_started" = 1 ] || fail "0016 test requires disposable offline cluster"
case "$offline_socket" in /var/tmp/fi-c1-pg18-vm.*/offline-socket) ;; *) fail "unsafe 0016 fixture socket";; esac
migration_script=../tools/deployment/freebsd/operations/fi_c1_c220_apply_redundant_ingest_indexes_0016.sh
sh "$migration_script" --print-apply-sql > "$base/0016-apply.sql"
sh "$migration_script" --print-rollback-sql > "$base/0016-rollback.sql"
pg0016(){ psql -X -w -At -h "$offline_socket" -p 5434 -U fi_c1_schema_test -d fi -v ON_ERROR_STOP=1 "$@"; }
[ "$(pg0016 -c "SELECT current_user='fi_c1_schema_test' AND current_database()='fi' AND inet_server_addr() IS NULL AND current_setting('server_version_num')::int BETWEEN 180000 AND 189999")" = t ] || fail "0016 fixture identity mismatch"
index_count(){ pg0016 -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relname IN ('ingest_journal_attempt_idx','usn_volume_change_interval_idx')"; }
evidence0016(){
 pg0016 -c "SELECT 'generation:'||row_to_json(g)::text FROM fi.recorded_generation g ORDER BY g.recorded_generation_id;
 SELECT 'journal:'||row_to_json(j)::text FROM fi.ingest_journal j ORDER BY j.ingest_journal_id;
 SELECT n.nspname||'.'||t.relname||'.'||c.conname||':'||pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname IN ('fi','fi_c1_pending') ORDER BY n.nspname,t.relname,c.conname;"
}
evidence0016 > "$base/0016-original.txt"
[ "$(index_count)" = 0 ] || fail "fresh 0016 schema unexpectedly has redundant indexes"
pg0016 -f "$base/0016-rollback.sql" || fail "reconstruct exact prior 0015 indexes"
[ "$(index_count)" = 4 ] || fail "0015 rollback index count"
pg0016 -f "$base/0016-apply.sql" || fail "exact offline 0016 migration guard or DDL"
[ "$(index_count)" = 0 ] || fail "0016 retained redundant indexes"
if pg0016 -f "$base/0016-apply.sql";then fail "0016 repeated application unexpectedly passed";fi
pg0016 -f "$base/0016-rollback.sql" || fail "0016 rollback SQL"
[ "$(index_count)" = 4 ] || fail "0016 rollback missing indexes"
# Wrong same-name index must fail before any other index can be dropped.
pg0016 -c "DROP INDEX fi_c1_pending.ingest_journal_attempt_idx; CREATE INDEX ingest_journal_attempt_idx ON fi_c1_pending.ingest_journal(event_sequence,attempt_id);" || fail "create drifted index fixture"
if pg0016 -f "$base/0016-apply.sql";then fail "0016 accepted drifted index";fi
[ "$(index_count)" = 4 ] || fail "rejected 0016 partially dropped indexes"
pg0016 -c "DROP INDEX fi_c1_pending.ingest_journal_attempt_idx; CREATE INDEX ingest_journal_attempt_idx ON fi_c1_pending.ingest_journal(attempt_id,event_sequence);" || fail "restore original index fixture"
pg0016 -f "$base/0016-apply.sql" || fail "0016 final exact migration"
evidence0016 > "$base/0016-final.txt"
cmp -s "$base/0016-original.txt" "$base/0016-final.txt" || fail "0016 changed original evidence or constraints"
echo "FI 0016 NATIVE PG18 PASS exact_sql=true rollback=true drift_rejected=true original_evidence_preserved=true C220_untouched=true"
migration_script=../tools/deployment/freebsd/operations/fi_c1_c220_apply_scoped_history_0017.sh
sh "$migration_script" --print-apply-sql > "$base/0017-apply.sql"
sh "$migration_script" --print-rollback-sql > "$base/0017-rollback.sql"
sh "$migration_script" --print-verify-sql > "$base/0017-verify.sql"
pg0016 -f "$base/0017-verify.sql" || fail "fresh 0017 history index definitions"
pg0016 -f "$base/0017-rollback.sql" || fail "0017 rollback"
pg0016 -f "$base/0017-apply.sql" || fail "0017 exact offline apply"
if pg0016 -f "$base/0017-apply.sql";then fail "0017 repeated application passed";fi
pg0016 -c "DROP INDEX fi_c1_pending.usn_scoped_capture_history_idx; CREATE INDEX usn_scoped_capture_history_idx ON fi_c1_pending.usn_scoped_capture(ntfs_volume_id,journal_id);" || fail "0017 drift fixture"
if pg0016 -f "$base/0017-rollback.sql";then fail "0017 rollback accepted drift";fi
[ "$(pg0016 -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relname='usn_scoped_capture_history_idx'")" = 2 ] || fail "0017 partially dropped index"
pg0016 -c "DROP INDEX fi_c1_pending.usn_scoped_capture_history_idx; CREATE INDEX usn_scoped_capture_history_idx ON fi_c1_pending.usn_scoped_capture(ntfs_volume_id,governed_scope_id,journal_id,next_usn,start_usn);" || fail "restore 0017 index fixture"
pg0016 -f "$base/0017-verify.sql" || fail "0017 final exact catalog"
evidence0016 > "$base/0017-final.txt"
cmp -s "$base/0016-original.txt" "$base/0017-final.txt" || fail "0017 changed original evidence or constraints"
echo "FI 0017 NATIVE PG18 PASS exact_sql=true rollback=true drift_rejected=true original_evidence_preserved=true C220_untouched=true"
su -m postgres -c "/usr/local/bin/pg_ctl -D '$offline_data' -m immediate -w stop" ||
  fail "stop separate offline SQL fixture"
offline_started=0

echo "FI C1 NATIVE FREEBSD PG18 PASS partial_powerloss_reconciliation=true real_postgresql_immediate_stop=true signed_crash_typed_replay=true accepted_exactly_once=true governed_offline_installer=true governed_atomic_rollback=true private_schema_atomic_rollback=true fsync=true synchronous_commit=true full_page_writes=true C220_untouched=true"
