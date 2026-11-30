#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI unreleased v1, C220: controlled C1-only executable cutover.
# Preserves signed receiver custody, cache, PostgreSQL, telemetry and receipts.
# Never invokes the obsolete EMPTY-SQL/READY-purge development reset scripts.
# --audit: read-only. --execute: binary replacement, optional service restart.
set -eu
umask 077
fail(){ echo "FI V1 C220 C1 CUTOVER STOP: $*" >&2; exit 1; }
say(){ echo "===== $* ====="; }
[ "$#" -eq 2 ] || fail "usage: --audit|--execute <exact-backend-usn-commit>"
case "$1" in
 --audit) MODE=audit ;;
 --execute)
  [ "${FI_DEV_C1_DEPLOY_APPROVED:-}" = INSTALL_C1_REVIEWED_BACKEND ] ||
   fail "FI_DEV_C1_DEPLOY_APPROVED=INSTALL_C1_REVIEWED_BACKEND required"
  MODE=execute ;;
 *) fail "usage: --audit|--execute <exact-backend-usn-commit>" ;;
esac
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = FreeBSD ] &&
[ "$(hostname -s)" = c220 ] || fail "physical root@c220 only"

PIN=$2
printf '%s\n' "$PIN" | grep -Eq '^[0-9a-f]{40}
SOR=/fast/jails/roots/fi-sor
BIN=$SOR/usr/local/sbin/fi-c1-sor-live
CANDIDATE=$STAGE/fi-c1-sor-local
MANIFEST=$STAGE/BUILD-MANIFEST.txt
BACKUP_BASE=/home/jwood
READY=/work/fi-c220-20261114/custody/ready
pg(){ jexec -U postgres fi-sor psql -X -w -At -v ON_ERROR_STOP=1 \
 -h /var/db/fi/sor/run -p 5432 -d fi -c "$1"; }
hash_is(){ [ -f "$1" ] && [ ! -L "$1" ] &&
 [ "$(sha256 -q "$1")" = "$2" ] || fail "SHA-256 mismatch $1"; }

say "VERIFY EXACT HOST AND JAILS"
jls -j fi-sor >/dev/null || fail "fi-sor jail not running"
jls -j fi-receiver >/dev/null || fail "fi-receiver jail not running"
[ -f "$CANDIDATE" ] && [ -x "$CANDIDATE" ] && [ ! -L "$CANDIDATE" ] ||
 fail "stage candidate missing/non-executable/symlink"
[ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || fail "build manifest missing"
[ -f "$BIN" ] && [ -x "$BIN" ] && [ ! -L "$BIN" ] ||
 fail "installed C1 executable missing/non-executable/symlink"
grep -Fx "FI_BACKEND_BRANCH=backend-usn" "$MANIFEST" >/dev/null ||
 fail "branch differs from backend-usn"
grep -Fx "FI_BACKEND_COMMIT=$PIN" "$MANIFEST" >/dev/null ||
 fail "build is not exact CI-reviewed commit"
grep -Fx 'BUILD_ONLY=true' "$MANIFEST" >/dev/null ||
 fail "not a governed offline build"
grep -Fx 'SERVICES_STARTED=false' "$MANIFEST" >/dev/null ||
 fail "build unexpectedly started services"
expected=$(sed -n 's/^SHA256_fi-c1-sor-local=//p' "$MANIFEST")
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' ||
 fail "bad C1 SHA in build manifest"
[ "$(grep -c '^SHA256_fi-c1-sor-local=' "$MANIFEST")" = 1 ] ||
 fail "C1 SHA manifest field duplicated"
hash_is "$CANDIDATE" "$expected"
old=$(sha256 -q "$BIN")
echo "PIN=$PIN"
echo "CANDIDATE_SHA256=$expected"
echo "INSTALLED_SHA256=$old"
[ "$old" != "$expected" ] || fail "this exact C1 binary is already installed"

say "VERIFY EXISTING SIGNED EVIDENCE BOUNDARIES"
[ -d "$READY" ] && [ ! -L "$READY" ] || fail "READY root missing"
[ -d /work/fi-c220-20261114/custody/generation ] ||
 fail "original sender signed custody missing"
[ -d /work/fi-c220-20261114/custody/recorded ] ||
 fail "original recorder receipts missing"
[ "$(pg "SHOW data_directory")" = /var/db/fi/sor/postgres ] ||
 fail "unexpected PostgreSQL data directory"
[ "$(pg "SHOW server_version_num" | cut -c 1-2)" = 18 ] ||
 fail "expected PostgreSQL 18"
echo "PRE_CUTOVER_EVIDENCE_COUNTS:"
pg "BEGIN READ ONLY;
SELECT 'source_records='||count(*) FROM fi.source_record;
SELECT 'accepted_journal_events='||count(*) FROM fi.ingest_journal WHERE outcome='Accepted';
SELECT 'pending_generations='||count(*) FROM fi_c1_pending.generation_control;
COMMIT;" || fail "read-only evidence query failed"
# Do not edit/require zero rows, delete READY markers or alter receiver trust.

say "VERIFY C1 SERVICE OWNERSHIP"
jexec fi-sor test -x /usr/local/libexec/fi-c1-sor-live-run ||
 fail "expected C1 launcher missing"
if jexec fi-sor service fi_c1_sor_local onestatus >/dev/null 2>&1;then
 fail "obsolete alternative C1 service is running"
fi
if jexec fi-sor service fi_c1_sor_live onestatus >/dev/null 2>&1;then
 was_running=yes
else
 was_running=no
fi
echo "C1_WAS_RUNNING=$was_running"
if [ "$MODE" = audit ];then
 echo "FI V1 C1 CUTOVER AUDIT PASS read_only=true custody_preserved=true"
 exit 0
fi

say "MAKE NON-DESTRUCTIVE ROLLBACK COPY BEFORE STOP"
stamp=$(date -u '+%Y%m%dT%H%M%SZ')
BACKUP=$BACKUP_BASE/fi-v1-c1-$SHORT-pre-$stamp
[ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] ||
 fail "rollback directory already exists"
mkdir -m 0700 "$BACKUP" || fail "could not create rollback directory"
cp -p "$BIN" "$BACKUP/fi-c1-sor-live.original" ||
 fail "cannot copy rollback executable"
hash_is "$BACKUP/fi-c1-sor-live.original" "$old"
cp -p "$MANIFEST" "$BACKUP/new-build-manifest.txt"
printf 'original_c1_sha256=%s\nnew_c1_sha256=%s\nnew_commit=%s\n' \
 "$old" "$expected" "$PIN" > "$BACKUP/cutover-evidence.txt"

say "QUIESCE ONLY C1, LEAVING RECEIVER AND POSTGRESQL RUNNING"
if [ "$was_running" = yes ];then
 jexec fi-sor service fi_c1_sor_live onestop ||
 fail "C1 did not stop; original binary unchanged"
fi
if jexec fi-sor service fi_c1_sor_live onestatus >/dev/null 2>&1;then
 fail "C1 still reports running; original binary unchanged"
fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then
 fail "C1 process remains; original binary unchanged"
fi

say "ATOMIC INSTALL WITH EXACT SHA256"
next=$(mktemp "$BIN.install.XXXXXXXX") ||
 fail "cannot create executable staging file"
install -o root -g wheel -m 0555 "$CANDIDATE" "$next" ||
 fail "cannot copy candidate executable"
hash_is "$next" "$expected"
mv -f "$next" "$BIN" || fail "atomic rename failed; leave C1 stopped"
hash_is "$BIN" "$expected"

say "READ-ONLY CONFIGURED C1 PREFLIGHT BEFORE START"
if ! jexec -U fi-sor fi-sor env FI_C1_LIVE_PREFLIGHT=YES \
 /usr/local/libexec/fi-c1-sor-live-run;then
 echo "FI C1 PRE-FLIGHT FAILED: returning original binary; keeping C1 STOPPED" >&2
 rollback_tmp=$(mktemp "$BIN.rollback.XXXXXXXX") ||
 fail "cannot create rollback tempfile"
 install -o root -g wheel -m 0555 "$BACKUP/fi-c1-sor-live.original" "$rollback_tmp" ||
 fail "cannot restore original executable"
 hash_is "$rollback_tmp" "$old"
 mv -f "$rollback_tmp" "$BIN" || fail "rollback atomic rename failed"
 hash_is "$BIN" "$old"
 fail "new executable not activated; inspected rollback is available at $BACKUP"
fi

say "RESTORE ORIGINAL SERVICE RUN STATE"
if [ "$was_running" = yes ];then
 jexec fi-sor service fi_c1_sor_live onestart ||
 fail "C1 start failed; do not attempt acceptance-only recovery"
 jexec fi-sor service fi_c1_sor_live onestatus ||
 fail "C1 did not report running after restart"
else
 echo "C1 previously stopped; preserving that state (no unapproved startup)"
fi
echo "FI V1 C220 C1 CUTOVER PASS new_sha256=$expected rollback=$BACKUP"
echo "Receiver, signed custody, READY, PostgreSQL and telemetry were not manually changed."
echo "Post-start source/typed/A-B/Accepted audit is required before calling recovery complete."
 ||
 fail "expected exact 40-character reviewed backend-usn SHA"
SHORT=$(printf '%s' "$PIN" | cut -c 1-8)
STAGE=/fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-$SHORT
SOR=/fast/jails/roots/fi-sor
BIN=$SOR/usr/local/sbin/fi-c1-sor-live
CANDIDATE=$STAGE/fi-c1-sor-local
MANIFEST=$STAGE/BUILD-MANIFEST.txt
BACKUP_BASE=/home/jwood
READY=/work/fi-c220-20261114/custody/ready
pg(){ jexec -U postgres fi-sor psql -X -w -At -v ON_ERROR_STOP=1 \
 -h /var/db/fi/sor/run -p 5432 -d fi -c "$1"; }
hash_is(){ [ -f "$1" ] && [ ! -L "$1" ] &&
 [ "$(sha256 -q "$1")" = "$2" ] || fail "SHA-256 mismatch $1"; }

say "VERIFY EXACT HOST AND JAILS"
jls -j fi-sor >/dev/null || fail "fi-sor jail not running"
jls -j fi-receiver >/dev/null || fail "fi-receiver jail not running"
[ -f "$CANDIDATE" ] && [ -x "$CANDIDATE" ] && [ ! -L "$CANDIDATE" ] ||
 fail "stage candidate missing/non-executable/symlink"
[ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || fail "build manifest missing"
[ -f "$BIN" ] && [ -x "$BIN" ] && [ ! -L "$BIN" ] ||
 fail "installed C1 executable missing/non-executable/symlink"
grep -Fx "FI_BACKEND_BRANCH=backend-usn" "$MANIFEST" >/dev/null ||
 fail "branch differs from backend-usn"
grep -Fx "FI_BACKEND_COMMIT=$PIN" "$MANIFEST" >/dev/null ||
 fail "build is not exact CI-reviewed commit"
grep -Fx 'BUILD_ONLY=true' "$MANIFEST" >/dev/null ||
 fail "not a governed offline build"
grep -Fx 'SERVICES_STARTED=false' "$MANIFEST" >/dev/null ||
 fail "build unexpectedly started services"
expected=$(sed -n 's/^SHA256_fi-c1-sor-local=//p' "$MANIFEST")
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' ||
 fail "bad C1 SHA in build manifest"
[ "$(grep -c '^SHA256_fi-c1-sor-local=' "$MANIFEST")" = 1 ] ||
 fail "C1 SHA manifest field duplicated"
hash_is "$CANDIDATE" "$expected"
old=$(sha256 -q "$BIN")
echo "PIN=$PIN"
echo "CANDIDATE_SHA256=$expected"
echo "INSTALLED_SHA256=$old"
[ "$old" != "$expected" ] || fail "this exact C1 binary is already installed"

say "VERIFY EXISTING SIGNED EVIDENCE BOUNDARIES"
[ -d "$READY" ] && [ ! -L "$READY" ] || fail "READY root missing"
[ -d /work/fi-c220-20261114/custody/generation ] ||
 fail "original sender signed custody missing"
[ -d /work/fi-c220-20261114/custody/recorded ] ||
 fail "original recorder receipts missing"
[ "$(pg "SHOW data_directory")" = /var/db/fi/sor/postgres ] ||
 fail "unexpected PostgreSQL data directory"
[ "$(pg "SHOW server_version_num" | cut -c 1-2)" = 18 ] ||
 fail "expected PostgreSQL 18"
echo "PRE_CUTOVER_EVIDENCE_COUNTS:"
pg "BEGIN READ ONLY;
SELECT 'source_records='||count(*) FROM fi.source_record;
SELECT 'accepted_journal_events='||count(*) FROM fi.ingest_journal WHERE outcome='Accepted';
SELECT 'pending_generations='||count(*) FROM fi_c1_pending.generation_control;
COMMIT;" || fail "read-only evidence query failed"
# Do not edit/require zero rows, delete READY markers or alter receiver trust.

say "VERIFY C1 SERVICE OWNERSHIP"
jexec fi-sor test -x /usr/local/libexec/fi-c1-sor-live-run ||
 fail "expected C1 launcher missing"
if jexec fi-sor service fi_c1_sor_local onestatus >/dev/null 2>&1;then
 fail "obsolete alternative C1 service is running"
fi
if jexec fi-sor service fi_c1_sor_live onestatus >/dev/null 2>&1;then
 was_running=yes
else
 was_running=no
fi
echo "C1_WAS_RUNNING=$was_running"
if [ "$MODE" = audit ];then
 echo "FI V1 C1 CUTOVER AUDIT PASS read_only=true custody_preserved=true"
 exit 0
fi

say "MAKE NON-DESTRUCTIVE ROLLBACK COPY BEFORE STOP"
stamp=$(date -u '+%Y%m%dT%H%M%SZ')
BACKUP=$BACKUP_BASE/fi-v1-c1-0dbdd953-pre-$stamp
[ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] ||
 fail "rollback directory already exists"
mkdir -m 0700 "$BACKUP" || fail "could not create rollback directory"
cp -p "$BIN" "$BACKUP/fi-c1-sor-live.original" ||
 fail "cannot copy rollback executable"
hash_is "$BACKUP/fi-c1-sor-live.original" "$old"
cp -p "$MANIFEST" "$BACKUP/new-build-manifest.txt"
printf 'original_c1_sha256=%s\nnew_c1_sha256=%s\nnew_commit=%s\n' \
 "$old" "$expected" "$PIN" > "$BACKUP/cutover-evidence.txt"

say "QUIESCE ONLY C1, LEAVING RECEIVER AND POSTGRESQL RUNNING"
if [ "$was_running" = yes ];then
 jexec fi-sor service fi_c1_sor_live onestop ||
 fail "C1 did not stop; original binary unchanged"
fi
if jexec fi-sor service fi_c1_sor_live onestatus >/dev/null 2>&1;then
 fail "C1 still reports running; original binary unchanged"
fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then
 fail "C1 process remains; original binary unchanged"
fi

say "ATOMIC INSTALL WITH EXACT SHA256"
next=$(mktemp "$BIN.install.XXXXXXXX") ||
 fail "cannot create executable staging file"
install -o root -g wheel -m 0555 "$CANDIDATE" "$next" ||
 fail "cannot copy candidate executable"
hash_is "$next" "$expected"
mv -f "$next" "$BIN" || fail "atomic rename failed; leave C1 stopped"
hash_is "$BIN" "$expected"

say "READ-ONLY CONFIGURED C1 PREFLIGHT BEFORE START"
if ! jexec -U fi-sor fi-sor env FI_C1_LIVE_PREFLIGHT=YES \
 /usr/local/libexec/fi-c1-sor-live-run;then
 echo "FI C1 PRE-FLIGHT FAILED: returning original binary; keeping C1 STOPPED" >&2
 rollback_tmp=$(mktemp "$BIN.rollback.XXXXXXXX") ||
 fail "cannot create rollback tempfile"
 install -o root -g wheel -m 0555 "$BACKUP/fi-c1-sor-live.original" "$rollback_tmp" ||
 fail "cannot restore original executable"
 hash_is "$rollback_tmp" "$old"
 mv -f "$rollback_tmp" "$BIN" || fail "rollback atomic rename failed"
 hash_is "$BIN" "$old"
 fail "new executable not activated; inspected rollback is available at $BACKUP"
fi

say "RESTORE ORIGINAL SERVICE RUN STATE"
if [ "$was_running" = yes ];then
 jexec fi-sor service fi_c1_sor_live onestart ||
 fail "C1 start failed; do not attempt acceptance-only recovery"
 jexec fi-sor service fi_c1_sor_live onestatus ||
 fail "C1 did not report running after restart"
else
 echo "C1 previously stopped; preserving that state (no unapproved startup)"
fi
echo "FI V1 C220 C1 CUTOVER PASS new_sha256=$expected rollback=$BACKUP"
echo "Receiver, signed custody, READY, PostgreSQL and telemetry were not manually changed."
echo "Post-start source/typed/A-B/Accepted audit is required before calling recovery complete."
