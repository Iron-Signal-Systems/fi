#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 DEV: offline matched receiver/C1 and normalized 0018 installation.
# No evidence reset, READY cleanup, rc configuration edit or service start.
# Operator must separately quiesce both services and authorize installation.
set -eu
umask 077
fail(){ echo "FI V1 MATCHED CUTOVER STOP: $*" >&2; exit 1; }
[ "$#" -ge 2 ] || fail "usage: --audit <commit> | --install <commit> <receiver-sha256> <c1-sha256>"
case "$1" in
 --audit) [ "$#" -eq 2 ] || fail "audit takes one commit"; mode=audit;;
 --install) [ "$#" -eq 4 ] || fail "install requires independently approved binary digests"
  [ "${FI_DEV_MATCHED_DEPLOY_APPROVED:-}" = INSTALL_REVIEWED_MATCHED_BACKEND_OFFLINE ] ||
   fail "explicit offline matched deployment authorization required"
  mode=install;;
 *) fail "unknown operation";;
esac
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" -eq 0 ] ||
 fail "physical FreeBSD root@c220 only"
pin=$2
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{40}$' || fail "full commit required"
short=$(printf '%s' "$pin" | cut -c1-8)
stage=/fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-$short
receiver=/fast/jails/roots/fi-receiver
sor=/fast/jails/roots/fi-sor
rbin=$receiver/usr/local/sbin/fi-receiver
sbin=$sor/usr/local/sbin/fi-c1-sor-live
launcher=$sor/usr/local/libexec/fi-c1-sor-live-run
manifest=$stage/BUILD-MANIFEST.txt
custody=/work/fi-c220-20261114/custody
pg(){ jexec -U postgres fi-sor /usr/local/bin/psql -X -w -At -v ON_ERROR_STOP=1 -P pager=off -h /var/db/fi/sor/run -p 5432 -d fi "$@"; }
hash_is(){
 [ -f "$1" ] && [ ! -L "$1" ] && [ "$(sha256 -q "$1")" = "$2" ] || fail "checksum mismatch $1"
}
field(){
 [ "$(grep -c "^$1=" "$manifest")" = 1 ] || fail "missing/duplicate manifest field $1"
 sed -n "s/^$1=//p" "$manifest"
}
offline(){
 for jail in fi-receiver fi-sor;do jls -j "$jail" >/dev/null || fail "missing jail $jail";done
 for spec in "fi-receiver fi_receiver" "fi-sor fi_c1_sor_live" "fi-sor fi_c1_sor_local";do
  set -- $spec
  if jexec "$1" service "$2" onestatus >/dev/null 2>&1;then fail "$2 running";fi
 done
 if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1 ||
    jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then
  fail "live backend process remains"
 fi
}
offline
[ -f "$manifest" ] && [ ! -L "$manifest" ] || fail "missing build manifest"
[ "$(field FI_BACKEND_BRANCH)" = backend-usn ] || fail "reviewed backend-usn integration checkout required"
[ "$(field FI_BACKEND_COMMIT)" = "$pin" ] || fail "staged commit mismatch"
[ "$(field BUILD_ONLY)" = true ] && [ "$(field SERVICES_STARTED)" = false ] &&
 [ "$(field C220_SO_R_UNCHANGED)" = true ] || fail "stage not build-only"
rnew=$(field SHA256_fi-receiver)
snew=$(field SHA256_fi-c1-sor-local)
lnew=$(field SHA256_fi-c1-sor-live-run)
anew=$(field SHA256_0018-apply.sql)
bnew=$(field SHA256_0018-rollback.sql)
for digest in "$rnew" "$snew" "$lnew" "$anew" "$bnew";do printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$' || fail "bad binary digest";done
hash_is "$stage/fi-receiver" "$rnew"
hash_is "$stage/fi-c1-sor-local" "$snew"
hash_is "$stage/fi-c1-sor-live-run" "$lnew"
hash_is "$stage/0018-apply.sql" "$anew"
hash_is "$stage/0018-rollback.sql" "$bnew"
sh -n "$stage/fi-c1-sor-live-run" || fail "invalid launcher syntax"
for bin in "$rbin" "$sbin" "$launcher";do [ -f "$bin" ] && [ ! -L "$bin" ] && [ -x "$bin" ] || fail "invalid installed executable";done
rold=$(sha256 -q "$rbin")
sold=$(sha256 -q "$sbin")
lold=$(sha256 -q "$launcher")
[ "$rold" != "$rnew" ] || [ "$sold" != "$snew" ] || fail "both candidates already installed"
grep -Fq 'BINARY="/usr/local/sbin/fi-receiver"' "$receiver/usr/local/libexec/fi-receiver-supervisor" || fail "receiver launcher mismatch"
grep -Fq 'exec /usr/local/sbin/fi-c1-sor-live' "$sor/usr/local/libexec/fi-c1-sor-live-run" || fail "C1 launcher mismatch"
for dir in generation recorded ready verified-cache;do
 [ -d "$custody/$dir" ] && [ ! -L "$custody/$dir" ] || fail "custody boundary missing: $dir"
done
[ "$(pg -c "SELECT current_database()='fi' AND current_user='postgres' AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
 AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
 AND current_setting('data_directory')='/var/db/fi/sor/postgres'")" = t ] || fail "unexpected FI database"
[ "$(pg -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relname IN ('ingest_journal_attempt_idx','usn_volume_change_interval_idx')")" = 0 ] || fail "0016 not applied in both schemas"
[ "$(pg -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relkind='r' AND c.relname IN ('ingest_journal','usn_volume_change')")" = 4 ] || fail "missing required schema tables"
# The exact additive 0017 definition must exist in both schemas.
ops=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
history_verify=$(sh "$ops/fi_c1_c220_apply_scoped_history_0017.sh" --print-verify-sql) || fail "0017 SQL generator failed"
[ -n "$history_verify" ] || fail "0017 empty verification SQL"
printf '%s\n' "$history_verify" | pg >/dev/null || fail "0017 catalog check failed"
inventory(){
 # Names and counts only: never move, open or delete signed custody.
 for dir in generation recorded ready verified-cache;do
  printf '%s names_sha256=' "$dir"
  find "$custody/$dir" -type f -print | LC_ALL=C sort | sha256 -q
 done
 pg -c "BEGIN READ ONLY;
 SELECT 'canonical_generations='||count(*) FROM fi.recorded_generation;
 SELECT 'canonical_records='||count(*) FROM fi.source_record;
 SELECT 'canonical_journal='||count(*) FROM fi.ingest_journal;
 SELECT 'pending_generations='||count(*) FROM fi_c1_pending.generation_control;
 COMMIT;"
}
echo "PIN=$pin"
echo "RECEIVER_OLD_SHA256=$rold RECEIVER_NEW_SHA256=$rnew"
echo "C1_OLD_SHA256=$sold C1_NEW_SHA256=$snew"
if [ "$mode" = audit ];then
 inventory
 echo "FI MATCHED CUTOVER AUDIT PASS read_only=true services_offline=true"
 exit 0
fi
[ "$3" = "$rnew" ] && [ "$4" = "$snew" ] || fail "independently approved binary digests mismatch"
backup=/home/jwood/fi-v1-matched-$short-pre-$(date -u '+%Y%m%dT%H%M%SZ')
mkdir -m 0700 "$backup" || fail "cannot create private rollback directory"
cp -p "$rbin" "$backup/fi-receiver.original"
cp -p "$sbin" "$backup/fi-c1-sor-live.original"
cp -p "$launcher" "$backup/fi-c1-sor-live-run.original"
cp -p "$stage/0018-apply.sql" "$backup/0018-apply.sql"
cp -p "$stage/0018-rollback.sql" "$backup/0018-rollback.sql"
hash_is "$backup/fi-c1-sor-live-run.original" "$lold"
hash_is "$backup/0018-apply.sql" "$anew"
hash_is "$backup/0018-rollback.sql" "$bnew"
hash_is "$backup/fi-receiver.original" "$rold"
hash_is "$backup/fi-c1-sor-live.original" "$sold"
cp -p "$manifest" "$backup/new-build-manifest.txt"
printf 'commit=%s\nreceiver_old=%s\nreceiver_new=%s\nc1_old=%s\nc1_new=%s\n' "$pin" "$rold" "$rnew" "$sold" "$snew" > "$backup/cutover-evidence.txt"
inventory > "$backup/pre-install-inventory.txt"
# Prepare both replacements before changing either service executable.
rtmp=$(mktemp "$rbin.install.XXXXXXXX")
stmp=$(mktemp "$sbin.install.XXXXXXXX")
ltmp=$(mktemp "$launcher.install.XXXXXXXX")
install -o root -g wheel -m 0555 "$stage/fi-c1-sor-live-run" "$ltmp"
hash_is "$ltmp" "$lnew"
install -o root -g wheel -m 0555 "$stage/fi-receiver" "$rtmp"
install -o root -g wheel -m 0555 "$stage/fi-c1-sor-local" "$stmp"
hash_is "$rtmp" "$rnew"
hash_is "$stmp" "$snew"
offline
hash_is "$rbin" "$rold"
hash_is "$sbin" "$sold"
hash_is "$launcher" "$lold"
# A cross-jail two-file rename cannot be one filesystem transaction.
# Durable backups and an armed rollback trap cover normal failure/signals.
# After host/power failure, inspect both hashes before any service start.
rollback(){
 dest=$1; src=$2; digest=$3
 tmp=$(mktemp "$dest.rollback.XXXXXXXX") || return 1
 cp -p "$src" "$tmp" && [ "$(sha256 -q "$tmp")" = "$digest" ] &&
 mv -f "$tmp" "$dest" && [ "$(sha256 -q "$dest")" = "$digest" ]
}
armed=yes
migration=not_started
finish(){
 status=$?
 trap - 0 1 2 3 15
 if [ "$armed" = yes ];then
  echo "FI MATCHED CUTOVER FAILED: restoring both previous executables, keeping services offline" >&2
  if [ "$migration" = applied ];then
   if ! pg < "$backup/0018-rollback.sql";then
    echo "FI 0018 REVERSE FAILED: keep services offline; inspect catalog before restoring binaries" >&2
    exit 91
   fi
  elif [ "$migration" = uncertain ];then
   echo "FI 0018 outcome uncertain: keep matched binaries and services offline; inspect catalog" >&2
   exit 92
  fi
  rollback "$rbin" "$backup/fi-receiver.original" "$rold" || status=90
  rollback "$sbin" "$backup/fi-c1-sor-live.original" "$sold" || status=90
  rollback "$launcher" "$backup/fi-c1-sor-live-run.original" "$lold" || status=90
  echo "Inspect rollback package $backup before ANY service start." >&2
  [ "$status" -ne 0 ] || status=1
 fi
 exit "$status"
}
trap finish 0
trap 'exit 129' 1
trap 'exit 130' 2
trap 'exit 131' 3
trap 'exit 143' 15
mv -f "$rtmp" "$rbin"
mv -f "$stmp" "$sbin"
mv -f "$ltmp" "$launcher"
hash_is "$launcher" "$lnew"
hash_is "$rbin" "$rnew"
hash_is "$sbin" "$snew"
# Only after matched files are installed, apply the exact staged migration.
# An uncertain SQL outcome cannot trigger a blind old-binary restore.
migration=uncertain
pg < "$backup/0018-apply.sql" || fail "0018 failed or uncertain"
migration=applied
# Read-only identity/configuration verification; no receipt recovery or replay.
trust=$(jexec -U fi-receiver fi-receiver /usr/local/sbin/fi-receiver trust status) || fail "receiver trust status failed"
printf '%s\n' "$trust" | grep -Eq '^Trust state[[:space:]]+READY$' || fail "receiver trust not READY"
jexec -U fi-sor fi-sor env FI_C1_LIVE_PREFLIGHT=YES /usr/local/libexec/fi-c1-sor-live-run || fail "C1 configured preflight failed"
offline
inventory > "$backup/post-install-inventory.txt"
cmp -s "$backup/pre-install-inventory.txt" "$backup/post-install-inventory.txt" || fail "custody names or SQL inventory changed during offline installation"
armed=no
echo "FI MATCHED CUTOVER PASS commit=$pin rollback=$backup services_started=false schema=0018 launcher_updated=true"
echo "Separate reviewed startup and physical C220 performance acceptance required."
