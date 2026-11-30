#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 development C220 runtime preparation for fresh ISS-FS-22B acceptance.
# No service starts, database writes, custody deletes, READY replay or snapshots.
# --audit is read-only. --prepare is explicitly authorized and one-shot.
set -eu
umask 077
fail(){ echo "FI V1 RUNTIME STOP: $*" >&2; exit 1; }
say(){ echo "===== $* ====="; }

[ "$#" -eq 1 ] || fail "usage: --audit|--prepare"
case "$1" in
  --audit) MODE=audit ;;
  --prepare)
    [ "${FI_DEV_RUNTIME_APPROVED:-}" = "AUTHORIZE_FI_V1_0010_RUNTIME_PREPARE" ] ||
      fail "FI_DEV_RUNTIME_APPROVED=AUTHORIZE_FI_V1_0010_RUNTIME_PREPARE required"
    MODE=prepare ;;
  *) fail "usage: --audit|--prepare" ;;
esac
[ "$(id -u)" = 0 ] && [ "$(hostname -s)" = c220 ] &&
[ "$(uname -s)" = FreeBSD ] || fail "physical root@c220 FreeBSD required"

TAG=fi-v1-22b-20261130
DEV=/home/jwood/fi-backend-usn-test.ooM1p2Xc/source
STAGE=/fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-6dd06c8
RECEIVER=/fast/jails/roots/fi-receiver
SOR=/fast/jails/roots/fi-sor
R_BIN=$RECEIVER/usr/local/sbin/fi-receiver
S_BIN=$SOR/usr/local/sbin/fi-c1-sor-live
R_CONF=$RECEIVER/etc/rc.conf.d/fi_receiver
S_CONF=$SOR/etc/rc.conf.d/fi_c1_sor
SL_CONF=$SOR/etc/rc.conf.d/fi_c1_sor_live
BACKUP=/home/jwood/fi-v1-runtime-pre-0010-20261130
OLD_R=14c6d6414b3899d70ddc3bb69272a1bc27f19e6bbdeef6c276901321ea2c17de
OLD_S=4bee4c6a4fc2d89af80df2867d71ce7e0df3f173bf672c64904ec8e31732951a
NEW_R=cf4462fe45263ec26966637d54877468baafeddeb1bd5986a92d58c41770f5e8
NEW_S=13f4d49eceeb89e48554c4b66ae7e1f4c8b28052fb26bb4c30b61cf5c1d87a2a
COMPILED=6dd06c84515b5f0937f195f516c67ec0eb026099
COMPILED_SOURCE=6dd06c84515b5f0937f195f516c67ec0eb026099
pg(){ jexec -U postgres fi-sor psql -X -w -At -v ON_ERROR_STOP=1 -h /var/db/fi/sor/run -p 5432 "$@"; }
hash_is(){ [ -f "$1" ] && [ ! -L "$1" ] &&
  [ "$(sha256 -q "$1")" = "$2" ] || fail "SHA256 failure: $1"; }
var_is(){
  actual=$(jexec "$1" sysrc -n -f "/etc/rc.conf.d/$2" "$3") ||
    fail "could not read $1 $3"
  [ "$actual" = "$4" ] || fail "unexpected $1 $3=$actual"
}
metadata(){ stat -f '%u:%g:%Lp' "$1"; }
restore_metadata(){
  file=$1
  expected=$2
  owner=$(printf '%s\n' "$expected" | cut -d: -f1)
  group=$(printf '%s\n' "$expected" | cut -d: -f2)
  mode=$(printf '%s\n' "$expected" | cut -d: -f3)
  chown "$owner:$group" "$file" || fail "cannot restore config ownership"
  chmod "$mode" "$file" || fail "cannot restore config mode"
  [ "$(metadata "$file")" = "$expected" ] ||
    fail "config metadata drift: $file"
}

say "VERIFY TWO-JAIL OFFLINE BOUNDARY"
for jail in fi-dev fi-receiver fi-sor; do
  jls -j "$jail" >/dev/null || fail "jail missing: $jail"
done
if jexec fi-receiver service fi_receiver onestatus >/dev/null 2>&1;then
  fail "receiver service running"
fi
if jexec fi-sor service fi_c1_sor_live onestatus >/dev/null 2>&1;then
  fail "C1 live service running"
fi
if jexec fi-sor service fi_c1_sor_local onestatus >/dev/null 2>&1;then
  fail "C1 legacy local service running"
fi
if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1;then
  fail "receiver listener process running"
fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then
  fail "C1 process running"
fi

say "VERIFY EXACT SOURCE, COMPILED BINARIES AND CURRENT EXECUTABLES"
[ "$(jexec -U jwood fi-dev git -C "$DEV" branch --show-current)" = backend-usn ] ||
  fail "wrong backend source branch"
jexec -U jwood fi-dev git -C "$DEV" merge-base --is-ancestor "$COMPILED_SOURCE" HEAD ||
  fail "source branch does not contain exact compiled commit"
drift=$(jexec -U jwood fi-dev git -C "$DEV" diff --name-only "$COMPILED_SOURCE" HEAD -- go database/schema) ||
  fail "unable to audit source drift"
[ -z "$drift" ] || fail "backend Go or canonical migrations changed since compiled commit"
[ -z "$(jexec -U jwood fi-dev git -C "$DEV" status --porcelain)" ] ||
  fail "backend checkout dirty"
grep -Fx "FI_BACKEND_COMMIT=$COMPILED" "$STAGE/BUILD-MANIFEST.txt" >/dev/null ||
  fail "compiled stage not source-pinned"
grep -Fx "SHA256_fi-receiver=$NEW_R" "$STAGE/BUILD-MANIFEST.txt" >/dev/null ||
  fail "receiver manifest mismatch"
grep -Fx "SHA256_fi-c1-sor-local=$NEW_S" "$STAGE/BUILD-MANIFEST.txt" >/dev/null ||
  fail "C1 manifest mismatch"
hash_is "$STAGE/fi-receiver" "$NEW_R"
hash_is "$STAGE/fi-c1-sor-local" "$NEW_S"
hash_is "$R_BIN" "$OLD_R"
hash_is "$S_BIN" "$OLD_S"
grep -Fq '/usr/local/sbin/fi-receiver' \
  "$RECEIVER/usr/local/libexec/fi-receiver-supervisor" ||
  fail "unexpected receiver supervisor"
grep -Fq '/usr/local/sbin/fi-c1-sor-live' \
  "$SOR/usr/local/libexec/fi-c1-sor-live-run" ||
  fail "unexpected C1 runtime wrapper"

say "VERIFY EXACT FI SCHEMA AND ZERO WORK"
[ "$(pg -d postgres -c 'SHOW data_directory')" = /var/db/fi/sor/postgres ] ||
  fail "wrong PostgreSQL cluster"
[ "$(pg -d fi -c "SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='fi' AND table_type='BASE TABLE')")" = 59 ] ||
  fail "wrong canonical tables"
[ "$(pg -d fi -c "SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='fi_c1_pending' AND table_type='BASE TABLE')")" = 60 ] ||
  fail "wrong Pending tables"
[ "$(pg -d fi -c "SELECT (SELECT count(*) FROM fi.recorded_generation)+(SELECT count(*) FROM fi.source_batch)+(SELECT count(*) FROM fi.source_record)+(SELECT count(*) FROM fi.ingest_journal)+(SELECT count(*) FROM fi_c1_pending.generation_control)")" = 0 ] ||
  fail "FI is no longer empty"

say "VERIFY ORIGINAL CONFIGURATION"
for cfg in "$R_CONF" "$S_CONF" "$SL_CONF"; do
  [ -f "$cfg" ] && [ ! -L "$cfg" ] || fail "missing or symlinked $cfg"
done
var_is fi-receiver fi_receiver fi_receiver_generation_custody_root /var/db/fi/custody/generation
var_is fi-receiver fi_receiver fi_receiver_generation_recorded_root /var/db/fi/custody/recorded
var_is fi-receiver fi_receiver fi_receiver_generation_ready_root /var/db/fi/custody/ready
var_is fi-receiver fi_receiver fi_receiver_generation_verified_cache_root /var/db/fi/verified-cache
var_is fi-sor fi_c1_sor fi_c1_sor_custody_root /var/db/fi/custody/generation
var_is fi-sor fi_c1_sor fi_c1_sor_recorded_root /var/db/fi/custody/recorded
var_is fi-sor fi_c1_sor fi_c1_sor_source_namespaces NO
var_is fi-sor fi_c1_sor_live fi_c1_sor_live_ready_root /var/db/fi/custody/ready
var_is fi-sor fi_c1_sor_live fi_c1_sor_live_cache_root /var/db/fi/verified-cache
var_is fi-sor fi_c1_sor_live fi_c1_sor_live_sources iss-fs-22a.iss.local,iss-fs-22b.iss.local

say "VERIFY ROOT ACCESS AND FRESH ISOLATION NAMES"
R_UID=$(jexec -U fi-receiver fi-receiver id -u)
R_GID=$(jexec -U fi-receiver fi-receiver id -g)
S_UID=$(jexec -U fi-sor fi-sor id -u)
[ "$R_UID" = "$S_UID" ] || fail "receiver and fi-sor UIDs differ; 0700 custody root cannot be shared"
echo "RECEIVER_UID=$R_UID SOR_UID=$S_UID"
for spec in \
  custody/generation \
  custody/recorded \
  custody/ready \
  verified-cache
do
  parent=$RECEIVER/var/db/fi/$spec
  dest=$parent/$TAG
  [ -d "$parent" ] && [ ! -L "$parent" ] || fail "receiver root missing: $parent"
  [ ! -e "$dest" ] && [ ! -L "$dest" ] ||
    fail "isolated root already exists; do not retry"
  echo "NEW_RECEIVER_ROOT=$dest"
  case "$spec" in
    verified-cache) : ;;
    *) [ -d "$SOR/var/db/fi/$spec" ] ||
       fail "fi-sor original root missing: $spec" ;;
  esac
done
[ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] ||
  fail "existing runtime backup requires review"
echo "HISTORICAL_READY_FILES=$(find "$RECEIVER/var/db/fi/custody/ready" -type f | wc -l | tr -d ' ')"
if [ "$MODE" = audit ];then
  echo "FI V1 RUNTIME PREPARE AUDIT PASS read_only=true historical_ready_preserved=true"
  exit 0
fi

say "CREATE PRIVATE ROLLBACK MATERIAL FIRST"
mkdir -m 0700 "$BACKUP"
for item in "$R_BIN" "$S_BIN" "$R_CONF" "$S_CONF" "$SL_CONF"; do
  case "$item" in
    "$R_BIN") label=fi-receiver.bin ;;
    "$S_BIN") label=fi-c1-sor-live.bin ;;
    "$R_CONF") label=fi_receiver.rcconf ;;
    "$S_CONF") label=fi_c1_sor.rcconf ;;
    "$SL_CONF") label=fi_c1_sor_live.rcconf ;;
  esac
  cp -p "$item" "$BACKUP/$label" || fail "could not copy rollback artifact $label"
done
hash_is "$BACKUP/fi-receiver.bin" "$OLD_R"
hash_is "$BACKUP/fi-c1-sor-live.bin" "$OLD_S"
echo "ROLLBACK_BACKUP=$BACKUP"
echo "All future failures: leave services stopped and inspect; do not blindly rerun."

say "CREATE FOUR ISOLATED FI-V1 SOURCE ROOTS"
for spec in custody/generation custody/recorded custody/ready verified-cache;do
  target=$RECEIVER/var/db/fi/$spec/$TAG
  mkdir -m 0700 "$target" || fail "cannot create isolated root $target"
  chown "$R_UID:$R_GID" "$target" || fail "cannot assign receiver ownership"
  [ "$(stat -f '%u:%Lp' "$target")" = "$R_UID:700" ] ||
    fail "isolated root metadata mismatch: $target"
done
for path in \
    "/var/db/fi/custody/generation/$TAG" \
    "/var/db/fi/custody/recorded/$TAG" \
    "/var/db/fi/custody/ready/$TAG" \
    "/var/db/fi/verified-cache/$TAG";do
  jexec -U fi-sor fi-sor test -r "$path" &&
  jexec -U fi-sor fi-sor test -x "$path" ||
    fail "fi-sor cannot traverse isolated root $path"
done

say "ATOMIC INSTALL OF MATCHED SERVICE EXECUTABLES"
for pair in receiver sor;do
  if [ "$pair" = receiver ];then
    src=$STAGE/fi-receiver
    dst=$R_BIN
    want=$NEW_R
  else
    src=$STAGE/fi-c1-sor-local
    dst=$S_BIN
    want=$NEW_S
  fi
  tmp=$(mktemp "$dst.fi-v1.XXXXXXXX") || fail "temp executable create failed"
  install -o root -g wheel -m 0555 "$src" "$tmp" ||
    fail "cannot stage new executable"
  hash_is "$tmp" "$want"
  mv -f "$tmp" "$dst" || fail "cannot install executable"
  hash_is "$dst" "$want"
done

say "SWITCH TO ISOLATED ROOTS AND 22B-ONLY C1 ROSTER"
rmeta=$(metadata "$R_CONF")
smeta=$(metadata "$S_CONF")
slmeta=$(metadata "$SL_CONF")
jexec fi-receiver sysrc -f /etc/rc.conf.d/fi_receiver \
  fi_receiver_generation_custody_root="/var/db/fi/custody/generation/$TAG" \
  fi_receiver_generation_recorded_root="/var/db/fi/custody/recorded/$TAG" \
  fi_receiver_generation_ready_root="/var/db/fi/custody/ready/$TAG" \
  fi_receiver_generation_verified_cache_root="/var/db/fi/verified-cache/$TAG" ||
    fail "cannot set receiver source roots"
jexec fi-sor sysrc -f /etc/rc.conf.d/fi_c1_sor \
  fi_c1_sor_custody_root="/var/db/fi/custody/generation/$TAG" \
  fi_c1_sor_recorded_root="/var/db/fi/custody/recorded/$TAG" ||
    fail "cannot set C1 custody roots"
jexec fi-sor sysrc -f /etc/rc.conf.d/fi_c1_sor_live \
  fi_c1_sor_live_ready_root="/var/db/fi/custody/ready/$TAG" \
  fi_c1_sor_live_cache_root="/var/db/fi/verified-cache/$TAG" \
  fi_c1_sor_live_sources=iss-fs-22b.iss.local ||
    fail "cannot set C1 READY roster"
restore_metadata "$R_CONF" "$rmeta"
restore_metadata "$S_CONF" "$smeta"
restore_metadata "$SL_CONF" "$slmeta"
for spec in \
  "fi-receiver fi_receiver fi_receiver_generation_ready_root /var/db/fi/custody/ready/$TAG" \
  "fi-sor fi_c1_sor_live fi_c1_sor_live_sources iss-fs-22b.iss.local" \
  "fi-sor fi_c1_sor_live fi_c1_sor_live_cache_root /var/db/fi/verified-cache/$TAG";do
  set -- $spec
  var_is "$1" "$2" "$3" "$4"
done
jexec -U fi-sor fi-sor test -r /etc/rc.conf.d/fi_c1_sor ||
  fail "C1 runtime account lost private config access"
jexec -U fi-sor fi-sor test -r /etc/rc.conf.d/fi_c1_sor_live ||
  fail "C1 runtime account lost private config access"

say "READ-ONLY C1 CONFIGURED SERVICE PREFLIGHT"
jexec -U fi-sor fi-sor env FI_C1_LIVE_PREFLIGHT=YES \
  /usr/local/libexec/fi-c1-sor-live-run ||
  fail "new configured C1 runtime preflight failed"

say "VERIFY SERVICES REMAIN OFFLINE AND FI EMPTY"
if jexec fi-receiver service fi_receiver onestatus >/dev/null 2>&1;then
  fail "receiver service unexpectedly running"
fi
if jexec fi-sor service fi_c1_sor_live onestatus >/dev/null 2>&1;then
  fail "C1 service unexpectedly running"
fi
[ "$(pg -d fi -c "SELECT (SELECT count(*) FROM fi.recorded_generation)+(SELECT count(*) FROM fi.source_record)+(SELECT count(*) FROM fi.ingest_journal)+(SELECT count(*) FROM fi_c1_pending.generation_control)")" = 0 ] ||
  fail "unexpected canonical work"
echo "FI V1 RUNTIME PREPARE PASS new_roots_isolated=true historical_ready_untouched=true services_started=false"
