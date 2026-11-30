#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI unreleased v1: install exactly-pinned staged FreeBSD receiver and C1 binaries.
# No service start, custody/READY replay, SQL write, configuration or mount change.
# --audit is read-only; --execute is one-shot with private rollback copies.
set -eu
umask 077
fail(){ echo "FI V1 BINARIES STOP: $*" >&2; exit 1; }
mark(){ echo "===== $* ====="; }
[ "$#" -eq 1 ] || fail "usage: --audit|--execute"
case "$1" in
 --audit) MODE=audit ;;
 --execute)
  [ "${FI_DEV_BINARIES_APPROVED:-}" = "INSTALL_PINNED_6DD06C8_OFFLINE" ] ||
   fail "FI_DEV_BINARIES_APPROVED=INSTALL_PINNED_6DD06C8_OFFLINE required"
  MODE=execute ;;
 *) fail "usage: --audit|--execute" ;;
esac
[ "$(id -u)" = 0 ] && [ "$(hostname -s)" = c220 ] &&
[ "$(uname -s)" = FreeBSD ] || fail "requires physical FreeBSD root@c220"

STAGE=/fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-6dd06c8
RECEIVER=/fast/jails/roots/fi-receiver
SOR=/fast/jails/roots/fi-sor
R_SRC=$STAGE/fi-receiver
S_SRC=$STAGE/fi-c1-sor-local
R_NEW_STAGE=$RECEIVER/usr/local/sbin/fi-receiver-usn-6dd06c8
S_NEW_STAGE=$SOR/usr/local/sbin/fi-c1-sor-usn-6dd06c8
R_DST=$RECEIVER/usr/local/sbin/fi-receiver
S_DST=$SOR/usr/local/sbin/fi-c1-sor-live
BACKUP=/home/jwood/fi-v1-binary-cutover-20261130
R_OLD=14c6d6414b3899d70ddc3bb69272a1bc27f19e6bbdeef6c276901321ea2c17de
S_OLD=4bee4c6a4fc2d89af80df2867d71ce7e0df3f173bf672c64904ec8e31732951a
R_NEW=cf4462fe45263ec26966637d54877468baafeddeb1bd5986a92d58c41770f5e8
S_NEW=13f4d49eceeb89e48554c4b66ae7e1f4c8b28052fb26bb4c30b61cf5c1d87a2a
PIN=6dd06c84515b5f0937f195f516c67ec0eb026099
READY=/work/fi-c220-20261114/custody/ready
pg(){ jexec -U postgres fi-sor psql -X -w -At -v ON_ERROR_STOP=1 -h /var/db/fi/sor/run -p 5432 -d fi -c "$1"; }
hash_is(){
 [ -f "$1" ] && [ ! -L "$1" ] &&
 [ "$(sha256 -q "$1")" = "$2" ] || fail "binary checksum mismatch: $1"
}
mark "REQUIRE OFFLINE RECEIVER AND C1"
for jail in fi-receiver fi-sor;do jls -j "$jail" >/dev/null || fail "missing $jail";done
for spec in "fi-receiver fi_receiver" "fi-sor fi_c1_sor_live" "fi-sor fi_c1_sor_local";do
 set -- $spec
 if jexec "$1" service "$2" onestatus >/dev/null 2>&1;then fail "$2 running";fi
done
if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1;then
 fail "fi-receiver process running"
fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then
 fail "C1 worker process running"
fi

mark "VERIFY 22B ONLY AND EMPTY READY"
[ "$(find "$READY" -type f | wc -l | tr -d ' ')" = 0 ] ||
 fail "historical READY or new work present"
[ "$(jexec fi-sor sysrc -n -f /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_sources)" = iss-fs-22b.iss.local ] ||
 fail "C1 does not have the 22B-only roster"
HOST_SOURCE=/work/fi-c220-20261114/config/receiver
[ "$(zfs get -H -o value readonly work/fi-c220-20261114/receiver-config)" = on ] ||
 fail "receiver trust ZFS config lost readonly protection"
[ "$(grep -Ec '^enabled:[[:space:]]*false[[:space:]]*$' "$HOST_SOURCE/sources/iss-fs-22a.iss.local.conf")" = 1 ] ||
 fail "receiver source 22A still enabled"
[ "$(grep -Ec '^enabled:[[:space:]]*true[[:space:]]*$' "$HOST_SOURCE/sources/iss-fs-22b.iss.local.conf")" = 1 ] ||
 fail "receiver source 22B not enabled"
[ "$(pg "SELECT (SELECT count(*) FROM fi.recorded_generation)+(SELECT count(*) FROM fi.source_record)+(SELECT count(*) FROM fi.ingest_journal)+(SELECT count(*) FROM fi_c1_pending.generation_control)")" = 0 ] ||
 fail "FI SQL work not empty"
[ "$(pg "SELECT has_table_privilege('fi_ingest','fi.source_record','INSERT') AND NOT has_table_privilege('fi_ingest','fi.ingest_journal','INSERT') AND has_table_privilege('fi_c1_publisher','fi.ingest_journal','INSERT')")" = t ] ||
 fail "direct canonical C1 ACL missing"

mark "VERIFY THREE INDEPENDENT MATCHED BINARY COPIES"
grep -Fx "FI_BACKEND_COMMIT=$PIN" "$STAGE/BUILD-MANIFEST.txt" >/dev/null ||
 fail "build stage commit differs"
grep -Fx "SHA256_fi-receiver=$R_NEW" "$STAGE/BUILD-MANIFEST.txt" >/dev/null ||
 fail "receiver manifest differs"
grep -Fx "SHA256_fi-c1-sor-local=$S_NEW" "$STAGE/BUILD-MANIFEST.txt" >/dev/null ||
 fail "C1 manifest differs"
hash_is "$R_SRC" "$R_NEW"
hash_is "$S_SRC" "$S_NEW"
hash_is "$R_NEW_STAGE" "$R_NEW"
hash_is "$S_NEW_STAGE" "$S_NEW"
hash_is "$R_DST" "$R_OLD"
hash_is "$S_DST" "$S_OLD"
[ -x "$R_DST" ] && [ -x "$S_DST" ] || fail "service binaries not executable"
grep -Fq 'BINARY="/usr/local/sbin/fi-receiver"' \
 "$RECEIVER/usr/local/libexec/fi-receiver-supervisor" ||
 fail "receiver service supervisor uses unexpected binary path"
grep -Fq 'exec /usr/local/sbin/fi-c1-sor-live' \
 "$SOR/usr/local/libexec/fi-c1-sor-live-run" ||
 fail "C1 wrapper uses unexpected binary path"
[ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] ||
 fail "existing rollback directory; do not overwrite"
if [ "$MODE" = audit ];then
 echo "FI V1 MATCHED BINARY CUTOVER AUDIT PASS read_only=true services_offline=true"
 exit 0
fi

mark "COPY PRIVATE ROLLBACK BINARIES"
mkdir -m 0700 "$BACKUP" || fail "cannot create private rollback directory"
cp -p "$R_DST" "$BACKUP/fi-receiver.pre-6dd06c8"
cp -p "$S_DST" "$BACKUP/fi-c1-sor-live.pre-6dd06c8"
hash_is "$BACKUP/fi-receiver.pre-6dd06c8" "$R_OLD"
hash_is "$BACKUP/fi-c1-sor-live.pre-6dd06c8" "$S_OLD"

mark "ATOMICALLY INSTALL PINNED RECEIVER AND C1 BINARIES"
install_pinned(){
 src=$1; dest=$2; expected=$3
 tmp=$(mktemp "$dest.install.XXXXXXXX") || fail "cannot stage binary near $dest"
 install -o root -g wheel -m 0555 "$src" "$tmp" ||
  fail "binary temporary install failed: $dest"
 hash_is "$tmp" "$expected"
 mv -f "$tmp" "$dest" || fail "atomic binary rename failed: $dest"
 hash_is "$dest" "$expected"
}
install_pinned "$R_SRC" "$R_DST" "$R_NEW"
install_pinned "$S_SRC" "$S_DST" "$S_NEW"

mark "READ-ONLY RECEIVER TRUST VERIFICATION"
trust=$(jexec -U fi-receiver fi-receiver /usr/local/sbin/fi-receiver trust status) ||
 fail "receiver trust command failed"
printf '%s\n' "$trust" | grep -E '^Trust state[[:space:]]' || :
printf '%s\n' "$trust" | grep -Eq '^Trust state[[:space:]]+READY$' ||
 fail "receiver trust status not READY; leave both services offline"

mark "READ-ONLY CONFIGURED C1 PREFLIGHT"
jexec -U fi-sor fi-sor env FI_C1_LIVE_PREFLIGHT=YES \
 /usr/local/libexec/fi-c1-sor-live-run ||
 fail "C1 runtime preflight failed; leave both services offline"

mark "VERIFY EMPTY READY, EMPTY FI SQL AND SERVICES STILL OFFLINE"
[ "$(find "$READY" -type f | wc -l | tr -d ' ')" = 0 ] ||
 fail "unexpected READY work after binary installation"
[ "$(pg "SELECT (SELECT count(*) FROM fi.recorded_generation)+(SELECT count(*) FROM fi.source_record)+(SELECT count(*) FROM fi.ingest_journal)+(SELECT count(*) FROM fi_c1_pending.generation_control)")" = 0 ] ||
 fail "FI database changed during preflight"
if jexec fi-receiver service fi_receiver onestatus >/dev/null 2>&1 ||
   jexec fi-sor service fi_c1_sor_live onestatus >/dev/null 2>&1;then
 fail "one of the FI runtime services unexpectedly started"
fi
echo "FI V1 6DD06C8 BINARY CUTOVER PASS receiver_verified=true c1_preflight=true services_started=false"
echo "Receiver STARTUP recovery is NOT authorized by this operation."
