#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 C220: disconnect 22A and purge exactly 33 obsolete READY hints.
# No signed custody, recorded receipt, receiver cache, SQL or telemetry deletion.
# --audit read-only; --execute needs exact operator authorization.
set -eu
umask 077
fail(){ echo "FI V1 READY RESET STOP: $*" >&2; exit 1; }
say(){ echo "===== $* ====="; }
[ "$#" -eq 1 ] || fail "usage: --audit|--execute"
case "$1" in
 --audit) mode=audit ;;
 --execute)
  [ "${FI_DEV_READY_PURGE_APPROVED:-}" = "DISCONNECT_22A_PURGE_EXACT_33" ] ||
   fail "FI_DEV_READY_PURGE_APPROVED=DISCONNECT_22A_PURGE_EXACT_33 required"
  mode=execute ;;
 *) fail "usage: --audit|--execute" ;;
esac
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = FreeBSD ] &&
[ "$(hostname -s)" = c220 ] || fail "physical root@c220 only"

READY=/work/fi-c220-20261114/custody/ready
RECEIVER=/fast/jails/roots/fi-receiver
SOR=/fast/jails/roots/fi-sor
# Receiver /usr/local/etc/fi is deliberately mounted nullfs RO.
# Edit the exact HOST SOURCE of that mount, never the jail's RO view.
HOST_SOURCE=/work/fi-c220-20261114/config/receiver
CONFIG_DATASET=work/fi-c220-20261114/receiver-config
A=$HOST_SOURCE/sources/iss-fs-22a.iss.local.conf
B=$HOST_SOURCE/sources/iss-fs-22b.iss.local.conf
JA=$RECEIVER/usr/local/etc/fi/sources/iss-fs-22a.iss.local.conf
JB=$RECEIVER/usr/local/etc/fi/sources/iss-fs-22b.iss.local.conf
C=$SOR/etc/rc.conf.d/fi_c1_sor_live
BACKUP=/home/jwood/fi-v1-ready-purge-20261130
pg(){ jexec -U postgres fi-sor psql -X -w -At -v ON_ERROR_STOP=1 -h /var/db/fi/sor/run -p 5432 "$@"; }

say "SERVICES AND PROCESS MUST BE OFFLINE"
for jail in fi-receiver fi-sor;do jls -j "$jail" >/dev/null || fail "missing $jail";done
for spec in "fi-receiver fi_receiver" "fi-sor fi_c1_sor_live" "fi-sor fi_c1_sor_local";do
 set -- $spec
 if jexec "$1" service "$2" onestatus >/dev/null 2>&1;then fail "$2 running";fi
done
if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1;then fail "receiver process running";fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then fail "C1 worker process running";fi

say "VERIFY FRESH FI DEVELOPMENT DATABASE"
[ "$(pg -d postgres -c 'SHOW data_directory')" = /var/db/fi/sor/postgres ] || fail "wrong PGDATA"
[ "$(pg -d fi -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='fi' AND table_type='BASE TABLE'")" = 59 ] ||
 fail "canonical tables changed"
[ "$(pg -d fi -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='fi_c1_pending' AND table_type='BASE TABLE'")" = 60 ] ||
 fail "Pending tables changed"
[ "$(pg -d fi -c "SELECT (SELECT count(*) FROM fi.recorded_generation)+(SELECT count(*) FROM fi.source_record)+(SELECT count(*) FROM fi.ingest_journal)+(SELECT count(*) FROM fi_c1_pending.generation_control)")" = 0 ] ||
 fail "FI evidence present"

say "VERIFY EXACT HOST RECEIVER CONFIGURATION DATASET"
[ "$(zfs get -H -o value mountpoint "$CONFIG_DATASET")" = "$HOST_SOURCE" ] ||
 fail "wrong receiver config ZFS mountpoint"
[ "$(zfs get -H -o value mounted "$CONFIG_DATASET")" = yes ] ||
 fail "receiver config ZFS dataset is not mounted"
[ "$(zfs get -H -o value readonly "$CONFIG_DATASET")" = on ] ||
 fail "receiver trust configuration is not read-only at entry"
[ "$(zfs get -H -o source readonly "$CONFIG_DATASET")" = local ] ||
 fail "receiver config readonly not locally controlled"
[ "$(df -P "$HOST_SOURCE/sources" | awk 'NR==2 {print $1}')" = "$CONFIG_DATASET" ] ||
 fail "receiver configuration has unexpected backing dataset"
mount -p | awk -v src="$CONFIG_DATASET" -v dst="$HOST_SOURCE" \
 '$1==src && $2==dst && $3=="zfs" && $4 ~ /^ro,/ {n++}
  END {exit (n!=1)}' ||
 fail "receiver host configuration ZFS mount must be read-only"

say "VERIFY 22A AND 22B RECEIVER ENROLLMENTS"
# The receiver must continue consuming the host registry through an RO mount.
mount -p | awk -v src="$HOST_SOURCE" \
  -v dst="$RECEIVER/usr/local/etc/fi" \
  '$1==src && $2==dst && $3=="nullfs" && $4=="ro" {n++}
   END {exit (n!=1)}' ||
  fail "receiver trust root is not the exact RO host source mount"
for file in "$A" "$B" "$C" "$JA" "$JB";do
 [ -f "$file" ] && [ ! -L "$file" ] || fail "unsafe or missing $file"
done
[ -d "$HOST_SOURCE/sources" ] && [ ! -L "$HOST_SOURCE/sources" ] ||
 fail "unsafe host source registry"
cmp -s "$A" "$JA" && cmp -s "$B" "$JB" ||
 fail "receiver mount does not match canonical host source files"

grep -Eq '^source_id:[[:space:]]*iss-fs-22a[.]iss[.]local[[:space:]]*$' "$A" ||
 fail "22A registry source ID mismatch"
grep -Eq '^source_id:[[:space:]]*iss-fs-22b[.]iss[.]local[[:space:]]*$' "$B" ||
 fail "22B registry source ID mismatch"
[ "$(grep -Ec '^enabled:[[:space:]]*true[[:space:]]*$' "$A")" = 1 ] || fail "22A not uniquely enabled"
[ "$(grep -Ec '^enabled:[[:space:]]*true[[:space:]]*$' "$B")" = 1 ] || fail "22B not uniquely enabled"
roster=$(jexec fi-sor sysrc -n -f /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_sources)
[ "$roster" = 'iss-fs-22a.iss.local,iss-fs-22b.iss.local' ] ||
 fail "unexpected C1 roster $roster"
[ "$(jexec fi-receiver sysrc -n -f /etc/rc.conf.d/fi_receiver fi_receiver_generation_ready_root)" = /var/db/fi/custody/ready ] ||
 fail "receiver READY root already changed"
[ "$(jexec fi-sor sysrc -n -f /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_ready_root)" = /var/db/fi/custody/ready ] ||
 fail "C1 READY root already changed"

say "VERIFY EXACT 33 ZERO-BYTE READY HINTS"
[ -d "$READY" ] && [ ! -L "$READY" ] || fail "READY directory missing/symlink"
[ "$(find "$READY" -type l | wc -l | tr -d ' ')" = 0 ] || fail "READY contains symlinks"
[ "$(find "$READY" ! -type d ! -type f | wc -l | tr -d ' ')" = 0 ] || fail "READY contains special files"
count=$(find "$READY" -type f | wc -l | tr -d ' ')
echo "READY_FILES=$count"
[ "$count" = 33 ] || fail "expected exactly 33 READY markers"
# Historical enrolled sources can also have their own READY directories.
# Reject nesting and unsafe source IDs, but do not require an exact 22A/22B list.
ready_source_valid(){
  printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$' ||
    fail "unsafe READY source directory $1"
  case "$1" in *..*) fail "dot-dot in READY source directory $1" ;; esac
}
find "$READY" -type d | while IFS= read -r d;do
  case "$d" in
    "$READY") ;;
    "$READY"/*)
      source_id=${d#"$READY"/}
      case "$source_id" in ""|*/*) fail "nested READY source directory $d" ;; esac
      ready_source_valid "$source_id"
      echo "READY_SOURCE_DIR=$source_id"
      ;;
    *) fail "unexpected READY directory $d" ;;
  esac
done
find "$READY" -type f | while IFS= read -r p;do
  case "$p" in
    "$READY"/*) relative=${p#"$READY"/} ;;
    *) fail "READY file outside root $p" ;;
  esac
  case "$relative" in
    */*)
      source_id=${relative%%/*}
      marker=${relative#*/}
      case "$marker" in ""|*/*) fail "nested READY marker $p" ;; esac
      ready_source_valid "$source_id"
      ;;
    *) marker=$relative ;;
  esac
  printf '%s\n' "$marker" | grep -Eq '^generation-[0-9a-f]{64}\.record\.json$' ||
    fail "unexpected marker filename $p"
  [ -f "$p" ] && [ ! -L "$p" ] && [ ! -s "$p" ] &&
  [ "$(stat -f '%Lp' "$p")" = 600 ] ||
    fail "READY marker not original zero-byte 0600 regular file $p"
done
# The first authorized attempt created the backup BEFORE its RO-file failure.
# Require and reuse those exact immutable copies; do not overwrite them.
say "VERIFY EXISTING BACKUP AFTER PREVIOUS SAFE STOP"
[ -d "$BACKUP" ] && [ ! -L "$BACKUP" ] &&
[ "$(stat -f '%Lp' "$BACKUP")" = 700 ] ||
 fail "existing backup is missing or unsafe"
for n in 22A.conf 22B.conf C1.rcconf READY-33.txt;do
 [ -f "$BACKUP/$n" ] && [ ! -L "$BACKUP/$n" ] ||
  fail "missing or unsafe saved artifact $n"
done
[ "$(sha256 -q "$BACKUP/22A.conf")" = 9a6e89a86a8941bfe52b653624dfc903bed34bb32ede48475512c12abdc3dc82 ] ||
 fail "original 22A backup digest mismatch"
[ "$(sha256 -q "$BACKUP/22B.conf")" = e0dbae09a49fe386f3f15c45ab675282dd292fc40906238c215b3a04d57fdfc5 ] ||
 fail "original 22B backup digest mismatch"
[ "$(sha256 -q "$BACKUP/C1.rcconf")" = ad9590aeaeeb32f6f143f2cf4587315f116a14885d60cdfc9f78b56cdbc40fea ] ||
 fail "original C1 backup digest mismatch"
[ "$(sha256 -q "$BACKUP/READY-33.txt")" = ec0975c3c42122dbe73bc4c4f31459a82cd31b33262a1da312397a846e064901 ] ||
 fail "original READY manifest digest mismatch"
cmp -s "$A" "$BACKUP/22A.conf" &&
cmp -s "$B" "$BACKUP/22B.conf" &&
cmp -s "$C" "$BACKUP/C1.rcconf" ||
 fail "source or C1 configuration changed since backup"
find "$READY" -type f | sort | cmp -s - "$BACKUP/READY-33.txt" ||
 fail "current READY inventory differs from original 33-file backup"
if [ "$mode" = audit ];then
 echo "FI V1 READY DISCONNECT AUDIT PASS read_only=true markers=33"
 exit 0
fi

say "USE EXISTING VERIFIED BACKUP (NO OVERWRITE)"
echo "BACKUP=$BACKUP"
echo "ORIGINAL_READY_MANIFEST_SHA256=$(sha256 -q "$BACKUP/READY-33.txt")"
say "BEGIN NARROW ZFS RECEIVER-CONFIG MAINTENANCE WINDOW"
# Keep the source registry RO in the receiver jail. Only this one host ZFS
# dataset becomes temporarily writable, for exactly one source enrollment.
# On ANY shell exit, signal, or failure restore readonly=on before stopping.
needs_readonly_restore=YES
restore_config_on_exit(){
 exit_status=$?
 trap - 0 1 2 3 15
 if [ "$needs_readonly_restore" = YES ];then
  echo "FI V1 RECEIVER CONFIG RESTORE: forcing readonly=on" >&2
  if ! zfs set readonly=on "$CONFIG_DATASET";then
   echo "CRITICAL: unable to restore receiver config readonly=on; services MUST stay stopped" >&2
   exit 90
  fi
  if [ "$(zfs get -H -o value readonly "$CONFIG_DATASET")" != on ];then
   echo "CRITICAL: receiver config readonly is not on; services MUST stay stopped" >&2
   exit 91
  fi
 fi
 exit "$exit_status"
}
trap 'restore_config_on_exit' 0
trap 'exit 129' 1
trap 'exit 130' 2
trap 'exit 131' 3
trap 'exit 143' 15
# Arm the trap BEFORE changing the property.
zfs set readonly=off "$CONFIG_DATASET" ||
 fail "could not temporarily unlock receiver-config dataset"
[ "$(zfs get -H -o value readonly "$CONFIG_DATASET")" = off ] ||
 fail "receiver-config did not become writable"
# The immutable receiver-jail nullfs trust mount must remain RO.
mount -p | awk -v src="$HOST_SOURCE" \
 -v dst="$RECEIVER/usr/local/etc/fi" \
 '$1==src && $2==dst && $3=="nullfs" && $4=="ro" {n++}
  END {exit (n!=1)}' ||
 fail "receiver trust jail mount is not RO during host maintenance"

say "DISABLE RECEIVER SOURCE 22A AT HOST-SIDE CONFIG SOURCE"
meta=$(stat -f '%u:%g:%Lp' "$A")
uid=$(printf '%s' "$meta" | cut -d: -f1)
gid=$(printf '%s' "$meta" | cut -d: -f2)
perms=$(printf '%s' "$meta" | cut -d: -f3)
tmp=$(mktemp "$A.XXXXXXXX") || fail "cannot stage 22A config"
sed -E 's/^enabled:[[:space:]]*true[[:space:]]*$/enabled: false/' "$A" > "$tmp" ||
 fail "failed 22A enrollment edit"
[ "$(grep -Ec '^enabled:[[:space:]]*false[[:space:]]*$' "$tmp")" = 1 ] ||
 fail "22A disable not proven"
chown "$uid:$gid" "$tmp"
chmod "$perms" "$tmp"
mv -f "$tmp" "$A" || fail "cannot install 22A disabled enrollment"
cmp -s "$A" "$JA" || fail "RO jail view did not reflect disabled 22A"
[ "$(grep -Ec '^enabled:[[:space:]]*false[[:space:]]*
meta=$(stat -f '%u:%g:%Lp' "$C")
jexec fi-sor sysrc -f /etc/rc.conf.d/fi_c1_sor_live \
 fi_c1_sor_live_sources=iss-fs-22b.iss.local ||
 fail "unable to update C1 roster"
chown "$(printf '%s' "$meta" | cut -d: -f1):$(printf '%s' "$meta" | cut -d: -f2)" "$C"
chmod "$(printf '%s' "$meta" | cut -d: -f3)" "$C"
[ "$(jexec fi-sor sysrc -n -f /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_sources)" = iss-fs-22b.iss.local ] ||
 fail "new 22B-only roster incorrect"
jexec -U fi-sor fi-sor test -r /etc/rc.conf.d/fi_c1_sor_live ||
 fail "C1 service user cannot read configuration"
[ "$(grep -Ec '^enabled:[[:space:]]*false[[:space:]]*$' "$A")" = 1 ] ||
 fail "22A enrollment not disabled"
[ "$(grep -Ec '^enabled:[[:space:]]*true[[:space:]]*$' "$B")" = 1 ] ||
 fail "22B enrollment incorrectly changed"

say "PURGE 33 NONAUTHORITATIVE READY FILES ONLY"
while IFS= read -r p;do
 [ -f "$p" ] && [ ! -L "$p" ] && [ ! -s "$p" ] &&
 [ "$(stat -f '%Lp' "$p")" = 600 ] ||
  fail "READY marker changed; stop and inspect partial purge"
 rm -- "$p" || fail "could not remove $p"
done < "$BACKUP/READY-33.txt"
[ "$(find "$READY" -type f | wc -l | tr -d ' ')" = 0 ] ||
 fail "READY still contains files"
echo "FI V1 22B-ONLY READY RESET PASS deleted=33 receiver_22a_enabled=false c1_22b_only=true custody_preserved=true recorded_preserved=true services_stopped=true"
 "$A")" = 1 ] ||
 fail "receiver 22A enrollment was not disabled"
cmp -s "$B" "$BACKUP/22B.conf" ||
 fail "receiver 22B enrollment changed during maintenance"

say "RESTORE RECEIVER CONFIG READONLY=ON BEFORE ANY OTHER CHANGES"
zfs set readonly=on "$CONFIG_DATASET" ||
 fail "cannot restore receiver config readonly"
[ "$(zfs get -H -o value readonly "$CONFIG_DATASET")" = on ] ||
 fail "receiver config readonly restore not verified"
mount -p | awk -v src="$CONFIG_DATASET" -v dst="$HOST_SOURCE" \
 '$1==src && $2==dst && $3=="zfs" && $4 ~ /^ro,/ {n++}
  END {exit (n!=1)}' ||
 fail "receiver host ZFS config not remounted RO"
needs_readonly_restore=NO
echo "RECEIVER_CONFIG_READONLY_RESTORED=PASS"

say "RESTRICT C1 TO 22B"
meta=$(stat -f '%u:%g:%Lp' "$C")
jexec fi-sor sysrc -f /etc/rc.conf.d/fi_c1_sor_live \
 fi_c1_sor_live_sources=iss-fs-22b.iss.local ||
 fail "unable to update C1 roster"
chown "$(printf '%s' "$meta" | cut -d: -f1):$(printf '%s' "$meta" | cut -d: -f2)" "$C"
chmod "$(printf '%s' "$meta" | cut -d: -f3)" "$C"
[ "$(jexec fi-sor sysrc -n -f /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_sources)" = iss-fs-22b.iss.local ] ||
 fail "new 22B-only roster incorrect"
jexec -U fi-sor fi-sor test -r /etc/rc.conf.d/fi_c1_sor_live ||
 fail "C1 service user cannot read configuration"
[ "$(grep -Ec '^enabled:[[:space:]]*false[[:space:]]*$' "$A")" = 1 ] ||
 fail "22A enrollment not disabled"
[ "$(grep -Ec '^enabled:[[:space:]]*true[[:space:]]*$' "$B")" = 1 ] ||
 fail "22B enrollment incorrectly changed"

say "PURGE 33 NONAUTHORITATIVE READY FILES ONLY"
while IFS= read -r p;do
 [ -f "$p" ] && [ ! -L "$p" ] && [ ! -s "$p" ] &&
 [ "$(stat -f '%Lp' "$p")" = 600 ] ||
  fail "READY marker changed; stop and inspect partial purge"
 rm -- "$p" || fail "could not remove $p"
done < "$BACKUP/READY-33.txt"
[ "$(find "$READY" -type f | wc -l | tr -d ' ')" = 0 ] ||
 fail "READY still contains files"
echo "FI V1 22B-ONLY READY RESET PASS deleted=33 receiver_22a_enabled=false c1_22b_only=true custody_preserved=true recorded_preserved=true services_stopped=true"
