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
A=$RECEIVER/usr/local/etc/fi/sources/iss-fs-22a.iss.local.conf
B=$RECEIVER/usr/local/etc/fi/sources/iss-fs-22b.iss.local.conf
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

say "VERIFY 22A AND 22B RECEIVER ENROLLMENTS"
for file in "$A" "$B" "$C";do
 [ -f "$file" ] && [ ! -L "$file" ] || fail "unsafe or missing $file"
done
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
# READY may contain old enrolled source IDs (for example iss-fs-2019).
# Limit all directory traversal to the root and ONE validated source-ID level.
# No source-directory allowlist: this purge is of exactly 33 obsolete hints.
ready_source_valid(){
 printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*
[ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] ||
 fail "backup directory already exists"
if [ "$mode" = audit ];then
 echo "FI V1 READY DISCONNECT AUDIT PASS read_only=true markers=33"
 exit 0
fi

say "BACK UP SOURCE CONFIGURATION AND READY INVENTORY"
mkdir -m 0700 "$BACKUP" || fail "cannot create backup directory"
cp -p "$A" "$BACKUP/22A.conf"
cp -p "$B" "$BACKUP/22B.conf"
cp -p "$C" "$BACKUP/C1.rcconf"
find "$READY" -type f | sort > "$BACKUP/READY-33.txt"
[ "$(wc -l < "$BACKUP/READY-33.txt" | tr -d ' ')" = 33 ] ||
 fail "READY inventory drift"
sha256 "$BACKUP"/22A.conf "$BACKUP"/22B.conf "$BACKUP"/C1.rcconf "$BACKUP"/READY-33.txt

say "DISABLE RECEIVER SOURCE 22A"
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
 ||
  fail "unsafe READY source directory name $1"
 case "$1" in *..*) fail "dot-dot in READY source directory name $1" ;; esac
}
find "$READY" -type d | while IFS= read -r d;do
 case "$d" in
  "$READY") ;;
  "$READY"/*)
   source_id=${d#"$READY"/}
   case "$source_id" in ""|*/*) fail "nested or empty READY source directory $d" ;; esac
   ready_source_valid "$source_id"
   echo "READY_SOURCE_DIR=$source_id"
   ;;
  *) fail "unexpected READY directory $d" ;;
 esac
done
find "$READY" -type f | while IFS= read -r p;do
 case "$p" in
  "$READY"/*) relative=${p#"$READY"/} ;;
  *) fail "file escaped READY root: $p" ;;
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
 printf '%s\n' "$marker" | grep -Eq '^generation-[0-9a-f]{64}\.record\.json
[ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] ||
 fail "backup directory already exists"
if [ "$mode" = audit ];then
 echo "FI V1 READY DISCONNECT AUDIT PASS read_only=true markers=33"
 exit 0
fi

say "BACK UP SOURCE CONFIGURATION AND READY INVENTORY"
mkdir -m 0700 "$BACKUP" || fail "cannot create backup directory"
cp -p "$A" "$BACKUP/22A.conf"
cp -p "$B" "$BACKUP/22B.conf"
cp -p "$C" "$BACKUP/C1.rcconf"
find "$READY" -type f | sort > "$BACKUP/READY-33.txt"
[ "$(wc -l < "$BACKUP/READY-33.txt" | tr -d ' ')" = 33 ] ||
 fail "READY inventory drift"
sha256 "$BACKUP"/22A.conf "$BACKUP"/22B.conf "$BACKUP"/C1.rcconf "$BACKUP"/READY-33.txt

say "DISABLE RECEIVER SOURCE 22A"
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
 ||
  fail "unexpected marker name $p"
 [ -f "$p" ] && [ ! -L "$p" ] && [ ! -s "$p" ] &&
 [ "$(stat -f '%Lp' "$p")" = 600 ] ||
  fail "not an original 0600 zero-byte marker $p"
done
[ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] ||
 fail "backup directory already exists"
if [ "$mode" = audit ];then
 echo "FI V1 READY DISCONNECT AUDIT PASS read_only=true markers=33"
 exit 0
fi

say "BACK UP SOURCE CONFIGURATION AND READY INVENTORY"
mkdir -m 0700 "$BACKUP" || fail "cannot create backup directory"
cp -p "$A" "$BACKUP/22A.conf"
cp -p "$B" "$BACKUP/22B.conf"
cp -p "$C" "$BACKUP/C1.rcconf"
find "$READY" -type f | sort > "$BACKUP/READY-33.txt"
[ "$(wc -l < "$BACKUP/READY-33.txt" | tr -d ' ')" = 33 ] ||
 fail "READY inventory drift"
sha256 "$BACKUP"/22A.conf "$BACKUP"/22B.conf "$BACKUP"/C1.rcconf "$BACKUP"/READY-33.txt

say "DISABLE RECEIVER SOURCE 22A"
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
