#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Stage host service, signed CRL seed, and persistent read-only mounts.
# Never modifies evidence, PostgreSQL, immutable trust, jail markers or
# installed receiver/C1 binaries. Does not start or enable the manager.
set -eu
umask 077
fail(){ echo "FI CRL PREPARE STOP: $*" >&2; exit 1; }
[ "$#" = 6 ] || fail 'usage: --audit|--prepare ABSOLUTE_STAGE EXACT_COMMIT MANIFEST_SHA256 RC_SHA256 RCCONF_SHA256'
mode=$1; stage=$2; pin=$3; manifest_pin=$4; rc_pin=$5; rcconf_pin=$6
case "$mode" in --audit|--prepare) ;; *) fail 'invalid mode';; esac
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || fail 'physical root@c220 only'
case "$stage" in /fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-*) ;; *) fail 'unexpected stage path';; esac
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{40}$' || fail 'invalid commit'
base=/work/fi-c220-20261114
config=$base/config/receiver
store=/var/db/fi-crl
runtime=$(CDPATH= cd "$(dirname "$0")/../runtime.d" && pwd -P)
binary=/usr/local/sbin/fi-crl-manager
rc=/usr/local/etc/rc.d/fi_crl_manager
rcconf=/etc/rc.conf.d/fi_crl_manager
logdir=/var/log/fi-crl-manager
keydir=/usr/local/etc/fi-crl-manager
manifest=$stage/BUILD-MANIFEST.txt
regular(){ [ -f "$1" ] && [ ! -L "$1" ] || fail "unsafe file $1"; }
new(){ [ ! -e "$1" ] && [ ! -L "$1" ] || fail "existing object $1; do not overwrite"; }
protected_dir(){
 p=$1
 while [ "$p" != / ];do
  [ -d "$p" ] && [ ! -L "$p" ] && [ "$(stat -f '%u' "$p")" = 0 ] || fail "unsafe directory $p"
  perm=$(stat -f '%Lp' "$p")
  [ $((0$perm & 022)) -eq 0 ] || fail "writable directory $p"
  p=$(dirname "$p")
 done
}
for digest in "$manifest_pin" "$rc_pin" "$rcconf_pin";do printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid approved SHA256';done
regular "$manifest"; regular "$stage/fi-crl-manager"
[ "$(sha256 -q "$manifest")" = "$manifest_pin" ] || fail 'approved manifest digest mismatch'
grep -Fx "FI_BACKEND_COMMIT=$pin" "$manifest" >/dev/null || fail 'stage commit mismatch'
hash=$(sed -n 's/^SHA256_fi-crl-manager=//p' "$manifest")
printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail 'manager manifest digest absent'
[ "$(sha256 -q "$stage/fi-crl-manager")" = "$hash" ] || fail 'manager digest mismatch'
[ "$(zfs get -H -o value readonly work/fi-c220-20261114/receiver-config)" = on ] || fail 'receiver trust must remain readonly'
protected_dir "$config"; protected_dir /var/db; protected_dir /var/log
protected_dir /usr/local/sbin; protected_dir /usr/local/etc; protected_dir /usr/local/etc/rc.d; protected_dir /etc/rc.conf.d
mount -p | awk -v s="$config" -v d=/fast/jails/roots/fi-receiver/usr/local/etc/fi '$1==s&&$2==d&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}' || fail 'receiver config mount mismatch'
for f in "$binary" "$rc" "$rcconf" "$store" "$logdir" "$keydir";do new "$f";done
for f in "$runtime/fi-crl-manager.rc.d" "$runtime/fi-crl-manager.rc.conf.example";do regular "$f";done
[ "$(sha256 -q "$runtime/fi-crl-manager.rc.d")" = "$rc_pin" ] || fail 'approved rc script mismatch'
[ "$(sha256 -q "$runtime/fi-crl-manager.rc.conf.example")" = "$rcconf_pin" ] || fail 'approved rc configuration mismatch'
seed=$config/pki/trust/fi-transport-ca.crl.pem
ca=$config/pki/trust/fi-transport-ca.crt.pem
regular "$seed";regular "$ca"
openssl crl -in "$seed" -noout -verify -CAfile "$ca" || fail 'seed signature'
seedhash=$(openssl crl -in "$seed" -outform DER | sha256 -q)
cahash=$(openssl x509 -in "$ca" -outform DER | sha256 -q)
for jail in fi-receiver fi-sor;do
 root=/fast/jails/roots/$jail
 [ "$(jls -j "$jail" -n path | sed 's/^path=//')" = "$root" ] || fail "jail root mismatch $jail"
 protected_dir "$root/var/db"
 dest=$root/var/db/fi-crl
 new "$dest"; new "$root/etc/fi-crl-store.conf"
 fstab=/etc/jail.fstab.d/fi-c1-$jail.fstab
 regular "$fstab"; protected_dir "$(dirname "$fstab")"
 grep -F "/verified-cache " "$fstab" >/dev/null || fail "unexpected existing fstab $fstab"
 if grep -F "$dest" "$fstab" >/dev/null;then fail 'CRL fstab entry already exists';fi
 if mount -p | awk -v d="$dest" '$2==d{n++} END{exit !n}';then fail 'foreign CRL mount';fi
 for role in transport batch-signing;do
  path=$root/usr/local/etc/fi/pki/trust/fi-$role-ca
  regular "$path.crl.pem"; regular "$path.crt.pem"
  [ "$(openssl x509 -in "$path.crt.pem" -outform DER | sha256 -q)" = "$cahash" ] || fail "different issuer $jail/$role"
  [ "$(openssl crl -in "$path.crl.pem" -outform DER | sha256 -q)" = "$seedhash" ] || fail "different original CRL $jail/$role"
  openssl crl -in "$path.crl.pem" -noout -verify -CAfile "$path.crt.pem" || fail "invalid original CRL $jail/$role"
 done
 echo "FI CRL JAIL PREPARE VERIFIED $jail"
done
echo "FI CRL PREPARE AUDIT commit=$pin seed_sha256=$seedhash issuer_sha256=$cahash"
openssl crl -in "$seed" -noout -crlnumber -lastupdate -nextupdate
if [ "$mode" = --audit ];then echo 'FI CRL PREPARE AUDIT PASS read_only=true';exit 0;fi
[ "${FI_CRL_PREPARE_APPROVED:-}" = PREPARE_CRL_ONLY ] || fail 'explicit preparation approval required'
# Copy and verify all executable/configuration inputs inside a root-only
# directory before executing or installing any staged content. A mutable
# build-jail checkout or manifest must never become the host execution path.
private=$(mktemp -d /var/db/fi-crl-inputs.XXXXXXXX)
cleanup(){ rm -f "$private/manager" "$private/rc" "$private/rcconf" "$private/manifest"; rmdir "$private"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
chmod 0700 "$private"
install -o root -g wheel -m 0400 "$manifest" "$private/manifest"
[ "$(sha256 -q "$private/manifest")" = "$manifest_pin" ] || fail 'private manifest digest mismatch'
grep -Fx "FI_BACKEND_COMMIT=$pin" "$private/manifest" >/dev/null || fail 'private manifest commit mismatch'
hash=$(sed -n 's/^SHA256_fi-crl-manager=//p' "$private/manifest")
printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail 'private manifest manager digest absent'
install -o root -g wheel -m 0500 "$stage/fi-crl-manager" "$private/manager"
install -o root -g wheel -m 0500 "$runtime/fi-crl-manager.rc.d" "$private/rc"
install -o root -g wheel -m 0600 "$runtime/fi-crl-manager.rc.conf.example" "$private/rcconf"
[ "$(sha256 -q "$private/manager")" = "$hash" ] || fail 'private manager copy digest mismatch'
[ "$(sha256 -q "$private/rc")" = "$rc_pin" ] || fail 'private rc copy digest mismatch'
[ "$(sha256 -q "$private/rcconf")" = "$rcconf_pin" ] || fail 'private rcconf copy digest mismatch'
[ "$(sha256 -q "$manifest")" = "$manifest_pin" ] || fail 'manifest changed during preparation'
for f in "$binary" "$rc" "$rcconf" "$store" "$logdir" "$keydir";do new "$f";done
# Record both fstab originals and exact intended replacements before making
# any live changes. A durable journal makes interruption visible; never
# infer ownership from directory names or automatically remove foreign data.
backup=$(mktemp -d /var/db/fi-crl-preparation.XXXXXXXX)
chmod 0700 "$backup"
echo "FI CRL PREPARATION JOURNAL=$backup"
for jail in fi-receiver fi-sor;do
 dest=/fast/jails/roots/$jail/var/db/fi-crl
 fstab=/etc/jail.fstab.d/fi-c1-$jail.fstab
 cp -p "$fstab" "$backup/$jail.fstab"
 cp -p "$fstab" "$backup/$jail.expected"
 printf '%s %s nullfs ro 0 0\n' "$store" "$dest" >> "$backup/$jail.expected"
done
printf 'commit=%s\nmanifest_sha256=%s\nmanager_sha256=%s\nrc_sha256=%s\nrcconf_sha256=%s\nseed_sha256=%s\nissuer_sha256=%s\n' "$pin" "$manifest_pin" "$hash" "$rc_pin" "$rcconf_pin" "$seedhash" "$cahash" > "$backup/identity"
printf 'PREPARING\n' > "$backup/state"
sync
complete=no
finish(){
 status=$?
 trap - EXIT HUP INT TERM
 if [ "$complete" != yes ];then
  # Do not attempt to erase potentially advanced CRL state. No markers
  # were created, and the manager was never enabled or started here.
  # Restore only fstab/mount changes we can prove this invocation owns.
  set +e
  bad=0
  for j in fi-sor fi-receiver;do
   d=/fast/jails/roots/$j/var/db/fi-crl
   f=/etc/jail.fstab.d/fi-c1-$j.fstab
   if [ -f "$backup/$j.fstab-owned" ];then
    if cmp -s "$f" "$backup/$j.expected";then
     t=$(mktemp "$f.crl-restore.XXXXXXXX") && cp -p "$backup/$j.fstab" "$t" && mv "$t" "$f" || bad=1
    elif ! cmp -s "$f" "$backup/$j.fstab";then
     echo "FI CRL ROLLBACK REFUSED changed fstab=$f" >&2;bad=1
    fi
   fi
   if [ -f "$backup/$j.mount-owned" ];then
    if mount -p | awk -v s="$store" -v d="$d" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}';then
     umount "$d" || bad=1
    elif mount -p | awk -v d="$d" '$2==d{n++} END{exit !n}';then
     echo "FI CRL ROLLBACK REFUSED foreign mount=$d" >&2;bad=1
    fi
   fi
   if [ -f "$backup/$j.dir-owned" ];then
    if ! mount -p | awk -v d="$d" '$2==d{n++} END{exit !n}';then
     rmdir "$d" || bad=1
    else bad=1;fi
   fi
  done
  printf 'FAILED_REVIEW_REQUIRED rollback_errors=%s\n' "$bad" > "$backup/state"
  sync
  echo "FI CRL PREPARE INCOMPLETE journal=$backup host_artifacts_retained=true no_automatic_retry=true" >&2
  [ "$status" -ne 0 ] || status=1
 fi
 cleanup
 exit "$status"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
# All destinations absent at audit. No configuration dataset unlock.
install -d -o root -g wheel -m 0755 "$store"
install -d -o root -g wheel -m 0700 "$keydir" "$logdir"
"$private/manager" -config-root "$config" -store "$store" -seed "$seed"
"$private/manager" -config-root "$config" -store "$store" -seed "$seed" -apply
install -o root -g wheel -m 0555 "$private/manager" "$binary"
[ "$(sha256 -q "$binary")" = "$hash" ] || fail 'manager installed digest mismatch'
install -o root -g wheel -m 0555 "$private/rc" "$rc"
install -o root -g wheel -m 0600 "$private/rcconf" "$rcconf"
[ "$(sha256 -q "$rc")" = "$rc_pin" ] && [ "$(sha256 -q "$rcconf")" = "$rcconf_pin" ] || fail 'installed rc digest mismatch'
[ "$(sysrc -n -f "$rcconf" fi_crl_manager_enable)" = NO ] || fail 'manager must remain disabled'
for jail in fi-receiver fi-sor;do
 dest=/fast/jails/roots/$jail/var/db/fi-crl
 fstab=/etc/jail.fstab.d/fi-c1-$jail.fstab
 cmp -s "$fstab" "$backup/$jail.fstab" || fail "fstab changed before preparation"
 new "$dest"
 mkdir -m 0755 "$dest"
 : > "$backup/$jail.dir-owned"
 mount -t nullfs -o ro "$store" "$dest"
 : > "$backup/$jail.mount-owned"
 mount -p | awk -v s="$store" -v d="$dest" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}' || fail "mount mismatch $jail"
 tmp=$(mktemp "$fstab.crl.XXXXXXXX")
 cp -p "$backup/$jail.expected" "$tmp"
 cmp -s "$fstab" "$backup/$jail.fstab" || fail "fstab changed during preparation"
 : > "$backup/$jail.fstab-owned"
 sync
 mv "$tmp" "$fstab"
 cmp -s "$fstab" "$backup/$jail.expected" || fail "fstab readback mismatch $jail"
 jexec -U "$jail" "$jail" sh -c 'test -r "$1" && test ! -w "$1" && test ! -w /var/db/fi-crl' sh "/var/db/fi-crl/$cahash.crl.pem" || fail "service access mismatch $jail"
done
printf 'PREPARED\n' > "$backup/state"
sync
complete=yes
echo 'FI CRL PREPARE PASS manager_disabled=true jail_markers_absent=true existing_services_unchanged=true'
echo 'Activate only after approved matching receiver/C1 binary cutover and successful HTTPS endpoint audit.'
