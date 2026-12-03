#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Attach a separately provisioned, dedicated fi-crl jail to the existing
# prepared C220 CRL store. No host DNS, consumer or database mutations.
set -eu
umask 077
fail(){ echo "FI CRL JAIL PREPARE STOP: $*" >&2; exit 1; }
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || fail 'physical root@c220 required'
[ "$#" = 7 ] || fail 'usage: --audit|--prepare STAGE COMMIT MANIFEST_SHA256 RC_SHA256 RCCONF_SHA256 EXISTING_JAIL_FSTAB'
mode=$1;stage=$2;pin=$3;manifest_pin=$4;rc_pin=$5;rcconf_pin=$6;fstab=$7
case "$mode" in --audit|--prepare) ;; *) fail 'invalid mode';; esac
case "$stage" in /fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-*) ;; *) fail 'unexpected stage';; esac
case "$fstab" in /etc/jail.fstab.d/fi-crl.fstab|/etc/jail.fstab.d/fi-c1-fi-crl.fstab) ;; *) fail 'unexpected dedicated jail fstab';; esac
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{40}$' || fail 'invalid commit'
for hash in "$manifest_pin" "$rc_pin" "$rcconf_pin";do printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid approved digest';done
root=/fast/jails/roots/fi-crl
trust=/work/fi-c220-20261114/config/receiver
store=/var/db/fi-crl
localtrust=/usr/local/etc/fi-crl-trust
runtime=$(CDPATH= cd "$(dirname "$0")/../runtime.d" && pwd -P)
regular(){ [ -f "$1" ] && [ ! -L "$1" ] || fail "unsafe file $1"; }
new(){ [ ! -e "$1" ] && [ ! -L "$1" ] || fail "existing object $1"; }
protected_dir(){
 p=$1
 while [ "$p" != / ];do
  [ -d "$p" ] && [ ! -L "$p" ] && [ "$(stat -f '%u' "$p")" = 0 ] || fail "unsafe directory $p"
  perm=$(stat -f '%Lp' "$p"); [ $((0$perm & 022)) -eq 0 ] || fail "writable directory $p"
  p=$(dirname "$p")
 done
}
protected_dir "$root";protected_dir /etc/jail.fstab.d;protected_dir "$store";protected_dir "$trust";protected_dir "$trust/pki/trust";protected_dir "$trust/sources"
regular "$fstab"
[ "$(jls -j fi-crl -n name | sed 's/^name=//')" = fi-crl ] || fail 'dedicated jail name mismatch'
[ "$(stat -f '%u:%l' "$fstab")" = 0:1 ] || fail 'fstab owner/link mismatch'
[ $((0$(stat -f '%Lp' "$fstab") & 022)) -eq 0 ] || fail 'fstab writable'
[ "$(jls -j fi-crl -n path | sed 's/^path=//')" = "$root" ] || fail 'fi-crl jail path mismatch'
[ "$(jexec fi-crl hostname)" = fi-crl ] || fail 'fi-crl hostname must be exact'
[ "$(jexec fi-crl sysctl -n security.jail.jailed)" = 1 ] || fail 'expected jail'
[ "$(sysrc -n -f /etc/rc.conf.d/fi_crl_manager fi_crl_manager_enable)" = NO ] || fail 'legacy host manager not disabled'
if service fi_crl_manager onestatus >/dev/null 2>&1;then fail 'legacy host manager running';fi
if pgrep -f '^/usr/local/sbin/fi-crl-manager' >/dev/null 2>&1;then fail 'manager process already running';fi
[ -z "$(find /usr/local/etc/fi-crl-manager -mindepth 1 -maxdepth 1 -print)" ] || fail 'legacy host key custody not empty; review'
[ "$(zfs get -H -o value readonly work/fi-c220-20261114/receiver-config)" = on ] || fail 'immutable trust not readonly'
# No receiver or SoR secrets, custody or DB storage may be mounted into fi-crl.
mount -p | awk -v r="$root/" '$2 ~ ("^"r) && ($1 ~ /\/custody(\/|$)|\/verified-cache(\/|$)|\/postgres(\/|$)|\/pgdata(\/|$)|\/config\/receiver(\/|$)/ || $2 ~ /\/var\/db\/fi(\/|$)/){bad=1} END{exit bad}' || fail 'unexpected FI data or trust mount in dedicated jail'
for p in "$root/usr/local/etc" "$root/usr/local/sbin" "$root/etc/rc.conf.d" "$root/var/db" "$root/var/log";do protected_dir "$p";done
for p in "$root$localtrust" "$root$store" "$root/usr/local/etc/fi-crl-manager" "$root/var/log/fi-crl-manager" "$root/usr/local/sbin/fi-crl-manager" "$root/usr/local/etc/rc.d/fi_crl_manager" "$root/etc/rc.conf.d/fi_crl_manager";do new "$p";done
protected_dir "$root/usr/local/etc/rc.d"
for f in "$trust/pki/trust"/*;do
 regular "$f"
 case "$(basename "$f")" in fi-root-ca.crt.pem|fi-transport-ca.crt.pem|fi-batch-signing-ca.crt.pem|fi-transport-ca.crl.pem|fi-batch-signing-ca.crl.pem) ;; *) fail "unexpected public trust file $f";; esac
done
for f in "$trust/sources"/*;do regular "$f";case "$f" in *.conf) ;; *) fail "unexpected source registry file $f";; esac;done
ca="$trust/pki/trust/fi-transport-ca.crt.pem"
cahash=$(openssl x509 -in "$ca" -outform DER | sha256 -q)
regular "$store/$cahash.crl.pem"
openssl crl -in "$store/$cahash.crl.pem" -noout -verify -CAfile "$ca"
for j in fi-receiver fi-sor;do
 d=/fast/jails/roots/$j$store
 mount -p | awk -v s="$store" -v d="$d" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}' || fail "consumer mount mismatch $j"
 [ ! -e "/fast/jails/roots/$j/etc/fi-crl-store.conf" ] || fail "consumer already activated $j"
done
for p in "$root$localtrust/pki/trust" "$root$localtrust/sources" "$root$store";do
 if grep -F "$p" "$fstab" >/dev/null;then fail "existing fstab destination $p";fi
 if mount -p | awk -v d="$p" '$2==d{n++} END{exit !n}';then fail "foreign mount $p";fi
done
manifest=$stage/BUILD-MANIFEST.txt
regular "$manifest";regular "$stage/fi-crl-manager"
[ "$(sha256 -q "$manifest")" = "$manifest_pin" ] || fail 'manifest mismatch'
grep -Fx "FI_BACKEND_COMMIT=$pin" "$manifest" >/dev/null || fail 'commit mismatch'
hash=$(sed -n 's/^SHA256_fi-crl-manager=//p' "$manifest")
printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail 'manager hash missing'
[ "$(sha256 -q "$stage/fi-crl-manager")" = "$hash" ] || fail 'manager mismatch'
[ "$(sha256 -q "$runtime/fi-crl-manager.rc.d")" = "$rc_pin" ] || fail 'rc mismatch'
[ "$(sha256 -q "$runtime/fi-crl-manager.rc.conf.example")" = "$rcconf_pin" ] || fail 'rc config mismatch'
# DNS only inside the dedicated jail. No DNS server changes here.
for f in "$trust/sources"/*.conf;do
 if grep -Eq '^enabled:[[:space:]]*true[[:space:]]*$' "$f";then
  name=$(sed -n 's/^source_id:[[:space:]]*//p' "$f")
  printf '%s\n' "$name" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]+$' || fail 'invalid source DNS name'
  jexec fi-crl getent hosts "$name" || fail "jail cannot resolve $name"
 fi
done
echo "FI CRL JAIL PREPARE AUDIT commit=$pin fstab=$fstab issuer=$cahash"
if [ "$mode" = --audit ];then echo 'FI CRL JAIL PREPARE AUDIT PASS read_only=true';exit 0;fi
[ "${FI_CRL_JAIL_PREPARE_APPROVED:-}" = ATTACH_DEDICATED_CRL_JAIL ] || fail 'explicit approval required'
journal=$(mktemp -d /var/db/fi-crl-jail-preparation.XXXXXXXX)
echo "FI CRL JAIL JOURNAL=$journal"
install -m 0400 "$manifest" "$journal/manifest"
[ "$(sha256 -q "$journal/manifest")" = "$manifest_pin" ] || fail 'private manifest mismatch'
hash=$(sed -n 's/^SHA256_fi-crl-manager=//p' "$journal/manifest")
printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail 'private manifest missing manager digest'
install -m 0500 "$stage/fi-crl-manager" "$journal/manager"
install -m 0500 "$runtime/fi-crl-manager.rc.d" "$journal/rc"
install -m 0600 "$runtime/fi-crl-manager.rc.conf.example" "$journal/rcconf"
[ "$(sha256 -q "$journal/manager")" = "$hash" ] && [ "$(sha256 -q "$journal/rc")" = "$rc_pin" ] && [ "$(sha256 -q "$journal/rcconf")" = "$rcconf_pin" ] || fail 'private input mismatch'
cp -p "$fstab" "$journal/fstab.original"
cp -p "$fstab" "$journal/fstab.expected"
printf '%s %s nullfs ro 0 0\n' "$trust/pki/trust" "$root$localtrust/pki/trust" "$trust/sources" "$root$localtrust/sources" >> "$journal/fstab.expected"
printf '%s %s nullfs rw 0 0\n' "$store" "$root$store" >> "$journal/fstab.expected"
printf 'PREPARING\n' > "$journal/state";sync
# Fail closed and retain a journal on partial mutation; do not erase the CRL
# store or touch consumer mounts on failure.
complete=no
finish(){
 status=$?
 trap - EXIT HUP INT TERM
 if [ "$complete" != yes ];then
  printf 'FAILED_REVIEW_REQUIRED\n' > "$journal/state"
  sync
  echo "FI CRL JAIL INCOMPLETE journal=$journal; review retained state" >&2
  [ "$status" -ne 0 ] || status=1
 fi
 exit "$status"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0755 "$root$localtrust" "$root$store"
mkdir -m 0755 "$root$localtrust/pki" "$root$localtrust/pki/trust" "$root$localtrust/sources"
mkdir -m 0700 "$root/usr/local/etc/fi-crl-manager" "$root/var/log/fi-crl-manager"
mount -t nullfs -o ro "$trust/pki/trust" "$root$localtrust/pki/trust"
mount -t nullfs -o ro "$trust/sources" "$root$localtrust/sources"
mount -t nullfs -o rw "$store" "$root$store"
for sub in pki/trust sources;do
 mount -p | awk -v s="$trust/$sub" -v d="$root$localtrust/$sub" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}' || fail "mount mismatch $sub"
done
mount -p | awk -v s="$store" -v d="$root$store" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^rw(,|$)/{n++} END{exit n!=1}' || fail 'publisher mount mismatch'
cmp -s "$fstab" "$journal/fstab.original" || fail 'fstab changed'
tmp=$(mktemp "$fstab.crl.XXXXXXXX")
cp -p "$journal/fstab.expected" "$tmp";mv "$tmp" "$fstab"
cmp -s "$fstab" "$journal/fstab.expected" || fail 'fstab readback mismatch'
install -o root -g wheel -m 0555 "$journal/manager" "$root/usr/local/sbin/fi-crl-manager"
install -o root -g wheel -m 0555 "$journal/rc" "$root/usr/local/etc/rc.d/fi_crl_manager"
install -o root -g wheel -m 0600 "$journal/rcconf" "$root/etc/rc.conf.d/fi_crl_manager"
[ "$(sha256 -q "$root/usr/local/sbin/fi-crl-manager")" = "$hash" ] || fail 'installed manager digest mismatch'
[ "$(jexec fi-crl sysrc -n -f /etc/rc.conf.d/fi_crl_manager fi_crl_manager_enable)" = NO ] || fail 'jail manager must remain disabled'
jexec fi-crl test -r "$store/$cahash.crl.pem"
jexec fi-crl test -w "$store"
printf 'PREPARED\n' > "$journal/state";sync
complete=yes
echo 'FI CRL JAIL PREPARE PASS manager_disabled=true consumers_unchanged=true host_dns_unchanged=true'
