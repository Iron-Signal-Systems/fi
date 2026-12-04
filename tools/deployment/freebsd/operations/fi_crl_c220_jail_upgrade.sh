#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Upgrade the disabled CRL manager in the already prepared fi-crl jail.
# No CRL, mount, network, certificate, custody or consumer mutations.
set -eu
umask 077
fail(){ echo "FI CRL JAIL UPGRADE STOP: $*" >&2; exit 1; }
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || fail 'physical root@c220 required'
[ "$#" = 6 ] || fail 'usage: --audit|--upgrade STAGE COMMIT MANIFEST_SHA256 RC_SHA256 RCCONF_SHA256'
mode=$1;stage=$2;pin=$3;manifest_pin=$4;rc_pin=$5;rcconf_pin=$6
case "$mode" in --audit|--upgrade) ;; *) fail 'invalid mode';; esac
case "$stage" in /fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-*) ;; *) fail 'unexpected stage';; esac
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{40}$' || fail 'invalid commit'
for h in "$manifest_pin" "$rc_pin" "$rcconf_pin";do printf '%s\n' "$h" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid approved digest';done
root=/fast/jails/roots/fi-crl
config=/work/fi-c220-20261114/config/receiver
trust=/usr/local/etc/fi-crl-trust
store=/var/db/fi-crl
manager=$root/usr/local/sbin/fi-crl-manager
rc=$root/usr/local/etc/rc.d/fi_crl_manager
rcconf=$root/etc/rc.conf.d/fi_crl_manager
runtime=$(CDPATH= cd "$(dirname "$0")/../runtime.d" && pwd -P)
regular(){ [ -f "$1" ] && [ ! -L "$1" ] || fail "unsafe file $1"; }
protected(){
 regular "$1"
 [ "$(stat -f '%u:%l' "$1")" = 0:1 ] || fail "unprotected owner/link $1"
 [ $((0$(stat -f '%Lp' "$1") & 022)) -eq 0 ] || fail "writable protected file $1"
}
[ "$(jls -j fi-crl -n path | sed 's/^path=//')" = "$root" ] || fail 'dedicated jail path mismatch'
[ "$(jexec fi-crl hostname)" = fi-crl ] || fail 'dedicated jail hostname mismatch'
[ "$(sysrc -n -f /etc/rc.conf.d/fi_crl_manager fi_crl_manager_enable)" = NO ] || fail 'legacy host manager must remain disabled'
[ "$(jexec fi-crl sysrc -n -f /etc/rc.conf.d/fi_crl_manager fi_crl_manager_enable)" = NO ] || fail 'jail manager must remain disabled'
if service fi_crl_manager onestatus >/dev/null 2>&1 || jexec fi-crl service fi_crl_manager onestatus >/dev/null 2>&1 || pgrep -f '^/usr/local/sbin/fi-crl-manager' >/dev/null 2>&1;then fail 'manager running';fi
for p in "$manager" "$rc" "$rcconf";do protected "$p";done
# Exact known C220 preactivation installation. Do not overwrite a different
# installation, locally tuned rc config or already active consumer.
[ "$(sha256 -q "$manager")" = d9cf5ef95dfc25fbcd02e58e37151310ef6ee70384ba3f1b03d56da929258ab3 ] || fail 'unexpected previous manager digest'
[ "$(sha256 -q "$rc")" = 91405bdbbdaa159abd1b35ac4ccaff8ad5d1b7cdf1823f342390db4bfa157eef ] || fail 'unexpected previous rc digest'
[ "$(sha256 -q "$rcconf")" = e47f9ba77796e7f94dc8f08b864e47804f9ee76ac8bd8fcb1ebe15ba586323b8 ] || fail 'unexpected previous rc configuration'
check_mount(){ mount -p | awk -v s="$1" -v d="$2" -v m="$3" '$1==s&&$2==d&&$3=="nullfs"&&($4==m||index($4,m",")==1){n++} END{exit n!=1}' || fail "mount mismatch $2"; }
for sub in pki/trust sources;do check_mount "$config/$sub" "$root$trust/$sub" ro;done
check_mount "$store" "$root$store" rw
for j in fi-receiver fi-sor;do
 check_mount "$store" "/fast/jails/roots/$j$store" ro
 [ ! -e "/fast/jails/roots/$j/etc/fi-crl-store.conf" ] && [ ! -L "/fast/jails/roots/$j/etc/fi-crl-store.conf" ] || fail "consumer already activated $j"
done
[ "$(zfs get -H -o value readonly work/fi-c220-20261114/receiver-config)" = on ] || fail 'immutable trust not readonly'
manifest=$stage/BUILD-MANIFEST.txt
regular "$manifest";regular "$stage/fi-crl-manager"
[ "$(sha256 -q "$manifest")" = "$manifest_pin" ] || fail 'manifest mismatch'
grep -Fx "FI_BACKEND_COMMIT=$pin" "$manifest" >/dev/null || fail 'commit mismatch'
hash=$(sed -n 's/^SHA256_fi-crl-manager=//p' "$manifest")
printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid manager digest'
[ "$(sha256 -q "$stage/fi-crl-manager")" = "$hash" ] || fail 'staged manager mismatch'
[ "$(sha256 -q "$runtime/fi-crl-manager.rc.d")" = "$rc_pin" ] || fail 'rc mismatch'
[ "$(sha256 -q "$runtime/fi-crl-manager.rc.conf.example")" = "$rcconf_pin" ] || fail 'rc config mismatch'
if grep -Eq 'client[-_]cert|client[-_]key' "$runtime/fi-crl-manager.rc.d" "$runtime/fi-crl-manager.rc.conf.example";then fail 'legacy client identity still configured';fi
grep -Fx 'fi_crl_manager_enable="NO"' "$runtime/fi-crl-manager.rc.conf.example" >/dev/null || fail 'candidate manager must stay disabled'
echo "FI CRL JAIL UPGRADE AUDIT commit=$pin manager_sha256=$hash"
if [ "$mode" = --audit ];then echo 'FI CRL JAIL UPGRADE AUDIT PASS read_only=true';exit 0;fi
[ "${FI_CRL_JAIL_UPGRADE_APPROVED:-}" = REMOVE_CLIENT_IDENTITY_REQUIREMENT ] || fail 'explicit upgrade approval required'
journal=$(mktemp -d /var/db/fi-crl-jail-upgrade.XXXXXXXX)
echo "FI CRL JAIL UPGRADE JOURNAL=$journal"
install -m 0400 "$manifest" "$journal/manifest"
[ "$(sha256 -q "$journal/manifest")" = "$manifest_pin" ] || fail 'private manifest mismatch'
hash=$(sed -n 's/^SHA256_fi-crl-manager=//p' "$journal/manifest")
printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail 'private manager digest missing'
install -m 0500 "$stage/fi-crl-manager" "$journal/manager.new"
install -m 0500 "$runtime/fi-crl-manager.rc.d" "$journal/rc.new"
install -m 0600 "$runtime/fi-crl-manager.rc.conf.example" "$journal/rcconf.new"
[ "$(sha256 -q "$journal/manager.new")" = "$hash" ] && [ "$(sha256 -q "$journal/rc.new")" = "$rc_pin" ] && [ "$(sha256 -q "$journal/rcconf.new")" = "$rcconf_pin" ] || fail 'private input mismatch'
cp -p "$manager" "$journal/manager.old"
cp -p "$rc" "$journal/rc.old"
cp -p "$rcconf" "$journal/rcconf.old"
[ "$(sha256 -q "$journal/manager.old")" = d9cf5ef95dfc25fbcd02e58e37151310ef6ee70384ba3f1b03d56da929258ab3 ] || fail 'old manager changed'
[ "$(sha256 -q "$journal/rc.old")" = 91405bdbbdaa159abd1b35ac4ccaff8ad5d1b7cdf1823f342390db4bfa157eef ] || fail 'old rc changed'
[ "$(sha256 -q "$journal/rcconf.old")" = e47f9ba77796e7f94dc8f08b864e47804f9ee76ac8bd8fcb1ebe15ba586323b8 ] || fail 'old rcconf changed'
printf 'UPGRADING\n' > "$journal/state";sync
doneflag=no
finish(){
 status=$?
 trap - EXIT HUP INT TERM
 if [ "$doneflag" != yes ];then
  printf 'FAILED_REVIEW_REQUIRED\n' > "$journal/state";sync
  echo "FI CRL JAIL UPGRADE INCOMPLETE journal=$journal; keep manager disabled" >&2
  [ "$status" -ne 0 ] || status=1
 fi
 exit "$status"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
install_pinned(){
 src=$1;dst=$2;expected=$3;perms=$4
 tmp=$(mktemp "$dst.upgrade.XXXXXXXX")
 install -o root -g wheel -m "$perms" "$src" "$tmp"
 [ "$(sha256 -q "$tmp")" = "$expected" ] || fail "staged digest mismatch $dst"
 mv "$tmp" "$dst"
 [ "$(sha256 -q "$dst")" = "$expected" ] || fail "readback mismatch $dst"
}
# Both the old and new configuration explicitly keep the manager disabled.
install_pinned "$journal/manager.new" "$manager" "$hash" 0555
install_pinned "$journal/rc.new" "$rc" "$rc_pin" 0555
install_pinned "$journal/rcconf.new" "$rcconf" "$rcconf_pin" 0600
[ "$(jexec fi-crl sysrc -n -f /etc/rc.conf.d/fi_crl_manager fi_crl_manager_enable)" = NO ] || fail 'manager must remain disabled'
# Verify no legacy certificate arguments in the new executable's public help.
jexec fi-crl /usr/local/sbin/fi-crl-manager -h > "$journal/help" 2>&1
if grep -Eq 'client-cert|client-key' "$journal/help";then fail 'manager still exposes client identity flags';fi
printf 'UPGRADED\n' > "$journal/state";sync
doneflag=yes
echo 'FI CRL JAIL UPGRADE PASS manager_disabled=true client_certificate_required=false consumers_unchanged=true'
