#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Explicit offline matched binary and CRL consumer activation.
# Preserves original CRLs, source registry, evidence and database.
# Does not stop/start services or enable polling; operator owns that decision.
set -eu
umask 077
fail(){ echo "FI CRL ACTIVATE STOP: $*" >&2; exit 1; }
[ "$#" = 4 ] || fail 'usage: --audit|--activate ABSOLUTE_STAGE EXACT_COMMIT MANIFEST_SHA256'
mode=$1; stage=$2; pin=$3; manifest_pin=$4
case "$mode" in --audit|--activate) ;; *) fail 'invalid mode';; esac
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || fail 'physical root@c220 only'
case "$stage" in /fast/jails/roots/fi-dev/home/jwood/fi-backend-usn-stage-*) ;; *) fail 'unexpected stage';; esac
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{40}$' || fail 'invalid commit'
config=/work/fi-c220-20261114/config/receiver
store=/var/db/fi-crl
receiver=/fast/jails/roots/fi-receiver
sor=/fast/jails/roots/fi-sor
r_dst=$receiver/usr/local/sbin/fi-receiver
s_dst=$sor/usr/local/sbin/fi-c1-sor-live
crljail=/fast/jails/roots/fi-crl
manager=$crljail/usr/local/sbin/fi-crl-manager
jailconfig=/usr/local/etc/fi-crl-trust
manifest=$stage/BUILD-MANIFEST.txt
rcconf=$crljail/etc/rc.conf.d/fi_crl_manager
regular(){ [ -f "$1" ] && [ ! -L "$1" ] || fail "unsafe file $1"; }
manifest_hash(){
 h=$(sed -n "s/^SHA256_$1=//p" "$manifest")
 printf '%s\n' "$h" | grep -Eq '^[0-9a-f]{64}$' || fail "missing manifest hash $1"
 regular "$stage/$1"
 [ "$(sha256 -q "$stage/$1")" = "$h" ] || fail "stage digest mismatch $1"
 printf '%s\n' "$h"
}
regular "$manifest"
printf '%s\n' "$manifest_pin" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid approved manifest digest'
[ "$(sha256 -q "$manifest")" = "$manifest_pin" ] || fail 'approved manifest digest mismatch'
grep -Fx "FI_BACKEND_COMMIT=$pin" "$manifest" >/dev/null || fail 'manifest commit mismatch'
r_hash=$(manifest_hash fi-receiver)
s_hash=$(manifest_hash fi-c1-sor-local)
m_hash=$(manifest_hash fi-crl-manager)
[ "$(sha256 -q "$manifest")" = "$manifest_pin" ] || fail 'manifest changed during audit'
regular "$manager";regular "$r_dst";regular "$s_dst";regular "$rcconf"
[ "$(sha256 -q "$manager")" = "$m_hash" ] || fail 'installed manager mismatch'
[ "$(sysrc -n -f "$rcconf" fi_crl_manager_enable)" = NO ] || fail 'manager must be disabled'
[ "$(jls -j fi-crl -n path | sed 's/^path=//')" = "$crljail" ] || fail 'dedicated CRL jail path mismatch'
[ "$(jexec fi-crl hostname)" = fi-crl ] || fail 'dedicated CRL jail hostname mismatch'
[ "$(sysrc -n -f /etc/rc.conf.d/fi_crl_manager fi_crl_manager_enable)" = NO ] || fail 'legacy host manager must stay disabled'
if service fi_crl_manager onestatus >/dev/null 2>&1;then fail 'legacy host manager active';fi
if jexec fi-crl service fi_crl_manager onestatus >/dev/null 2>&1;then fail 'jail manager already running';fi
if jexec fi-crl pgrep -f '^/usr/local/sbin/fi-crl-manager' >/dev/null 2>&1;then fail 'manager process active';fi
for sub in pki/trust sources;do
 mount -p | awk -v s="$config/$sub" -v d="$crljail$jailconfig/$sub" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}' || fail "CRL public trust mount mismatch $sub"
done
mount -p | awk -v s="$store" -v d="$crljail$store" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^rw(,|$)/{n++} END{exit n!=1}' || fail 'CRL publisher mount mismatch'
[ "$(zfs get -H -o value readonly work/fi-c220-20261114/receiver-config)" = on ] || fail 'immutable trust must remain readonly'
ca=$config/pki/trust/fi-transport-ca.crt.pem
cahash=$(openssl x509 -in "$ca" -outform DER | sha256 -q)
file=$store/$cahash.crl.pem
regular "$file"
for jail in fi-receiver fi-sor;do
 root=/fast/jails/roots/$jail
 marker=$root/etc/fi-crl-store.conf
 [ ! -e "$marker" ] && [ ! -L "$marker" ] || fail "existing activation marker $jail"
 mount -p | awk -v s="$store" -v d="$root/var/db/fi-crl" '$1==s&&$2==d&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}' || fail "CRL mount mismatch $jail"
 jexec -U "$jail" "$jail" sh -c 'test -r "$1" && test ! -w "$1" && test ! -w /var/db/fi-crl' sh "/var/db/fi-crl/$cahash.crl.pem" || fail "CRL access mismatch $jail"
done
# A read-only endpoint poll must succeed before replacing any service binary.
# Only config-defined exact certificate pins can authenticate.
cert=$(sysrc -n -f "$rcconf" fi_crl_manager_client_cert)
key=$(sysrc -n -f "$rcconf" fi_crl_manager_client_key)
port=$(sysrc -n -f "$rcconf" fi_crl_manager_port)
workers=$(sysrc -n -f "$rcconf" fi_crl_manager_workers)
timeout=$(sysrc -n -f "$rcconf" fi_crl_manager_timeout)
[ "$(sysrc -n -f "$rcconf" fi_crl_manager_config_root)" = "$jailconfig" ] || fail 'config root mismatch'
[ "$(sysrc -n -f "$rcconf" fi_crl_manager_store)" = "$store" ] || fail 'store mismatch'
jexec fi-crl /usr/local/sbin/fi-crl-manager -config-root "$jailconfig" -store "$store" -client-cert "$cert" -client-key "$key" -port "$port" -workers "$workers" -timeout "$timeout"
if [ "$mode" = --audit ];then echo 'FI CRL ACTIVATE AUDIT PASS read_only=true';exit 0;fi
[ "${FI_CRL_ACTIVATE_APPROVED:-}" = ACTIVATE_MATCHED_CRL_CONSUMERS ] || fail 'explicit activation approval required'
for spec in 'fi-receiver fi_receiver' 'fi-sor fi_c1_sor_live' 'fi-sor fi_c1_sor_local';do
 set -- $spec
 if jexec "$1" service "$2" onestatus >/dev/null 2>&1;then fail "$2 still running";fi
done
if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1;then fail 'receiver process active';fi
if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then fail 'C1 process active';fi
[ -z "$(find /work/fi-c220-20261114/custody/ready -type f -print)" ] || fail 'READY must drain before matched cutover'
# Pin the manifest bytes before deriving any executable identity used in
# mutation. Do not trust repeated reads from the mutable development jail.
private=$(mktemp -d /var/db/fi-crl-activation-inputs.XXXXXXXX)
chmod 0700 "$private"
cleanup(){ rm -f "$private/manifest" "$private/fi-receiver" "$private/fi-c1-sor-local"; rmdir "$private"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
install -o root -g wheel -m 0400 "$manifest" "$private/manifest"
[ "$(sha256 -q "$private/manifest")" = "$manifest_pin" ] || fail 'private manifest digest mismatch'
grep -Fx "FI_BACKEND_COMMIT=$pin" "$private/manifest" >/dev/null || fail 'private manifest commit mismatch'
for name in fi-receiver fi-c1-sor-local;do
 expected=$(sed -n "s/^SHA256_$name=//p" "$private/manifest")
 printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' || fail "invalid private manifest digest $name"
 install -o root -g wheel -m 0500 "$stage/$name" "$private/$name"
 [ "$(sha256 -q "$private/$name")" = "$expected" ] || fail "private staged binary mismatch $name"
done
r_hash=$(sed -n 's/^SHA256_fi-receiver=//p' "$private/manifest")
s_hash=$(sed -n 's/^SHA256_fi-c1-sor-local=//p' "$private/manifest")
m_hash=$(sed -n 's/^SHA256_fi-crl-manager=//p' "$private/manifest")
[ "$(sha256 -q "$manager")" = "$m_hash" ] || fail 'private manifest manager mismatch'
# Refresh the shared file before activation, not the legacy trust files.
jexec fi-crl /usr/local/sbin/fi-crl-manager -config-root "$jailconfig" -store "$store" -client-cert "$cert" -client-key "$key" -port "$port" -workers "$workers" -timeout "$timeout" -apply
backup=$(mktemp -d /var/db/fi-crl-cutover.XXXXXXXX)
cp -p "$r_dst" "$backup/fi-receiver"
cp -p "$s_dst" "$backup/fi-c1-sor-live"
printf 'commit=%s\nmanifest_sha256=%s\nreceiver_sha256=%s\nc1_sha256=%s\n' "$pin" "$manifest_pin" "$r_hash" "$s_hash" > "$backup/identity"
printf 'ACTIVATING\n' > "$backup/state"
sync
echo "FI CRL CUTOVER REVIEW=$backup"
install_pinned(){
 src=$1; dst=$2; expected=$3
 tmp=$(mktemp "$dst.crl.XXXXXXXX")
 install -o root -g wheel -m 0555 "$src" "$tmp"
 [ "$(sha256 -q "$tmp")" = "$expected" ] || fail "temporary binary mismatch $dst"
 mv "$tmp" "$dst"
 [ "$(sha256 -q "$dst")" = "$expected" ] || fail "installed binary mismatch $dst"
}
# No automatic rollback to older CRL trust after a marker has been
# activated. On failure both services remain offline for explicit review.
install_pinned "$private/fi-receiver" "$r_dst" "$r_hash"
install_pinned "$private/fi-c1-sor-local" "$s_dst" "$s_hash"
for jail in fi-receiver fi-sor;do
 marker=/fast/jails/roots/$jail/etc/fi-crl-store.conf
 tmp=$(mktemp "$marker.XXXXXXXX")
 printf 'version_id: 1.0\nstore: /var/db/fi-crl\n' > "$tmp"
 chown root:wheel "$tmp"; chmod 0444 "$tmp"
 mv "$tmp" "$marker"
done
sync
trust=$(jexec -U fi-receiver fi-receiver /usr/local/sbin/fi-receiver trust status)
printf '%s\n' "$trust"
printf '%s\n' "$trust" | grep -Eq '^Trust state[[:space:]]+READY$' || fail 'receiver trust not READY'
jexec -U fi-sor fi-sor env FI_C1_LIVE_PREFLIGHT=YES /usr/local/libexec/fi-c1-sor-live-run
printf 'ACTIVATED\n' > "$backup/state"
sync
echo 'FI CRL CONSUMER ACTIVATION PASS services_stopped=true manager_disabled=true database_unchanged=true'
echo 'Operator may enable and start manager inside fi-crl, verify CRL poll, then start receiver and C1.'
