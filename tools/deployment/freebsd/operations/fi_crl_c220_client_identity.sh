#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Dedicated CRL pull client identity. Never changes AD CS, existing FI
# certificates, source registry, services, custody or PostgreSQL.
set -eu
umask 077
export LC_ALL=C
fail(){ echo "FI CRL CLIENT IDENTITY STOP: $*" >&2; exit 1; }
[ "$(uname -s)" = FreeBSD ] && [ "$(hostname)" = fi-crl ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 1 ] || fail 'root inside dedicated fi-crl jail required'
[ "$#" -ge 2 ] || fail 'usage: --request FQDN | --install FQDN CERTIFICATE_PEM EXPECTED_DER_SHA256'
mode=$1; name=$2
# Exact DNS SAN; no wildcard, IP, trailing dot, shell metacharacters or CN-only identity.
[ "${#name}" -le 253 ] && printf '%s\n' "$name" | grep -Eq '^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$' || fail 'invalid backend DNS identity'
dir=/usr/local/etc/fi-crl-manager
config=/usr/local/etc/fi-crl-trust
store=/var/db/fi-crl
key=$dir/client.key.pem
csr=$dir/client.csr.pem
cert=$dir/client.crt.pem
protected_dir(){
 p=$1
 while [ "$p" != / ];do
  [ -d "$p" ] && [ ! -L "$p" ] && [ "$(stat -f '%u' "$p")" = 0 ] || fail "unsafe directory $p"
  perm=$(stat -f '%Lp' "$p")
  [ $((0$perm & 022)) -eq 0 ] || fail "writable directory $p"
  p=$(dirname "$p")
 done
}
regular(){
 [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -f '%u:%l' "$1")" = 0:1 ] || fail "unsafe file $1"
 perm=$(stat -f '%Lp' "$1")
 [ $((0$perm & 022)) -eq 0 ] || fail "writable file $1"
}
new(){ [ ! -e "$1" ] && [ ! -L "$1" ] || fail "existing object $1; no overwrite"; }
protected_dir "$dir"
[ "$(stat -f '%Lp' "$dir")" = 700 ] || fail 'identity directory must be root-only (prepare CRL store first)'
[ "$(sysrc -n -f /etc/rc.conf.d/fi_crl_manager fi_crl_manager_enable)" = NO ] || fail 'manager must be disabled'
if service fi_crl_manager onestatus >/dev/null 2>&1;then fail 'manager active';fi
[ "${FI_CRL_IDENTITY_APPROVED:-}" = PROVISION_CRL_CLIENT_ONLY ] || fail 'explicit identity provisioning approval required'
tmp=$(mktemp -d "$dir/.identity.XXXXXXXX")
trap 'rm -f "$tmp/key" "$tmp/csr" "$tmp/cert" "$tmp/key.pub" "$tmp/cert.pub" "$tmp/csr.pub" "$tmp/cert.der"; rmdir "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
case "$mode" in
 --request)
  [ "$#" = 2 ] || fail 'request takes only FQDN'
  new "$key"; new "$csr"; new "$cert"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$tmp/key"
  chmod 0600 "$tmp/key"
  openssl req -new -sha256 -key "$tmp/key" -subj "/O=Iron Signal Systems/OU=FI CRL Pull/CN=$name" -addext "subjectAltName=DNS:$name" -addext 'keyUsage=critical,digitalSignature' -addext 'extendedKeyUsage=clientAuth' -out "$tmp/csr"
  openssl req -in "$tmp/csr" -noout -verify
  chmod 0644 "$tmp/csr"
  # Same-filesystem hard links refuse overwrites. If interrupted after key
  # creation, preserve the key for explicit operator review.
  ln "$tmp/key" "$key"
  ln "$tmp/csr" "$csr"
  rm "$tmp/key" "$tmp/csr"
  sync
  echo "FI CRL CLIENT CSR PASS path=$csr dns=$name private_key_local=true"
  ;;
 --install)
  [ "$#" = 4 ] || fail 'install takes FQDN, issued PEM path and DER SHA256'
  input=$3; pin=$4
  case "$input" in /*) ;; *) fail 'absolute issued certificate path required';; esac
  printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{64}$' || fail 'invalid certificate pin'
  new "$cert"; regular "$key"; regular "$csr"
  [ "$(stat -f '%Lp' "$key")" = 600 ] || fail 'client key must be 0600'
  [ -f "$input" ] && [ ! -L "$input" ] || fail 'issued certificate must be regular PEM'
  # Normalize only the public leaf into root-owned staging before verification.
  openssl x509 -in "$input" -out "$tmp/cert"
  openssl x509 -in "$tmp/cert" -outform DER -out "$tmp/cert.der"
  [ "$(sha256 -q "$tmp/cert.der")" = "$pin" ] || fail 'issued certificate fingerprint mismatch'
  [ "$(openssl x509 -in "$tmp/cert" -noout -ext subjectAltName | tail -n 1 | tr -d '[:space:]')" = "DNS:$name" ] || fail 'issued certificate requires exact DNS SAN'
  [ "$(openssl x509 -in "$tmp/cert" -noout -ext extendedKeyUsage | tail -n 1 | sed 's/^[[:space:]]*//')" = 'TLS Web Client Authentication' ] || fail 'issued certificate requires clientAuth only'
  [ "$(openssl x509 -in "$tmp/cert" -noout -ext keyUsage | tail -n 1 | sed 's/^[[:space:]]*//')" = 'Digital Signature' ] || fail 'issued certificate requires digitalSignature only'
  [ "$(openssl x509 -in "$tmp/cert" -noout -ext basicConstraints | tail -n 1 | tr -d '[:space:]')" = CA:FALSE ] || fail 'issued certificate requires non-CA basic constraints'
  openssl req -in "$csr" -noout -verify
  openssl pkey -in "$key" -pubout -out "$tmp/key.pub"
  openssl req -in "$csr" -noout -pubkey > "$tmp/csr.pub"
  openssl x509 -in "$tmp/cert" -noout -pubkey > "$tmp/cert.pub"
  cmp -s "$tmp/key.pub" "$tmp/csr.pub" && cmp -s "$tmp/key.pub" "$tmp/cert.pub" || fail 'issued certificate, CSR and private key differ'
  root=$config/pki/trust/fi-root-ca.crt.pem
  issuer=$config/pki/trust/fi-transport-ca.crt.pem
  protected_dir "$config/pki/trust"; protected_dir "$store"
  regular "$root"; regular "$issuer"
  mount -p | awk '$2=="/usr/local/etc/fi-crl-trust/pki/trust"&&$3=="nullfs"&&$4~/^ro(,|$)/{n++} END{exit n!=1}' || fail 'public trust must be mounted readonly'
  openssl verify -CAfile "$root" "$issuer"
  openssl x509 -in "$issuer" -outform DER -out "$tmp/cert.der"
  crl=$store/$(sha256 -q "$tmp/cert.der").crl.pem
  regular "$crl"
  openssl verify -trusted "$issuer" -partial_chain -purpose sslclient -crl_check -CRLfile "$crl" "$tmp/cert"
  chmod 0644 "$tmp/cert"
  ln "$tmp/cert" "$cert"
  rm "$tmp/cert"
  sync
  echo "FI CRL CLIENT INSTALL PASS dns=$name sha256=$pin manager_disabled=true"
  ;;
 *) fail 'invalid mode';;
esac
