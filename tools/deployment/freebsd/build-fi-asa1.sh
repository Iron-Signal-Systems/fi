#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Stage a matched native rolling candidate only; no install or DB mutation.
set -eu
umask 077
fail(){ echo "FI ASA1 BUILD STOP: $*" >&2; exit 1; }
[ "$#" -eq 2 ] || fail "usage: sh build-fi-asa1.sh REVIEWED_FULL_COMMIT /absolute/new/staging-dir"
pin=$1; destination=$2
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{40}$' || fail "exact commit required"
case "$destination" in /*) ;; *) fail "absolute destination required";; esac
[ "$destination" != / ] && [ ! -e "$destination" ] && [ ! -L "$destination" ] || fail "destination must not exist"
parent=$(dirname "$destination")
[ -d "$parent" ] && [ ! -L "$parent" ] && [ "$(cd "$parent" && pwd -P)" = "$parent" ] || fail "clean existing parent required"
root=$(CDPATH= cd "$(dirname "$0")/../../.." && pwd -P)
[ "$(git -C "$root" rev-parse HEAD)" = "$pin" ] && [ -z "$(git -C "$root" status --porcelain)" ] || fail "exact clean checkout required"
[ "$(uname -s)" = FreeBSD ] && [ "$(uname -m)" = amd64 ] || fail "native FreeBSD amd64 build required"
version=$(go version)
printf '%s\n' "$version" | grep -Eq '^go version go1[.]27[.]' || fail "Go 1.27.x required"
stage=$(mktemp -d "$destination.tmp.XXXXXXXX")
cleanup(){ [ -z "${stage:-}" ] || rm -rf "$stage"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cd "$root/go"
for component in fi-receiver fi-c1-sor-local; do
    CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -tags fi_c1_sor_dev -o "$stage/$component" "./cmd/$component"
    chmod 0555 "$stage/$component"
    go version -m "$stage/$component" | grep -q 'GOOS=freebsd' || fail "$component OS mismatch"
    go version -m "$stage/$component" | grep -q 'GOARCH=amd64' || fail "$component arch mismatch"
done
for action in apply rollback; do
    sh "$root/tools/deployment/freebsd/operations/fi_c1_c220_asa1_schema.sh" "--print-$action-sql" > "$stage/asa1-$action.sql"
    chmod 0444 "$stage/asa1-$action.sql"
done
install -m 0555 "$root/tools/deployment/freebsd/runtime.d/fi-c1-sor-asa1-run.sh" "$stage/fi-c1-sor-asa1-run"
install -m 0555 "$root/tools/deployment/freebsd/runtime.d/fi-c1-sor-asa1.rc.d" "$stage/fi-c1-sor-asa1.rc.d"
install -m 0555 "$root/tools/deployment/freebsd/runtime.d/fi-receiver-supervisor.sh" "$stage/fi-receiver-supervisor"
install -m 0444 "$root/tools/deployment/freebsd/runtime.d/fi-receiver-asa1.conf.example" "$stage/fi-receiver-asa1.conf.example"
install -m 0444 "$root/tools/deployment/freebsd/runtime.d/fi-c1-sor-asa1.conf.example" "$stage/fi-c1-sor-asa1.conf.example"
install -m 0444 "$root/docs/deployment/C220-ASA1-CONTROLLED-TEST.md" "$stage/C220-ASA1-CONTROLLED-TEST.md"
[ "$(git -C "$root" rev-parse HEAD)" = "$pin" ] && [ -z "$(git -C "$root" status --porcelain)" ] || fail "checkout changed"
{
    printf 'FI_ASA1_COMMIT=%s\nFI_ASA1_TOOLCHAIN=%s\n' "$pin" "$version"
    for component in fi-receiver fi-c1-sor-local asa1-apply.sql asa1-rollback.sql fi-c1-sor-asa1-run fi-c1-sor-asa1.rc.d fi-receiver-supervisor fi-receiver-asa1.conf.example fi-c1-sor-asa1.conf.example C220-ASA1-CONTROLLED-TEST.md; do
        printf 'SHA256 %s %s\n' "$component" "$(sha256 -q "$stage/$component")"
    done
    printf 'BUILD_ONLY=true\nSERVICES_STARTED=false\nDATABASE_UNCHANGED=true\n'
} > "$stage/BUILD-MANIFEST.txt"
chmod 0444 "$stage/BUILD-MANIFEST.txt"
chmod 0750 "$stage"
mv "$stage" "$destination"
stage=
echo "FI ASA1 STAGE PASS commit=$pin path=$destination"
