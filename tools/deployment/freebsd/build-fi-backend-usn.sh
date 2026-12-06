#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI backend-usn TWO-JAIL DEVELOPMENT BUILD: receiver, SoR and offline admin.
# Build/stage only. Never install binaries, touch PostgreSQL, alter custody,
# reload jails, enable services, or change the live C220.
set -eu
umask 077
fail(){ echo "FI BACKEND-USN BUILD STOP: $*" >&2; exit 1; }

[ "$#" -eq 1 ] || fail "usage: sh tools/deployment/freebsd/build-fi-backend-usn.sh /absolute/new/staging-dir"
destination=$1
case "$destination" in /*) ;; *) fail "staging destination must be absolute";; esac
[ "$destination" != / ] && [ ! -e "$destination" ] && [ ! -L "$destination" ] ||
    fail "staging destination must not already exist"
parent=$(dirname "$destination")
[ -d "$parent" ] && [ ! -L "$parent" ] || fail "staging parent must exist and must not be a symlink"
[ "$(uname -s)" = FreeBSD ] && [ "$(uname -m)" = amd64 ] ||
    fail "native FreeBSD/amd64 host required"

root=$(CDPATH= cd "$(dirname "$0")/../../.." && pwd -P) ||
    fail "cannot locate FI source root"
[ -f "$root/go/go.mod" ] && [ -f "$root/LICENSE" ] ||
    fail "complete FI Git source checkout required"
git -C "$root" rev-parse --is-inside-work-tree | grep -qx true ||
    fail "Git source checkout required"
commit=$(git -C "$root" rev-parse HEAD) || fail "missing source commit"
[ -z "$(git -C "$root" status --porcelain)" ] ||
    fail "dirty checkout prohibited for controlled test build"
branch=$(git -C "$root" symbolic-ref --short HEAD 2>/dev/null || :)
build_branch=backend-usn
if [ "$branch" != backend-usn ]; then
    [ "${GITHUB_ACTIONS:-}" = true ] &&
    [ "${GITHUB_SHA:-}" = "$commit" ] ||
        fail "backend-usn branch (or exact authenticated CI commit) required"
    case "${GITHUB_REF_NAME:-}" in
        backend-usn|backend-usn-fix-volume-selective-binding|dev/backend-usn-efficiency-20261206|dev/backend-usn-throughput-20261206|dev/backend-usn-relational-efficiency-20261206)
            build_branch=$GITHUB_REF_NAME ;;
        *) fail "unapproved backend-usn CI branch" ;;
    esac
    [ -z "$branch" ] || [ "$branch" = "$build_branch" ] ||
        fail "CI branch identity disagrees with checkout"
fi
version=$(go version) || fail "Go compiler unavailable"
printf '%s\n' "$version" | grep -Eq '^go version go1[.]27[.]' ||
    fail "Go 1.27.x required"

stage=$(mktemp -d "$destination.tmp.XXXXXXXX") ||
    fail "could not create private binary staging directory"
cleanup(){ [ -z "${stage:-}" ] || rm -rf "$stage"; }
trap cleanup EXIT HUP INT TERM
cd "$root/go"
for component in fi-receiver fi-c1-sor-local fi-c1-private-schema fi-telemetry-backend fi-crl-manager; do
    echo "FI BACKEND-USN BUILD component=$component commit=$commit"
    CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 \
        go build -trimpath -tags fi_c1_sor_dev -o "$stage/$component" "./cmd/$component" ||
        fail "cannot compile $component"
    chmod 0555 "$stage/$component"
    go version -m "$stage/$component" | grep -q 'GOOS=freebsd' ||
        fail "$component GOOS mismatch"
    go version -m "$stage/$component" | grep -q 'GOARCH=amd64' ||
        fail "$component GOARCH mismatch"
done
install -m 0555 "$root/tools/deployment/freebsd/runtime.d/fi-c1-sor-live-run.sh" "$stage/fi-c1-sor-live-run"
for operation in apply rollback;do
    sh "$root/tools/deployment/freebsd/operations/fi_c1_c220_apply_normalized_0018.sh" "--print-$operation-sql" > "$stage/0018-$operation.sql" ||
        fail "cannot generate normalized migration $operation"
    chmod 0444 "$stage/0018-$operation.sql"
done
[ "$(git -C "$root" rev-parse HEAD)" = "$commit" ] &&
[ -z "$(git -C "$root" status --porcelain)" ] ||
    fail "source changed during controlled build"
{
    printf 'FI_BACKEND_BRANCH=%s\n' "$build_branch"
    printf 'FI_BACKEND_COMMIT=%s\n' "$commit"
    printf 'FI_BACKEND_TOOLCHAIN=%s\n' "$version"
    for component in fi-receiver fi-c1-sor-local fi-c1-private-schema fi-telemetry-backend fi-crl-manager fi-c1-sor-live-run 0018-apply.sql 0018-rollback.sql; do
        printf 'SHA256_%s=%s\n' "$component" "$(sha256 -q "$stage/$component")"
    done
    printf 'BUILD_ONLY=true\nSERVICES_STARTED=false\nC220_SO_R_UNCHANGED=true\n'
} > "$stage/BUILD-MANIFEST.txt"
chmod 0444 "$stage/BUILD-MANIFEST.txt"
chmod 0750 "$stage"
mv "$stage" "$destination" || fail "could not publish atomic staged binaries"
stage=
echo "FI BACKEND-USN BINARY STAGE PASS path=$destination commit=$commit live_services_unchanged=true"
