#!/bin/sh

# FI-MANAGED: ironsignal-fi-freebsd-runtime-v1
# FI-ROLE: receiver-supervisor
#
# The receiver owns one persistent bounded listener. This wrapper validates
# runtime configuration and then replaces itself with the receiver process.
# Listener-level failure remains service-fatal; individual connection failures
# are isolated inside fi-receiver.

set -eu

CONFIG="/etc/rc.conf.d/fi_receiver"
BINARY="/usr/local/sbin/fi-receiver"

fail()
{
    printf 'fi-receiver-supervisor: %s\n' "$*" >&2
    exit 1
}

[ -f "$CONFIG" ] &&
[ ! -L "$CONFIG" ] ||
    fail "runtime configuration is absent or invalid: $CONFIG"

. "$CONFIG"

[ -n "${fi_receiver_bind:-}" ] ||
    fail "fi_receiver_bind is required"

[ -n "${fi_receiver_custody_root:-}" ] ||
    fail "fi_receiver_custody_root is required"

[ -n "${fi_receiver_max_concurrent_connections:-}" ] ||
    fail "fi_receiver_max_concurrent_connections is required"

[ -n "${fi_receiver_max_data_bytes:-}" ] ||
    fail "fi_receiver_max_data_bytes is required"

[ -n "${fi_receiver_generation_custody_root:-}" ] ||
    fail "fi_receiver_generation_custody_root is required"

[ -n "${fi_receiver_generation_recorded_root:-}" ] ||
    fail "fi_receiver_generation_recorded_root is required"

[ -n "${fi_receiver_generation_ready_root:-}" ] ||
    fail "fi_receiver_generation_ready_root is required"

[ -n "${fi_receiver_generation_verified_cache_root:-}" ] ||
    fail "fi_receiver_generation_verified_cache_root is required"

[ -n "${fi_receiver_generation_max_canonical_bytes:-}" ] ||
    fail "fi_receiver_generation_max_canonical_bytes is required"

[ -n "${fi_receiver_generation_max_encoded_bytes:-}" ] ||
    fail "fi_receiver_generation_max_encoded_bytes is required"

[ -n "${fi_receiver_generation_max_manifest_bytes:-}" ] ||
    fail "fi_receiver_generation_max_manifest_bytes is required"

# Only the explicit rolling candidate may select a separately staged binary.
if [ "${fi_receiver_rolling_enable:-NO}" = YES ] && [ -n "${fi_receiver_rolling_binary:-}" ]; then
    BINARY=$fi_receiver_rolling_binary
    case "$BINARY" in /*) ;; *) fail "rolling binary must be absolute";; esac
    [ -f "$BINARY" ] && [ ! -L "$BINARY" ] || fail "unsafe rolling binary"
fi
[ -x "$BINARY" ] ||
    fail "receiver binary is absent or not executable: $BINARY"

set -- \
    -transport-listen \
    -bind "$fi_receiver_bind" \
    -custody-root "$fi_receiver_custody_root" \
    -max-concurrent-connections "$fi_receiver_max_concurrent_connections" \
    -max-data-bytes "$fi_receiver_max_data_bytes" \
    -generation-enable \
    -generation-decoder-concurrency "${fi_receiver_generation_decoder_concurrency:-4}" \
    -generation-custody-root "$fi_receiver_generation_custody_root" \
    -generation-recorded-root "$fi_receiver_generation_recorded_root" \
    -generation-ready-root "$fi_receiver_generation_ready_root" \
    -generation-verified-cache-root "$fi_receiver_generation_verified_cache_root" \
    -generation-max-canonical-bytes "$fi_receiver_generation_max_canonical_bytes" \
    -generation-max-encoded-bytes "$fi_receiver_generation_max_encoded_bytes" \
    -generation-max-manifest-bytes "$fi_receiver_generation_max_manifest_bytes"

# ASA-1 is opt-in and uses dedicated, pre-provisioned roots. No automatic
# migration or changes to the existing FIGT custody/receipt/READY roots.
case "${fi_receiver_rolling_enable:-NO}" in
    NO) ;;
    YES)
        [ -n "${fi_receiver_rolling_custody_root:-}" ] || fail "rolling custody root required"
        [ -n "${fi_receiver_rolling_recorded_root:-}" ] || fail "rolling recorded root required"
        set -- "$@" -rolling-enable \
            -rolling-custody-root "$fi_receiver_rolling_custody_root" \
            -rolling-recorded-root "$fi_receiver_rolling_recorded_root" \
            -rolling-workers-min "${fi_receiver_rolling_workers_min:-1}" \
            -rolling-workers-max "${fi_receiver_rolling_workers_max:-4}" \
            -rolling-inflight-bytes "${fi_receiver_rolling_inflight_bytes:-1g}" \
            -rolling-max-batch-data-bytes "${fi_receiver_rolling_max_batch_data_bytes:-512m}" \
            -rolling-max-manifest-bytes "${fi_receiver_rolling_max_manifest_bytes:-1m}" \
            -rolling-max-envelope-bytes "${fi_receiver_rolling_max_envelope_bytes:-75g}" \
            -rolling-max-wire-bytes "${fi_receiver_rolling_max_wire_bytes:-1g}" \
            -rolling-min-free-bytes "${fi_receiver_rolling_min_free_bytes:-10g}" \
            -rolling-cpu-target-percent "${fi_receiver_rolling_cpu_target_percent:-85}" \
            -rolling-decoder-concurrency "${fi_receiver_rolling_decoder_concurrency:-4}" \
            -rolling-session-timeout "${fi_receiver_rolling_session_timeout:-1h}" \
            -rolling-growth-interval "${fi_receiver_rolling_growth_interval:-250ms}" \
            -rolling-idle-retirement "${fi_receiver_rolling_idle_retirement:-30s}"
        if [ -n "${fi_receiver_rolling_acceptance_root:-}" ]; then
            set -- "$@" -rolling-acceptance-root "$fi_receiver_rolling_acceptance_root" \
                -rolling-reclaim-interval "${fi_receiver_rolling_reclaim_interval:-1s}" \
                -rolling-reclaim-batch-limit "${fi_receiver_rolling_reclaim_batch_limit:-128}"
        fi
        ;;
    *) fail "fi_receiver_rolling_enable must be YES or NO" ;;
esac

exec "$BINARY" "$@"
