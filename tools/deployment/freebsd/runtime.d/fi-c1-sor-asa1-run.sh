#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Separate controlled candidate launcher; no changes to legacy rc service.
set -eu
umask 077
[ "$(id -un)" = fi-sor ] && [ "$(id -u)" -ne 0 ] || { echo "ASA-1 requires fi-sor service identity" >&2; exit 1; }
[ "$#" -eq 1 ] || exit 1
case "$1" in --preflight|--continuous) mode=$1;; *) exit 1;; esac
. /etc/rc.conf.d/fi_c1_sor
. /etc/rc.conf.d/fi_c1_sor_asa1
: "${fi_c1_sor_postgres_local:?worker DSN required}"
: "${fi_c1_sor_postgres_publisher_local:?publisher DSN required}"
: "${fi_asa1_binary:?pinned candidate binary required}"
: "${fi_asa1_sources:?source roster required}"
: "${fi_asa1_custody_root:?rolling custody mount required}"
: "${fi_asa1_recorded_root:?rolling recorded mount required}"
: "${fi_asa1_acceptance_root:?rolling handoff required}"
if [ "$mode" = --continuous ]; then
    [ "${fi_asa1_enable:-NO}" = YES ] || { echo "ASA-1 not enabled" >&2; exit 1; }
fi
case "$fi_asa1_binary" in /*) ;; *) exit 1;; esac
[ -f "$fi_asa1_binary" ] && [ -x "$fi_asa1_binary" ] && [ ! -L "$fi_asa1_binary" ] || exit 1
if [ -n "${fi_c1_sor_pgpass:-}" ]; then PGPASSFILE=$fi_c1_sor_pgpass; export PGPASSFILE; fi
FI_C1_SQL_CPU_TARGET_PERCENT=${fi_asa1_cpu_target:-85}
FI_C1_SQL_HOLDING_BYTES=${fi_asa1_sql_holding_bytes:-1g}
FI_C1_SQL_HOLDING_JOBS=${fi_asa1_sql_holding_jobs:-64}
FI_C1_NTFS_COMMITTED_CACHE_BUDGET=${fi_asa1_identity_cache_budget:-256m}
export FI_C1_SQL_CPU_TARGET_PERCENT FI_C1_SQL_HOLDING_BYTES FI_C1_SQL_HOLDING_JOBS FI_C1_NTFS_COMMITTED_CACHE_BUDGET
exec "$fi_asa1_binary" -asa1-native-rolling "$mode" \
 -sources "$fi_asa1_sources" -custody-root "$fi_asa1_custody_root" \
 -recorded-root "$fi_asa1_recorded_root" -rolling-acceptance-root "$fi_asa1_acceptance_root" \
 -postgres-local "$fi_c1_sor_postgres_local" -postgres-publisher-local "$fi_c1_sor_postgres_publisher_local" \
 -sql-workers-max "${fi_asa1_sql_workers_max:-32}" -generation-workers "${fi_asa1_a_workers:-4}" \
 -rolling-park-limit "${fi_asa1_park_limit:-8}" -rolling-b-workers-min "${fi_asa1_b_min:-1}" \
 -rolling-b-workers-max "${fi_asa1_b_max:-4}" -rolling-b-queue-depth "${fi_asa1_b_queue:-8}" \
 -rolling-b-cpu-target-percent "$FI_C1_SQL_CPU_TARGET_PERCENT" -poll-interval "${fi_asa1_poll:-1s}" \
 -max-canonical-bytes "${fi_asa1_max_canonical_bytes:-80530636800}" \
 -max-encoded-bytes "${fi_asa1_max_encoded_bytes:-1073741824}" \
 -rolling-max-batch-data-bytes "${fi_asa1_max_data_bytes:-536870912}" \
 -max-manifest-bytes "${fi_asa1_max_manifest_bytes:-1048576}"
