# FI C220 backend efficiency candidate — controlled development deployment

This is an unreleased backend-usn development maintenance procedure, not a
production release or clean-install guide. PR #19 development acceptance
does not prove performance on the physical C220.

## Gate and candidate

- Accepted code and deployment utility revision:
  `27663f2e009c80bad4d77ef7d7e1aeb9b7a4a764`.
- Native FreeBSD 15.1 / PostgreSQL 18 disposable VM:
  [47652554149](https://github.com/Iron-Signal-Systems/fi/actions/runs/47652554149).
  The actual 0016 transaction and rollback ran on the populated fixture;
  repeat and drift cases were rejected; evidence and constraints matched.
- Regression tests and FreeBSD cross-compilation:
  [47652559129](https://github.com/Iron-Signal-Systems/fi/actions/runs/47652559129).
- CI pass is not an authorization to start services on C220.
- Operator approved on 2026-12-06 at 13:36 UTC: integrate into backend-usn
  and conduct a controlled C220 development deployment before establishing
  the new performance reference point. Performance acceptance remains a
  release gate; native correctness tests do not establish performance.
  Live before/after measurements are observational, not identical-corpus
  benchmarking. The existing historical Pending clone gate is not a
  comparable direct-writer benchmark; do not bypass it or replay against
  authoritative live SQL. No main integration or release is authorized.
- The final integration commit and its checks must be reviewed and pinned
  before building from backend-usn. No use of a floating branch or main.

## Phase 0 — read-only physical preflight

From physical root@c220, record the UTC time, installed hashes, real service
states, current PostgreSQL identity and database counts; do not stop or
start anything. Check trust status including current CRL freshness, storage
capacity, and current mount permissions. Use the existing
`fi_c1_c220_receiver_sor_readiness_audit.sh --audit` from a reviewed checkout.
Review the actual configuration and source roster; do not print private
keys, passwords or DSNs. Preserve telemetry and current WAL/IO statistics.

```sh
date -u
hostname -s; uname -sr; jls
jexec fi-receiver service fi_receiver onestatus
jexec fi-sor service fi_c1_sor_live onestatus
jexec fi-sor service postgresql onestatus
jexec -U fi-receiver fi-receiver /usr/local/sbin/fi-receiver trust status
sha256 -q /fast/jails/roots/fi-receiver/usr/local/sbin/fi-receiver
sha256 -q /fast/jails/roots/fi-sor/usr/local/sbin/fi-c1-sor-live
zpool list
zfs list -o name,used,avail,mountpoint
jexec -U postgres fi-sor psql -X -w -v ON_ERROR_STOP=1 -P pager=off \
 -h /var/db/fi/sor/run -p 5432 -d fi <<'SQL'
BEGIN READ ONLY;
SELECT current_database(),current_user,version(),pg_is_in_recovery();
SHOW data_directory;
SELECT system_identifier FROM pg_control_system();
SELECT (SELECT count(*) FROM fi.recorded_generation) AS generations,
 (SELECT count(*) FROM fi.source_batch) AS batches,
 (SELECT count(*) FROM fi.source_record) AS records,
 (SELECT count(*) FROM fi.ingest_journal WHERE outcome='Accepted') AS accepted,
 (SELECT count(*) FROM fi_c1_pending.generation_control) AS pending;
SELECT datname,usename,application_name,state,count(*)
 FROM pg_stat_activity WHERE datname='fi'
 GROUP BY 1,2,3,4 ORDER BY 1,2,3,4;
SELECT * FROM pg_stat_wal;
SELECT * FROM pg_stat_checkpointer;
COMMIT;
SQL
```

Stop and review any discrepancy. No reset, role migration, source removal
or READY purge is part of this change.

## Phase 1 — build only (fi-dev)

After integration review and final check verification, build the exact
approved backend-usn commit in a clean, separate checkout on fi-dev, using
Go 1.27.x and the existing build utility. Set PIN to the reviewed 40-character
integration SHA (not the historical acceptance SHA above). Do not forge
GitHub Actions environment variables to bypass the build branch check.

```sh
# In fi-dev, from the reviewed clean backend-usn checkout:
test "$(git branch --show-current)" = backend-usn
test "$(git rev-parse HEAD)" = "$PIN"
test -z "$(git status --porcelain)"
SHORT=$(printf '%s' "$PIN" | cut -c1-8)
sh tools/deployment/freebsd/build-fi-backend-usn.sh \
 "/home/jwood/fi-backend-usn-stage-$SHORT"
cat "/home/jwood/fi-backend-usn-stage-$SHORT/BUILD-MANIFEST.txt"
```

Review the receiver/C1 hashes independently and verify the build manifest,
source revision, Go toolchain and platform. Retain the prior executables.
No telemetry binary or service wrapper change is intended in this cutover.

## Phase 2 — establish maintenance boundary

With explicit physical deployment authorization, preserve a verified
recoverable PostgreSQL backup and existing custody/receipt/READY inventory.
Use the operator's approved backup procedure, not RESET_DB or CLEAR_REC.
Confirm sender capacity for the expected receiver outage. Do not modify
Windows services or clear their queues.

Record which services were running. Stop receiver admission and C1 through
their normal rc services, and stop any telemetry or reporting clients that
hold a connection to the fi database. PostgreSQL must remain running.
Confirm all receiver/C1 processes are gone and all other fi SQL client
sessions are disconnected. Do not terminate unknown sessions automatically.
If telemetry is paused, retain its spool and cursor; restore only services
that were intentionally paused.

## Phase 3 — apply 0016, then install binaries while offline

Use the reviewed integration checkout on physical C220; define OPS as its
absolute tools/deployment/freebsd/operations directory. Confirm its commit
matches PIN. The migration operates on both fi and fi_c1_pending in one
transaction, keeping original uniqueness constraints. It requires the 0015
FK graph and existing four redundant indexes with exact retained coverage.
Select a new private absolute rollback directory outside custody and PGDATA.

```sh
sh "$OPS/fi_c1_c220_apply_redundant_ingest_indexes_0016.sh" --selftest
sh "$OPS/fi_c1_c220_apply_redundant_ingest_indexes_0016.sh" --preflight
# Separate operator authorization; MIGRATION_ROLLBACK must not exist:
sh "$OPS/fi_c1_c220_apply_redundant_ingest_indexes_0016.sh" \
 --apply AUTHORIZE_FI_V1_DEV_REDUNDANT_INDEXES_0016 "$MIGRATION_ROLLBACK"
sh "$OPS/fi_backend_usn_c220_matched_offline_cutover.sh" --audit "$PIN"
# Use the independently reviewed 64-character digests from Phase 1:
FI_DEV_MATCHED_DEPLOY_APPROVED=INSTALL_REVIEWED_MATCHED_BACKEND_OFFLINE \
 sh "$OPS/fi_backend_usn_c220_matched_offline_cutover.sh" \
 --install "$PIN" "$RECEIVER_SHA256" "$C1_SHA256"
```

If any command fails, stop. Do not chain commands without checking exit
status. Do not start either executable if migration or installation outcome
is uncertain. Save both reported rollback directories. The cutover utility
checks name inventories and canonical counts; it is not a complete bytewise
custody audit or a replacement for the independent signed evidence proof.
Its failure trap restores both old binaries on ordinary errors/signals;
a host/power failure requires inspecting both installed hashes manually.

## Phase 4 — controlled startup

Verify both installed binary hashes, receiver trust READY, and configured
C1 read-only preflight. Confirm current role separation (fi_c1_writer and
fi_c1_publisher); no role/HBA changes are authorized. Restore receiver and
C1 only under explicit startup approval. Use existing rc services, not
obsolete one-time role-migration scripts or direct ingestion commands.

```sh
jexec fi-receiver service fi_receiver onestart
jexec fi-receiver service fi_receiver onestatus
jexec -U fi-sor fi-sor env FI_C1_LIVE_PREFLIGHT=YES \
 /usr/local/libexec/fi-c1-sor-live-run
jexec fi-sor service fi_c1_sor_live onestart
jexec fi-sor service fi_c1_sor_live onestatus
```

Restore paused telemetry services only if they were running before the
maintenance window. Verify sampler/uploader status and preserve the log
cursor. If startup fails, stop and inspect; never publish acceptance-only
recovery or repair records merely to get a green status.

## Phase 5 — physical performance reference point

Record exact old/new binary revisions, configuration, source roster, hardware,
database settings, input bytes, generation identities and record-family mix.
For an apples-to-apples performance comparison use identical signed corpus,
fresh isolated comparable database state, and identical durability and
worker settings; compare direct canonical writer to direct canonical writer,
not legacy Pending clone to direct writer. Never replay into authoritative
live FI just to benchmark. A live before/after comparison on different
generations is observational, not an identical-corpus speedup.

Retain per-generation A elapsed, independent B finalization, publication,
end-to-end duration, cache load, records, family rows, workers, WAL bytes,
checkpoint counts, RSS, CPU and storage IO. Measure READY backlog age and
arrival rate. Reconcile generation telemetry to canonical Accepted using
the existing application telemetry audit and a closed UTC window after
cutover. Require unique matching receipt, count, revision and independent B
for each accepted generation; incomplete coverage is not a performance pass.

For rolling concurrent generations report aggregate accepted records
divided by the elapsed wall-clock observation interval (including idle time
if measuring service capacity). Separately report per-generation latency and
record-weighted per-generation throughput (sum records / sum durations).
Overlapping generation durations are not aggregate system throughput.
Use stable backlogged intervals for capacity estimates and report latency
under normal arrivals. Compare against earlier measured references; do
not claim a new record/s value from implementation or CI alone.

## Rollback

Before startup, if needed, keep both services stopped, inspect exact prior
hashes and restore both original binaries from the cutover backup using
atomic same-directory replacement with original ownership/mode. If required
for old-binary compatibility, verify the saved rollback SQL checksum and
reconstruct the four indexes using the same local postgres connection while
all FI SQL clients are offline. Index reconstruction may require substantial
time and free space. Verify the original catalog and executable hashes.
After any new generations have been accepted, never restore an old database
snapshot or discard new evidence simply to reverse this optimization.
Assess old-reader/writer compatibility before allowing any rollback startup.
No automated data reset or rollback of authoritative evidence is permitted.

Physical C220 remains untouched until the operator performs the approved
maintenance commands. Live acceptance and a new measured reference point
are separate from development CI.
