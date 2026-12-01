# C220 runtime operations and disposable acceptance

These scripts are current C220-specific operational or read-only verification helpers, extracted from the retired `fi-backlog-recover` experimental command tree. The backlog CLI and clone-benchmark tooling are **not** an FI runtime component.

| Script | Purpose |
|---|---|
| `START_FI-BACKEND` | **DEV ONLY** one-command C220 startup for PostgreSQL, receiver, live C1, host/SoR telemetry. Includes a *one-time operator-confirmed* transition from legacy `fi_ingest` PostgreSQL login to `fi_c1_writer` and reviewed direct canonical grants; preserves all FI data and credential backups; never brings back the obsolete `fi-ingest` jail or C1 Local service. `--preflight` is read-only, `--status` inventories services. |
| `CLEAR_REC` | **DEV ONLY** separate receiver reset. `CLEAR_REC --preflight` inventories five exact custody roots across independent ZFS filesystems. `CLEAR_REC` confirms, stops receiver/C1, snapshots each affected ZFS dataset, clears only receiver generation/recorded/READY/cache/transport contents, verifies them empty and leaves services stopped. Never touches PostgreSQL, trust roots, or receiver configuration. **Never ship in production.** |
| `RESET_DB` | **DEV ONLY**, physical C220/PG18-cluster-pinned, operator-confirmed reset. `RESET_DB --preflight` is read-only; `RESET_DB` independently stops C220 receiver/C1, verifies an FI-only SQL backup, drops and rebuilds only the development `fi` database to 0011, and leaves services stopped; receiver custody is untouched. NEVER install in production. |
| `fi_c1_c220_operational_install.sh` | Explicit host-pinned stage/start helper (operator-controlled; **not** a fresh-install recipe) |
| `fi_c1_freebsd_postgres18_native.sh` | Disposable GitHub FreeBSD VM / PG18 acceptance test; hard refuses physical C220 |
| `fi_c1_c220_telemetry_peer_auth.sh` | Telemetry PostgreSQL peer-auth inspection |
| `fi_c1_c220_telemetry_acceptance.sh` | Telemetry validation helper |
| `fi_c1_c220_telemetry_storage_audit.sh` | Telemetry spool / mounts audit |
| `fi_c1_c220_receiver_sor_readiness_audit.sh` | Receiver → SoR read-only readiness audit |
| `fi_c1_c220_22b_usn_attestation_audit.sh` | Read-only 22B C:/G: original USN header, exclusion-receipt, orphan and interval coverage audit (`--preflight` before migration 0011; `--audit` requires corrected view) |
| `fi_c1_c220_apply_usn_attestation_view_0011.sh` | C220-only, checksum-pinned FI v1 view-only migration: `--preflight` does not write; `--apply` requires exact operator authorization and follows with independent read-only attestation |
| `fi_c1_c220_receiver_live_runtime_audit.sh` | Receiver runtime inventory audit |
| `verify_c220_live_sources.sh` | FreeBSD-only rebuild and SHA-256 comparison of the three recorded C220 binary candidates; requires exact source revisions and Go 1.27.4; **no passing execution transcript has been accepted in this repo** |

The `operational_install` helper defaults to the original C220 working-clone path for compatibility. To use a different working clone, set `FI_C220_REPO=/absolute/path` explicitly. **Never run any live deployment mode based only on these docs**; the installed versions/hashes and non-secret service configuration must be checked first.

[Current backend and diagrams](../../../../docs/architecture/FI-C220-CURRENT-BACKEND.md) · [As-built inventory](../../../../docs/deployment/C220-FREEBSD-AS-BUILT-20261127.md).

## FI development-only C220 database reset

This is intentionally **not** part of Windows `REPLACE`, not an upgrade, and
must **never** be distributed in a production package. On the known development
C220 only, use `RESET_DB --preflight` for the read-only inspection, then
`RESET_DB` for a single interactive command (type `RESET_DEV_FI_DB`). The
operator separately replaces Windows FI and establishes a new source epoch.
The utility has hardcoded physical-host, PostgreSQL system-identifier, role,
SQL migration SHA-256 checks; it does not accept an
arbitrary server, database, configuration or location argument. It preserves
`fi_telemetry`, the PostgreSQL cluster, and **all original receiver custody, READY markers, and cache** untouched, while retaining a verified FI-only logical backup.
Receiver/C1 are left stopped. Do not restart them as a clean epoch until the
old receiver intake has been separately reconciled or isolated. That operation
is intentionally **not** part of `RESET_DB`.

**Operator installation is separate**: after syncing and reviewing the
`backend-usn` branch on fi-dev, copy the script into `/usr/local/sbin/RESET_DB`
on physical C220 with root-only permissions. The C220 program remains
absent from all production deployment packaging. A test of just the Windows
collector executable or an unrelated backend binary does not automatically
authorize resetting PostgreSQL.

The older `fi_backend_usn_reset_dev_sor.sh` is pinned to the obsolete 0009
schema. Do not use it for the current 0011+ backend. See
`docs/operations/fi-v1-coordinated-development-replace.md`.

## FI development-only receiver reset (separate from RESET_DB)

`CLEAR_REC --preflight` is read-only and reports each of the five receiver
custody directories and the actual ZFS dataset backing it. It does **not**
require the directories to share a filesystem. On this C220, `generation`,
`recorded`, and `ready` have dedicated datasets, while `verified-cache`
resides on the authorized parent dataset `work/fi-c220-20261114`.
The parent snapshot may include unrelated contents of that same dataset;
`CLEAR_REC` deletes **only** children of the five exact receiver paths,
never any other directory on the parent dataset. On the exact authorized DEV
C220, `CLEAR_REC` stops the receiver and C1 services, requires interactive
`CLEAR_DEV_RECEIVER` approval, and snapshots each verified receiver custody
ZFS dataset **before** recursively deleting only the children of the five
approved directories. ZFS snapshots preserve the old test epoch for rollback;
there is no `zfs rollback`, `zfs destroy`, mount change, PostgreSQL
reset, or service restart in this command.

This operation is destructive to the *active* receiver test intake. It is
**never** part of production deployment, Windows `REPLACE`, or `RESET_DB`.
Windows FISender must be stopped and its previous test spool retired by a
separate Windows REPLACE. `RESET_DB` independently resets the development
SoR. Run both development tools and verify clean state before reactivating
receiver/C1 and FISender, otherwise old sender generations can be re-admitted.

## One-command DEV backend start after RESET_DB and CLEAR_REC

With the `backend-usn` source already synced and reviewed on `fi-dev`,
install the root-owned script `tools/deployment/freebsd/operations/START_FI-BACKEND`
as `/usr/local/sbin/START_FI-BACKEND` on physical C220.

- `START_FI-BACKEND --preflight`: read-only PostgreSQL cluster/schema/role,
  approved source, config, and current service inventory. It does not alter
  SQL roles, credentials, binaries, or services.
- `START_FI-BACKEND`: idempotently brings PostgreSQL, both scoped telemetry
  collectors, telemetry uploader, receiver, and C1 Live online. The first
  time only, prompts `MIGRATE_DEV_C1_WRITER`, builds C1 from an approved
  checked-out Go tree, backs up its old binary/private DSN, renames the
  SQL role without changing its OID, narrows canonical writer/publisher
  authority and verifies C1's real SQL/custody startup preflight.
- `START_FI-BACKEND --status`: inventories backend services without
  starting or modifying them.

On the as-built C220, the one-time SQL identity cutover also renames
`pg_hba.conf` line 13 (`local fi fi_ingest peer map=fi_c1_sor`) to
`fi_c1_writer` while commenting out the **obsolete remote host** rule
on line 21 (`172.20.20.21`, formerly `fi_ingest`). It never carries that
remote access over to the new C1 role. Both auth files are preserved for
recovery and a failed SQL rename restores their original contents.

These scripts are *development-only*. The legacy `fi-ingest` jail and
`fi_c1_sor_local` service must remain disabled. The temporary
`fi_ingest` name appears only in original checksum-pinned offline SQL
migration assets; after the governed C1 role transition there is **no
active `fi_ingest` PostgreSQL login**. Keep 22B FISender stopped until its
separate approved Windows `REPLACE` is completed. A passing start is not
yet an end-to-end signed-generation acceptance proof.
