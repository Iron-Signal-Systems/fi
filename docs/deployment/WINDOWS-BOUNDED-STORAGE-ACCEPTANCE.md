# Bounded Windows storage — fresh 22B development acceptance

Scope: `windows-usn-storage-simplification` only. This is an acceptance
sequence for the existing dedicated development server, not permission to
stage, replace, install or release FI. The regular signed package and native
installer remain the sole owners of installation and approval.

## Current development baseline

Commit `a9a8580b3a211c2c4c2dc49adb2bb642cdcd7b1a` passed Windows Collector CI,
Security Validation and CodeQL, including the combined disposable native SCM,
service-SID pipe interruption and actual producer-partition reconciliation
fixture. The subsequent cleanup-lock contention candidate must pass its own
CI before selection. A hosted fixture does not prove actual installed gMSA
rights, the authority's exact SID, live committed-cleanup recovery, end-to-end
custody or sustained throughput. See the architecture contract for remaining
release gates; do not infer acceptance from a signed build alone.

## 1. Select and build a candidate, AdminBox only

- Pin the full reviewed commit of the named development branch after all
  required CI workflows pass. Keep existing local changes intact.
- Confirm the independently approved release policy and existing signing
  identity; never generate new keys to bypass a failure.
- Use the existing Prepare-FI-USN-22B-Test.ps1 wrapper with
  SourceBranch=windows-usn-storage-simplification, BuildOnly, ExpectedCommit
  and ApprovedReleasePolicySHA256. It uses a clean detached worktree.
- The signing build reruns native installer, custody, broker, USN preflight, spool, transport sender and telemetry checkpoint tests at the exact pinned source. Windows Collector CI explicitly executes `internal/telemetrybackend` as well as the runtime packages. A green workflow that did not execute the native checkpoint package is not evidence that those tests passed.
- Verify the signed output manifest, hashes and installer trust. The existing
  fi-collector.exe implements FICollector, FIUSNEngine, FISecurityEngine and
  FIStorageAuthority through distinct service arguments. No additional
  authority executable is expected. The separate signed fi-governed-observation-engine.exe is required.
- Preserve the build-only gate. A separate explicit approval is required
  before the existing transfer script may stage the reviewed signed package.

## 2. Review the fresh operational configuration

Do not copy the old installed configuration as a new proposal. Preserve
the accepted receiver address/name, source identity, governed roots and
transport PKI intent as reviewed inputs. Discover actual local NTFS volumes
and free space; all storage placement is derived from those inputs, not
assumed drive letters.

Review these configuration groups:

| Group | Required review |
| --- | --- |
| Independent custody | Explicit five producers; one configured working root per admitted source volume, anchor included; disjoint governed and sender-pool namespaces. |
| Producer allocation | Explicit collector, governed, governed_observation, USN and security rollover sizes and multiplier 3; each producer budget is shared across its volume lanes. |
| Physical volume | Each storage.volume.<DRIVE>.root, rollover_size and min_free; the volume metadata allocation remains separate. |
| Sender pool | Explicit `sender.pool.shared_spillover = true` for the five-producer shared-pool candidate; one distinct path, approved size or time mode, unchanged hard max_size, outage_window only for time mode; delivery_workers=1 for initial acceptance unless separately approved. |
| Publication | sender.generation_interval=5m; spool.max_batch_records=250000, spool.target_batch_bytes=128M, spool.batch_max_age=5m are initial candidate settings, not measured throughput guarantees. Explicitly review spool.streaming_target_batch_bytes, source group ceilings, max_record_bytes and sender generation envelope feasibility. |
| Workers | Two per producer for the initial comparative test, with approved CPU policy; preserve explicit resource settings. |
| Identities | Six independent writer accounts plus the dedicated LocalSystem authority; installer discovers and binds SIDs. Never insert synthetic fixture SIDs into the proposal. |

For the fifth producer, explicitly specify governed_observation.workers_min,
governed_observation.workers_max, governed_observation.max_cpu_percent,
storage.producer.governed_observation.rollover_size and
storage.producer.governed_observation.rollover_multiplier. Retain the
existing other producer settings and physical reserve. All six supporting
service max_cpu_percent keys are optional; explicit 100 is unrestricted
CPU capacity in an independent native job. Review their settings before
building the approved proposal. Do not use fixture SIDs.

Security currently derives protected conversion headroom from one rollover
inside its existing allocation. Do not configure a separate headroom key.
The installer capacity feasibility gate is mandatory; do not bypass it. The native fresh-placement preflight and authority activation share the same protected drain-workspace calculation (one maximum encoded generation plus 1 MiB and 16 MiB per installed alternate lane). It must fit inside the existing hard pool limit; do not increase the limit to make the check pass without operator approval.

## 3. Read-only acceptance on 22B

After explicit staging authorization, use the signed installer with
`-config <reviewed-proposal> -plan-only`. Capture the report and confirm
the complete native source/placement and capacity admission, exact service
inventory, AD/PKI prerequisites, proposed protected ACLs, authority dependency,
seed preparation and receiver trust. Read-only planning does not authorize
replacement.

Confirm existing FI-only custody, unacknowledged evidence and continuity
requirements before any fresh replacement. Preserve required evidence and
accepted source history; do not use broad recursive deletion or reset the
backend. Use the installer-approved replacement boundary and digest-bound
approvals only after separate authorization.

## 4. First controlled native acceptance

After approved fresh installation, require the installer final result PASS
and authoritative rediscovery convergence. Inspect the actual service
configuration and identity for FIStorageAuthority, FICollector,
FIGovernedRootCollector, FIGovernedObservationEngine, FIUSNEngine,
FISecurityEngine, FISender, FIUSNReader, FIObjReader, FICRLRefresher and
FIRootConfigUpdater. Authority runs independently; all six custody
writers depend on it. A deliberately receiver-pending sender is not delivery
acceptance. Confirm exact protected cleanup-lock ownership and normal
service startup with the real installed tokens.

Capture the initial storage inventory and service PIDs, then verify:

- Continuous collection while each producer rolls over independently.
- Signed compressed handoff and raw spool retirement; exact durable receiver
  ACK before compressed payload retirement.
- Backpressure under a bounded receiver interruption without discarding
  undelivered evidence, followed by backlog drainage.
- Approved isolated recovery fault exercise only after healthy baseline
  evidence exists; verify authority diagnostics, actual affected process
  exit, session drainage, exclusive cleanup ownership, measured root
  replacement, committed cleanup and original running-set resumption.
  Do not create a production IPC fault injector or manually edit the ledger.
- Unaffected producers retain service continuity. Verify receiver/SoR
  generation identity and counts independently.
- Observe batch sizes, age, startup times, CPU, disk, actual occupancy and
  continuity; compare against the prior accepted test reference.

The 20-million-file concurrent-change workload and complete outage/ACK
acceptance remain release gates. No production release follows merely from
successful initial installation. Any failed gate blocks further promotion;
capture the exact failure rather than weakening permissions or checks.


## Controlled storage acceptance versus remote telemetry

The dedicated remote telemetry publisher/sealer/delivery route remains inactive until receiver compatibility, complete retention and scheduling admission are implemented. Do not enable its transmission to the evidence endpoint. Local service diagnostics and authority accounting samples are available without the receiver. For the first controlled native storage test, retain and inspect those local samples; remote telemetry acceptance remains an explicit separate release gate. CI success and a signed package are not proof of installed continuity. Select the exact candidate only after its required CI completes. Preserve the current 22B dataset and existing custody until the independently approved replacement boundary is established.

### Native signing-host identity regression

The AdminBox signing gate exposed Windows lazy path-derived file identity failures despite hosted CI success. The corrected sender captures native file identity from non-following handles, including long-path spelling, and retains all exact digest/size and retirement checks. Re-run the entire sender, sealer, file witness and shared transport packages before signing. The receiver's durable FIGT filesystem custody tests require POSIX directory permissions, exact 0400 file modes and directory synchronization; they are not a Windows runtime contract. Their three test files run on the mandatory POSIX Receiver Custody Compatibility CI job, while the complete Windows-compatible transport suite (including signed generation, wire and protocol tests) remains in Windows CI and the signing gate. No receiver production implementation is changed. Do not promote until both platform jobs and the actual AdminBox regression pass.
