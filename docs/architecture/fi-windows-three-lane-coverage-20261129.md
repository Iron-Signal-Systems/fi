# FI Windows Three-Lane Coverage Architecture (approved design, development only)

> **2026-12-02 superseding development decision:** [Independent source ownership and uncapped measurement](fi-windows-independent-custody-20261202.md) replaces the shared collector/spool/startup and CPU-control architecture described here. Preserve all original evidence, native exclusion, privilege, publication and acknowledgement contracts. The integrated redesign remains unimplemented until its acceptance gates pass.

**Status:** Design accepted on 2026-11-29. **Not an acceptance-tested implementation.**
**Branches:** Windows changes on `windows-usn`; receiver/SoR changes only on `backend-usn`. No live 22B or C220 mutation by this document.
**Source of authority:** the operator retains control of policy, interpretation, and recovery. FI reports observed evidence, uncertainty, and missing coverage; it does not assert that data or a restoration is safe.

## 1. Three independent operating-system processes

| Process / independent workload | Responsibility | May access live source USN cursor? |
| --- | --- | --- |
| `fi-collector.exe` (with FI USN reader, object reader, and sender services) | One durable raw USN capture owner **per physical NTFS volume**, independent scoped processing, selective NTFS observation and Windows Security collection; report changes as captured, even while baselines operate | **Yes, live capture owner only** |
| `fi-server-baseline.exe` | Initial and explicit subsequent background re-evaluations of **all local NTFS volumes**, including ordinary files outside governed roots; publish progress/evidence as verified batches | **No** |
| `fi-root-evaluation.exe` | Initial and explicit subsequent background evaluations of configured governed roots, with additional governed-root metadata and future classification policy | **No** |

`fi-root-config-updater.exe` is a distinct LocalSystem metadata publisher that may update only proven governed-root completion metadata. It is **not** a baseline worker and must not broaden authority to a server-wide traversal.

The two baseline processes **must not** run in the collector's normal collection loop. They have distinct process images, independent durable state, lifecycle, checkpoints, bounded queues, memory ceilings, and failure reporting. A baseline failure must not stop raw USN capture, processing, sender, or Windows Security collection. Concurrent baseline work must not postpone live observation to wait for traversal.

**Important:** Reusing an implementation library is allowed; sharing executable name, mutable evaluation state, cursor ownership, or an operating-system process is not.

## 2. Volume source and coverage discovery

- Identify all **local NTFS volumes by stable NTFS volume identity**, including volumes available through mount points instead of drive letters. Local `C:` and any local data drives are in scope, not only drives containing governed roots. Network shares, non-NTFS file systems and inaccessible or offline volumes are explicit out-of-scope / unresolved coverage records rather than silently missing.
- **Explicit FI custody exception (development, 2026-11-29):** host discovery inventories the dedicated, independently journaled NTFS volume that contains FI's original USN capture queue, spool, sender staging and state/receipts. The native GUID of this single writer volume is deliberately excluded from BOTH original USN source capture and server-baseline traversal, and reported as `FIInternalCustodyVolumeExcluded` / `HostVolumeCoverageGap`. Capturing this high-rate FI custody volume creates a self-referential USN event storm. The writer volume is NOT counted as covered or baseline-complete. This is a scoped, operator-visible limitation, not a filter of captured USN records. All other independently proven local NTFS volumes remain source candidates, including C: when it is not FI's writer volume. A topology with multiple FI writer volumes, unknown writer identity, a governed root on the writer volume, or no remaining capture source must fail closed.
- A drive letter or directory alias is a path, **not** source identity. Multiple aliases to one volume map to one capture owner. A changed journal ID, replaced disk, USN discontinuity, volume arrival/removal, read failure, or source-disk pressure is an explicit event/gap; **never** fabricate continuity or silently reset the cursor.
- The collector must discover source volumes independent of the governed-root selection. Adding/removing governed-root policy must not silently create a second source owner, reset its source cursor, or erase underlying ordinary-file history.
- FI-created logs, spool, state, checkpoints and temporary work create their own NTFS changes. Prevent recursive self-generated workload storms using a documented, auditable, bounded internal-path rule. The rule and all resultant coverage limitations must be explicit in the SoR; never silently claim unrestricted coverage.

## 3. Independent server-wide baseline and re-evaluation

- For each discovered local NTFS volume, use an exclusive per-volume **evaluation** lease distinct from raw USN ownership. Persist an immutable attempt identity, volume identity, start time, task queue, durable progress, evidence manifest catalog, interruption events and a final completion/partial receipt.
- Enumerate files and directories, capturing NTFS identity, names/parent linkage, streams/metadata/security descriptors and integrated content observations as defined by FI's measurement policy. Report failures in item/volume evidence and account for inaccessible directories: do **not** infer those subtrees were traversed, and do **not** issue a complete receipt when they were not.
- Batch and verify observations into FI's existing sender custody while traversal is still underway. Never hold a complete directory tree or all file observations in memory. Source changes during the traversal remain independent live events; the baseline is **not** a point-in-time snapshot.
- On process restart, resume the exact last committed work only after validating retained checkpoint and manifests. A missing/tampered checkpoint or abandoned publication blocks completeness and preserves evidence. An explicit re-evaluation creates a **new** run identity and does not overwrite prior receipts.
- Server-wide baseline status/receipt belongs in separate per-volume FI state and SoR evidence. It must **not** rewrite `governed_root: ... baseline...` fields.
- The server-wide process must use OS background CPU, I/O and memory priority, reliable per-volume disk/SMB/CPU latency and pressure measurements, throttling, and pause-on-load. If pressure measurement fails, stop its I/O and surface a fault, not assume the server is idle.

## 4. Independent governed-root baseline and re-evaluation

- Preserve the current governed-root definition (`baseline: false|true`, `baselineDate`, `baselineCompletion`) with the existing receipt-constrained, LocalSystem-only metadata publisher.
- A governed-root evaluator scans only its authorized root and maintains **its own** durable work and receipts. It may run while server-wide evaluation and live USN collection run, subject to shared headroom quotas that always favor file serving and live FI capture.
- Both baseline streams may observe the same NTFS file. The SoR can correlate by stable volume+file identity, but must **retain** separate observation provenance, process/run identifiers, timestamps, and completion semantics. It cannot drop one as a duplicate or conflate a governed-root scan with a server-wide complete scan.
- Classification, policy, and deeper analysis are a later governed-root layer, **not** a prerequisite for ungoverned file history.

## 5. SoR ingestion / evidence semantics

Every stream carries at least: source server and immutable identity; NTFS volume identity and journal epoch where applicable; path at observation time; stable file identity and parent link where resolved; observation kind; observer/workload ID; run and manifest/batch identity; observation time(s); capture and publication timestamps; data/content digest where collected; and explicit status/coverage/error.

The SoR distinguishes `USNRawChange`, `NTFSObjectObservation`, `ServerBaselineObservation`, `GovernedRootBaselineObservation`, coverage/continuity gaps and immutable completion references. Real record names/schemas are to be engineered on **`backend-usn`**, not installed directly on live C220. Reuse existing custody/signature semantics where compatible. One collector-observed change does not inherit a baseline completion claim; one baseline observation does not imply the item remained unchanged afterward.

Under load, preserve captured evidence and report buffering/delayed processing with timestamps and queue depths. If a source drops records, document the exact known boundary and missing interval; never invent patient/file zero, inferred states, complete enumeration, or successful recovery.

## 6. Boundary conditions

- **USN records NTFS change-journal activity, not read-only opens.** File-read and access coverage are conditional on enabled Windows audit policy, appropriate SACLs, Windows Security retention/continuity and supported broker observations. Display this limitation to the administrator.
- Some Windows system files/trees are protected or volatile. Report permission errors, reparse/loop boundaries, file disappearance, errors and excluded namespaces without silently skipping.
- A file may change while being hashed or observed; evidence must record precise measurement bounds and conflicts rather than presenting it as an atomic point-in-time file version.
- System state must be separable from captured volumes and quota-controlled so an inventory cannot consume all OS, spool, or sender capacity.

## 7. Required acceptance before any 22B / C220 deployment

1. **Process isolation:** Task Manager shows uniquely named, signed `fi-collector.exe`, `fi-server-baseline.exe`, `fi-root-evaluation.exe`, and `fi-root-config-updater.exe` with correct owners and SCM startup. A baseline crash does not terminate/restart live capture.
2. **Unchanged live USN:** Under two active baseline workers, create/modify/rename/delete a controlled file; source capture cursor advances promptly, processing catches up, and **real** receiver and SoR accept/correlate the exact evidence without losing the independently recorded baseline.
3. **Every-volume coverage:** exercise C:, a data volume and alternative volume mount point; prove only one raw USN owner per physical NTFS volume and explicit discovery reports for absent/unreadable volumes.
4. **Durable resume:** terminate each baseline during active traversal, recover original run and exact committed checkpoint, prove no duplicate claim, and preserve all previously verified manifests.
5. **File-server priority:** run simultaneous SMB reads/writes and active USN workload; prove both baselines yield/pause and live collection remains responsive. Measure pressure, queue depth, latency, dropped/gap records and receipt correctness; never use unverified throughput predictions.
6. **Partial proof:** simulate denied access, directory enumeration failure, file deletion mid-observation, journal gap, lost manifest and storage pressure; assert explicit partial/gap results and no false complete receipt.
7. **Governed vs ordinary provenance:** verify an ordinary file gets server baseline + live changes, a governed file gets **both** provenance classes and live changes; independently verify and publish completion receipts.
8. **Fresh install only:** acceptance on 22B is a controlled clean-development installation with signed packages and fully passing CI, then real end-to-end C220 ingestion with reviewed backend `backend-usn` schema. Do not claim readiness from unit tests alone.

## 7A. Development source-exclusion and acceptance evidence (2026-11-29)

- Native isolation now requires a **single** independently verified NTFS custody GUID for all four high-rate FI writer locations. The ordinary governed-root isolation check remains in force; mounted aliases do not bypass native volume comparison.
- The collector and independent server-baseline child resolve the same excluded-volume source plan and surface the excluded custody disk as a gap. A normal user file on an ordinary ungoverned disk is still a raw source and server-baseline candidate; custody contents are not.
- Backend receipt acceptance remains separate from actual evidence reconciliation. Signed receipt arrival, a count-only view, and unit fixture tests cannot claim full batch acceptance, completeness, source continuity or safe recovery.
- Exact SHA-pinned Windows issuer/backend JSON + SHA contract and full green native CI are **required** before a signed 22B package build. The package still requires controlled AdminBox signing, hash verification, FI-only installation, physical source feedback test, and real SoR acceptance proof.
- **Current development status:** tests under way; no 22B/C220 installation, database reset, or main promotion is authorized or claimed.

## 8. Current state / work tracking

- **Proven on 22B, 2026-11-29:** six services running; governed-root baseline executed as separate child process, after gMSA read-only performance-monitor membership; 37 durable observations / 13 verified batches at measured checkpoint; controlled file creation advanced native USN capture and processing cursors from 868071632 to 868072040.
- **Not yet proven:** successful baseline completion and source-to-real-SoR correlation for that test file; server-wide baseline (not implemented); all-volume capture (current discovery only uses configured governed roots); load-shedding acceptance; distinctive process names installed on 22B.
- **Development next:** stabilize signed distinct-binary contract; implement volume inventory/discovery; implement `fi-server-baseline.exe` and independent state; expand source capture to all local NTFS volumes; define backend projection/receipt schema; stress and physical acceptance. Preserve the current Windows and backend branches separately and do not change `main`, live C220 or 22B until tests are ready.

**Design rule:** The baseline adds evidence as it sees it. It never gates or owns live USN capture. The professional operator receives both original observations and subsequent changes, including what FI does not know.


## 9. Development resource allocation amendment (2026-12-02)

The approved dedicated governed-root collector and ordinary server collector separation supersedes the earlier intentional dual-baseline observation of governed subtrees. Server baseline scope excludes the governed namespace; raw volume-wide USN capture remains independent. The earlier November 29 evidence is historical and does not establish current acceptance. The explicit distinction between delegated namespace coverage and actual collection failure still requires cross-branch receipt verification.

Optional v1.1 configuration settings:

- `baseline.workers`: common per-process default, 8 when omitted.
- `baseline.governed_workers`: governed-root observe/hash/verify worker concurrency, 1–32; inherits the common default when omitted.
- `baseline.server_workers`: ordinary server baseline observe/hash/verify worker concurrency, 1–32; inherits the common default when omitted.
- `baseline.max_cpu_percent`: unchanged aggregate CPU hard cap for both baseline processes, 50% when omitted. Separate worker counts do not grant separate additive CPU budgets.

Worker counts are read when a baseline process starts, not hot-reloaded into an active durable scan. Example: set governed workers to 16 and server workers to 4 while retaining the existing aggregate CPU ceiling. These values are tuning examples, not measured recommendations. Raw journal capture, source processing, sender and verification custody policy are unchanged. Physical 22B throughput and service isolation still require acceptance.


### Native traversal benchmark and remaining custody boundaries (2026-12-02)

The retained-root baseline observer calls the original walker's exact per-object native collection function, retaining all object/scope/SACL/hash validation. Windows CI runs three bounded benchmark samples of root reopen per object, retained-root observation, and the original walker with directory enumeration. The fixture uses the same synthetic SACL provider and files; it does not measure production broker IPC, durable queues, spool publication, concurrent workloads or 22B disk throughput. No performance threshold or production speed claim follows from these samples.

Live governed observation ownership is still held by FICollector: the original source store and independent observation ledger use process-local mutexes and a single exclusive capture owner. A second service must not open the live store or commit the same observation cursor. A subsequent implementation must introduce a bounded authenticated cross-process handoff of immutable work and a single durable publication/receipt authority, with restart and lost-ack tests, before changing live observation scheduling.

Delegated coverage currently uses the error envelope and error counter. Fixing this requires a separate signed delegation disposition, durable checkpoint accounting, a versioned receipt and matching strict backend projection/count reconciliation. Do not treat delegation as an actual collection failure or as proof the delegated root was successfully observed; retain separate genuine failure and internal-custody exclusion evidence. Older signed receipt bytes remain immutable. No new wire contract is activated by this amendment.


### Delegation and live NTFS handoff implementation (2026-12-02)

Windows persists delegated namespace counts separately from actual collection errors, and emits the exact version-2 delegation disposition using the existing signed collection-envelope family. A version-2 server receipt means traversal of the assigned server namespace, never proof of the governed subtree. Legacy version-1 receipt bytes and counts are preserved. Backend migration 0012 revises count reconciliation without changing original rows or claiming independent coverage attestation; it must be validated and separately installed before deployment.

FIGovernedRootCollector independently serves local exact File-ID observations while its baseline supervisor runs. FICollector selects immutable original source work, requests one read at a time, verifies original volume/root/object identities, and remains sole publication/checkpoint authority. The separate local named pipe uses bounded existing object framing, restricted service SID DACL and native SCM process identity checks. An unavailable, disconnected, untrusted or malformed handoff does not create an object failure record or advance the observation cursor. Original raw capture and source processing remain independent. No second writable store or cursor is opened by the governed service. The handoff is stateless and retryable before publication intent; after that intent, existing spool custody recovery rules still apply. A separate native service restart and lost-response test on 22B remains mandatory. The collector manifest identifies the publishing source owner; no new per-record signer identity is introduced by this handoff.
