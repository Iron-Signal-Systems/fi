# FI v1 independent Windows source ownership — 2026-12-02

**Operator-approved target architecture. Unreleased development; not yet a test-ready integrated implementation.** This supersedes the shared CPU/spool/startup and synchronous observation-handoff portions of earlier Windows design documents. It does not change the current C220 backend, signed wire contracts, native exclusion semantics or immutable original evidence.

## Ownership and service boundaries

- FICollector: ordinary server namespaces excluding configured governed roots; supporting host, identity, share and Windows Security facts. Own scheduler, checkpoint, work, verified spool, recovery and publication lock.
- FIGovernedRootCollector: configured governed namespaces and governed current-state observation, metadata, descriptors and content hashes. Own scheduler, checkpoint, work, verified spool, recovery and publication lock. It neither starts nor waits for FICollector.
- Independent USN engine: volume-wide journal capture, durable native interval retention, source processing and its own publication and cursor recovery. No baseline completion, collector health, object observation or sender prerequisite. Preserve separate capture/processing cursors and original native source records, exclusion receipts and identity conservation. A missing current object never delays original source publication.
- FISender: sole common transport consumer. Independently discovers verified batches from each producer; owns staging, signing, retry, acknowledgement and retirement. No cross-producer readiness barrier, no shared producer lock, no global spool rotation. Common backend and signed wire identity remain unchanged unless a separately reviewed contract change is necessary.

Narrow privileged helper services remain security boundaries, not collection coordinators. Existing native gMSA and service-SID privilege limits must not be weakened. A helper outage is explicit for the operation needing it; it does not imply a dependency on either collector service. Independent governed current-state refresh remains possible without USN. If asynchronous USN-derived governed work is retained, design a durable read-only handoff with independently owned observation checkpoint and idempotent work identity; no synchronous collector RPC in the USN publication path. No second writable owner of the original USN store.

## Layout and protection

Retain one configurable NTFS custody root (no mandatory additional disk), anchored by the existing native verified root identity. Under that root establish exclusive writer namespaces:

```text
custody/
  collector/{state,work,spool}
  governed-collector/{state,work,spool}
  usn/{state,capture,work,spool}
  sender/{state,stage}
```

Names are design targets, not deployed paths. Installer must explicitly provision/verify owner, DACL and service SID rights for each subtree; sender gets only exact publication discovery and custody transfer rights. No collector may modify another collector's state or publish to its spool. Common configuration is protected and read-only to ordinary collectors. Native exclusion must account for all FI-owned custody subtrees and privileged audit locations as appropriate; path strings alone are not authority. Do not import legacy shared state or delete evidence.

## No FI resource throttling during development measurement

No shared or private CPU Job Object rate cap, priority-class demotion, background disk-priority demotion, artificial per-file sleeps or throughput governor in baseline collection. Use normal OS scheduling. Existing worker counts and bounded in-flight work, storage capacity and free-space protection remain: concurrency and durability bounds are not CPU throttles. The legacy baseline.max_cpu_percent field is parsed and round-tripped for now but not enforced. Report this explicitly. Do not add throttling again without operator approval and measured need. This is an isolated lab characterization, not a production resource policy.

## Implementation gates

1. Establish an explicit per-producer path/identity contract and native ACL checks; remove process-global spool path selection from production ownership. Each producer verifies its private pair, publishes manifest last under only its own boundary, persists exact proof without depending on active spool paths that sender may move.
2. Independently recover each producer's private work and journal; only then remove the old shared startup recovery gate. Retire legacy governed fallback and shared runtime-owner assumptions. Provision independent SCM service ownership of the USN engine, with exact bounded broker authority and no elevation of normal collectors.
3. Sender independently claims immutable verified batches with producer-local lock and durable handoff/replay identity; no all-spool barrier. Preserve existing signed generation and downstream receipt validation. One unavailable or corrupt spool must be reported and isolated; other verified spools remain eligible. Never retire on socket/TLS success alone.
4. Implement bounded multi-segment USN publication with exact per-interval proof and crash replay. Do not merge original source intervals, change native capture identities, invent source history or weaken verification. Validate backend compatibility before package acceptance.
5. Fresh signed installer integrates layout, ACL, service identity, configuration and separate recovery. Retain old development evidence under an explicitly approved archive. Test stop/restart each producer and sender independently, blocked/corrupt spool isolation, lost acknowledgement, partial publication, source gap, native exclusion feedback, and exact source-to-C220 reconciliation. Measure baseline observations/sec per lane, USN cursor lag, actual batch utilization, CPU, I/O and storage without FI throttling.

All gates must pass before describing the integrated design as ready for a new 22B test. No live 22B/C220 changes or main promotion are authorized by this document.

## Implementation checkpoint: independent paths and sender supervision

The typed structural layout now reserves exact producer-local state, spool, publication lock, existing native .fi-spool-collector-work and generation-raw siblings; each producer has a distinct sender/stage/<producer> queue. The common sender source ID stays unchanged. The new sender supervisor isolates fail-stopped lanes, reports each error and joins its children on shutdown; it is not yet activated by the single-spool service. Native directory/ACL validation and installer wiring are required before these paths become active. No change to the deployed custody layout follows from this checkpoint.

## Independent security boundary implementation checkpoint

The native leaf ACL contract requires four distinct canonical domain account SIDs (ordinary server collector, governed collector, independent USN engine, sender). Privileged raw-journal and object helpers remain separate and do not become custody writers. The producer alone mutates its private state/work/capture; its published spool admits only that producer and sender as writers. Sender-owned frozen/staging leaves admit only sender mutation. A precreated publication lock admits only that producer and sender read/write without delete. USN may read custody metadata to establish native exclusion proof; it has no peer mutation rights. SYSTEM/Administrators remain read-only. Inherited Owner Rights suppress implicit WRITE_DAC. Exact initial leaf SDDL and native readback are available for installer integration. The independent root/parent traversal ACL, live rotating-spool replacement, native anchor path witness, dedicated gMSA installation, and restricted-token tests remain required; this checkpoint grants no permission to activate the new layout.

## Independent sender handoff decision and implementation checkpoint

Do not reuse the legacy shared-account whole-spool directory rename for the independent accounts. On same-volume NTFS moves the producer's ACL can follow the directory into frozen custody. Instead copy verified pairs into a sender-owned private namespace, prove exact original manifest bytes, data SHA, byte count and record count, then use a separately durable claim/retirement protocol before making a raw generation visible. The original producer spool remains available until that claim is established; no producer-lock-held full-file copy, no network acknowledgement shortcut, no active spool replacement. The snapshot primitive now implements bounded copy, fsync, exclusive destination creation and independent verification without modifying the producer. Claim intent/recovery, producer-private publication proof, source release and sender queue activation remain required. The role-specific gMSA plan derives seven unique account identities (four runtime writers and three existing helpers); AD creation, local installation and SCM binding are not yet wired into the fresh installer. Existing deployed names and privileges are unchanged.

## Durable sender claim checkpoint

One immutable claim per producer binds an original source ID, stable generation ID and exact bounded member set before any snapshot work. Recovery must resume that claim, not assign a replacement generation to rediscovered batches. Interrupted copies are preserved outside the transport-visible namespace; a completed snapshot is promoted only after exact manifest/data verification. This primitive accepts a caller-supplied already-released member list; it does not implement producer checkpoint release, claim-to-signed-generation transfer, exact acknowledgement persistence or source retirement. It must remain inactive until those integration gates are complete. No producer lock is held across bulk copy or verification.

## Independent USN lifecycle checkpoint

The shared native source worker implementation now has an explicit source-only entry point: two workers per proven volume (original capture and source processing), no observation ledger, no synchronous governed-object observation worker and no server/governed baseline scheduler. The old runtime retains its transitional combined behavior. Dedicated FIUSNEngine SCM lifecycle handles native readiness, startup cancellation, joining source workers and explicit failure telemetry without querying either collector. It is not registered or selected by the installer yet; independent native seed/ACL admission, role configuration, broker access and governed observation replacement still block activation. No claim of fully independent deployed runtime is made.

## Independent signed delivery and source retirement checkpoint

The sender now has an integrated claim-to-signed-generation path using the existing wire protocol. It proves the decoded canonical artifacts equal the exact claim membership, persists the matching recorded/already_recorded ACK before retiring source files, and resumes partial source retirement by exact hash and stable claim identity. Source artifacts move with write-through rename only after ACK; manifest first, data second. The producer-local lock is held for namespace transitions only, not payload copies/hashing/compression/network. Completed claims retain all private evidence for now; a reviewed bounded reclamation policy is required before sustained operation. Raw USN capture and producer checkpoints are not subject to this retirement. Native installer admission and actual sender-service activation remain required.
