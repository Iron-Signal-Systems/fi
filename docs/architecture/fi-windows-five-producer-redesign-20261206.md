# Windows five-producer redesign — development contract

Status: five-producer fresh-install candidate; CI and native acceptance required. This does not authorize installation or release. Baseline: 0f375c9f17ccea0c13ba8c36dca57eeb5cf03e38. Scope: windows-usn-storage-simplification only.

## Evidence producers
- collector: server baseline.
- governed-collector: governed baseline only.
- governed-observation: live governed USN observations only.
- usn: source capture processing and publication.
- security: Windows security evidence.

Governed baseline and observation require separate SCM services, executables, gMSAs, service SIDs, worker controllers, CPU limits, accounting partitions, checkpoints, spools and releases. Shared libraries are allowed; shared worker admission and baseline-completion dependencies are not. The observation engine consumes committed source evidence, not baseline output. Placement derives from configured native volumes and governed roots. Extend all closed producer inventories, native ACLs, source seeds, install approvals, recovery selection, self-exclusion, sender routes and tests together. Fresh installs only; remove obsolete combined execution rather than retaining a compatibility runtime.

## Storage Authority
One host-wide FIStorageAuthority service using fi-collector.exe with its own SCM argument; incremental ledger and bounded independent per-volume retirement. Verify exact source and required governed-observation coverage plus durable compressed custody or exact ACK before retirement. The baseline has no retirement obligation. Retain proof, native identity, ACL, crash reconciliation and exact accounting guarantees. Optimize repeated claim enumeration, compressed verification, directory pinning, per-object hashing and fixed polling. Reuse proof only within an authenticated immutable identity and mutation-exclusion contract; no unprotected cache or optimistic credits. Bounded work-conserving scheduling with configurable group, file, size and elapsed limits; yield between transactions. No destructive cleanup based on age.

## Configuration
All eleven services have independent CPU limits; parallel services have configurable worker bounds. All five producers have independent capacity settings. Authority retirement/recovery limits and cadence are configuration-derived. Use exact binary k/m/g/t sizes and human-readable durations; counts remain counts. Installer-generated values and validation must round-trip without loss. Safety ceilings and integrity requirements are not disable switches. Proposed names: governed_observation.*, storage.producer.governed_observation.*, storage_authority.*. Exact defaults and runtime validation must be documented alongside implementation.

## Acceptance
Keep running 22B unchanged until explicit deployment approval. Benchmark producer separation and authority optimization independently. Verify native isolation, no baseline-induced observation starvation, bounded storage, offline rollover/retirement, exact crash recovery, no duplicate credits, corruption rejection, and full backend evidence reconciliation. Repeat one-million-file workload; measure capture/processing/observation/retirement cursors and per-service CPU. No release before required CI and native acceptance.
