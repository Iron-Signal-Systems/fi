# C220 backend throughput candidate — development acceptance

This procedure supplements [the prior efficiency cutover](C220-BACKEND-EFFICIENCY-CUTOVER.md).
The live reference is backend-usn a9fb775ad802ea12556f979a6b44e26c8ea82c52
(2026-12-06). The candidate is PR #20, dev/backend-usn-throughput-20261206.
Do not deploy a floating branch. This is not a release or approval to merge main.

## Gate 1 — integrated validation

Pin the final candidate and require all relevant checks on that exact
revision and the final backend-usn integration revision: FreeBSD C220
runtime build, native FreeBSD/PostgreSQL 18 acceptance, security validation,
and CodeQL. Include Windows collector CI because shared records and NTFS
validators changed. An earlier successful commit is not a substitute.
Review the complete diff against the live reference, including the shared
RAM codec, source ownership, independent B, exact USN trigger multiplicity,
failure propagation, and bounded family admission. Do not bypass failures.
No schema migration or Windows deployment is part of this candidate.

The candidate changes scheduling, SQL preparation, selective USN batching,
NTFS child COPY and identity lookup, evidence conversion, and instrumentation.
Neither the cumulative change count nor the CI result predicts a physical
records-per-second gain. In particular the optional Security proof trades
a smaller common handoff structure for an allocation per selected event;
the range FK query trades fewer request keys for extra returned key columns.
Retain these optimizations only if integrated measurements support them.

## Gate 2 — physical read-only baseline

Use Phase 0 of the prior cutover, plus the application telemetry audit for
a closed UTC window on the installed reference. Retain the exact binaries,
current config (redact secrets), source roster, WAL/checkpointer snapshots,
CPU, RSS, storage IO, READY backlog and age, and per-generation signed
record counts, bytes, batch counts and family mix. Capture normal arrival
latency separately from sustained backlogged capacity. Do not reset counters,
custody, database, or sender queues to obtain a baseline.

## Gate 3 — build and review

After approval to integrate PR #20 into backend-usn and verification of
that exact integrated revision, perform Phase 1 of the prior cutover in
fi-dev. Stage the receiver and C1 as a matched pair; independently verify
their SHA-256 digests and manifest. Do not fake CI environment variables.
Stage only; do not start services or modify live SQL.

## Gate 4 — binary-only offline cutover

Require separate operator approval. Follow Phase 2 of the prior cutover,
including backup, sender capacity, normal service shutdown and offline
verification. Keep PostgreSQL running. Confirm migration 0016 is already
present in both schemas; do NOT reapply it, run migration rollback SQL,
or change indexes. If catalog state differs, stop for review.
Use the existing matched offline cutover tool's audit and install modes,
with the reviewed integration PIN and approved binary digests. It verifies
0016 state, trust, configured C1 preflight, binary hashes and unchanged
custody-name / database inventories. Keep the old binary backup.
Follow Phase 4 for separately approved startup and preserve telemetry
and sender cursors. No RESET_DB, CLEAR_REC, replay, role changes, or
authoritative evidence rollback.

## Gate 5 — performance acceptance

Compare both revisions on identical signed input, equivalent fresh isolated
canonical database state, identical PG durability/configuration and hardware.
Never benchmark replay against the authoritative database. Until an isolated
direct-canonical benchmark is available, live measurements are observational.
Use the same family mix, signed bytes and batch structure; record warm/cold
cache conditions and worker counts. Do not compare an old Pending clone
against the direct canonical writer.

Report:
- A ingestion records/s and end-to-end records/s (including independent B
  and publication), separately from sender/receiver arrival rate.
- Aggregate accepted records / elapsed wall time over stable backlogged
  intervals, not summed overlapping generation rates.
- Per-family SQL timing, source COPY, lookup, queue waits, actual active
  workers, CPU, RSS, WAL and IO, and acceptance/receipt reconciliation.
- Native USN/NTFS/Security paths with representative data; record-weighted
  latency/throughput and per-generation range, not only the fastest sample.

Capacity target: 50,000 accepted records/s sustained, stretch 100,000/s.
Report both A and accepted end-to-end rates so the metric is unambiguous.
If arrival rate cannot sustain a backlog, the live observation cannot
establish capacity. Do not fabricate a performance result from CI.
Timing changes in this candidate deliberately measure full live USN/Other
module intervals and only blocked P5 output sends; these diagnostic fields
are not directly comparable with prior per-row timing.

Acceptance requires no incorrect or duplicate accepted generations, missing
relational evidence, custody loss, stuck pending work or unexplained failures.
Use the existing independent B and application telemetry audits. If a
correctness regression occurs, halt admission and investigate; do not
restore an older authoritative database snapshot. Binary rollback needs
compatibility review and separate startup approval. Migration 0016 stays
in place for either binary revision.

Physical validation and new performance reference remain open until actual
operator measurements are collected and reviewed.
