# FI Windows bounded producer runtime correction candidate — 2026-12-04

Base: `75a57fc3d5da8ff1012d548420e6b45dbcf85527` (`windows-usn`).

Status: local review candidate only. Not built, not accepted, not deployed.

## Observed failure and correction scope

22B's G: initial server-baseline attempt exists in G:\FI-Work\collector\state,
but the FIUSNReader broker was passed the anchor-only collector state root.
The broker must freeze a complete source-volume-to-state mapping from the
installed bounded placement and use only the exact source's route. Existing
service SID, scope, run, active attempt and SACL audit checks remain unchanged.

USN raw capture must retry only clean capacity denials against the exact
prepared in-memory source envelope. The grouped publisher must obtain the
entire actual planned spool peak before its durable intent. A never-frozen
prefix can shrink on clean capacity pressure; a frozen group cannot change.
Ambiguous publication remains fail-closed, with the source intent retained.
The existing proof, processed checkpoint, release and sender receipt ordering
remains unchanged. No cursor rebase, evidence deletion or automatic replay of
old ambiguous output is authorized.

At the tested settings, the 1,500 MiB working allowance contains 1,000 MiB
sender transaction headroom and, on C:, a further 200 MiB Security processing
allowance. Two full 128 MiB streaming-batch reservations can each charge about
258 MiB. That is incompatible with concurrent ordinary producers at 500 MiB
and can cause starvation. This candidate defaults the configurable ordinary bounded streaming
batch target to 32 MiB (oversized single records still respect the unchanged
record limit and exact peak). Frozen Security replay and USN planned-group
partitioning retain the configured maximum. Bounded baseline checkpoints may
commit completed tasks early (1,024 entries or 30 seconds); sender cadence
remains five minutes. All five publication settings are resolved from approved fi.config. These are candidate engineering choices, not measured
performance settings or a change to the approved disk cap.

Security capture already retries clean capacity denial on the same native
rendered batch. Do not replace this working mechanism. Storage contention
relief and operational warnings must be verified on real Windows. Event 7102
reports recoverable runtime degradation separately from the 7101 installer
startup failure signal. Supporting refresh failures must be visible with their
actual cause, not inferred from an empty stderr stream.

## Configurable publication settings (fresh install emits explicit values)

```text
spool.streaming_target_batch_bytes = 33554432
baseline.checkpoint_every = 30s
baseline.checkpoint_entries = 1024
usn.publication_every = 290s
usn.publication_group_max_bytes = 134217728
```

`spool.target_batch_bytes` remains the existing configured partition target
for Security replay and USN group packing. Sender cadence, delivery workers,
working-root and pool capacities, and producer CPU/worker settings remain
separate existing controls. The 128 MiB absolute implementation bound for
in-memory serialized USN groups is not an operator-tunable integrity limit;
choose a lower operational maximum consistent with max_record_bytes.

Fresh-install proposal propagation and rendered fi.config round-trip must
be tested, including nondefault values, before release. Other existing
installer-supplied defaults are outside this change set.

## Required gates (not run here)

- Windows native build and package-specific tests, plus existing CI.
- Multi-volume exact-route tests, no fallback, existing active-run denial and
  source/service identity checks; verify actual restricted service token can
  read the G: state without expanding privileges.
- Concurrent ordinary baseline, governed, USN and supporting workload using
  the actual 1,500 MiB per-volume configuration; validate peak reservations,
  checkpoint progression, partial batches and no cumulative abandoned work.
- Forced USN capacity denial before intent; prove no intent/output, then resume
  unchanged cursor and verify exact membership. Inject I/O failure after intent
  and confirm fail-closed recovery; verify group splitting, cancellation,
  settlement, receipt/checkpoint failure and restart.
- Security initial backlog and live event continuity after retirement; inspect
  native subscription and checkpoint advancement. Supporting refresh must
  actually finish with verified source records.
- Independent fresh-install on 22B, no permission expansion, then verify all
  four producers, rollover, ACK retirement, empty healthy pool and C220 SoR
  reconciliation. No new package readiness or runtime pass is claimed.

## Existing configuration propagation

Bounded fresh-install proposals now carry the existing ordinary collector intervals,
receiver timeout, sender policy and spool limits through PlanInputs, ConfigState,
installer rendering, and native rediscovery. Defaults remain for manual proposals;
file proposals retain the exact approved values. Source identity, native custody,
service SIDs, trust and troubleshoot policy remain separately controlled.
The configuration helper regression covers typed JSON round-trip and isolation.
Full installer round-trip and native runtime acceptance are still mandatory.
