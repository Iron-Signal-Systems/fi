# Windows storage lifecycle simplification (development contract)

Status: staged engineering, not release acceptance. Fresh installs only. Replace obsolete policies and tests rather than retaining legacy compatibility paths. Do not delete unacknowledged evidence or the continuity proof needed to recover an interrupted transaction.

## Target
- Four independent producers, one verified spool per producer (volume-local placement allowed), one compressed sender pool.
- One working spool budget per producer: configured five-minute rollover size times three. No fixed equal drive partitions or independent protected headroom quotas. Admit complete bounded transactions against actual free space and remaining budget.
- Separate persistent continuity state from payload quota, with incremental bounded compaction; protect physical volume minimum free space.
- Transfer raw spool custody only after signed, durable compressed handoff. Reclaim compressed payload only after exact durable receiver ACK. No elapsed-time deletion of undelivered evidence.
- Reclaim committed traversal prefixes incrementally; compact manifest, claim, ACK and capture receipts only after durable successor proofs. USN raw intervals remain until each required consumer has safely consumed them and custody is proved.
- Normal capacity denial must pause/retry outside critical sections; ambiguous mutation must be reconciled, not treated as ordinary denial. Keep unrelated producers alive.
- Keep the five-minute rollover cadence, but retry a blocked admitted rollover promptly without expanding the original snapshot. Use existing retry interval, not a separate timer setting.

## Acceptance gates
1. Pure capacity denial, cancellation and mixed/ambiguous error fault injection at every transaction boundary.
2. Windows native concurrent capture/observation checkpoint access; no normal sharing violations.
3. Incremental baseline traversal compaction under a working budget smaller than a whole initial baseline; crash/restart at compaction boundaries.
4. Producer budget sharing across admitted volume lanes, physical reserve enforcement, bounded metadata, no stranded reservations.
5. Receiver unavailable and restored: no loss, duplicate generation identity or quota leak; verify raw spool retirement before ACK and compressed reclamation after ACK.
6. Twenty-million-file initial baseline plus concurrent changes, all service and lane health, bounded disk occupancy, exact end-to-end coverage. No release until native acceptance passes.

## First implementation slice
Retry the same rollover snapshot on an explicit pool capacity denial using the configured retry backoff. Mixed errors with uncertain mutation must not be retried. Remaining gates are not implemented by this slice.

### Transitional Security conversion protection

The independent producer policy no longer accepts or renders `processing_headroom`. Until durable per-segment conversion admission replaces the legacy protected reservation class, Security derives that internal allowance from one configured rollover, **within** its existing working allocation, never in addition to it. Other producers have zero processing allowance. This is an intermediate safety constraint, not completion of the no-fixed-headroom architecture gate.
