# Independent producer capacity correction
Status: engineering increment, not a deployment acceptance.

## Authoritative target

- Four independent producer allocations; volume lanes do not multiply a producer's total.
- Initial total for each producer: 500 MiB per rollover × 3 = 1500 MiB.
- Collector and USN each have C: and G: lanes in the current 22B placement. The initial deterministic partition assigns 750 MiB to each of their two lanes. The governed and Security producers each receive 1500 MiB on their admitted volume.
- Every producer has independent reservations, headroom, measurement and verified reclamation. Physical volume free-space protection remains common.
- One host-wide compressed sender pool, separate from all producer allocations.
- Sender reads only verified released batches, compresses directly into its pool and retires original batches only after durable verified custody transfer. Backend unavailability retains compressed custody until verified acknowledgment.
- No increase to the existing pool or physical reserve is authorized by this correction.

## Implementation gate

This increment defines the pure capacity policy, deterministic partition and regression proof of independent logical accounting roots. It does **not** switch the installed authority to these roots.

Remaining required integration: typed configuration and fresh-install approval round trip; startup inventory of distinct producer namespaces; authenticated per-lane grants; runtime and sender binding; exact producer reclamation credits; distinct authority/sender metadata accounting; remove redundant raw rollover copies while preserving crash recovery and evidence verification; full CI and sustained 22B-to-C220 acceptance. Do not build or stage a release from this increment alone.
