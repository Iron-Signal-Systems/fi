# USN source rollover failure — 22B, 2026-12-07 UTC

Status: development correction in progress; not an accepted or deployable runtime.
The 20M-file metadata stress test exposed a failed G: raw source lane while SCM
remained Running. The original capture and processing cursors were 3137781128;
governed observation was 2587765248. Native FirstUSN advanced beyond the durable
capture cursor. Preserve the existing incident evidence; do not reset or invent
source continuity.

## Required custody contract

* Working raw USN is transient. A five-minute sender rollover must not wait on
  governed observation completion or receiver delivery before freeing the raw
  working allocation, provided the exact original source and history remain
  independently verified and durably available to all consumers.
* The source archive is local replay input, not a duplicate backend record
  stream. It must be charged to the configured single sender pool, not an
  unbounded second directory. Reserve encoded bytes before writing; durable
  publication and verified readback precede working-storage credit.
* The archive must survive receiver acknowledgment until the exact observation
  obligation has committed and its evidence has entered sender custody.
  Receiver ACK alone is insufficient to release pending local replay input.
* Keep source and observation private cursors, original journal identity,
  exclusion/classifier snapshot, historical ancestry, and exact source receipt.
  Reader access must be broker-mediated and limited to the admitted source and
  cursor, not general access to the sender pool.
* A clean pre-mutation capacity denial is retryable for the same exact prepared
  interval. Ambiguous write/settlement, identity mismatch, or retention gap
  still fails closed. A gap is not repaired by rebasing the cursor.

The archive codec can now prepare/replay an exact committed source group
independently of the governed observation cursor. It does not authorize removal.
Remaining integration: authority-owned archive handoff and recovery, pool
accounting and local-obligation pins, authenticated observation reader and
history replay, separate working cleanup and final archive retirement.
Do not remove the existing dual-consumer deletion gate until all of those
transactions are implemented and verified.

Acceptance gates: delayed observation with receiver offline; raw working
occupancy remains bounded across many rollovers; receiver recovery before
observation completion; archive survives ACK and restart; exact resumed cursor;
tamper rejection; capacity denial recovery; full source continuity and SoR
reconciliation. Run the stress workload on fresh installation after CI.
