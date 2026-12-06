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


## Runtime recovery and efficiency corrections

The December 6 lab recovery preserved the original governed baseline run, resumed the installed producers and cleared earlier sender generations. This was an operator-controlled stop/reconcile/resume, not proof of automatic lane recovery or sustained acceptance.

Implemented on the development branch:
- Bounded Windows replacement retry for the same synced governed/server checkpoint temporary file; persistent denial remains fail-closed.
- Explicit elevated `fi-collector.exe -recover-storage`: verify installed independent custody and SCM contracts, serialize recovery commands, stop sender/governed/server/USN/Security, prove all writers stopped with no process, restart storage authority and wait for reconciliation readiness, then resume server/USN/Security/governed/sender. No force stop, checkpoint reset, fresh install or direct custody deletion. Stop on a failed phase; report the failure. This is not autonomous recovery.
- Reuse the verified ACK status from sender discovery in the same lane's serial delivery loop. Exact transfer identity and reclamation verification remain mandatory.
- Retire in-memory finalized baseline history only after durable catalog commit and release, avoiding cumulative history copying at every checkpoint.

### Remaining implementation requirements (not delivered by these corrections)

1. One common configurable transport batch policy for all four producers: up to 250,000 records, 128 MiB uncompressed, or five minutes of age (first limit reached), with a final partial batch at completion or controlled rollover. These size and age values are initial proposed settings; no empty batches. Preserve record size and allocation ceilings. Native read/processing group limits are not publication thresholds.
2. Baseline durable open-batch progress: a checkpoint may advance only after corresponding evidence bytes and task discovery are durable. Persist recoverable open-batch identity, committed byte/record boundary and exact source membership; reconstruct or truncate only uncommitted suffixes on restart. Finalize/release only at common publication boundaries. Test interruption before/after every sync, checkpoint, publication and release. Do not simply enlarge the 1,024-entry checkpoint or remove writer Flush until the replacement durability protocol is proven.
3. Security durable capture segmentation: separate native 32-event reads from raw segment persistence, bounded bytes/time/count, bookmark advancement only after durable capture. Separate conversion group limits from transport publication. Review repeated recovery, source reads, replay construction and storage reservation calls; remove duplicates only with exact crash/tamper proof retained.
4. USN: preserve native journal retention, ordering and consumer ownership, separate bounded source capture and processing groups from publication; consolidate overlapping configuration without expanding unsafe in-memory bounds.
5. Storage authority: routine clean restart from verified durable accounting state versus exceptional measured reconciliation; design exclusive affected-root repair, retain charges for uncertain operations, and resume only the affected lane. No producer may self-clear a poisoned ledger. Automatic repair must not bypass the authority, stop healthy lanes unnecessarily, or silently lose continuity.
6. Measure startup phases and native CPU, I/O, reservation, enumeration, hash and verification counts. Replace repeated work and idle scans with owner-driven notifications where safe; validate worker contention across lanes. Preserve least privilege and exact provenance.
7. Tests: full Windows CI and existing security gates, native 22B checkpoint contention and recovery fault injection, sustained live workload, 20-million-file baseline, concurrent capture and outage/ACK reclamation. Compare actual record count, byte size, age/closure reason, batches, CPU and disk I/O against the installed candidate. No deployment or release until acceptance passes.


### December 6 incremental batching work

Streaming and deterministic replay now use the same encoded record/byte boundary decision. The age decision is defined and unit-tested but not yet wired to live producer scheduling. A private open-batch sync witness can preserve batch identity, exact byte length, record count and digest without closing the writer. A read-only recovery verifier checks that committed prefix and reports an uncommitted suffix without modifying it. These primitives are not yet bound to the baseline progress transaction: the old flush-before-checkpoint remains mandatory until recovery across open/prepared/finalized states and accounting restoration are implemented. Grouped Security recovery now verifies raw membership once rather than doing a redundant preliminary traversal; the frozen source and exact release checks remain mandatory.

The measured open-writer restart primitive restores the original batch identity and incremental digest after exact verification, reserves additional growth before mutation, and discards only the source-journal-uncommitted suffix. Existing occupied bytes remain charged; no client shrink credit is granted. It rejects conflicts with prepared or finalized artifacts and requires the exclusive source owner to establish accounting continuity. It is not yet activated in the runtime; source-aware publication recovery and record/task boundary scheduling remain necessary.

Baseline task admission now serializes a complete one- or two-record source task once, preflights its count and encoded size, and appends without implicit finalization. The live coordinator must commit source membership before closing the batch. A distinct multi-batch transaction is still needed for an exceptional task larger than one configured batch. Source-aware recovery recognizes open, prepared and finalized states, including interruption between the data rename and manifest creation, with measured additional-growth reservation and no sender release. The runtime still uses the legacy flush path pending coordinator activation and native validation.

The bounded server and governed baseline coordinators now use whole-task admission, independent durable prefix checkpoints, and explicit batch closure. Ordinary source tasks do not close a batch at the 1,024-entry or 30-second checkpoint. They use the common configured spool count/byte policy and `spool.batch_max_age` (default five minutes), with an idle deadline and final partial closure. An exceptional task that exceeds one batch uses the previous verified multi-batch transaction, committing all its membership together; interrupted uncommitted artifacts in that exceptional path still require retirement/replay review. No native lab acceptance has been performed; do not release or deploy until CI and interruption tests pass.

### Security capture consolidation

Bounded Security capture retains the native 32-event EvtNext read and existing 2 MiB raw chunk ceiling, but aggregates consecutive exact native chunks into one durable segment of at most 512 events, 2 MiB of source XML, or one second of accumulation (whichever applies first; native chunks remain indivisible). Idle deadlines flush partial segments. The store advances its durable bookmark only after the entire segment is committed; cancellation or failed delivery requires strict replay from that durable bookmark. The previous format and digest remain intact, and store reads still independently verify the source chain. These conservative raw-capture bounds are separate from the common transport policy. The constructed segment's cursor arithmetic now uses the identity already validated by the writer, avoiding a duplicate XML identity traversal and duplicate digest calculation. Security processing group sizing and protected budget validation remain outstanding.

Security grouped processing now traverses an immutable source chain using a private ordered reader under the existing cleanup guard. The initial cursor is verified independently, then each successor is verified once per traversal instead of rereading and decompressing its predecessor. A fresh candidate does not repeat the immediately completed source traversal before publication; frozen retries retain that verification, and durable pending recovery independently verifies exact raw membership before checkpoint and sender release in both paths. Accounted processing metadata is serialized once and the same bytes are reserved and written. The group size, replay partition policy, protected processing allowance and native cleanup authority are unchanged. Native throughput and interruption acceptance remain required.

### Security publication scheduling

The installed bounded processor now consults the durable capture/processing cursor difference before acquiring the cleanup guard. It schedules processing at the first of the configured record target (allowing one coverage record), a conservative raw-source byte ceiling (the configured target or 64 MiB, whichever is smaller), or the common configured batch age. Startup and capacity-retry passes bypass this wait to finish interrupted work. The native capture lane remains continuous. Sparse raw events may wait for the publication window before projection, with no additional on-disk queue. This is not an independent open transport batch checkpoint implementation for Security: source-group and memory/processing-budget limits may still produce smaller batches. The in-memory replay record ceiling is now 250,000; encoded bytes remain bounded at 128 MiB, raw source grouping at 64 MiB and source segment membership at 8,192. Exact release membership is capped at 4,096 batches, and oversized never-frozen groups are reduced by existing budget admission. No frozen group is repartitioned. In bounded mode the group does not wait for more raw events while holding the cleanup guard. The legacy nonbounded runtime retains its 3,072-event/two-second scheduling behavior. Native latency, memory, guard duration and throughput acceptance are outstanding.

### USN publication preparation

Bounded USN publication now measures exact encoded transport record count and bytes as each verified source interval is prepared, rather than waiting for a raw source ceiling or timer and encoding every interval afterward. It closes on a complete source interval; a single large interval can still require multiple transport batches. Never-frozen capacity retries reuse the serialized contiguous prefix. The original-record safety ceiling is raised to 250,000, while the raw 64 MiB and 2,048-segment ceilings remain. The common maximum batch age bounds the existing USN publication lead time (default 290 seconds), retaining approved sender scheduling. The reserved spool preflight uses the shared boundary calculation and rejects excessive release membership before intent. History indexing and raw capture continue independently; the original cursor advances only after exact group verification. Source group byte ceilings, capacity denial and per-interval boundaries can produce smaller batches. No native performance or recovery acceptance is implied.

### USN independent verification efficiency

The live grouped transaction independently validates the retained raw source at intent and records an in-memory whole-envelope SHA-256 witness, including exclusion/classifier data outside the retained batch digest. Commit still rereads every source byte and checks exact length, digest and identity, but does not rebuild JSON, the distinct work index, or exclusion structures a second time. A mismatch fails closed without falling back to semantic checks; after restart the witness is absent and the existing full source validation remains mandatory. The group verifier now decodes each strict typed spool payload once and routes it by the decoded original identity instead of a preliminary generic JSON parse. Intent, receipt, processed cursor, and sender-release ordering is unchanged. Native performance and interruption acceptance remain outstanding.
