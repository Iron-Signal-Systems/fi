# ASA-1 — Advanced Simplified Architecture (development only)

Approved engineering contract: Receiver → A preparation → independent SQL holding cells → adaptive SQL workers → PostgreSQL → independent B → custody retirement.

## Non-negotiable simplification
- One durable uncompressed original batch (data and exact manifest plus authenticated inventory proof); compressed transport is not a second permanent custody copy in ASA-1. Legacy FIGT custody must remain recoverable.
- Envelope groups transmission, never admission or acceptance. Release each independently authenticated and durably stored batch to A and ACK the exact batch. Sender retires only after matching ACK.
- A workers read and prepare each record once where possible, preserve original identity without unnecessary ordered output queues, and put prepared work directly into independent family holding cells. SQL workers claim eligible work directly; dependencies are eligibility metadata, not another copy or queue. Preserve real relational dependencies and transaction boundaries.
- Adaptive worker growth and retirement with separately configurable min/max and independent byte/record holding limits. Default SQL holding capacity target 1 GiB; do not derive capacity from worker count. Target 75% CPU, measure resource pressure.
- B independently compares original authenticated evidence with committed relational SQL, never trusts A as proof. Only successful exact B proof authorizes batch retirement.
- Blocked work is parked with missing dependency identity and awakened only when matching evidence changes. Idle polls discover new work, not repeated admission. No SQL mutation on failed dependency admission.
- Acceptance: near-idle FI CPU with only blocked work, no repeat full scans, no loss or duplication across restart, interrupted transport or failed B; first restore sustained 20k accepted records/s, then target 50k on C220 using comparable corpus.

## Transitional scheduler correction
Existing generation scheduler now parks deferred work at a per-source accepted-evidence epoch. New same-source acceptance can trigger a retry; unrelated-source acceptance, retirement of already accepted work, and idle polling cannot. An acceptance during admission is not lost. This is process-local and deliberately conservative, not the final exact dependency index: after restart the initial admission runs again; externally repaired evidence requires explicit restart/reconciliation. No SQL/schema or custody changes. ASA-1 final scheduler must persist exact missing dependencies and wake only matching work.


Base: C220 four-worker decoder candidate 35cabf7b. Existing FIGT/0.1 and current runtime remain unchanged.

Goal: independently authenticated original batches move through receiver → A → B without waiting for unrelated batches. A transport envelope groups work, not acceptance. A batch is data plus its original collector manifest.

## First boundary
The sender signs an ordered bounded inventory before transmitting payloads. Bind source, envelope, batch identity, exact data and manifest hashes and byte sizes, under a new signature domain. Verify enrolled batch signer, issuer, CRL and source before payload processing. Each original artifact can be streamed once to private provisional storage against its signed digest. Neither inventory verification nor artifact-copy success alone authorizes ACK. Collector semantic checks and durable custody publication must precede READY/ACK.

## Remaining integration
1. Negotiate versioned streaming framing with independent batch ACKs; no old sender fallback that silently changes acceptance semantics. Persist exact inventory/signature and per-batch original custody with crash-safe retry identity. Enforce byte limits before reads; reject conflicting batch IDs across envelopes.
2. Sender: reuse existing collector manifest data digest when trustworthy and bind manifest digest. Send independent compressed batch frames over continuous connection; preserve source batch until exact durable ACK. Preserve already-accepted batches on interrupted streams.
3. Receiver: bounded adaptive preparation pool, independent byte capacity, provisional storage and atomic durable batch READY. No generation EOF dependency. Keep legacy FIGT path compatible and separate.
4. A: batch-level durable admission, exact dependencies, SQL transaction and idempotency. B: independent proof against original authenticated batch, separate worker ownership, only B success authorizes retirement. Preserve any truly necessary cross-batch dependency (e.g. USN volume identity).
5. Tests: partial stream, corrupt data or manifest, invalid signer, reordered/duplicate/conflicting identity, disk failure, restart before/after ACK, independent B mismatch, bounded backpressure, mixed versions. Prove overlap on physical C220 and 22B before deployment approval.

This commit provides only the inventory cryptographic contract and independent artifact hash checking. No listener, sender, SQL, READY, receipt, or reclamation change. Not deployable as a rolling batch transport.

## Shared source decode and independent proof
Normal path: one receiver decompression and one immutable source decode shared by A and B. A prepares relational data, resolves insertion dependencies and writes; B uses original-bound source values, independently computes expected evidence and compares actual committed SQL in one bounded set-based verification pass. B does not repeat insertion preparation, identity allocation, COPY, or updates. Do not use A-generated digests alone as B proof. Shared decode must preserve source identity, original bytes/digest, ordinal, all typed values, and fail-closed binding; recover from original durable custody on restart. Reference counts and independently configured byte bounds govern decoded lifetime. Do not persist an extra decoded copy merely to avoid recovery re-decode. Any common decoder limitation remains a common-mode risk and requires independent original-binding/semantic acceptance tests. No shared decode runtime implemented yet.

## Transitional SQL capacity
The existing shared SQL executor now accepts independently configurable signed-byte and queued-job capacity (default 1g and 64 jobs). This removes the max-worker multiplier but does not yet remove the intermediate queues or bound full process RSS. ASA-1 final holding cells will own eligibility, lifetime and resource accounting directly.

## Rolling frame primitive
FIBAT001 development frame: bounded batch identity, exact signed original manifest bytes, independently zstd-compressed data chunks, terminal zero chunk. No precompressed file or known compressed length required. Both endpoints enforce encoded wire bound including chunk headers. Receiver consumes and verifies one frame without reading any later frame, with exact original data and manifest hashes from the authenticated inventory. A frame error requires disconnect and discard of that provisional batch, not earlier completed batches. This is a library primitive only: inventory wire negotiation, durable custody receipt, ACK, semantic validation, replay ledger and live endpoint integration remain outstanding.

## Authenticated original custody primitive
A receiver-only FreeBSD/Unix root holds immutable uncompressed data and manifest plus exact source/batch receipt, with one shared signed inventory proof per envelope digest. The normal path streams straight into same-filesystem provisional files, syncs files and directory, atomically publishes the nonempty batch directory and syncs the root. Stable source/batch ID survives retry in another envelope; conflicts are rejected and retained originals are hash-checked on retries only. No extra compressed original. This primitive is deliberately NOT READY/ACK authority: collector semantic validation, durable ACK/idempotency ledger surviving reclamation, crash recovery of provisional objects, proof reference reclamation and production listener integration remain outstanding. Trusted exclusive root ownership is required. No live mounts or legacy custody changes.

## Inline collector semantic inspection
The rolling frame reader now optionally tees the exact bounded artifact stream into durable provisional output and the existing collector validator. The manifest arrives first and is retained as bounded metadata; the existing data inspection and manifest pairing run inline. Semantic failures drain the remainder through transport integrity verification and retain authenticated original custody, without a successful semantic result. No second disk read or decompression. Transport hash and collector inspection still have overlapping digest work; consolidate those facts in the final shared-decode implementation rather than weaken either check. No durable semantic receipt, READY, ACK, shared decoded A/B representation or listener activation is implemented by this commit.

## Durable semantic receipt ledger
A separate receiver-owned ledger persists exact source/batch identity, signed entry, original proof reference, record count and byte count after durable original and collector semantic success. Atomic no-overwrite publication (file sync, hard link, directory sync); exact retries reuse the immutable receipt. Lookup does not require re-reading an original already retired by B. Conflict, unsafe file and noncanonical metadata fail closed. The integrated receive helper publishes no receipt on semantic error. Ledger lookup is NOT yet ACK permission: the listener must authenticate the new envelope, reconcile READY or durable B Accepted state, serialize same-batch claims against reclamation and negotiate exact retry before reading payload. Retention policy, startup orphan reconciliation and physical tests remain outstanding. No receiver deployment changes.
