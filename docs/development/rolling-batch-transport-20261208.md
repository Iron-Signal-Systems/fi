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
