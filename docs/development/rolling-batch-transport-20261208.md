# Rolling batch transport — engineering contract (development only)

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
