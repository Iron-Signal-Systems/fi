# Shared spillover and Windows telemetry — development contract

Status: shared spillover runtime startup connected in development; native acceptance and telemetry delivery still outstanding. Supersedes the earlier hard producer limit as a normal operating boundary. Existing source evidence and continuity protections remain mandatory.

## Shared custody

All five producers (server baseline, governed baseline, USN, security, governed observation) prefer their configured working allocation. A clean denial before mutation permits admission of the complete transaction in a producer-specific, ACL-isolated spillover route under the configured shared sender pool. Do not grant producer access to the sender's ordinary delivery custody or another producer's pending data. Never expand the pool quota or multiply it by producer or volume count. Preserve actual physical free-space reserves at the selected destination, including when source and pool are on different volumes.

FIStorageAuthority must reserve, settle, inventory and recover both ordinary delivery and spillover against one aggregate pool budget. Include outstanding reservations, compression workspace, pending local consumers and exact retirement metadata; avoid charging the same physical bytes twice. A route identity is durable before any source cursor advancement; each transaction stays on its chosen route until safely committed or recovered. Do not change paths for a frozen or ambiguous operation. A subsequent transaction prefers ordinary working space again. No bulk copy-back is needed. Source identity is independent of physical storage placement.

Raw source can be compressed and transferred to verified durable custody before local consumers finish. A consumer may read either original or verified archived input; sender ACK alone cannot retire the last required local input. Reclaim only after both the applicable delivery and local-consumer obligations are satisfied. A true capacity denial of both routes pauses and retries without resetting checkpoints; a journal gap must be recorded explicitly. Ambiguous mutation remains fail-closed and requires measured reconciliation. Prefer time-sensitive source capture to restartable baseline work during contention; scheduling policy must not bypass physical reserve or custody checks.

## Telemetry

Restore the bounded services' discarded runtime records. Capture actual service/lane progress, CPU and memory, native journal boundaries, durable and processing cursors, observation lag, batch count/bytes/rates, storage authority used/reserved/limit/free and spillover route, sender delivery/retry/ACK status, continuity gaps and sample validity. Do not report a missing measurement as zero. Retain source host, run/sequence, stream, sample time and revision. Distinguish observation time from delivery/acceptance time.

Use the same FI lifecycle as evidence: bounded local custody, common count/byte/age rollover, compressed signed generations, authenticated FISender/Receiver delivery, durable exact ACK and measured retirement. Independent telemetry stream and scheduling, not a direct Windows SQL connection, no second sender protocol, and no mixing into canonical evidence facts. Route verified telemetry into the existing separate fi_telemetry database with restricted roles. Any necessary receiver/recorder support belongs on its coordinated development branch, not main. Local read-only status must work without receiver connectivity, including after acknowledged historical batches are reclaimed. A bounded latest snapshot is not a substitute for durable historical publication. Telemetry errors must not stop evidence collection or falsely claim continuity; report explicit coverage loss when actual capacity prevents sampling. Configurable sizes use existing human-readable parsing; use existing batch settings and configured cadence rather than independent hardcoded transport thresholds.

## Implementation and acceptance gates

- Preferred route selection primitive: clean reservation denial only, same peak and destination-specific settlement; uncertain result cannot spill. This slice is not wired into live storage paths.
- Shared telemetry entry contract extracted from the existing FreeBSD recorder for use by Windows; does not yet restore service callbacks or implement delivery.
- Next: authority inventory/accounting/ACL changes with one aggregate pool budget, durable route intent and restart recovery, then native producer routing and compressed USN archive consumers.
- Next: local telemetry sampler and durable publisher, existing signed generation transport and receiver routing, local readback and exact ACK reclamation.
- Tests: concurrent five-producer spillover; working-to-pool and pool-to-working admission; both-full retry; cross-volume reserve; crash before and after reservation, publication and ACK; no duplicate/lost source identity; receiver offline with delayed observation; telemetry stale/gap/validity reporting and local readback; 20-million-file native 22B workload with receiver offline and restored. Require native acceptance and all CI before deployment.


### Windows telemetry publication boundary

The Windows publisher candidate uses the common deterministic replay batch membership contract. The proposed `OperationalTelemetry` record kind is deliberately not activated in the evidence sender or receiver. An explicit receiver routing/acceptance contract for the separate telemetry database, native channel epoch/retention witness, installed accounted publisher state, signed generation delivery and exact ACK retirement are still required. Fixed query high-water and query exhaustion do not establish channel continuity. The candidate records initial coverage, retained-range loss and epoch changes explicitly, preserving integer counters and original event times. Its source checkpoint must only advance after durable exact publication, never merely after reading the Application channel.
