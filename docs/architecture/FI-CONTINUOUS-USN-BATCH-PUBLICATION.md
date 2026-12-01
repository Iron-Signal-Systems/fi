# FI continuous USN transport batching — engineering contract (development)

Status: **ACTIVATED ONLY IN THE ISOLATED DEVELOPMENT BRANCH; NOT INSTALLED OR ACCEPTED ON 22B**.
Target integration branch: `windows-usn`; prototype branch: `windows-usn-batched-publication`.

## Why this exists

The 2026-12-01 22B stress run produced 197,914 signed records across
5,805 signed source batches (34.1 records per batch). The immediately
preceding generation produced 80,236 records in 5,456 batches (14.7 per
batch). The Windows USN processing implementation starts a new
`spool.Writer` for each durable USN capture segment and closes it after
that segment. This turns every small source interval into a prematurely
finalized transport batch, despite the spool writer's existing 32 MiB
byte target and 262,144-record bound.

Source evidence: `go/cmd/fi/usn_processing_windows.go`,
`go/internal/spool/spool.go`. The generation-to-Accepted timestamps
measured during the stress test are **not** a C1 SQL-only throughput
benchmark. Preserve independent C1 ingest/verification/publication clocks.

## Boundaries that MUST stay separate

- **Capture:** short, independent, immutable volume-USN intervals.
  Never delay the capture cursor or alter historical USN events just to
  make larger transport batches.
- **Processing/correlation:** all original source records, exact
  source-interval headers, signed custody exclusion receipts, complete
  source ordinals, and governed-root projections remain independently
  identifiable. No synthetic cross-interval USN header is allowed.
- **Transport batching:** pool records from many *contiguous* durable
  source intervals in original order. Size/count/time limit transport
  publication, not the capture/journal cursor.
- **C1:** existing signed original batch/ordinal acceptance and
  independent verifier B remain mandatory. No bypass of readback,
  duplicate detection, or durable PostgreSQL acknowledgements.

## Target policy

Start with the existing spool writer's 32 MiB target and 262,144-record
hard cap; the current Windows development scheduler selects up to
128 consecutive source intervals, up to 16,384 original USN change
records, or a maximum 10-second publication wait. These are publication
group limits, not transport-batch limits and not a new source-record
format. Verify the actual signed batch-size distribution on 22B before
treating these values as final performance defaults.

If an individual source interval exceeds the planning limit, preserve
it intact and let the existing spool writer finalize its transport
batches by bytes or count. Never drop or splice a native USN interval.

## Required durable state machine

1. Read an exact contiguous prefix of the *already durably captured*
   source queue without changing the processed cursor. Validate every
   source/journal/volume identity and original segment SHA.
2. Persist **one immutable group publication intent** binding the
   ordered segment names, source SHA-256s, journal identities, USN
   boundaries, and intended source ordinal totals. This happens
   BEFORE any transport-published bytes. A crash during intent
   preparation must be unambiguously restartable or fail closed.
3. Stream all original header, exclusion, USN change, and governed
   projection records into bounded private transport batches. Retain
   per-interval record order and identity. Do not rewrite source facts.
   Store private batches in a unique, same-volume sibling directory
   outside BOTH the sender-visible spool and the ordinary collector work
   directory. This is mandatory: FI's existing startup recovery will
   automatically publish verified prepared pairs in the ordinary work
   directory without the additional group-source proof. Unverified
   groups must never enter that generic recovery namespace.
4. Verify the complete private batch contents and ordered interval
   conservation **before the sender-visible final-manifest ownership
   handoff**. The Phase 1 producer must not need to reopen a manifest
   after the sender has taken ownership. The current post-publication
   per-interval verification is NOT a valid substitute.
5. Publish final manifests using FI's existing atomic and durable
   spool publication boundary. Do not invent a replacement signed
   transport or bypass existing sender/receiver checks.
6. Persist one source-bound **group completion receipt** after all
   necessary manifests were durably published and their private
   pre-publication verification has passed. It must bind the complete
   group and all output manifest digests, not just a prefix.
7. Advance the processed cursor to the exact group end. Recovery from
   a crash after the completed receipt but before the cursor update
   must advance once, without re-publishing any member interval.
8. Source retention remains separate: retain original capture
   segments until downstream authenticated custody/acknowledgment and
   independent observation completion authorize retirement. Only after
   durable group completion, remove the now-empty unique private work
   directory; interrupted or partial groups retain their private
   evidence without generic startup publication.

No partial group may be described as complete. An interruption after
manifest publication but before a durable group completion receipt
is an **ambiguous publication**, NOT a safe automatic replay. Recovery
must reconcile the original group against durable custody or fail
closed. It must not assume sender-visible spool files still exist;
the sender may already have retired them after authoritative ACK.

## Acceptance tests before activation

- Empty and high-volume intervals, file rename pairs, original
  file identity/sequence, exact USN reasons, and all configured
  governed-root projections survive grouping.
- Multiple intervals share transport batches, but source headers,
  attested exclusions and original source ordinals reconcile
  independently for **every** interval.
- Crash injection at intent, private write, private verification,
  manifest publish, durable group receipt, processed cursor update,
  sender pickup, and downstream ACK boundaries.
- Partial publication does not replay duplicates, lose source
  evidence, advance a cursor, or incorrectly retire captured data.
- Sender racing to take ownership at the manifest boundary does not
  make Phase 1 verification fail after a correct publication.
- New Windows package builds and CI; native Windows crash/restart
  tests; receiver/C1/PostgreSQL acceptance including typed USN
  coverage and every signed/committed record and batch.
- Report actual transport batch sizes, manifest counts, raw
  capture backlog, C1 instrumented ingest rec/s, independent B
  verification time, and end-to-end time. Compare under the same
  workload and hardware. The prior 17–20K rec/s benchmark is a
  reference, not an automatic equivalence claim.

## Activation gate

The existing per-segment publisher stays selected until these
source-custody and crash-recovery requirements pass. No code or
configuration from this prototype branch is to be installed on 22B
or live C220 by inference, and `main` remains unchanged.

## Interrupted-group operational rules (read-only first)

- A durable group intent **without** a complete durable group receipt is
  an ambiguous publication. It is NOT an automatic replay or cursor-reset
  authorization, even when the sender-visible spool appears empty.
- Inspect the exact source group intent, retained original USN segments,
  isolated private batch directory, outbound generation records and
  receiver/C1/SoR accepted custody. Sender files may already have moved
  or been ACKed, so absence from the active spool proves nothing.
- Do not invoke generic abandoned-publication recovery against an
  isolated private group. That normal FI recovery path is intentionally
  restricted to ordinary (not source-group) collector work.
- Do not delete or rebuild captured NTFS source, overwrite the processed
  cursor, forge a completion receipt, or bypass independent A/B proof.
  Resolve a partial group only through a separate, source-bound,
  operator-reviewed downstream reconciliation contract.
- Tests must prove that a real sender rollover ignores the unverified
  private group, blocks until the grouped receipt completes, and then
  freezes a complete, verified publication. Windows source integration
  must also prove 32 separate captured intervals yield one signed
  transport batch with all source records conserved.
