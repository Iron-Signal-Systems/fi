# FI v1 — coordinated clean development REPLACE (22B + C220)

Status: **development acceptance contract**, not a production upgrade or a command to reset an active system.

## Scope and invariant

A full unreleased FI v1 `REPLACE` on Windows is a **new test epoch** across both
Windows custody and the C220 SoR. A reset of *only* the Windows spool, only
the Windows cursors, or only PostgreSQL is **prohibited**. Do not mix receipts,
signed generations, source intervals, or projections from different test epochs.

A collector-only executable patch is **not** a full REPLACE and does not itself
authorize a SoR reset. Neither this document nor the presence of a signed
package constitutes operator approval for a destructive operation.

## Coordinated sequence — fail closed

1. **Identify both approved sources.** Pin a tested Windows `windows-usn` commit,
   a tested FreeBSD `backend-usn` commit and schema migration set; record the
   operator-approved new test epoch and the exact governed roots.
2. **Quiesce sources and sinks.** Stop Windows FI collection and sender publication;
   stop the C220 FI receiver and every C1 consumer. Verify PIDs absent and
   no active FI database sessions. Do not disable or modify Windows file serving.
3. **Preserve prior test evidence outside active intake.** Archive the **entire**
   FI-owned Windows installation/custody state as one epoch, including raw
   USN segments, source seed, capture/processing/observation cursors,
   publication intents, receipts, spool, sender stages, and baseline state.
   Isolate the receiver's old READY feed and other re-ingestable caches from
   the new active intake paths; preserve signed generations and recorded
   receipts in clearly epoch-scoped archival custody. Never replay these as
   new-epoch evidence. Do not assume that clearing READY alone is sufficient.
4. **Reset the *development* C220 SoR deliberately.** Take an FI-only verified
   logical backup and reviewed rollback evidence; reset only the `fi` database
   (canonical tables, pending tables, source lineage, recorded-generation
   state, and all FI ingestion control records), then recreate its schema,
   grants, and roles from the **current approved backend schema**. Do not reset
   the PostgreSQL cluster, unrelated databases, or the separate `fi_telemetry`
   database without independent authorization.
5. **Prove clean boundaries before activation.** Verify new Windows capture
   custody starts without any imported old seed, cursor, spool, staging or
   publication intent. Verify active C220 receiver READY is empty and old
   verified cache cannot backfill it. Verify `fi` canonical/pending/source
   counters are zero, schema/roles match the pinned backend commit, and no
   old accepted generation can be replayed. A database reset while receiver
   caches remain auto-replayable is **not** an accepted clean reset.
6. **Activate in order.** Start the verified backend intake for the new epoch;
   start Windows FICollector using the *new* source seed (never pretend
   unobserved changes between epochs were captured); establish NTFS USN
   continuity and independent acceptance; only then start FISender.
7. **Prove end to end.** Use a new test file/change on the governed root,
   record the exact Windows source interval, signed sender generation,
   receiver receipt, C1 acceptance, and SoR canonical typed counts. Prove
   no old generation IDs were accepted and no source replay/double-publication
   occurred. Record any period between old shutdown and new seed as an
   **unmonitored development interval**, never as complete historical coverage.

## Hard prohibitions

- Never partially reset the spool while leaving old `publishing-batch-...`
  intents and processed cursors behind.
- Never clear Windows USN queues to make an ambiguous publication disappear.
- Never reset SoR and leave old C220 READY generations eligible for admission.
- Never weaken source-verification, protected ACLs, signing, or source
  identity checks to pass an acceptance test.
- Never modify governed files, AD, PKI, the live NTFS journal, or unrelated
  server data as part of FI replacement.
- Do not run the old `fi_backend_usn_reset_dev_sor.sh` for an 0011+ build:
  it is pinned to the earlier **0009** binary, migration hashes, and schema
  counts. A new schema-aware, SHA-pinned, FI-only audited reset operation
  must pass its own preflight before any C220 database mutation.

## Outcome

A valid `REPLACE` either verifies all new-epoch boundaries and admits the first
new signed generation, or leaves publication and C1 stopped with prior evidence
intact. There is no in-place conversion or historical compatibility requirement
for this unreleased FI test.
