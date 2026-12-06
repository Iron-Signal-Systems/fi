# FI v1 — coordinated clean development REPLACE (22B + C220)

Status: **development acceptance contract**, not a production upgrade or a command to reset an active system.

## Scope and invariant

Windows `fi-install.exe` **REPLACE acts on the Windows host only**. It does not
connect to C220, reset PostgreSQL, clear receiver READY, or authorize a backend
reset. To start a new end-to-end FI v1 development test epoch, the operator
must issue **separate, explicit commands on C220** for the receiver/SoR and
**separate Windows REPLACE commands on 22B**. Both operations must pass their
own independent preflights and approvals. A reset of *only* the Windows spool,
only Windows cursors, or only PostgreSQL is **not a complete test-epoch reset**.
Do not mix receipts, signed generations, source intervals, or projections
from different test epochs.

A collector-only executable patch is **not** a full REPLACE and does not itself
authorize a SoR reset. Neither this document nor the presence of a signed
package constitutes operator approval for a destructive operation.

## Explicit operator commands are separate

1. **Windows / 22B:** the operator runs the signed FI v1 installer in
   `REPLACE` mode with a reviewed **new** `fi.conf`. Only Windows FI-owned
   installation and local custody are retired; this does **not** change C220.
2. **FreeBSD / physical C220 (DEV ONLY):** after stopping Windows
   FISender, issue `RESET_DB --preflight` (read-only), then `RESET_DB`
   (interactive confirmation `RESET_DEV_FI_DB`). The command stops C220
   receiver/C1, verifies an FI-only SQL backup, and drops/recreates **only**
   the development `fi` database with pinned 0011 canonical/Pending schema.
   It never archives, resets, traverses, renames or deletes receiver custody,
   READY hints, recorded receipts, verified cache, ZFS datasets, or mounts.
   Receiver/C1 remain stopped. Windows `REPLACE` never calls `RESET_DB`.
3. **Receiver reset / physical C220 (DEV ONLY):** run
   `CLEAR_REC --preflight`, then separately `CLEAR_REC` with interactive
   `CLEAR_DEV_RECEIVER` authorization. It snapshots each underlying ZFS
   custody filesystem, then clears the five active receiver-owned sources
   (signed generations, recorded receipts, READY, verified cache, and
   transport). It never changes PostgreSQL. It leaves receiver/C1 stopped.
4. **Verification / both hosts:** prove the database is empty, the active
   receiver roots are empty and correctly mounted, and Windows fresh-epoch
   custody has no old publication intents or spool. Only then re-enable
   receiver/C1/sender and validate a new signed generation end to end.

**DEV-only implementation:**
`tools/deployment/freebsd/operations/RESET_DB` is bound to physical `c220`,
PostgreSQL system identifier `7690295447535908318`, and the 11 original
migration SHA-256 hashes through `0011`; it rejects backend Go/schema drift.
It must NEVER be installed in a production release. Offline shell/fail-closed
CI checks do **not** prove live C220 acceptance. Run the read-only preflight
and review its output before issuing the destructive interactive command.
The database-only tool leaves receiver custody untouched; this does not by
itself complete a new end-to-end test-epoch reset. The older
`fi_backend_usn_reset_dev_sor.sh` is obsolete, pinned to `0009`,
and must not be run for this backend. No generic manual SQL dropping.

## Coordinated sequence — fail closed

1. **Identify both approved sources.** Pin a tested Windows `windows-usn` commit,
   a tested FreeBSD `backend-usn` commit and schema migration set; record the
   operator-approved new test epoch and the exact governed roots.
2. **Quiesce sources and sinks.** Stop Windows FI collection and sender publication
   separately; the C220 `RESET_DB` command stops its own receiver/C1 services
   after operator approval and verifies PIDs and FI database sessions have gone.
   Do not disable or modify Windows file serving.
3. **Preserve prior test evidence outside active intake.** Archive the **entire**
   FI-owned Windows installation/custody state as one epoch, including raw
   USN segments, source seed, capture/processing/observation cursors,
   publication intents, receipts, spool, sender stages, and baseline state.
   Isolate the receiver's old READY feed and other re-ingestable caches from
   the new active intake paths; preserve signed generations and recorded
   receipts in clearly epoch-scoped archival custody. Never replay these as
   new-epoch evidence. Do not assume that clearing READY alone is sufficient.
4. **Operator runs separate C220 development SoR reset commands.** Take an FI-only verified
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

Windows `REPLACE` success alone proves only the Windows reset/install.
End-to-end **test-epoch reset acceptance** requires separate operator-approved
C220 commands and the independent clean-receiver/SoR verification, followed
by a new signed generation. If any step fails, keep publication/C1 stopped;
never treat Windows `REPLACE` as proof of a C220 database reset. There is no
in-place conversion or historical compatibility requirement for this unreleased
FI test.


## Normalized USN 0018 development cutover

The matched offline installer stages both binaries, the C1 launcher, and the exact apply/reverse SQL under the same commit manifest. Keep receiver and C1 stopped during the cutover. It installs the matched files, converts the canonical USN storage transactionally, and runs the installed receiver trust and C1 preflight. It does not clear the SoR or custody, start services, or modify rc configuration. Existing accepted origins are retained; deleting the SoR while retaining an arbitrary later READY backlog can strand selective observations that depend on earlier accepted volume evidence. Do not clear accepted evidence unless an independent, complete replay plan exists. If SQL outcome is uncertain or reversal fails, keep both services stopped and inspect the catalog before any binary rollback. Preserve the generated rollback SQL and binary/launcher backups. After successful preflight, start C1 before the receiver and measure accepted signed records per wall-clock second, not nested event or SQL child counts.
