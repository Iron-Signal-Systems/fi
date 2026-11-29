# ISS-FS-22B original USN self-feedback — physical failure evidence

Date: 2026-11-28 UTC. Status: **BLOCKED / NO END-TO-END ACCEPTANCE**.
Branch: `windows-usn`, not `main`.

## Reproduction
Fresh installer `bd270c7cbd3b7a05b3841ccccfcda38bbfb7b3c7` PASS on AD-joined ISS-FS-22B. Configuration includes governed roots `C:\FI-Governed-Test` and `G:\FI-Test`; the capture, spool, state and staging directories are on C: at `C:\ProgramData\FI` subtrees. FIUSNReader, FIObjReader and FICRLRefresher are running. FICollector was started manually under its service identity; FISender remained stopped.

First source-volume bootstrap:
- C: volume capture scope `volume-16ed79b42518c3a5993416bfb4518f3c`; Journal ID 134366227714273228, volume GUID d699e0ce-cd7a-4867-a838-cc9f939ef959, 1,646 batch files, 14.37 MiB; processed NextUSN 739797160; capture NextUSN 742256248.
- G: volume capture scope `volume-2541e56c82da7e135d5d807b5a4cfdfc`; Journal ID 134403333187956377, volume GUID 53bcfa24-5b59-4ff8-88b7-61d3349626f5; zero batches; capture and processed NextUSN both 868070336.
- USN v2 original record sequence FileCreate -> DataExtend -> Close -> RenameOldName -> RenameNewName names `.fi-usn-capture-3597447571.tmp` and `batch-00000000000742253288.json`, proving FI was capturing its own atomic durable source writes.
- No `volume-bootstrap-verified.json` acceptance witness. FICollector and FISender independently confirmed Stopped/Manual. Original evidence intentionally left in place.

## Root cause and remedy
`go/internal/usncapture/queue.go` `Store.Append` persists source `batch-*.json` with atomic file creation and rename and then persists `capture.json` with another atomic write. If these files live on a captured NTFS journal, they generate more source changes and recursively require further batches. The original raw journal must not be filtered or silently rewritten to disguise this.

Fix branch adds an actual NTFS volume-GUID-based fail-closed writer-placement guard covering raw capture, verified spool (including its derived work/generation paths), sender stage and state/receipts. It blocks unsafe installation and service startup and checks sender effective overrides against the original verified bootstrap identities. It does **not** make current existing C:/G: placement operational; a non-captured NTFS custody volume with independent journal is required. A same-disk dedicated partition can work, but an in-guest VHDX file hosted on captured C:/G: is not an isolation solution.

## Retest exit gates
1. Preserve old custody and journal evidence without reset/rebase; use an FI-free AD-joined VM or governed snapshot/rebuild with fresh source.
2. Prove exact boot/journal IDs, volume GUIDs, effective source writer volume placements and gMSA ACLs before service startup.
3. Approve exact signed AdminBox branch SHA with Windows CI, security and CodeQL all green.
4. Start FICollector with FISender stopped. Verify verified per-volume pre-baseline anchors, active source capture independent from baseline work, no unbounded self-generated capture, processed/observation cursors, complete bootstrap witness and durable scope receipts.
5. Run small, known file create/modify/rename/delete changes and verify precisely preserved source identities, ordering, spooled signed records, C220 receiver/C1 and PostgreSQL readback with independently executed verifier B. No fabricated success, unaccounted gaps or unverified exclusions.
6. Only after this, test outage, wrap, capacity, crash windows, recovery and eventually 20-million-file churn.

Tracked as GitHub issue #13. No `main`, backend, C220, or live 22B mutation is authorized by this note.
