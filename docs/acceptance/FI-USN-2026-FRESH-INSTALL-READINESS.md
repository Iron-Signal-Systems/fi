# FI volume-first USN: fresh-install acceptance gate

**Status: FI first-release v1 — NOT READY / NOT ACCEPTED / PRE-ALPHA. No FI version has ever been published.**

### November 29 FI v1 first-release design — replaces obsolete unreleased storage experiments

**NO GO for AdminBox signed staging or 22B installation.** The first-release FI v1 design uses one configurable FI custody root
on an **existing** local NTFS volume, for example
`C:\\ProgramData\\FI\\custody`. Its exact children are
`volumes`, `spool`, `stage`, and `state`. There is **no requirement**
to attach an extra NTFS/VHDX drive, and no authority to erase an existing
disk. Both C: and G: remain eligible raw source volumes. The independently
journaled dedicated writer volume and explicit gap were an **unreleased, abandoned development experiment**; they are not a product v1 or a compatibility target.

FI-generated changes to C:'s own custody may be excluded **only** with
native NTFS object and ancestor File-ID proof, a reviewed protected DACL
belonging to FI's exact service-writer SID, retained-versus-excluded count
conservation, a SHA-256 commitment to original source bytes, immutable
recoverable source-classifier state, and a versioned sender-attested exclusion
receipt. The SoR must distinguish a Windows-source omission *claim* from
independently inspected original USN records. In an FI-only journal interval
the volatile cursor may move but FI may not write another queue checkpoint;
restart MUST replay from the last durable USN cursor or report a continuity
gap. A hard link, reparse alias, changed root, full queue, inaccessible source
or unsupported ACL fails closed.

The development code contains the original/retained/exclusion receipt structures for FI v1,
a durable per-volume segment with recoverable classifier state, a bounded
native FILE_ID and DACL inventory, a quiet-journal source-seed preflight,
and a separate deferred Windows capture adapter. The signed receipt's
PostgreSQL table/view and FreeBSD native acceptance are green on
`backend-usn@acf441eceae5b3b0536ffa3b18f9e3f12a75f79e`.
**These pieces are not yet an installable FI v1 product.** Windows service,
FISender and FI installer currently **block activation of the incomplete native custody path** until native
seed mutation/rollback, signed transport admission, automatic startup
and end-to-end acceptance are proven. Source code compiling on GitHub is
not Windows 22B/C220 physical acceptance.

The minimum physical test remains: verify green Windows CI + CodeQL +
Security Validation on the *same* pinned executable-source commit, verify
independent FreeBSD native PG18 + code/security, build/sign on AdminBox
with the existing issuer, snapshot/preserve 22B's existing FI-only state,
perform an explicitly authorized FI-only fresh reset, and prove C:/G:
continuous source custody and independent baselines through signed receiver
and verified SoR readback. Only then authorize large file-count stress.

---

### November 29 three-process development addendum — staging gate

The three distinct Windows process images are `fi-collector.exe` (live source),
`fi-server-baseline.exe` (ordinary system and data NTFS volumes), and
`fi-root-evaluation.exe` (configured governed roots). The LocalSystem
`fi-root-config-updater.exe` is a separate constrained metadata helper,
not a substitute for either independent baseline worker. Both baseline
families must run and fail independently of live USN capture, selective
NTFS observation, Windows Security, and FISender.

**Abandoned, never-released dedicated-volume custody experiment (NOT the FI v1 design):** Windows discovers every local NTFS volume,
but a single independently journaled writer volume containing *all*
raw-capture, spool, stage, and state/receipt writers is intentionally excluded
from original USN capture and server-wide baseline. This exclusion is explicitly
reported as `FIInternalCustodyVolumeExcluded`, not falsely counted as
covered. A governed root on the writer volume, inconsistent writer GUIDs,
unverified mount aliases, or a missing source volume is a fail-closed install
blocker. C: and G: are source candidates on 22B; they must not be reused for
high-rate FI write custody. Do not assume an H: volume exists without native
discovery and available-capacity evidence.

**Preflight before any 22B FI-only replacement:**
1. Pin exact Windows and backend commits and record all Windows CI/CodeQL/
   Security Validation and backend runtime/native FreeBSD PG18/CodeQL/security
   conclusions. The disposable FreeBSD job must verify the SHA-pinned Windows
   issuer-to-backend *actual Go-type wire fixture*, not merely a cloned test.
2. Build/sign on AdminBox from an immutable clean `windows-usn` HEAD,
   under the already approved signing authority. Verify all ten package
   executables and Authenticode signatures on the staged, untouched 22B host.
3. For first-release FI v1 verify a **single** existing-volume custody root (C: is an
   allowed captured NTFS volume), four exact FI child paths, native NTFS
   directory File-IDs, exclusive FI gMSA DACL, capacity and crash cursor
   recovery. Do **not** add a VHDX or separate disk to satisfy the discarded
   separate-volume experiment. Preserve 22B's original FI evidence and a verified rollback
   point before an explicitly approved FI-only fresh replacement.
4. Verify backend `backend-usn` migration/schema and the approved
   controlled FI-only database reset plan **without touching the running
   receiver, current SoR or its telemetry** until the operator approves the
   physical acceptance window.
5. Only then perform controlled 22B replacement, independent live and
   baseline process proof, verified custody, SoR readback and negative/
   partial/crash recovery. The 20-million-file workload is blocked until
   ordinary controlled acceptance is proven.

**This is a development protocol, not an installation authorization or a
claim that signed AdminBox staging, C220 deployment, or physical acceptance
has already happened.**


**Scope:** one complete integrated FI product from a completely FI-free,
AD-joined Windows Server sender, through verified local spool and FIGT
transport, to the currently governed FreeBSD receiver/C1/PostgreSQL SoR. A
successful synthetic SQL fixture, Windows CI compile, or individual unit test
is not a fresh-install acceptance result.

**Target branches:** `windows-usn` (Windows collector, queue, spool, service,
installer) and `backend-usn` (FreeBSD source contract, C1 and independent B
relational proof). Neither is `main` or deployed C220 authority. Each
candidate must be pinned to an **exact immutable commit** before any physical
test, with corresponding complete CI evidence.

## Non-negotiable deployment isolation

- Do **not** merge into `main`, modify or deploy to C220, reset the live
  PostgreSQL SoR, or change ISS-FS-22B's running FI, USN journal, checkpoints,
  ACLs, sender or Windows services while pre-install gates are outstanding.
- Build from an exact Windows branch commit on governed AdminBox. No Git work
  from the C220 host and no fresh-install attempt on a host with leftover FI
  state. Use a deliberately FI-free, AD-joined test Windows Server.
- The only backend native acceptance target is a disposable FreeBSD 15.1 /
  PostgreSQL 18 VM with a disposable database. Keep original signed custody
  and independent verifier B; **do not replace B with full source replay**.
- FI remains a single configuration-driven installer/product. Development jails
  are an implementation detail, not customer deployment requirements.

## Evidence gates — all required

| Gate | Required objective evidence | Current disposition |
| --- | --- | --- |
| W1 Volume raw capture | One journal owner and durable source cursor per NTFS volume; capture independent of NTFS reopen, hashing, network and governed-root processing | **BLOCKED:** 22B first bootstrap demonstrated raw capture self-feedback from its own same-volume queue on C:. Branch now rejects unsafe volume placement, but safe independent-custody physical capture has not been accepted |
| W2 Journal continuity | Exact volume GUID/serial, journal ID, capture NextUSN, FirstUSN and LowestValidUSN; wrap, reset, full queue, disk full and broker failure fail closed | Subsecond capture schedule, source free-space floor, fail-closed wrap/capacity tests; actual power-loss and journal-wrap acceptance missing |
| W3 Baseline anchor | Journal cursor established before verified baseline, no historical interval invented; complete tested baseline-to-index handoff, never adopt an aged-out old checkpoint | Bootstrap captures source before/during all verified roots, requires immutable completion witness; product installer still lacks governed automatic bootstrap transition |
| W4 Historical scope | Persistent replayable time-indexed directory + hard-link identity evidence; negative decisions require exact complete historical proof; no exclusion of Unresolved | Source-verified forward directory USN history index implemented and replay-tested; baseline ancestry/hard-link completeness and negative-proof ledger still missing; never exclude Unresolved |
| W5 Selective NTFS observation | Separate bounded worker performs policy-required file-ID/ACL/SACL/ADS/content hash observations with actual observation timestamps; source-only USN never impersonates these observations | Third independent File-ID observation worker, source-bound spool verification and durable observation cursor are in CI; failures remain pending, missing-object outcome acceptance and stress proof missing |
| W6 Spool custody | All roots published exactly once per original source segment; verified manifest, source SHA, receipt and cursor ordering; crash windows recover without duplicates or unproved retirement | Locally finalized spool crash recovery verified; transferred/missing spool fails closed; remote-ack reconciliation and authorized custody retention missing |
| W7 Windows service / installer | Explicit versioned, opt-in service configuration; disable conflicting legacy USN cursor owner; install/upgrade/rollback ACL and queue capacity gates; Security and supporting workers preserved | 22B approved signed installer passed; initial gMSA bootstrap **not accepted**. Enforced non-captured NTFS writer-volume isolation in installer, collector, and now sender startup is development-only pending separate-volume physical acceptance |
| B1 Source wire and C1 | Sender, receiver, ordered C1 USN P6 and PostgreSQL 18 recognize same exact source-only contract; unknown kinds fail; source and event conservation | Source-only USN P6/PostgreSQL 18 proof green at backend 491eda9; signed Windows-to-backend acceptance still missing |
| B2 Verifier B | B separately checks relational counts, identities, ordered ordinals and inconsistent/overlapping intervals within generation, without source reread | Independent B source/child counts, source ordinals, overlap and missing-child rejection green on disposable native PostgreSQL 18 at backend 491eda9 |
| B3 Replay/continuity | Exact signed generation idempotence, conflicting duplicates, cross-generation source overlap/restart, tamper and failure proofs | Native PostgreSQL 18 B cross-generation duplicate/overlap rejection green at backend 491eda9; Windows-signed transport outage/replay acceptance outstanding |
| F1 Fresh Windows installation | AdminBox reproducible Windows binaries, FI-free AD-joined host, helper/gMSA service controls, installer, uninstall/rollback, new state and receiver wiring | Initial 22B signed installation from `bd270c7c` **PASS** (manual staged services), but first service baseline encountered confirmed custody self-feedback; **complete integrated fresh-install acceptance FAIL**. New candidate must use a genuinely FI-free test environment, never silently reset retained 22B custody |
| F2 Stress / recovery | Measured sustained 20-million-event/file workload, capture lag vs journal retention, transport down/up, crash/power loss at each durable boundary, disk limits and restart | **Not performed** |
| F3 End-to-end SoR | Exact fresh Windows source -> actual local spool -> signed sender/receiver custody -> P5/P6 -> disposable PostgreSQL readback -> independent B proof, no fabricated success | **Not performed on a fresh Windows installation** |

## Source and verification invariants

1. Keep original USN observations in exact journal order and preserve every
   occurrence. Deduplicate **observation work only**, never original source
   records. One volume capture may feed many governed roots.
2. A local **capture cursor** advances only after immutable original
   volume-source segment persistence. The separate **scoped-source processed
   cursor** advances only after verified scoped source publication; it **never
   waits for NTFS file re-observation**. A third independently scheduled
   **observation cursor** advances only after real policy-required current
   NTFS evidence and a verified spool witness (or verified no-work decision).
   Original raw source retirement is prohibited until downstream acceptance
   AND all independently required observation-consumption evidence exist.
3. Incomplete spool work is never finalized as successful output. An ambiguous
   publication must not be blindly replayed: retain source and fail closed
   until verified spool/receiver custody can reconcile it.
4. A current NTFS path is not historical scope evidence. An unknown ancestor
   or incomplete hard-link ledger means Unresolved, not ProvenOutside.
5. Backend A and independently executed B check different evidence stages.
   Verify native relational consistency and source custody at their own
   boundaries, rather than rereading the entire historical source repeatedly.
6. Never claim a synthetic `USNScopedCapture` source fact is a successful
   FileObservation; raw USN contains no proof of current file content, ADS,
   DACL/SACL or full file hash.
7. Preserve exact source identity and durable timestamps across recovery and
   make false or unverifiable evidence fail closed, not silently disappear.

## Current development evidence (2026-11-28)

- Windows latest **development candidate** `54291f6` adds the third scheduled
  File-ID observation worker, source-hash-bound policy, observation cursor,
  manifest verification and installer configuration. CI runs on this exact
  candidate are **not yet accepted**; check all Windows Collector, CodeQL,
  Security Validation (including race/vulnerability) conclusions.
- Windows `b634e65` passed all three CI gates after disabling unsafe original
  source reclamation. Windows `74e4358` passed the same gates after verifying
  restart directory ancestry against original immutable USN evidence.
  Later new observation worker commits must be tested independently.
- Backend `491eda9` passed its **four** CI gates, including native disposable
  FreeBSD 15.1/PostgreSQL 18 relational source/child/ordinal/overlap and
  signed cross-generation conflict proofs. No fresh Windows-signed real
  receiver-to-SoR acceptance exists.
- The Windows installer can stage services and protected source custody, but
  it does not yet perform an automatic gMSA-run initial bootstrap and governed
  service activation. Do not mistake `-usn-volume-bootstrap` source code
  existing for a completed FI-free, one-installer deployment.
- W4's directory index only makes **positive** source-native ancestry claims.
  Complete historical hard-link membership and negative exclusion proof are
  unaccepted. The selective observer treats unknown membership as a candidate
  and retries instead of reporting invented current file state.
- All changes are development-only. The live C220 and ISS-FS-22B have not
  been used as validation or migration targets.

## Physical 22B first-bootstrap failure and custody placement (2026-11-28)

**Evidence:** Signed `windows-usn@bd270c7cbd3b7a05b3841ccccfcda38bbfb7b3c7` installed and passed both installer approvals. On first FICollector start, two NTFS source queues were created, one per C: and G:. The C: source generated 1,646 immutable `batch-*.json` segments (14.37 MiB) while its processed cursor remained at 739797160 and its capture cursor moved to 742256248. Actual USN v2 records name FI's own `.fi-usn-capture-*.tmp` creation and rename to `batch-*.json`. The volume source is observing its own C:-hosted persistent queue. No completed bootstrap witness was observed. FICollector and FISender were then confirmed Stopped/Manual. All custody files and original journal identities must remain intact.

**Not a filtering problem:** The complete original source journal must remain unmodified and auditable. The fix may not quietly discard FI's internal USN records, claim a missing baseline, adopt a new NextUSN, or rewrite the captured record ordering. `G:\FI-Test` is also a captured volume: simply moving queue/spool from C: to G: repeats the defect.

**Abandoned isolation experiment — never released, NOT APPROVED for FI v1:** Every high-rate durable FI writer (raw capture queues, verified spool and its sibling generation/work directories, transport staging, state/receipts/telemetry) must reside on a *different NTFS volume* from every captured journal. A dedicated NTFS partition on the **same physical disk** can provide a distinct journal, but has shared physical-failure risk; a separate VM virtual disk backed directly by a Proxmox datastore also works. A Windows VHD/VHDX **file stored on captured C: or G:** does **not** isolate the underlying USN writes even if the mounted image has its own volume GUID. Do not use it. Disk capacity, low-water headroom, gMSA ACLs, rollback, path aliases and mounting must be reviewed. The single FI product/installer remains configuration-driven; none of this permits silent volume creation, shrink, reset or migration.

**Current branch safeguards:** `e4f39fcc` rejects captured-volume write placement at deployment configuration approval, collector service startup and before initial bootstrap mutation. `ac29a8f8` separates pure config tests from actual physical safety tests. `f786abaa` extends the protection to FISender using fully validated bootstrap-witness identities rather than requiring sender rights to the governed directories. Each candidate needs its own green Windows CI, CodeQL, and Security Validation plus a physical no-feedback baseline and full SoR readback.

**No-Go:** Do not restart FICollector or activate FISender on 22B's existing partial bootstrap, reset the USN journals, delete old source files, or reuse its partial state as a fresh baseline. Prepare a genuinely FI-free AD-joined test VM or an explicitly governed recovery/snapshot replacement, preserve failed-run custody separately, and only then perform the new exact-commit AdminBox signed-package installation and measured baseline run. Stress testing and main promotion remain blocked.

## Installation-release decision

**FAIL / NO GO** if any gate lacks objective, traceable evidence. Record the
two exact branch SHAs, CI run IDs, AdminBox binary hashes, installer manifest,
gMSA/privilege boundaries, source/capture/processed cursor snapshots, journal
FirstUSN/NextUSN throughout load, manifest and generation identities, SoR
canonical row counts, verifier B result, rollback result and all failure
injections before proposing an isolated 22B test.

Do not call this pre-alpha implementation safe to install until every relevant
gate has genuinely passed. No existing FI state or live workload is expendable.
