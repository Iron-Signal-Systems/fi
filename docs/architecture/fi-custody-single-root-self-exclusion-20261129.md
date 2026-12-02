# FI single-root NTFS custody and explicit FI-owned USN exclusion

> **2026-12-02 superseding development decision:** [Independent source ownership and uncapped measurement](fi-windows-independent-custody-20261202.md) replaces the shared collector/spool/startup and CPU-control architecture described here. Preserve all original evidence, native exclusion, privilege, publication and acknowledgement contracts. The integrated redesign remains unimplemented until its acceptance gates pass.

**Design decision (2026-11-29). Development only. Not yet an installable acceptance candidate.**

## Operator intent

FI must observe ordinary server NTFS change activity, including changes outside
governed roots, without requiring a separate physical or virtual disk merely
because FI writes its own queue. FI does not need ordinary file-intelligence
USN events for FI's own internal capture, spool, stage and state files. A
separate data volume remains an optional performance/failure-isolation choice,
not an unconditional product requirement.

The previously signed/staged Windows package at `windows-usn@535688c` does
**not** implement this design and must **not** be installed as proof of it.

## Proposed on-host layout (one configurable root, many logical sources)

```text
C:\ProgramData\FI\
    config\fi.conf                     (separate protected configuration)
    custody\                           (single configurable custody root)
        volumes\
            volume-<capture-scope-id-C>\
                usn\                    (durable source segments, cursors)
            volume-<capture-scope-id-G>\
                usn\
        spool\                          (verified generations/batches)
        stage\                          (sender transport staging)
        state\                          (runtime, receipts, telemetry)
```

The actual volume identity is the native NTFS volume GUID/serial/journal
identity, not the drive letter; the directory name is the validated existing
stable `volume-<32 lowercase hex>` capture scope. One source owner and cursor
set per NTFS volume. A server may place the one root on C: or another
configured NTFS volume; no requirement to allocate another disk.

## Exclusion authority and security

1. The FI-owned custody root is discovered and verified by **native volume
   GUID, root object/file ID + sequence, parent ancestry and secure directory
   identity**, not by path-prefix, file name, or process-name filtering. Native
   directory identity must be checked at initialization and after restart.
2. FI-generated changes under verified custody ownership are excluded **at
   the raw USN capture-to-durable-queue boundary**, so writing the queue does
   not recursively create additional work. The actual journal cursor must
   still advance correctly through the complete original NTFS interval.
3. Every excluded interval needs a durable, independently verifiable account:
   journal identity, start/next USN, read count, kept count, excluded count,
   anchored custody identity, policy version and integrity proof. Never
   claim that filtered output is the complete unfiltered volume USN stream.
   The separate backend branch must explicitly validate the new source/wire
   contract and exclusion conservation before a live C220 migration.
4. Any event with missing/ambiguous ancestry, a hard link outside the verified
   custody tree, changed/moved custody ownership, unknown identity, or
   reparse/junction boundary is **not silently excluded**. Retain it or stop
   capture with a visible gap if continued operation would cause runaway
   self-feedback. Unverified events can never disappear from evidence.
5. USN does **not** say which process modified a file. An attacker altering a
   verified FI custody file could also fall inside this intentional exclusion.
   Therefore NTFS ownership/DACLs, tamper detection and independently
   verified FI custody integrity must protect that tree. FI does not claim
   normal USN surveillance of excluded internal files.
6. The server-wide baseline and governed-root evaluator must apply the same
   verified exclusion boundary without suppressing any other C:/G: content.
   They remain distinct, rate-limited workers independent of live USN.
7. The first install is fresh development state only. It must never import
   incomplete historical cursor authority, silently destroy earlier evidence,
   or make a legacy compatibility path for the prior dedicated-disk design.

## Engineering phases / gates

- **A: Structural layout.** Define a pure, testable layout contract, reject
  ambiguous paths and split custody writers. This is **not** by itself
  permission to exclude records; native volume handles can reveal junction
  aliases and reparse-point redirection that string checks miss.
- **B: Native exclusion witness.** Anchor custody root identity before source
  publication, prove directory ancestry/file-ID lifecycle and restart
  recovery, and reject unproven path moves, hardlinks, ACL bypass or root
  identity changes. Prove no privileged writer escapes the root.
- **C: Capture custody & transport.** Version the durable source envelope,
  account for all NTFS records as retained+explicitly excluded, validate
  source cursor and zero-retained intervals, and propagate the signed
  exclusion contract through Windows sender, FreeBSD receiver/C1, PostgreSQL
  SoR and independent verifier B.
- **D: Installer & acceptance.** Make a single configurable custody root
  a newly installed versioned setting; align all four writers, startup,
  spool defaults, sender, baseline processes and tests. Fresh-build on
  AdminBox, clean install on 22B after explicit operator approval, prove
  22B C:/G: ordinary changes reach SoR while FI source queue remains
  bounded during its own writes and controlled restarts/outages.

No running C220 SoR, ISS-FS-22B service, installed config, captured USN
cursor, or source evidence is changed by this design document. The previous
300 GiB RAW/Offline VM disk is not part of the chosen deployment design.
