# FI v1 first-release development replacement — ISS-FS-22B

FI has **never shipped**. The single-custody-root / native USN implementation
is engineering for its **first v1 release**, not a v2 product and not a v1-to-v2
upgrade. Previous branch-specific capture modes and storage arrangements are
abandoned development candidates; no historical runtime compatibility or
automatic configuration migration is permitted.

This document describes the *development reset* preflight only. It is **not**
permission to install the currently staged Windows candidate on 22B.

## Replacement authority

When an FI development installation already exists, the operator MUST supply
a separate, complete **new** `-config` file. The installer rejects omitted
`-config`, relative paths, and the previously installed
`C:\ProgramData\FI\config\fi.conf` as the new configuration. No reuse of
retired settings is permitted. The old `fi.conf` may be inspected only to
inventory exact FI-owned deletion paths and governed roots that must survive.
This is a safety inventory, not a compatibility loader.

The installer checks native NTFS placement and the signed package before
deletion, inventories exact FI-owned roots, and requires typed `REPLACE`
consent. It must verify ownership of all **six** FI SCM services before
stopping or deleting any service. It must never erase governed files, change
AD/domain/gMSA/PKI infrastructure, or traverse an unknown reparse/mount path.
The previous FI capture, spool, stage, state and installed program trees are
destructively retired only after the explicit preflight and consent.

The new configuration is staged outside deleted FI trees. The ordinary
fresh-install process then starts from empty FI state. A failed cleanup blocks
installation; no old cursor is imported and no previous baseline or
exclusion-witness authority is reconstructed.

## Status

The revised v1 physical-volume plan requires one actual FI custody volume.
That volume's native exclusion remains **unapproved** until its protected
FILE_ID/DACL seed and exact durable journal ancestry have been proven.
Non-custody NTFS volumes remain unfiltered. The installer, service supervisor,
sender, receiver and SoR must pass signed end-to-end acceptance before a new
AdminBox-built candidate is approved for 22B.

No changes to live 22B, C220 or `main` are authorized by this document.
