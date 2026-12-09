# C220 ASA-1 controlled development test

This is a candidate package, not a production upgrade. Do not install, apply DDL,
or start services until the matching commit and all gates are reviewed. Existing
legacy FIGT custody is not native rolling custody; do not rename or reinterpret it.

## 1. Stage the exact commit in fi-dev

Use a separate clean checkout, Go 1.27.x, and the reviewed 40-character commit.
Run the build utility on FreeBSD amd64:

    sh tools/deployment/freebsd/build-fi-asa1.sh "$PIN" "/home/jwood/fi-asa1-stage-$SHORT"

Inspect BUILD-MANIFEST.txt and independently verify every listed digest.
The build does not modify C220 services, SQL, or existing custody. Retain
the old runtime and the candidate package together.

## 2. Read-only physical inventory

On physical C220, verify jail roots, old service states, current binaries,
storage capacity, SQL identity, installed source trust/CRL, and active clients.
Confirm 0018 normalized layout and exact retained input protocol and kinds.
Use only native FIBI batches from the matching sender or reviewed native corpus;
the legacy FIGT backlog is not automatically convertible. Confirm the sender
retains enough capacity during maintenance. Keep the receiver stopped until
the backlog test is deliberately started.

## 3. Explicit offline migration and mount preparation

Require a verified recoverable backup, maintenance authorization, and all
legacy receiver/C1 writers and other fi clients stopped. PostgreSQL remains up.
Review the staged asa1-apply.sql (0019 then 0020) and asa1-rollback.sql
(0020 then 0019). Both are single transactions fenced to the local C220 PG18
cluster, completed 0018 layout and quiescent clients. Never run them on a
different database. Do not reset or discard existing evidence.

Use the existing administrative local psql path and ON_ERROR_STOP=1.
The rollback refuses removal once native origins or acceptance exist; after
native writes, restoring the old runtime alone is not a valid rollback.
Do not execute a destructive reset to make rollback succeed.

Provision a new receiver-owned dedicated rolling custody and recorded root
(setgid 0750 for SoR read access), and separate shared trusted setgid 0770
acceptance root. Only the receiver and authorized SoR publisher may write
the handoff. Mount original custody and recorded roots read-only in fi-sor,
and acceptance read-write. Verify UID/GID and permissions from both jails;
do not overlap legacy roots. Do not broaden the custody permissions.

## 4. Stage matching executables without replacing legacy ones

Use immutable commit-named runtime paths and the reviewed hashes. Configure
the receiver with explicit rolling enable, rolling custody/recorded roots,
acceptance root, matching artifact limits and bounded workers. Configure
the separate SoR launcher from fi-c1-sor-asa1.conf.example; retain existing
local writer/publisher DSNs, installed trust and service identity. No secrets
in the package. Legacy service must remain stopped while native SoR runs.
Install the reviewed receiver supervisor and configure the explicit candidate binary and acceptance root using the packaged fi-receiver-asa1.conf.example. Preserve legacy settings and old binaries. The packaged fi-c1-sor-asa1.rc.d is a separate non-restarting service; both its rc enable and launcher enable must be explicitly set to YES only after preflight. The existing legacy SoR services must remain stopped. Do not silently reuse legacy mounts.

Run the candidate launcher as fi-sor with --preflight. This must pass after
the schema and mount preparation and receiver READY initialization, before
native ingestion. Do not enable continuous processing on preflight failure.
A registered unaccepted batch requires explicit recovery; do not replay it.

## 5. Controlled physical acceptance test

After authorization, run the receiver and native SoR with the reviewed
configuration. Confirm exact native received/accepted records, READY backlog,
handoff and original retirement, and sender retry behavior. Measure sustained
fully accepted records/sec, CPU, disk/WAL, queue depth and memory. Initial
defaults are four A batches, up to 32 shared A SQL workers, one to four B
workers and 85% growth thresholds. These are test settings, not performance
claims. Record the exact corpus and retained bytes. Target 1M+ native records.
Test clean shutdown, accepted restart, and explicit partial-write failure
without evidence loss. No automatic partial-write repair is present.

## Current limitations

No automatic migration/install/start, no verified C220 mount map, no
automatic conversion of historical FIGT, no automatic partial-write repair,
and no shared signed inventory proof GC. CI compilation is not a physical
test. A separate operator-reviewed staging/install/preflight transcript is
required before starting the candidate. Keep old services disabled while
native origin schema is present; legacy preflight intentionally rejects it.
