# FI backend USN relational efficiency — PR #21 test candidate

Scope: dev/backend-usn-relational-efficiency-20261206 only. Base
d2733755e7a5c74b3edcf5351f03ec5b4c8cec2e. Not an approved release.
No Windows update, sender reset, authoritative replay or custody cleanup.

## Runtime candidate

The native-validated runtime changes retain the existing relational layout
except for additive index 0017. They include distinct batched NTFS identity
resolution, grouped scoped captures, bounded streaming child COPY,
P5 validation and raw native-value preparation, and grouped volume header
and custody receipt COPY. Independent B still verifies typed/source coverage.
The historical scoped overlap query uses the added index.

Native acceptance on 040be577a6a06ddeba164c260fd124d38ac2af5e:
https://github.com/Iron-Signal-Systems/fi/actions/runs/47687267456
The scoped module measured 1.852 s versus 0.485 s on 16,384 events, with
equal relational facts and no per-event identity SQL. This is not
end-to-end throughput on C220.

## Normalization is a separate, uninstalled experiment

The prototype showed 13,860,864 versus 6,856,704 bytes for 16,384 matching
events, excluding common parents, scoped envelopes and NTFS identity tables.
The provisional indexes are not the full production query contract.
The compact typed Go input prototype took 0.559 s raw-first and 0.580 s
scoped-first including interval resolution, excluding common source parents
and scoped envelope. These are not like-for-like with a legacy SQL-only
conversion, or proof of native end-to-end ingestion improvement.

Do not install a second live normalized store. A future replacement needs
equivalent native constraints, file/parent lookup indexes, exact raw and
scoped origin views, independent B, pending/recovery remapping, and fresh
direct writer timing on an identical signed corpus. Until that is proven,
the existing event tables remain authoritative. No schema removal, live
normalization or dual write is included in this test candidate.

## Physical test gate

Review all checks on the exact final head, including the C220 runtime build.
Follow C220-BACKEND-THROUGHPUT-VALIDATION.md for baseline measurements and
C220-BACKEND-EFFICIENCY-CUTOVER.md for the maintenance boundary. Do not
reapply 0016. After separate approval to integrate into backend-usn, build
the exact reviewed integration SHA on fi-dev. Preserve current binaries,
database backup, sender queue and custody. In an offline maintenance window,
apply 0017 with the reviewed helper:

    sh "$OPS/fi_c1_c220_apply_scoped_history_0017.sh" --selftest
    sh "$OPS/fi_c1_c220_apply_scoped_history_0017.sh" --preflight
    sh "$OPS/fi_c1_c220_apply_scoped_history_0017.sh" --apply AUTHORIZE_FI_V1_DEV_SCOPED_HISTORY_0017 "$ROLLBACK_0017"

ROLLBACK_0017 is a new absolute private directory. Stop on mixed or
unexpected catalog state. The matched offline install checks both schemas'
exact index definitions before changing binaries. Follow the separate
approved startup procedure; keep migration 0017 rollback SQL and original
binary hashes. No automatic rollback of authoritative records.

Collect A, B, end-to-end and aggregate accepted throughput separately,
including source family mix, actual active workers, CPU/RSS, WAL, IO,
backlog age and exact acceptance reconciliation. Target sustained 50k
accepted records/s, stretch 100k. Neither native module performance nor
normal-arrival data can establish capacity. No release until physical
acceptance succeeds.
