#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 22B -> C220 USN source attestation: STRICT READ-ONLY audit.
# No schema migration, custody mutation, service start, or automatic activation.
set -eu

fail() { echo "FI V1 USN ATTESTATION STOP: $*" >&2; exit 1; }
usage() { fail "usage: $0 --selftest|--preflight|--audit"; }

[ "$#" -eq 1 ] || usage
mode=$1
case "$mode" in
 --selftest)
   [ -n "fi.usn_volume_source_coverage" ] &&
   [ -n "/var/db/fi/sor/run" ] &&
   [ -n "iss-fs-22b.iss.local" ] ||
      fail "audit contract selftest invalid"
   echo 'FI V1 USN C220 AUDIT SELFTEST PASS read_only=true'
   exit 0
   ;;
 --preflight|--audit) ;;
 *) usage ;;
esac

[ "$(id -u)" -eq 0 ] || fail 'root privilege required for jail entry'
[ "$(uname -s)" = FreeBSD ] || fail 'FreeBSD host required'
[ "$(hostname -s)" = c220 ] || fail 'physical c220 only'
jls -j fi-sor >/dev/null 2>&1 || fail 'fi-sor jail not running'

# The authoritative PostgreSQL18 socket is NOT /tmp/.s.PGSQL.5432.
psql() {
 jexec -U postgres fi-sor /usr/local/bin/psql \
   -X -w -v ON_ERROR_STOP=1 -P pager=off \
   -h /var/db/fi/sor/run -p 5432 -d fi "$@"
}
echo '===== FI V1 C220 22B USN SOURCE PREFLIGHT (READ ONLY) ====='
psql <<'SQL'
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT h.capture_scope_id,h.source_contract_version,
 COUNT(*) AS committed_headers,
 COUNT(x.source_record_id) AS matched_exclusion_receipts,
 COUNT(*) FILTER (WHERE NOT cov.all_source_ordinals_present) AS incomplete_intervals,
 COALESCE(SUM(x.excluded_record_count),0) AS signed_claimed_exclusions
FROM fi.usn_volume_header h
JOIN fi.usn_volume_interval_coverage cov ON cov.source_record_id=h.source_record_id
LEFT JOIN fi.usn_custody_exclusion x
 ON x.source_id=h.source_id AND x.capture_scope_id=h.capture_scope_id
 AND x.journal_id=h.journal_id AND x.start_usn=h.start_usn
 AND x.next_usn=h.next_usn AND x.retained_batch_sha256=h.source_batch_sha256
 AND x.ntfs_volume_id=h.ntfs_volume_id
WHERE h.source_id='iss-fs-22b.iss.local'
GROUP BY h.capture_scope_id,h.source_contract_version
ORDER BY h.capture_scope_id;
SELECT COUNT(*) AS orphan_exclusion_receipts
FROM fi.usn_custody_exclusion x
WHERE x.source_id='iss-fs-22b.iss.local'
AND NOT EXISTS (SELECT 1 FROM fi.usn_volume_header h
 WHERE h.source_id=x.source_id AND h.capture_scope_id=x.capture_scope_id
 AND h.journal_id=x.journal_id AND h.start_usn=x.start_usn
 AND h.next_usn=x.next_usn AND h.source_batch_sha256=x.retained_batch_sha256
 AND h.ntfs_volume_id=x.ntfs_volume_id);
SELECT COALESCE(SUM(observed_changes),0) AS changes_without_headers
FROM fi.usn_volume_unmatched_changes
WHERE source_id='iss-fs-22b.iss.local';
COMMIT;
SQL

if [ "$mode" = --preflight ];then
 echo 'FI V1 C220 PREFLIGHT COMPLETE read_only=true view_gate_not_evaluated=true'
 exit 0
fi

view=$(psql -A -t -c "SELECT CASE WHEN to_regclass('fi.usn_volume_source_coverage') IS NOT NULL THEN 1 ELSE 0 END")
[ "$view" = 1 ] || fail 'migration 0011 attestation view not installed; canonical source not modified'

# The view reports ONLY conserved original records and SIGNED exclusion
# claims; it cannot reconstruct or independently verify omitted NTFS bytes.
# G: no exclusion receipt is NOT independently proof of zero omissions.
out=$(psql -A -t <<'SQL'
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT capture_scope_id,source_contract_version,coverage_status,
 COUNT(*) AS intervals,COALESCE(SUM(claimed_excluded_fi_records),0) AS claimed_exclusions
FROM fi.usn_volume_source_coverage
WHERE source_id='iss-fs-22b.iss.local'
GROUP BY capture_scope_id,source_contract_version,coverage_status
ORDER BY capture_scope_id,coverage_status;

WITH evidence AS (
 SELECT * FROM fi.usn_volume_source_coverage
 WHERE source_id='iss-fs-22b.iss.local'
), orphans AS (
 SELECT x.source_record_id FROM fi.usn_custody_exclusion x
 WHERE x.source_id='iss-fs-22b.iss.local'
 AND NOT EXISTS (SELECT 1 FROM fi.usn_volume_header h
  WHERE h.source_id=x.source_id AND h.capture_scope_id=x.capture_scope_id
  AND h.journal_id=x.journal_id AND h.start_usn=x.start_usn
  AND h.next_usn=x.next_usn AND h.source_batch_sha256=x.retained_batch_sha256
  AND h.ntfs_volume_id=x.ntfs_volume_id)
)
SELECT CASE WHEN
 EXISTS(SELECT 1 FROM evidence WHERE capture_scope_id='volume-16ed79b42518c3a5993416bfb4518f3c')
 AND EXISTS(SELECT 1 FROM evidence WHERE capture_scope_id='volume-2541e56c82da7e135d5d807b5a4cfdfc')
 AND NOT EXISTS(SELECT 1 FROM evidence
  WHERE capture_scope_id='volume-16ed79b42518c3a5993416bfb4518f3c'
   AND coverage_status<>'RetainedCompleteReceiptAttested')
 AND NOT EXISTS(SELECT 1 FROM evidence
  WHERE capture_scope_id='volume-2541e56c82da7e135d5d807b5a4cfdfc'
   AND coverage_status<>'RetainedCompleteNoExclusionReceipt')
 AND NOT EXISTS(SELECT 1 FROM evidence WHERE capture_scope_id NOT IN
   ('volume-16ed79b42518c3a5993416bfb4518f3c',
    'volume-2541e56c82da7e135d5d807b5a4cfdfc'))
 AND NOT EXISTS(SELECT 1 FROM orphans)
 AND NOT EXISTS(SELECT 1 FROM fi.usn_volume_unmatched_changes
   WHERE source_id='iss-fs-22b.iss.local')
THEN 'FI_V1_C220_22B_USN_ATTESTATION_PASS'
ELSE 'FI_V1_C220_22B_USN_ATTESTATION_FAIL' END;
COMMIT;
SQL
)
printf '%s\n' "$out"
case "$out" in
 *FI_V1_C220_22B_USN_ATTESTATION_PASS*)
   echo 'FI V1 C220 USN ATTESTATION AUDIT PASS read_only=true mutations=false'
   ;;
 *) fail 'C: receipt-attested or G: no-receipt contract, unmatched receipts or coverage incomplete' ;;
esac
