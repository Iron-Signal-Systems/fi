#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# FI v1 DEV: ONE audited, checksum-pinned VIEW-ONLY migration 0011.
# Default --preflight never writes; --apply requires exact operator consent.
# No source rows, private custody, service state, journal, or user data changed.
set -eu
fail(){ echo "FI V1 USN VIEW 0011 STOP: $*" >&2; exit 1; }

operations=$(CDPATH= cd "$(dirname "$0")" && pwd -P) ||
 fail 'cannot resolve checked-in operations directory'
repo=$(CDPATH= cd "$operations/../../../.." && pwd -P) ||
 fail 'cannot resolve source repository'
migration=$repo/database/schema/0011_usn_source_attestation_v1.sql
expected=bcbaa66e8ed07582846188b18462ddab7aa33d6dfa4c686016f84195aee956d1
token=AUTHORIZE_FI_V1_22B_USN_VIEW_0011

[ -f "$migration" ] && [ ! -L "$migration" ] ||
 fail 'canonical view-only migration 0011 is missing or symlinked'

if [ "$#" -eq 1 ] && [ "$1" = --selftest ];then
 grep -Fq 'CREATE OR REPLACE VIEW fi.usn_volume_v2_attested_coverage' "$migration" ||
   fail 'canonical view replacement missing'
 grep -Fq 'CREATE VIEW fi.usn_volume_source_coverage' "$migration" ||
   fail 'new original-USN audit view missing'
 if grep -Eiq '(^|[[:space:]])(UPDATE|DELETE|TRUNCATE|DROP[[:space:]]+TABLE|INSERT[[:space:]]+INTO)[[:space:]]+' "$migration";then
   fail 'migration may not mutate canonical source tables'
 fi
 echo 'FI V1 0011 VIEW MIGRATION SELFTEST PASS view_only=true'
 exit 0
fi

if [ "$#" -eq 1 ] && [ "$1" = --preflight ];then
 mode=preflight
elif [ "$#" -eq 2 ] && [ "$1" = --apply ] && [ "$2" = "$token" ];then
 mode=apply
else
 fail "usage: $0 --selftest|--preflight|--apply $token"
fi

[ "$(uname -s)" = FreeBSD ] && [ "$(hostname -s)" = c220 ] ||
 fail 'physical C220 FreeBSD host required'
[ "$(id -u)" -eq 0 ] || fail 'root privilege required for fi-sor jail entry'
jls -j fi-sor >/dev/null 2>&1 || fail 'fi-sor jail unavailable'
actual=$(sha256 -q "$migration") || fail 'cannot hash reviewed SQL migration'
[ "$actual" = "$expected" ] ||
 fail "canonical migration 0011 checksum mismatch: $actual"

# Verify exact authoritative local PostgreSQL18 and previously installed
# 0010 contract BEFORE preparing any transaction that could change a view.
psql(){
 jexec -U postgres fi-sor /usr/local/bin/psql \
   -X -w -v ON_ERROR_STOP=1 -P pager=off \
   -h /var/db/fi/sor/run -p 5432 -d fi "$@"
}
state=$(psql -A -t -c "
SELECT CASE WHEN current_database()='fi' AND current_user='postgres'
 AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
 AND current_setting('server_version_num')::integer>=180000
 AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
 AND to_regclass('fi.usn_volume_header') IS NOT NULL
 AND to_regclass('fi.usn_custody_exclusion') IS NOT NULL
 AND to_regclass('fi.usn_volume_interval_coverage') IS NOT NULL
 AND to_regclass('fi.usn_volume_v2_attested_coverage') IS NOT NULL
 AND to_regclass('fi.usn_volume_source_coverage') IS NULL
 THEN 'READY' ELSE 'BLOCKED' END") || fail 'PostgreSQL preflight failed'

echo "FI V1 0011 PRECHECK source_sha256=$actual sql_state=$state"
[ "$state" = READY ] ||
 fail '0011 already installed, unexpected FI schema or unauthorized local PostgreSQL role'
# An intentionally fresh v1 development database has zero source rows.
# Never require old test evidence as permission to install a view.
# Check a zero-record preflight as schema-ready, NOT source-attested.
baseline=$(psql -A -t -c "SELECT
 (SELECT count(*) FROM fi.recorded_generation)||':'||
 (SELECT count(*) FROM fi.source_batch)||':'||
 (SELECT count(*) FROM fi.source_record)||':'||
 (SELECT count(*) FROM fi.ingest_journal)||':'||
 (SELECT count(*) FROM fi.usn_volume_header)||':'||
 (SELECT count(*) FROM fi.usn_volume_change)||':'||
 (SELECT count(*) FROM fi.usn_custody_exclusion)||':'||
 (SELECT count(*) FROM fi_c1_pending.generation_control)") ||
 fail 'cannot read original canonical source counts'
printf '%s\n' "$baseline" | grep -Eq '^[0-9]+(:[0-9]+){7}

echo "FI V1 0011 OPERATOR-APPROVED VIEW-ONLY INSTALL sha256=$actual"
# The canonical SQL has one BEGIN/COMMIT envelope; add bounded transaction
# locks/time while streaming its EXACT hash-pinned DDL. PostgreSQL executes
# CREATE/REPLACE VIEW and GRANT only; no source-data mutation or journal reset.
awk '
{print}
$0=="BEGIN;" {
 print "SET LOCAL lock_timeout = '\''5s'\'';"
 print "SET LOCAL statement_timeout = '\''60s'\'';"
}' "$migration" | psql ||
 fail 'view migration outcome uncertain; inspect schema before any retry'

# View-only success requires a separate read-only schema check plus unchanged
# canonical row counts. SOURCE acceptance remains a distinct gate.
installed=$(psql -A -t -c "SELECT CASE
 WHEN to_regclass('fi.usn_volume_v2_attested_coverage') IS NOT NULL
  AND to_regclass('fi.usn_volume_source_coverage') IS NOT NULL
  AND (SELECT count(*) FROM pg_attribute
       WHERE attrelid='fi.usn_volume_source_coverage'::regclass
        AND attnum>0 AND NOT attisdropped)>=13
 THEN 'INSTALLED' ELSE 'BLOCKED' END") ||
 fail 'view post-install readback query failed'
[ "$installed" = INSTALLED ] || fail 'view-only SQL completed but expected schema is absent'
after=$(psql -A -t -c "SELECT
 (SELECT count(*) FROM fi.recorded_generation)||':'||
 (SELECT count(*) FROM fi.source_batch)||':'||
 (SELECT count(*) FROM fi.source_record)||':'||
 (SELECT count(*) FROM fi.ingest_journal)||':'||
 (SELECT count(*) FROM fi.usn_volume_header)||':'||
 (SELECT count(*) FROM fi.usn_volume_change)||':'||
 (SELECT count(*) FROM fi.usn_custody_exclusion)||':'||
 (SELECT count(*) FROM fi_c1_pending.generation_control)") ||
 fail 'cannot read post-install source counts'
[ "$after" = "$baseline" ] ||
 fail "source counts changed; inspect concurrent ingestion or unintended mutation before acceptance: before=$baseline after=$after"
echo 'FI V1 0011 VIEW SCHEMA PASS source_rows_unchanged=true services_unchanged=true'
if [ "$headers" -eq 0 ];then
 echo 'FI V1 0011 SOURCE ATTESTATION PENDING fresh_database=true do_not_claim_end_to_end_pass=true'
else
 sh "$operations/fi_c1_c220_22b_usn_attestation_audit.sh" --audit ||
  fail 'view installed; populated C:/G: source attestation remains unverified'
fi
echo 'FI V1 0011 VIEW INSTALL COMPLETE original_0010_retained=true'
 ||
 fail 'unexpected canonical record count output'
headers=$(printf '%s\n' "$baseline" | cut -d: -f5)
echo "FI V1 0011 CANONICAL PRECOUNT=$baseline source_headers=$headers"
sh "$operations/fi_c1_c220_22b_usn_attestation_audit.sh" --preflight ||
 fail 'source preflight diagnostic unavailable'
if [ "$mode" = preflight ];then
 echo 'FI V1 USN VIEW 0011 PREFLIGHT PASS sql_mutation=false services_unchanged=true'
 if [ "$headers" -eq 0 ];then
  echo 'FI V1 0011 DATA EVIDENCE PENDING intentionally_empty=true'
 fi
 exit 0
fi

echo "FI V1 0011 OPERATOR-APPROVED VIEW-ONLY INSTALL sha256=$actual"
# The canonical SQL has one BEGIN/COMMIT envelope; add bounded transaction
# locks/time while streaming its EXACT hash-pinned DDL. PostgreSQL executes
# CREATE/REPLACE VIEW and GRANT only; no source-data mutation or journal reset.
awk '
{print}
$0=="BEGIN;" {
 print "SET LOCAL lock_timeout = '\''5s'\'';"
 print "SET LOCAL statement_timeout = '\''60s'\'';"
}' "$migration" | psql ||
 fail 'view migration outcome uncertain; inspect schema before any retry'

# Never signal success based on an SQL command exit alone: independently
# inspect all signed C: receipts, unfiltered G: intervals and orphan evidence.
sh "$operations/fi_c1_c220_22b_usn_attestation_audit.sh" --audit ||
 fail 'view migration committed but attestation audit did NOT pass'
echo 'FI V1 0011 VIEW INSTALL ACCEPTED data_rows_unchanged=true old_0010_retained=true'
