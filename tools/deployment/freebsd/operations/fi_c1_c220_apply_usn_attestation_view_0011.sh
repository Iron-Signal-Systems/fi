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
 AND EXISTS (
  SELECT 1 FROM fi.usn_volume_header
  WHERE source_id='iss-fs-22b.iss.local'
   AND source_contract_version='fi-usn-volume-source/1')
 THEN 'READY' ELSE 'BLOCKED' END") || fail 'PostgreSQL preflight failed'

echo "FI V1 0011 PRECHECK source_sha256=$actual sql_state=$state"
[ "$state" = READY ] ||
 fail '0011 already installed, unexpected FI schema, missing /1 evidence, or unauthorized local PostgreSQL role'
sh "$operations/fi_c1_c220_22b_usn_attestation_audit.sh" --preflight ||
 fail 'source preflight evidence unavailable'
if [ "$mode" = preflight ];then
 echo 'FI V1 USN VIEW 0011 PREFLIGHT PASS sql_mutation=false services_unchanged=true'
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
