#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Read-only cross-database generation reconciliation. No extensions or grants.
set -eu
umask 077
fail(){ echo "FI C1 APPLICATION TELEMETRY AUDIT STOP: $*" >&2; exit 1; }
[ "$(hostname -s)" = c220 ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || fail "physical root@c220 required"
[ "$#" = 3 ] || fail "usage: $0 EXACT_REVISION START_UTC END_UTC"
pin=$1; start=$2; end=$3
printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{40}$' || fail "exact revision required"
for stamp in "$start" "$end";do
 printf '%s\n' "$stamp" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' || fail "UTC timestamps required"
done
[ "$start" != "$end" ] || fail "empty window"
service fi_telemetry_sample onestatus || fail "host sampler unavailable"
jexec fi-sor service fi_telemetry_sample onestatus || fail "SoR sampler unavailable"
jexec fi-sor service fi_telemetry_upload onestatus || fail "uploader unavailable"
tmp=$(mktemp -d /tmp/fi-c1-telemetry-audit.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
pg(){ db=$1; shift; jexec -U postgres fi-sor psql -X -w -q -At -F "$(printf '\t')" -v ON_ERROR_STOP=1 -P pager=off -h /var/db/fi/sor/run -p 5432 -d "$db" -v start="$start" -v end="$end" -v pin="$pin" "$@"; }
# Close the historical interval at least seven minutes before this audit,
# allowing the normal asynchronous five-minute publication cadence.
pg fi <<'SQL' > "$tmp/window"
BEGIN READ ONLY;
SELECT (:'start'::timestamptz < :'end'::timestamptz AND
        :'end'::timestamptz <= now()-interval '7 minutes' AND
        :'end'::timestamptz-:'start'::timestamptz <= interval '24 hours')::int;
COMMIT;
SQL
[ "$(cat "$tmp/window")" = 1 ] || fail "require closed, nonempty <=24h interval ending at least seven minutes ago"
pg fi <<'SQL' > "$tmp/accepted"
BEGIN READ ONLY;
SELECT encode(convert_to(g.source_id,'UTF8'),'hex'),
       encode(convert_to(g.generation_id,'UTF8'),'hex'),
       encode(g.receipt_sha256,'hex'),g.record_count,count(*)
FROM fi.ingest_journal j
JOIN fi.recorded_generation g USING(source_id,generation_id)
WHERE j.outcome='Accepted'
 AND j.occurred_at >= :'start'::timestamptz AND j.occurred_at < :'end'::timestamptz
 AND j.transfer_sha256=g.transfer_sha256 AND j.records_committed=g.record_count
GROUP BY g.source_id,g.generation_id,g.receipt_sha256,g.record_count
ORDER BY 1,2;
COMMIT;
SQL
# Acceptance is read from canonical fi. Telemetry is independently read
# from fi_telemetry, including its actual revision and exact receipt/count.
# Include the delivery grace interval so an event emitted immediately
# after the journal boundary is not misclassified.
pg fi_telemetry <<'SQL' > "$tmp/events"
BEGIN READ ONLY;
SELECT encode(convert_to(g->>'source_id','UTF8'),'hex'),
       encode(convert_to(g->>'generation_id','UTF8'),'hex'),
       g->>'receipt_sha256',g->>'records',g->>'revision',
       g->>'canonical_accepted',g->>'independently_verified'
FROM telemetry_v2.entry e
CROSS JOIN LATERAL (SELECT e.payload->'Data'->'generation' AS g) x
WHERE e.stream='events' AND e.payload->'Data'->>'event'='C1GenerationPerformance'
 AND e.observed_at >= :'start'::timestamptz
 AND e.observed_at < :'end'::timestamptz+interval '7 minutes'
ORDER BY 1,2;
COMMIT;
SQL
awk -F '\t' -v pin="$pin" '
 FILENAME==ARGV[1]{
  k=$1 FS $2; want[k]=$3 FS $4; accepted++; if($5!=1){print "DUPLICATE_CANONICAL_ACCEPTANCE",k;bad++} next
 }
 {
  k=$1 FS $2
  if(!(k in want))next
  seen[k]++
  if(($3 FS $4)!=want[k]||$5!=pin||$6!="true"||$7!="true"){
   print "TELEMETRY_MISMATCH",k;bad++
  }
 }
 END{
  for(k in want){if(seen[k]!=1){print "TELEMETRY_EVENT_COUNT",k,seen[k]+0;bad++}}
  printf "accepted_generations=%d matching_events=%d failures=%d\n",accepted,accepted-bad,bad
  if(accepted==0||bad!=0)exit 1
 }' "$tmp/accepted" "$tmp/events" || fail "generation reconciliation incomplete"
echo "===== GENERATION PERFORMANCE (UTC historical window) ====="
pg fi_telemetry <<'SQL'
BEGIN READ ONLY;
SELECT g->>'generation_id',g->>'records',
       g->>'ingest_records_per_second',g->>'effective_records_per_second',
       g#>>'{performance,sql_pool,workers_peak}',
       g#>>'{performance,security_copy,fields}',
       g#>>'{performance,security_copy,source_ids_reused}',
       g#>>'{performance,security_copy,field_max_rows}',
       g#>>'{performance,server_baseline_copy,rows}',
       g#>>'{performance,ntfs_stages,validation_reused}'
FROM telemetry_v2.entry e
CROSS JOIN LATERAL (SELECT e.payload->'Data'->'generation' AS g) x
WHERE e.stream='events' AND e.payload->'Data'->>'event'='C1GenerationPerformance'
 AND g->>'revision'=:'pin'
 AND e.observed_at >= :'start'::timestamptz
 AND e.observed_at < :'end'::timestamptz
ORDER BY e.observed_at;
COMMIT;
SQL
echo "FI C1 APPLICATION TELEMETRY AUDIT PASS exact_generation_receipt_count_revision=true read_only=true"
