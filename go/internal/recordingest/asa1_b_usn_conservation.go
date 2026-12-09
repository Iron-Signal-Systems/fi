//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package recordingest

import(
    "context"
    "errors"
    "fmt"

    "github.com/jackc/pgx/v5"
)

// Cross-batch conservation is independent of transport grouping. Every
// native batch can establish its own exact typed proof before the rest of
// the interval arrives. Only current and independently accepted origins
// may participate. Missing facts are incomplete, never synthetic proof.
type asa1USNIntervalSummary struct{
    Intervals,HeaderMissing,RetainedIncomplete,ReceiptMissing,Attested int64
}

// Restrict to the current batch's distinct touched intervals before
// reading external facts. Range keys deliberately omit the digest so
// conflicting signed commitments to the exact same read interval cannot
// be reported as two separate complete intervals. Overlapping but
// different ranges remain independent. No source-wide sweep.
const asa1USNIntervalConservationSQL=`
WITH own AS MATERIALIZED (
 SELECT source_record_id FROM fi.source_record WHERE source_batch_id=$1
), keys AS MATERIALIZED (
 SELECT h.capture_scope_id,h.journal_id,h.start_usn,h.next_usn
 FROM own JOIN fi.usn_volume_header h USING(source_record_id)
 UNION
 SELECT c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn
 FROM own JOIN fi.usn_volume_change c USING(source_record_id)
 UNION
 SELECT x.capture_scope_id,x.journal_id,x.start_usn,x.next_usn
 FROM own JOIN fi.usn_custody_exclusion x USING(source_record_id)
 UNION
 SELECT o.capture_scope_id,o.journal_id,o.start_usn,o.next_usn
 FROM own JOIN fi.usn_selective_observation o USING(source_record_id)
), candidates AS MATERIALIZED (
 SELECT h.source_record_id,h.capture_scope_id,h.journal_id,h.start_usn,h.next_usn,
 'H' AS kind,h.source_batch_sha256 AS digest,h.source_record_count::bigint AS declared,
 NULL::bigint AS ordinal,h.ntfs_volume_id AS volume,
 coalesce(v.source_id=$2,false) AS valid
 FROM keys k JOIN fi.usn_volume_header h USING(capture_scope_id,journal_id,start_usn,next_usn)
 LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=h.ntfs_volume_id WHERE h.source_id=$2
 UNION ALL
 SELECT c.source_record_id,c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn,
 'C',c.source_batch_sha256,c.source_record_count::bigint,c.change_ordinal::bigint,NULL::bigint,
 c.usn>=c.start_usn AND c.usn<c.next_usn AND c.change_ordinal>=0 AND c.change_ordinal<c.source_record_count
 FROM keys k JOIN fi.usn_volume_change c USING(capture_scope_id,journal_id,start_usn,next_usn)
 WHERE c.source_id=$2
 UNION ALL
 SELECT x.source_record_id,x.capture_scope_id,x.journal_id,x.start_usn,x.next_usn,
 'X',x.retained_batch_sha256,x.retained_record_count::bigint,NULL::bigint,x.ntfs_volume_id,
 coalesce(v.source_id=$2 AND x.original_record_count::bigint=x.retained_record_count::bigint+x.excluded_record_count::bigint,false)
 FROM keys k JOIN fi.usn_custody_exclusion x USING(capture_scope_id,journal_id,start_usn,next_usn)
 LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=x.ntfs_volume_id WHERE x.source_id=$2
), origins AS MATERIALIZED (
 SELECT c.*,sr.source_batch_id,
 c.valid AND sr.scope_id=c.capture_scope_id AND sr.record_kind=
 CASE c.kind WHEN 'H' THEN 'USNVolumeHeader' WHEN 'C' THEN 'USNVolumeChange' ELSE 'USNCustodyExclusion' END AS bound
 FROM candidates c JOIN fi.source_record sr USING(source_record_id)
), needed AS MATERIALIZED (
 SELECT DISTINCT source_batch_id FROM origins
), eligible AS MATERIALIZED (
 SELECT n.source_batch_id FROM needed n JOIN fi.source_batch b USING(source_batch_id)
 WHERE (b.source_batch_id=$1 AND b.rolling_source_id=$2)
 OR EXISTS(SELECT 1 FROM fi.asa1_accepted_batch_origin a WHERE a.source_batch_id=n.source_batch_id AND a.source_id=$2)
), coverage AS (
 SELECT k.capture_scope_id,k.journal_id,k.start_usn,k.next_usn,
 count(o.source_record_id) FILTER(WHERE o.kind='H') AS headers,
 count(o.source_record_id) FILTER(WHERE o.kind='X') AS receipts,
 count(o.source_record_id) FILTER(WHERE o.kind='C') AS events,
 count(DISTINCT o.ordinal) AS ordinals, min(o.ordinal) AS first_ordinal,max(o.ordinal) AS last_ordinal,
 min(o.declared) AS min_count,max(o.declared) AS max_count,
 count(DISTINCT o.digest) AS digests,count(DISTINCT o.volume) AS volumes,
 coalesce(bool_and(o.bound),true) AS bound
 FROM keys k LEFT JOIN (origins o JOIN eligible e USING(source_batch_id))
 USING(capture_scope_id,journal_id,start_usn,next_usn)
 GROUP BY k.capture_scope_id,k.journal_id,k.start_usn,k.next_usn
), classified AS (
 SELECT *, NOT bound OR headers>1 OR receipts>1 OR digests>1 OR volumes>1
 OR min_count<>max_count OR events>coalesce(max_count,0) OR events<>ordinals
 OR (events=coalesce(max_count,0) AND events>0 AND (first_ordinal<>0 OR last_ordinal<>events-1))
 AS conflict
 FROM coverage
)
SELECT count(*)::bigint,
 count(*) FILTER(WHERE headers=0)::bigint,
 count(*) FILTER(WHERE headers=1 AND events<>max_count)::bigint,
 count(*) FILTER(WHERE headers=1 AND events=max_count AND receipts=0)::bigint,
 count(*) FILTER(WHERE headers=1 AND events=max_count AND receipts=1 AND NOT conflict)::bigint,
 count(*) FILTER(WHERE conflict)::bigint
FROM classified
`

// The exact selective metadata/trigger commitment already compared
// stored trigger vectors against the original payload. Independently
// count matching retained original occurrences using those committed
// values; repeated USNs are multiplicity, not set membership. Reuse
// one demanded identity per interval/USN across observations, but take
// the maximum demand, not their sum (one event can support many views).
const asa1USNTriggerOccurrenceSQL=`
WITH claims AS MATERIALIZED (
 SELECT o.capture_scope_id,o.journal_id,o.start_usn,o.next_usn,o.source_batch_sha256,
 obj.identity_method_version AS method,obj.file_reference_number AS frn,obj.sequence_number AS seq,
 t.usn,count(*)::bigint AS required
 FROM fi.source_record sr JOIN fi.usn_selective_observation o USING(source_record_id)
 JOIN fi.usn_selective_observation_trigger t USING(source_record_id)
 JOIN fi.ntfs_object obj ON obj.ntfs_object_id=o.file_ntfs_object_id
 WHERE sr.source_batch_id=$1
 GROUP BY o.source_record_id,o.capture_scope_id,o.journal_id,o.start_usn,o.next_usn,o.source_batch_sha256,
 obj.identity_method_version,obj.file_reference_number,obj.sequence_number,t.usn
), demands AS MATERIALIZED (
 SELECT capture_scope_id,journal_id,start_usn,next_usn,source_batch_sha256,method,frn,seq,usn,max(required) AS required
 FROM claims GROUP BY capture_scope_id,journal_id,start_usn,next_usn,source_batch_sha256,method,frn,seq,usn
), matches AS MATERIALIZED (
 SELECT d.capture_scope_id,d.journal_id,d.start_usn,d.next_usn,d.source_batch_sha256,d.method,d.frn,d.seq,d.usn,
 sr.source_batch_id,c.source_record_id
 FROM demands d JOIN fi.usn_volume_change c
 ON c.source_id=$2 AND c.capture_scope_id=d.capture_scope_id AND c.journal_id=d.journal_id
 AND c.start_usn=d.start_usn AND c.next_usn=d.next_usn AND c.source_batch_sha256=d.source_batch_sha256
 AND c.file_identity_method=d.method AND c.file_reference_number=d.frn AND c.file_sequence_number=d.seq AND c.usn=d.usn
 JOIN fi.source_record sr ON sr.source_record_id=c.source_record_id
 AND sr.record_kind='USNVolumeChange' AND sr.scope_id=d.capture_scope_id
), needed AS MATERIALIZED (SELECT DISTINCT source_batch_id FROM matches),
 eligible AS MATERIALIZED (
 SELECT n.source_batch_id FROM needed n JOIN fi.source_batch b USING(source_batch_id)
 WHERE (b.source_batch_id=$1 AND b.rolling_source_id=$2)
 OR EXISTS(SELECT 1 FROM fi.asa1_accepted_batch_origin a WHERE a.source_batch_id=n.source_batch_id AND a.source_id=$2)
), proven AS (
 SELECT m.capture_scope_id,m.journal_id,m.start_usn,m.next_usn,m.source_batch_sha256,m.method,m.frn,m.seq,m.usn,
 count(*)::bigint AS actual
 FROM matches m JOIN eligible e USING(source_batch_id)
 GROUP BY m.capture_scope_id,m.journal_id,m.start_usn,m.next_usn,m.source_batch_sha256,m.method,m.frn,m.seq,m.usn
)
SELECT count(*) FILTER(WHERE coalesce(p.actual,0)<d.required)::bigint
FROM demands d LEFT JOIN proven p USING(capture_scope_id,journal_id,start_usn,next_usn,source_batch_sha256,method,frn,seq,usn)
`

// Called after exact per-kind B proofs in their read-only snapshot.
// It does not gate a raw-only batch on missing external evidence. A
// selective observation must, however, have all its claimed triggers.
func verifyASA1USNConservationSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,source string)(asa1USNIntervalSummary,error){
    var s asa1USNIntervalSummary
    if ctx==nil||tx==nil||batchID<1||source==""{return s,errors.New("ASA-1 B USN interval: invalid input")}
    var conflicts int64
    if err:=tx.QueryRow(ctx,asa1USNIntervalConservationSQL,batchID,source).Scan(
        &s.Intervals,&s.HeaderMissing,&s.RetainedIncomplete,&s.ReceiptMissing,&s.Attested,&conflicts);err!=nil{return s,err}
    if conflicts!=0{return s,fmt.Errorf("ASA-1 B USN interval: %d contradictory retained evidence intervals",conflicts)}
    var missing int64
    if err:=tx.QueryRow(ctx,asa1USNTriggerOccurrenceSQL,batchID,source).Scan(&missing);err!=nil{return s,err}
    if missing!=0{return s,fmt.Errorf("ASA-1 B USN selective: %d trigger occurrence demands lack independently eligible evidence",missing)}
    return s,nil
}
