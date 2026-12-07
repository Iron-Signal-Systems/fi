// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Independent verifier B reads only relationally committed evidence, never
// trusts the collector's claim that a source-bound observation was complete.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "os"
    "time"

    "github.com/jackc/pgx/v5"
)

// verifyUSNSelectiveObservationsComplete rejects missing, duplicated,
// misbound, non-original or fabricated File-ID evidence in the signed
// generation. It never turns a current outside/missing file into proof
// that an earlier USN event was outside the governed root.
func verifyUSNSelectiveObservationsComplete(
    ctx context.Context,tx pgx.Tx,generationID int64,
)error{
    return verifyUSNSelectiveWithTriggerProof(ctx,tx,generationID,verifyUSNSelectiveTriggerOccurrences)
}

// The supplied occurrence proof must check every requested File-ID/USN
// multiplicity. Canonical callers use the stricter accepted-origin subset,
// so a second unrestricted count of the same original rows is unnecessary.
func verifyUSNSelectiveWithTriggerProof(ctx context.Context,tx pgx.Tx,generationID int64,
    triggerProof func(context.Context,pgx.Tx,int64)error)error{
    if ctx==nil||tx==nil||generationID<=0||triggerProof==nil{
        return errors.New("FI verifier B: source-bound observation SQL context required")
    }
    started:=time.Now()
    defer func(){fmt.Fprintf(os.Stderr,"FI C1 USN SELECTIVE COMPLETENESS TIMING recorded_generation_id=%d elapsed_seconds=%.3f\n",generationID,time.Since(started).Seconds())}()
    logStage:=func(stage string,at time.Time){
        fmt.Fprintf(os.Stderr,"FI C1 USN SELECTIVE STAGE recorded_generation_id=%d stage=%s elapsed_seconds=%.3f\n",generationID,stage,time.Since(at).Seconds())
    }
    // Bound all typed lookups to the original generation's source ledger.
    // OFFSET 0 prevents the optimizer flattening the indexed probes into
    // history-wide hash joins on large, unevenly distributed relations.
    stageStarted:=time.Now()
    var id int64
    err:=tx.QueryRow(ctx,`
SELECT o.source_record_id
FROM fi.source_batch sb
CROSS JOIN LATERAL (
 SELECT sr.source_record_id,sr.record_kind,sr.scope_id
 FROM fi.source_record sr WHERE sr.source_batch_id=sb.source_batch_id OFFSET 0
) sr
CROSS JOIN LATERAL (
 SELECT o.* FROM fi.usn_selective_observation o
 WHERE o.source_record_id=sr.source_record_id OFFSET 0
) o
JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
LEFT JOIN LATERAL (SELECT cap.* FROM fi.usn_volume_header cap WHERE cap.source_record_id=o.original_capture_source_record_id OFFSET 0) cap ON true
LEFT JOIN LATERAL (SELECT original_sr.* FROM fi.source_record original_sr WHERE original_sr.source_record_id=cap.source_record_id OFFSET 0) original_sr ON true
LEFT JOIN LATERAL (SELECT original_sb.recorded_generation_id FROM fi.source_batch original_sb WHERE original_sb.source_batch_id=original_sr.source_batch_id OFFSET 0) original_sb ON true
LEFT JOIN LATERAL (SELECT original_rg.source_id FROM fi.recorded_generation original_rg WHERE original_rg.recorded_generation_id=original_sb.recorded_generation_id OFFSET 0) original_rg ON true
LEFT JOIN LATERAL (SELECT ntfs.source_record_id,ntfs.ntfs_object_id,ntfs.governed_root_id FROM fi.file_observation ntfs WHERE ntfs.source_record_id=o.source_record_id OFFSET 0) ntfs ON true
LEFT JOIN LATERAL (SELECT root.* FROM fi.governed_root root WHERE root.governed_root_id=ntfs.governed_root_id OFFSET 0) root ON true
JOIN LATERAL (SELECT obj.ntfs_volume_id FROM fi.ntfs_object obj WHERE obj.ntfs_object_id=o.file_ntfs_object_id OFFSET 0) obj ON true
JOIN LATERAL (SELECT rootobj.ntfs_volume_id FROM fi.ntfs_object rootobj WHERE rootobj.ntfs_object_id=o.root_ntfs_object_id OFFSET 0) rootobj ON true
WHERE sb.recorded_generation_id=$1 AND (
    sr.record_kind<>'USNSelectiveObservation'
 OR sr.scope_id<>o.governed_scope_id
 OR cap.source_record_id IS NULL
 OR original_rg.source_id IS DISTINCT FROM rg.source_id
 OR cap.source_id IS DISTINCT FROM rg.source_id
 OR original_sr.record_kind IS DISTINCT FROM 'USNVolumeHeader'
 OR original_sr.scope_id IS DISTINCT FROM o.capture_scope_id
 OR cap.capture_scope_id<>o.capture_scope_id
 OR cap.ntfs_volume_id<>o.ntfs_volume_id
 OR obj.ntfs_volume_id<>o.ntfs_volume_id
 OR rootobj.ntfs_volume_id<>o.ntfs_volume_id
 OR (o.observation_status='Observed' AND (
     ntfs.ntfs_object_id IS DISTINCT FROM o.file_ntfs_object_id
     OR root.ntfs_object_id IS DISTINCT FROM o.root_ntfs_object_id
     OR root.ntfs_volume_id IS DISTINCT FROM o.ntfs_volume_id
     OR root.source_id IS DISTINCT FROM rg.source_id
     OR root.scope_id IS DISTINCT FROM o.governed_scope_id))
 OR cap.journal_id<>o.journal_id
 OR cap.start_usn<>o.start_usn
 OR cap.next_usn<>o.next_usn
 OR cap.source_batch_sha256<>o.source_batch_sha256
 OR (o.observation_status='Observed' AND ntfs.source_record_id IS NULL)
 OR (o.observation_status<>'Observed' AND ntfs.source_record_id IS NOT NULL)
 OR o.has_ntfs_observation IS DISTINCT FROM (o.observation_status='Observed')
 OR o.has_content_hashes IS DISTINCT FROM (o.observation_status='Observed')
)
LIMIT 1
`,generationID).Scan(&id)
    logStage("identity",stageStarted)
    if err==nil{return fmt.Errorf("FI verifier B: source-bound NTFS observation %d lacks original identity/real file evidence",id)}
    if !errors.Is(err,pgx.ErrNoRows){return err}

    // Count and order every trigger in one generation-bounded index
    // traversal. Do not filter the signed record kind: incorrectly typed
    // observation roots must still be rejected by the identity proof above.
    var expected,got int64
    stageStarted=time.Now()
    err=tx.QueryRow(ctx,`
SELECT o.source_record_id,o.trigger_count,tr.n
FROM fi.source_batch sb
CROSS JOIN LATERAL (
 SELECT sr.source_record_id,sr.record_kind,sr.scope_id
 FROM fi.source_record sr WHERE sr.source_batch_id=sb.source_batch_id OFFSET 0
) sr
CROSS JOIN LATERAL (
 SELECT o.* FROM fi.usn_selective_observation o
 WHERE o.source_record_id=sr.source_record_id OFFSET 0
) o
CROSS JOIN LATERAL (
 SELECT count(*) AS n,min(ordered.trigger_ordinal) AS first_ordinal,
        max(ordered.trigger_ordinal) AS last_ordinal,
        bool_or(ordered.previous_usn>ordered.usn) AS reordered
 FROM (
  SELECT t.trigger_ordinal,t.usn,lag(t.usn) OVER (ORDER BY t.trigger_ordinal) AS previous_usn
  FROM fi.usn_selective_observation_trigger t
  WHERE t.source_record_id=o.source_record_id
 ) ordered
) tr
WHERE sb.recorded_generation_id=$1 AND (
 tr.n<>o.trigger_count OR tr.first_ordinal<>1 OR tr.last_ordinal<>o.trigger_count
 OR tr.reordered IS TRUE
)
LIMIT 1
`,generationID).Scan(&id,&expected,&got)
    logStage("trigger_count_order",stageStarted)
    if err==nil{return fmt.Errorf("FI verifier B: incomplete or reordered selective observation %d triggers=%d/%d",id,got,expected)}
    if !errors.Is(err,pgx.ErrNoRows){return err}

    stageStarted=time.Now()
    err=triggerProof(ctx,tx,generationID)
    logStage("origin_multiplicity",stageStarted)
    if err!=nil{return err}

    // A second signed generation may legitimately observe the SAME file
    // in a DIFFERENT original source interval; it may not publish another
    // observation for an identical original interval, root and File-ID.
    // Enumerate each referenced header once, then group exact identity keys
    // for this source. Each current row is itself in history, so count>1 is
    // equivalent to a distinct matching older row, including same-generation
    // duplicates. No Accepted filter: in-flight contradictions also fail.
    stageStarted=time.Now()
    err=tx.QueryRow(ctx,`
WITH current_observations AS MATERIALIZED (
 SELECT o.source_record_id,o.original_capture_source_record_id,o.governed_scope_id,
        o.root_ntfs_object_id,o.file_ntfs_object_id
 FROM fi.source_batch sb
 CROSS JOIN LATERAL (
  SELECT sr.source_record_id FROM fi.source_record sr
  WHERE sr.source_batch_id=sb.source_batch_id OFFSET 0
 ) sr
 CROSS JOIN LATERAL (
  SELECT o.source_record_id,o.original_capture_source_record_id,o.governed_scope_id,
         o.root_ntfs_object_id,o.file_ntfs_object_id
  FROM fi.usn_selective_observation o WHERE o.source_record_id=sr.source_record_id OFFSET 0
 ) o
 WHERE sb.recorded_generation_id=$1
), headers AS MATERIALIZED (
 SELECT DISTINCT original_capture_source_record_id FROM current_observations
), historical_observations AS MATERIALIZED (
 SELECT older.original_capture_source_record_id,older.governed_scope_id,
        older.root_ntfs_object_id,older.file_ntfs_object_id
 FROM headers h
 CROSS JOIN LATERAL (
  SELECT older.source_record_id,older.original_capture_source_record_id,older.governed_scope_id,
         older.root_ntfs_object_id,older.file_ntfs_object_id
  FROM fi.usn_selective_observation older
  WHERE older.original_capture_source_record_id=h.original_capture_source_record_id OFFSET 0
 ) older
 CROSS JOIN LATERAL (
  SELECT osr.source_batch_id FROM fi.source_record osr WHERE osr.source_record_id=older.source_record_id OFFSET 0
 ) osr
 CROSS JOIN LATERAL (
  SELECT osb.recorded_generation_id FROM fi.source_batch osb WHERE osb.source_batch_id=osr.source_batch_id OFFSET 0
 ) osb
 JOIN fi.recorded_generation og ON og.recorded_generation_id=osb.recorded_generation_id
 JOIN fi.recorded_generation ng ON ng.recorded_generation_id=$1 AND ng.source_id=og.source_id
), duplicate_keys AS MATERIALIZED (
 SELECT original_capture_source_record_id,governed_scope_id,root_ntfs_object_id,file_ntfs_object_id
 FROM historical_observations
 GROUP BY original_capture_source_record_id,governed_scope_id,root_ntfs_object_id,file_ntfs_object_id
 HAVING count(*)>1
)
SELECT newer.source_record_id
FROM current_observations newer
JOIN duplicate_keys USING(original_capture_source_record_id,governed_scope_id,root_ntfs_object_id,file_ntfs_object_id)
LIMIT 1
`,generationID).Scan(&id)
    logStage("duplicate_identity",stageStarted)
    if err==nil{return fmt.Errorf("FI verifier B: duplicate observed source interval/file identity %d",id)}
    if !errors.Is(err,pgx.ErrNoRows){return err}
    return nil
}

func verifyUSNSelectiveTriggerOccurrences(ctx context.Context,tx pgx.Tx,generationID int64)error{
    // Signed source events can legitimately repeat the same numeric USN.
    // B must independently prove the COMPLETE per-(File-ID,USN) occurrence
    // count against the original child rows, not use EXISTS (which could
    // incorrectly let a single original event justify several claims).
    var id int64
    err:=tx.QueryRow(ctx,`
WITH claimed AS (
 SELECT t.source_record_id,t.usn,count(*) AS occurrences
 FROM fi.usn_selective_observation_trigger t
 JOIN fi.usn_selective_observation o ON o.source_record_id=t.source_record_id
 JOIN fi.source_record sr ON sr.source_record_id=o.source_record_id
 JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
 WHERE sb.recorded_generation_id=$1
 GROUP BY t.source_record_id,t.usn
)
SELECT claimed.source_record_id
FROM claimed
JOIN fi.usn_selective_observation o ON o.source_record_id=claimed.source_record_id
LEFT JOIN (
 SELECT h.source_record_id AS header_id,obj.ntfs_object_id,
        original.usn,count(*) AS occurrences
 FROM (SELECT DISTINCT o.original_capture_source_record_id,o.file_ntfs_object_id,c.usn
       FROM claimed c JOIN fi.usn_selective_observation o USING(source_record_id)) wanted
 JOIN fi.usn_volume_header h ON h.source_record_id=wanted.original_capture_source_record_id
 JOIN fi.ntfs_object obj ON obj.ntfs_object_id=wanted.file_ntfs_object_id
 JOIN fi.usn_volume_change original
   ON original.source_id=h.source_id
  AND original.capture_scope_id=h.capture_scope_id
  AND original.journal_id=h.journal_id
  AND original.start_usn=h.start_usn
  AND original.next_usn=h.next_usn
  AND original.source_batch_sha256=h.source_batch_sha256
  AND original.source_record_count=h.source_record_count
  AND original.file_identity_method=obj.identity_method_version
  AND original.file_reference_number=obj.file_reference_number
  AND original.file_sequence_number=obj.sequence_number
  AND original.usn=wanted.usn
 JOIN fi.source_record sr ON sr.source_record_id=original.source_record_id
 JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
 JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
 WHERE obj.ntfs_volume_id=h.ntfs_volume_id
   AND rg.source_id=h.source_id
   AND sr.record_kind='USNVolumeChange' AND sr.scope_id=h.capture_scope_id
 GROUP BY h.source_record_id,obj.ntfs_object_id,original.usn
) original_counts ON original_counts.header_id=o.original_capture_source_record_id
 AND original_counts.ntfs_object_id=o.file_ntfs_object_id AND original_counts.usn=claimed.usn
WHERE claimed.occurrences>coalesce(original_counts.occurrences,0)
LIMIT 1
`,generationID).Scan(&id)
    if err==nil{
        return fmt.Errorf("FI verifier B: observation %d claims more USN events than original signed journal",id)
    }
    if !errors.Is(err,pgx.ErrNoRows){return err}

    return nil
}
