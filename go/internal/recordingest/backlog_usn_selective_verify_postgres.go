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
    var id int64
    err:=tx.QueryRow(ctx,`
SELECT o.source_record_id
FROM fi.usn_selective_observation o
JOIN fi.source_record sr ON sr.source_record_id=o.source_record_id
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
LEFT JOIN fi.usn_volume_header cap ON cap.source_record_id=o.original_capture_source_record_id
LEFT JOIN fi.source_record original_sr ON original_sr.source_record_id=cap.source_record_id
LEFT JOIN fi.source_batch original_sb ON original_sb.source_batch_id=original_sr.source_batch_id
LEFT JOIN fi.recorded_generation original_rg ON original_rg.recorded_generation_id=original_sb.recorded_generation_id
LEFT JOIN fi.file_observation ntfs ON ntfs.source_record_id=o.source_record_id
LEFT JOIN fi.governed_root root ON root.governed_root_id=ntfs.governed_root_id
JOIN fi.ntfs_object obj ON obj.ntfs_object_id=o.file_ntfs_object_id
JOIN fi.ntfs_object rootobj ON rootobj.ntfs_object_id=o.root_ntfs_object_id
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
    if err==nil{return fmt.Errorf("FI verifier B: source-bound NTFS observation %d lacks original identity/real file evidence",id)}
    if !errors.Is(err,pgx.ErrNoRows){return err}

    // Missing or repeated original trigger events cannot be disguised by a
    // matching trigger_count alone, or by changing the child ordinal values.
    var expected,got int64
    err=tx.QueryRow(ctx,`
SELECT o.source_record_id,o.trigger_count,count(t.trigger_ordinal)
FROM fi.usn_selective_observation o
JOIN fi.source_record sr ON sr.source_record_id=o.source_record_id
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
LEFT JOIN fi.usn_selective_observation_trigger t ON t.source_record_id=o.source_record_id
WHERE sb.recorded_generation_id=$1
GROUP BY o.source_record_id,o.trigger_count
HAVING count(t.trigger_ordinal)<>o.trigger_count
   OR min(t.trigger_ordinal)<>1
   OR max(t.trigger_ordinal)<>o.trigger_count
LIMIT 1
`,generationID).Scan(&id,&expected,&got)
    if err==nil{return fmt.Errorf("FI verifier B: incomplete selective observation %d triggers=%d/%d",id,got,expected)}
    if !errors.Is(err,pgx.ErrNoRows){return err}

    if err=triggerProof(ctx,tx,generationID);err!=nil{return err}

    // Child ordinals must also retain Windows' original nondecreasing
    // journal order. Swapping entries cannot become a plausible source.
    err=tx.QueryRow(ctx,`
WITH ordered AS (
 SELECT t.source_record_id,t.usn,
        lag(t.usn) OVER (
          PARTITION BY t.source_record_id ORDER BY t.trigger_ordinal
        ) AS previous_usn
 FROM fi.usn_selective_observation_trigger t
 JOIN fi.source_record sr ON sr.source_record_id=t.source_record_id
 JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
 WHERE sb.recorded_generation_id=$1
)
SELECT source_record_id FROM ordered WHERE previous_usn>usn LIMIT 1
`,generationID).Scan(&id)
    if err==nil{
        return fmt.Errorf("FI verifier B: observation %d reorders original USN trigger values",id)
    }
    if !errors.Is(err,pgx.ErrNoRows){return err}

    // A second signed generation may legitimately observe the SAME file
    // in a DIFFERENT original source interval; it may not publish another
    // observation for an identical original interval, root and File-ID.
    err=tx.QueryRow(ctx,`
SELECT newer.source_record_id
FROM fi.usn_selective_observation newer
JOIN fi.source_record nsr ON nsr.source_record_id=newer.source_record_id
JOIN fi.source_batch nsb ON nsb.source_batch_id=nsr.source_batch_id
JOIN fi.recorded_generation ng ON ng.recorded_generation_id=nsb.recorded_generation_id
JOIN fi.usn_selective_observation older
  ON older.original_capture_source_record_id=newer.original_capture_source_record_id
 AND older.governed_scope_id=newer.governed_scope_id
 AND older.root_ntfs_object_id=newer.root_ntfs_object_id
 AND older.file_ntfs_object_id=newer.file_ntfs_object_id
 AND older.source_record_id<>newer.source_record_id
JOIN fi.source_record osr ON osr.source_record_id=older.source_record_id
JOIN fi.source_batch osb ON osb.source_batch_id=osr.source_batch_id
JOIN fi.recorded_generation og ON og.recorded_generation_id=osb.recorded_generation_id
WHERE nsb.recorded_generation_id=$1
  AND og.source_id=ng.source_id
LIMIT 1
`,generationID).Scan(&id)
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
