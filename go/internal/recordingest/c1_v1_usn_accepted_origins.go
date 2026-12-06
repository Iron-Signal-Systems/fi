//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Independent B may use current-generation committed raw rows, but never
// another in-flight generation to justify canonical Accepted.
package recordingest

import (
 "context"
 "errors"
 "fmt"
    "os"
 "time"

 "github.com/jackc/pgx/v5"
)

func verifyC1V1AcceptedOrigins(ctx context.Context,tx pgx.Tx,generationID int64)error{
 started:=time.Now()
 defer func(){fmt.Fprintf(os.Stderr,"FI C1 USN ACCEPTED ORIGIN TIMING recorded_generation_id=%d elapsed_seconds=%.3f\n",generationID,time.Since(started).Seconds())}()
 var id int64
 err:=tx.QueryRow(ctx,`
WITH accepted_origins AS MATERIALIZED (
 SELECT g.recorded_generation_id
 FROM fi.recorded_generation g
 JOIN fi.recorded_generation current_generation
   ON current_generation.recorded_generation_id=$1 AND current_generation.source_id=g.source_id
 JOIN fi.ingest_journal j ON j.source_id=g.source_id AND j.generation_id=g.generation_id
   AND j.outcome='Accepted'
 GROUP BY g.recorded_generation_id,g.transfer_sha256,g.record_count
 HAVING count(*)=1 AND count(*) FILTER (
   WHERE j.transfer_sha256=g.transfer_sha256 AND j.records_committed=g.record_count
 )=1
), observations AS (
 SELECT o.* FROM fi.usn_selective_observation o
 JOIN fi.source_record sr USING(source_record_id)
 JOIN fi.source_batch sb USING(source_batch_id)
 WHERE sb.recorded_generation_id=$1
), claimed AS (
 SELECT t.source_record_id,t.usn,count(*) AS n
 FROM fi.usn_selective_observation_trigger t
 JOIN observations o USING(source_record_id)
 GROUP BY t.source_record_id,t.usn
)
SELECT o.source_record_id
FROM observations o
JOIN fi.usn_volume_header h ON h.source_record_id=o.original_capture_source_record_id
JOIN fi.source_record hs ON hs.source_record_id=h.source_record_id
JOIN fi.source_batch hb ON hb.source_batch_id=hs.source_batch_id
JOIN fi.recorded_generation hg ON hg.recorded_generation_id=hb.recorded_generation_id
JOIN fi.ntfs_object obj ON obj.ntfs_object_id=o.file_ntfs_object_id
WHERE (
 hg.recorded_generation_id<>$1 AND NOT EXISTS(
   SELECT 1 FROM accepted_origins a WHERE a.recorded_generation_id=hg.recorded_generation_id
 )
) OR o.source_record_id IN (
 SELECT t.source_record_id
 FROM claimed t
 JOIN observations obs ON obs.source_record_id=t.source_record_id
 LEFT JOIN (
  SELECT h.source_record_id AS header_id,obj.ntfs_object_id,c.usn,count(*) AS n
  FROM (SELECT DISTINCT o.original_capture_source_record_id,o.file_ntfs_object_id,t.usn
        FROM claimed t JOIN observations o USING(source_record_id)) wanted
  JOIN fi.usn_volume_header h ON h.source_record_id=wanted.original_capture_source_record_id
  JOIN fi.ntfs_object obj ON obj.ntfs_object_id=wanted.file_ntfs_object_id
  JOIN fi.usn_volume_change c
    ON c.source_id=h.source_id AND c.capture_scope_id=h.capture_scope_id
   AND c.journal_id=h.journal_id AND c.start_usn=h.start_usn AND c.next_usn=h.next_usn
   AND c.source_batch_sha256=h.source_batch_sha256 AND c.source_record_count=h.source_record_count
   AND c.file_identity_method=obj.identity_method_version AND c.file_reference_number=obj.file_reference_number
   AND c.file_sequence_number=obj.sequence_number AND c.usn=wanted.usn
  JOIN fi.source_record cs ON cs.source_record_id=c.source_record_id
  JOIN fi.source_batch cb ON cb.source_batch_id=cs.source_batch_id
  JOIN fi.recorded_generation cg ON cg.recorded_generation_id=cb.recorded_generation_id
  WHERE obj.ntfs_volume_id=h.ntfs_volume_id AND cg.source_id=h.source_id
    AND cs.record_kind='USNVolumeChange' AND cs.scope_id=h.capture_scope_id
    AND (cg.recorded_generation_id=$1 OR EXISTS(
      SELECT 1 FROM accepted_origins a WHERE a.recorded_generation_id=cg.recorded_generation_id
    ))
  GROUP BY h.source_record_id,obj.ntfs_object_id,c.usn
 ) original_counts ON original_counts.header_id=obs.original_capture_source_record_id
  AND original_counts.ntfs_object_id=obs.file_ntfs_object_id AND original_counts.usn=t.usn
 WHERE t.n>coalesce(original_counts.n,0)
)
LIMIT 1
`,generationID).Scan(&id)
 if errors.Is(err,pgx.ErrNoRows){return nil}
 if err!=nil{return err}
 return fmt.Errorf("FI v1 B: selective observation %d depends on unaccepted external original USN evidence",id)
}

// Canonical acceptance requires the same identity, ordinals, order and
// duplicate-observation checks as the general proof, but counts only events
// from the current generation or exactly matched Accepted external origins.
// This is a subset of the unrestricted source occurrence proof.
func verifyC1CanonicalUSNCaptures(ctx context.Context,tx pgx.Tx,generationID int64)error{
    return verifyBacklogUSNCapturesWithSelective(ctx,tx,generationID,func(ctx context.Context,tx pgx.Tx,id int64)error{
        return verifyUSNSelectiveWithTriggerProof(ctx,tx,id,verifyC1V1AcceptedOrigins)
    })
}
