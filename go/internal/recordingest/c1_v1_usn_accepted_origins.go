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
WITH observations AS MATERIALIZED (
 SELECT o.source_record_id,o.original_capture_source_record_id,o.file_ntfs_object_id
 FROM fi.usn_selective_observation o
 JOIN fi.source_record sr USING(source_record_id)
 JOIN fi.source_batch sb USING(source_batch_id)
 WHERE sb.recorded_generation_id=$1
), claimed AS MATERIALIZED (
 SELECT t.source_record_id,t.usn,count(*) AS n
 FROM fi.usn_selective_observation_trigger t
 JOIN observations o USING(source_record_id)
 GROUP BY t.source_record_id,t.usn
), wanted AS (
 SELECT DISTINCT o.original_capture_source_record_id,o.file_ntfs_object_id,t.usn
 FROM claimed t JOIN observations o USING(source_record_id)
), resolved_wanted AS MATERIALIZED (
 SELECT h.source_record_id AS header_id,obj.ntfs_object_id,w.usn,
        h.source_id,h.capture_scope_id,h.journal_id,h.start_usn,h.next_usn,
        h.source_batch_sha256,h.source_record_count,
        obj.identity_method_version,obj.file_reference_number,
        CASE WHEN obj.sequence_number BETWEEN 0 AND 2147483647
             THEN obj.sequence_number::integer END AS file_sequence_number
 FROM wanted w
 JOIN fi.usn_volume_header h ON h.source_record_id=w.original_capture_source_record_id
 JOIN fi.ntfs_object obj ON obj.ntfs_object_id=w.file_ntfs_object_id
 WHERE obj.ntfs_volume_id=h.ntfs_volume_id
), matching_events AS MATERIALIZED (
 SELECT w.header_id,w.ntfs_object_id,c.usn,cb.recorded_generation_id
 FROM resolved_wanted w
 -- Keep the raw lookup parameterized by the already resolved complete key.
 -- OFFSET 0 prevents flattening into a catastrophically reordered interval join.
 -- The guarded cast matches the raw integer index without narrowing valid facts.
 CROSS JOIN LATERAL (
   SELECT c.source_record_id,c.usn
   FROM fi.usn_volume_change c
   WHERE c.source_id=w.source_id AND c.capture_scope_id=w.capture_scope_id
     AND c.file_reference_number=w.file_reference_number
     AND c.file_sequence_number=w.file_sequence_number AND c.usn=w.usn
     AND c.journal_id=w.journal_id AND c.start_usn=w.start_usn AND c.next_usn=w.next_usn
     AND c.source_batch_sha256=w.source_batch_sha256 AND c.source_record_count=w.source_record_count
     AND c.file_identity_method=w.identity_method_version
   OFFSET 0
 ) c
 JOIN fi.source_record cs ON cs.source_record_id=c.source_record_id
 JOIN fi.source_batch cb ON cb.source_batch_id=cs.source_batch_id
 JOIN fi.recorded_generation cg ON cg.recorded_generation_id=cb.recorded_generation_id
 WHERE cg.source_id=w.source_id
   AND cs.record_kind='USNVolumeChange' AND cs.scope_id=w.capture_scope_id
), headers AS MATERIALIZED (
 SELECT o.source_record_id,hb.recorded_generation_id
 FROM observations o
 JOIN fi.usn_volume_header h ON h.source_record_id=o.original_capture_source_record_id
 JOIN fi.source_record hs ON hs.source_record_id=h.source_record_id
 JOIN fi.source_batch hb ON hb.source_batch_id=hs.source_batch_id
), external_origins AS (
 SELECT recorded_generation_id FROM headers WHERE recorded_generation_id<>$1
 UNION
 SELECT recorded_generation_id FROM matching_events WHERE recorded_generation_id<>$1
), accepted_origins AS MATERIALIZED (
 SELECT g.recorded_generation_id
 FROM external_origins e
 JOIN fi.recorded_generation g USING(recorded_generation_id)
 JOIN fi.recorded_generation current_generation
   ON current_generation.recorded_generation_id=$1 AND current_generation.source_id=g.source_id
 JOIN fi.ingest_journal j ON j.source_id=g.source_id AND j.generation_id=g.generation_id
   AND j.outcome='Accepted'
 GROUP BY g.recorded_generation_id,g.transfer_sha256,g.record_count
 HAVING count(*)=1 AND count(*) FILTER (
   WHERE j.transfer_sha256=g.transfer_sha256 AND j.records_committed=g.record_count
 )=1
), original_counts AS (
 SELECT e.header_id,e.ntfs_object_id,e.usn,count(*) AS n
 FROM matching_events e
 WHERE e.recorded_generation_id=$1 OR EXISTS(
   SELECT 1 FROM accepted_origins a WHERE a.recorded_generation_id=e.recorded_generation_id
 )
 GROUP BY e.header_id,e.ntfs_object_id,e.usn
)
SELECT bad.source_record_id
FROM (
 SELECT h.source_record_id FROM headers h
 WHERE h.recorded_generation_id<>$1 AND NOT EXISTS(
   SELECT 1 FROM accepted_origins a WHERE a.recorded_generation_id=h.recorded_generation_id
 )
 UNION ALL
 SELECT t.source_record_id
 FROM claimed t JOIN observations o USING(source_record_id)
 LEFT JOIN original_counts c ON c.header_id=o.original_capture_source_record_id
   AND c.ntfs_object_id=o.file_ntfs_object_id AND c.usn=t.usn
 WHERE t.n>coalesce(c.n,0)
) bad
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
