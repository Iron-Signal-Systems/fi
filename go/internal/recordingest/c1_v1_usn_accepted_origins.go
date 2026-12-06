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
 SELECT o.source_record_id,o.original_capture_source_record_id AS header_id,
        obj.identity_method_version AS method,obj.file_reference_number AS frn,
        obj.sequence_number AS seq,t.usn,count(*) AS n
 FROM observations o
 JOIN fi.usn_selective_observation_trigger t USING(source_record_id)
 JOIN fi.ntfs_object obj ON obj.ntfs_object_id=o.file_ntfs_object_id
 JOIN fi.usn_volume_header h ON h.source_record_id=o.original_capture_source_record_id
 WHERE obj.ntfs_volume_id=h.ntfs_volume_id
 GROUP BY o.source_record_id,o.original_capture_source_record_id,
          obj.identity_method_version,obj.file_reference_number,obj.sequence_number,t.usn
), wanted_headers AS MATERIALIZED (
 SELECT DISTINCT original_capture_source_record_id AS header_id FROM observations
), headers AS MATERIALIZED (
 SELECT h.*,hb.recorded_generation_id
 FROM wanted_headers w
 JOIN fi.usn_volume_header h ON h.source_record_id=w.header_id
 JOIN fi.source_record hs ON hs.source_record_id=h.source_record_id
 JOIN fi.source_batch hb ON hb.source_batch_id=hs.source_batch_id
), interval_events AS MATERIALIZED (
 -- Visit each distinct capture interval exactly once, not once per trigger.
 -- The lateral boundary prevents a stale cardinality estimate from turning
 -- the interval scan into a nested loop over the claimed File-ID/USN keys.
 SELECT h.source_record_id AS header_id,c.file_identity_method AS method,
        c.file_reference_number AS frn,c.file_sequence_number::numeric AS seq,
        c.usn,cb.recorded_generation_id
 FROM headers h
 CROSS JOIN LATERAL (
   SELECT c.source_record_id,c.file_identity_method,c.file_reference_number,
          c.file_sequence_number,c.usn
   FROM fi.usn_volume_change c
   WHERE c.source_id=h.source_id AND c.capture_scope_id=h.capture_scope_id
     AND c.journal_id=h.journal_id AND c.start_usn=h.start_usn AND c.next_usn=h.next_usn
     AND c.source_batch_sha256=h.source_batch_sha256 AND c.source_record_count=h.source_record_count
   OFFSET 0
 ) c
 JOIN fi.source_record cs ON cs.source_record_id=c.source_record_id
 JOIN fi.source_batch cb ON cb.source_batch_id=cs.source_batch_id
 JOIN fi.recorded_generation cg ON cg.recorded_generation_id=cb.recorded_generation_id
 WHERE cg.source_id=h.source_id
   AND cs.record_kind='USNVolumeChange' AND cs.scope_id=h.capture_scope_id
), external_origins AS (
 SELECT recorded_generation_id FROM headers WHERE recorded_generation_id<>$1
 UNION
 SELECT recorded_generation_id FROM interval_events WHERE recorded_generation_id<>$1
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
), combined AS (
 -- A union followed by a partitioned count cannot become a quadratic
 -- claimed-to-original nested-loop join. Keep each claim separate and
 -- count each original ordinal once, including repeated equal USNs.
 SELECT header_id,method,frn,seq,usn,source_record_id,n AS claimed_count,0::bigint AS original_count
 FROM claimed
 UNION ALL
 SELECT header_id,method,frn,seq,usn,NULL::bigint,0::bigint,1::bigint
 FROM interval_events e
 WHERE e.recorded_generation_id=$1 OR EXISTS(
   SELECT 1 FROM accepted_origins a WHERE a.recorded_generation_id=e.recorded_generation_id
 )
), checked AS (
 SELECT source_record_id,claimed_count,
        sum(original_count) OVER (PARTITION BY header_id,method,frn,seq,usn) AS originals
 FROM combined
)
SELECT bad.source_record_id
FROM (
 SELECT o.source_record_id FROM observations o
 LEFT JOIN headers h ON h.source_record_id=o.original_capture_source_record_id
 LEFT JOIN fi.ntfs_object obj ON obj.ntfs_object_id=o.file_ntfs_object_id
 WHERE h.source_record_id IS NULL OR obj.ntfs_volume_id IS DISTINCT FROM h.ntfs_volume_id
    OR (h.recorded_generation_id<>$1 AND NOT EXISTS(
      SELECT 1 FROM accepted_origins a WHERE a.recorded_generation_id=h.recorded_generation_id
    ))
 UNION ALL
 SELECT source_record_id FROM checked
 WHERE source_record_id IS NOT NULL AND claimed_count>originals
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
