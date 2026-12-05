//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Independent B may use current-generation committed raw rows, but never
// another in-flight generation to justify canonical Accepted.
package recordingest

import (
 "context"
 "errors"
 "fmt"

 "github.com/jackc/pgx/v5"
)

func verifyC1V1AcceptedOrigins(ctx context.Context,tx pgx.Tx,generationID int64)error{
 var id int64
 err:=tx.QueryRow(ctx,`
WITH observations AS (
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
 hg.recorded_generation_id<>$1 AND (
  (SELECT count(*) FROM fi.ingest_journal j WHERE j.source_id=hg.source_id AND j.generation_id=hg.generation_id AND j.outcome='Accepted')<>1
  OR NOT EXISTS(SELECT 1 FROM fi.ingest_journal j WHERE j.source_id=hg.source_id AND j.generation_id=hg.generation_id
   AND j.outcome='Accepted' AND j.transfer_sha256=hg.transfer_sha256 AND j.records_committed=hg.record_count)
 )
) OR EXISTS(
 SELECT 1 FROM claimed t WHERE t.source_record_id=o.source_record_id AND t.n>(
  SELECT count(*) FROM fi.usn_volume_change c
  JOIN fi.source_record cs ON cs.source_record_id=c.source_record_id
  JOIN fi.source_batch cb ON cb.source_batch_id=cs.source_batch_id
  JOIN fi.recorded_generation cg ON cg.recorded_generation_id=cb.recorded_generation_id
  WHERE c.source_id=h.source_id AND cg.source_id=h.source_id
   AND cs.record_kind='USNVolumeChange' AND cs.scope_id=h.capture_scope_id
   AND c.capture_scope_id=h.capture_scope_id AND c.journal_id=h.journal_id
   AND c.start_usn=h.start_usn AND c.next_usn=h.next_usn AND c.source_batch_sha256=h.source_batch_sha256
   AND c.source_record_count=h.source_record_count
   AND c.file_identity_method=obj.identity_method_version AND c.file_reference_number=obj.file_reference_number
   AND c.file_sequence_number=obj.sequence_number AND c.usn=t.usn
   AND (cg.recorded_generation_id=$1 OR (
    (SELECT count(*) FROM fi.ingest_journal j WHERE j.source_id=cg.source_id AND j.generation_id=cg.generation_id AND j.outcome='Accepted')=1
    AND EXISTS(SELECT 1 FROM fi.ingest_journal j WHERE j.source_id=cg.source_id AND j.generation_id=cg.generation_id
     AND j.outcome='Accepted' AND j.transfer_sha256=cg.transfer_sha256 AND j.records_committed=cg.record_count)))
 )
)
LIMIT 1
`,generationID).Scan(&id)
 if errors.Is(err,pgx.ErrNoRows){return nil}
 if err!=nil{return err}
 return fmt.Errorf("FI v1 B: selective observation %d depends on unaccepted external original USN evidence",id)
}
