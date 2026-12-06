// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Source-bound, independent CURRENT NTFS outcomes. Unlike USNScopedCapture,
// this stage does not claim metadata was true at an earlier journal event.
package recordingest

import (
    "context"
    "encoding/hex"
    "errors"
    "fmt"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
    "github.com/jackc/pgx/v5"
)

// A separate signed File-ID observation binds the retained volume header.
// Current governed-root identity is a separate signed fact; the volume
// header does not claim historical membership in that governed root.
func projectUSNSelectiveObservation(
    ctx context.Context,tx pgx.Tx,sourceID string,sourceRecordID int64,
    scopeID string,value usnSelectiveObservationPayload,
)error{
    if ctx==nil||tx==nil||sourceID==""||sourceRecordID<=0{
        return errors.New("FI selective NTFS requires recorded signed source identity")
    }
    if err:=validateUSNSelectiveObservation(scopeID,value);err!=nil{return err}
    volumeID,err:=ensureNTFSVolume(ctx,tx,sourceID,value.VolumeIdentity)
    if err!=nil{return err}
    rootID,err:=ensureNTFSObject(ctx,tx,volumeID,value.RootIdentity)
    if err!=nil{return err}
    objectID,err:=ensureNTFSObject(ctx,tx,volumeID,value.FileIdentity)
    if err!=nil{return err}
    digest,err:=hex.DecodeString(value.SourceBatchSHA256)
    if err!=nil{return err}

    rows,err:=tx.Query(ctx,`
SELECT h.source_record_id
FROM fi.usn_volume_header h
JOIN fi.source_record sr ON sr.source_record_id=h.source_record_id
JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
WHERE rg.source_id=$1 AND h.source_id=$1
  AND sr.record_kind='USNVolumeHeader' AND sr.scope_id=$2
  AND h.capture_scope_id=$2 AND h.ntfs_volume_id=$3
  AND h.journal_id=$4::numeric AND h.start_usn=$5::numeric
  AND h.next_usn=$6::numeric AND h.source_batch_sha256=$7
ORDER BY h.source_record_id
LIMIT 2
`,sourceID,value.CaptureScopeID,volumeID,
        value.JournalID,value.StartUSN,value.NextUSN,digest)
    if err!=nil{return fmt.Errorf("lookup original source-bound USN observation: %w",err)}
    var captureRecordID int64
    count:=0
    for rows.Next(){
        count++
        if err:=rows.Scan(&captureRecordID);err!=nil{rows.Close();return err}
    }
    err=rows.Err()
    rows.Close()
    if err!=nil{return err}
    if count==0{
        return errors.New("FI v1 selective observation awaits exact retained volume header")
    }
    if count!=1||captureRecordID<=0{
        return errors.New("FI v1 selective observation has ambiguous retained volume custody")
    }

    // The original signed trigger set is admitted with the child rows in
    // one SQL statement below. Never issue O(events) query/insert round trips:
    // large NTFS batches must remain bounded by SQL set operations.
    when,err:=time.Parse(time.RFC3339Nano,value.ObservedAt)
    if err!=nil{return err}
    // Windows preserves original journal-event multiplicity, including
    // repeated numeric USNs. The source has an independently stored child
    // ordinal for each event; one original event must not justify two
    // purported observation triggers. Admit the entire ordered vector only
    // when EVERY claimed (File-ID,USN) multiplicity is present in custody.
    // Insert the observation and its proven ordered triggers in one SQL
    // statement. No observation row is written if any multiplicity fails.
    // The request is bounded by the verified 65,536-trigger limit.
    inserted,err:=tx.Exec(ctx,`
WITH requested AS (
 SELECT source_usn.usn::numeric AS usn,
        source_usn.ordinality::integer AS ordinal
 FROM unnest($19::text[]) WITH ORDINALITY AS source_usn(usn,ordinality)
),
requested_counts AS (
 SELECT usn,count(*) AS claimed FROM requested GROUP BY usn
),
original_counts AS (
 SELECT original.usn,count(*) AS available
 FROM fi.usn_volume_header h
 JOIN fi.ntfs_object obj ON obj.ntfs_object_id=$7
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
 JOIN fi.source_record sr ON sr.source_record_id=original.source_record_id
 JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
 JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
 JOIN requested_counts r ON r.usn=original.usn
 WHERE h.source_record_id=$2 AND obj.ntfs_volume_id=h.ntfs_volume_id
   AND rg.source_id=h.source_id
   AND sr.record_kind='USNVolumeChange' AND sr.scope_id=h.capture_scope_id
 GROUP BY original.usn
),
all_proven AS (
 SELECT bool_and(COALESCE(o.available,0)>=r.claimed) AS ok
 FROM requested_counts r LEFT JOIN original_counts o USING (usn)
), inserted_observation AS (
 INSERT INTO fi.usn_selective_observation(
 source_record_id,original_capture_source_record_id,capture_scope_id,governed_scope_id,
 ntfs_volume_id,root_ntfs_object_id,file_ntfs_object_id,
 journal_id,start_usn,next_usn,source_batch_sha256,observed_at,
 observation_status,reason_code,error_text,has_ntfs_observation,has_content_hashes,trigger_count)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8::numeric,$9::numeric,$10::numeric,$11,$12,$13,$14,$15,$16,$17,$18
 WHERE (SELECT ok FROM all_proven)
 RETURNING source_record_id
)
INSERT INTO fi.usn_selective_observation_trigger(
 source_record_id,trigger_ordinal,usn)
SELECT o.source_record_id, requested.ordinal, requested.usn
FROM requested CROSS JOIN inserted_observation o
`,sourceRecordID,captureRecordID,value.CaptureScopeID,scopeID,
        volumeID,rootID,objectID,value.JournalID,value.StartUSN,value.NextUSN,
        digest,when,value.Status,value.ReasonCode,value.Error,
        value.NTFS!=nil,value.ContentHashes!=nil,len(value.TriggerUSNs),value.TriggerUSNs)
    if err!=nil{
        return fmt.Errorf("insert original source-bound USN triggers: %w",err)
    }
    if inserted.RowsAffected()!=int64(len(value.TriggerUSNs)){
        return fmt.Errorf(
            "FI independent observation trigger multiplicity absent from original signed source: inserted=%d expected=%d",
            inserted.RowsAffected(),len(value.TriggerUSNs),
        )
    }
    if value.Status=="Observed"{
        nested:=*value.NTFS
        nested.ContentHashes=value.ContentHashes
        if err:=ntfs.ValidateObservation(nested);err!=nil{return err}
        if err:=projectNTFSObservation(ctx,tx,sourceID,sourceRecordID,nested,value.ContentHashes);err!=nil{
            return fmt.Errorf("project exact independently observed NTFS file: %w",err)
        }
    }
    return nil
}
