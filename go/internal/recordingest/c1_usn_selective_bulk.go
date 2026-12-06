//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "os"
    "strconv"
    "time"

    "github.com/jackc/pgx/v5"
)

// Bounds are per statement, not per generation. An already validated
// oversized single observation retains the existing singleton path.
const c1SelectiveBulkRows=8192
const c1SelectiveBulkBytes=32<<20
const c1SelectiveBulkTriggers=262144

type c1SelectiveBulkLimits struct{ rows,signedBytes,parameterBytes,triggers int }

func c1SelectiveLimits() (c1SelectiveBulkLimits,error){
    l:=c1SelectiveBulkLimits{c1SelectiveBulkRows,c1SelectiveBulkBytes,c1SelectiveBulkBytes,c1SelectiveBulkTriggers}
    for _,p:=range []struct{name string; value *int; min,max int}{
        {"FI_C1_SELECTIVE_MAX_ROWS",&l.rows,1,c1SelectiveBulkRows},
        {"FI_C1_SELECTIVE_MAX_SIGNED_BYTES",&l.signedBytes,1,c1SelectiveBulkBytes},
        {"FI_C1_SELECTIVE_MAX_PARAMETER_BYTES",&l.parameterBytes,1,c1SelectiveBulkBytes},
        {"FI_C1_SELECTIVE_MAX_TRIGGERS",&l.triggers,65536,c1SelectiveBulkTriggers},
    }{
        if raw:=os.Getenv(p.name);raw!=""{
            n,err:=strconv.Atoi(raw)
            if err!=nil||n<p.min||n>p.max{return l,fmt.Errorf("FI C1 selective bulk: invalid %s (range %d..%d)",p.name,p.min,p.max)}
            *p.value=n
        }
    }
    return l,nil
}

func(l c1SelectiveBulkLimits) full(rows,bytes,triggers,nextBytes,nextTriggers int)bool{
    return rows>=l.rows||nextBytes>l.signedBytes-bytes||nextTriggers>l.triggers-triggers
}

type c1SelectiveBulkInput struct{
    ID int64 `json:"id"`
    Capture string `json:"capture"`
    Scope string `json:"scope"`
    Volume int64 `json:"volume"`
    Root int64 `json:"root"`
    Object int64 `json:"object"`
    Journal string `json:"journal"`
    Start string `json:"start_usn"`
    End string `json:"next_usn"`
    Digest string `json:"digest"`
    At time.Time `json:"observed_at"`
    Status string `json:"status"`
    Reason string `json:"reason"`
    Error string `json:"error_text"`
    HasNTFS bool `json:"has_ntfs"`
    HasHashes bool `json:"has_hashes"`
    Triggers []string `json:"triggers"`
}

type c1SelectiveBulkItem struct{
    id int64
    scope string
    prepared c1PreparedSelective
    bytes int
}

// The same exact header identity and source-ledger joins as the singleton
// projector, partitioned by the original signed observation source ID.
// Repeated USNs are counted per observation, never across observations.
// The all-input guard means even before rollback a bad member inserts
// neither observation nor trigger rows for any member of the statement.
const c1SelectiveBulkSQL=`
WITH input AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset($2::jsonb) AS i(
 id bigint,capture text,scope text,volume bigint,root bigint,object bigint,
 journal numeric,start_usn numeric,next_usn numeric,digest text,observed_at timestamptz,
 status text,reason text,error_text text,has_ntfs boolean,has_hashes boolean,triggers jsonb)
), headers AS MATERIALIZED (
 SELECT i.id,h.*
 FROM input i CROSS JOIN LATERAL (
  SELECT h.* FROM fi.usn_volume_header h
  JOIN fi.source_record sr ON sr.source_record_id=h.source_record_id
  JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
  JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
  WHERE rg.source_id=$1 AND h.source_id=$1
   AND sr.record_kind='USNVolumeHeader' AND sr.scope_id=i.capture
   AND h.capture_scope_id=i.capture AND h.ntfs_volume_id=i.volume
   AND h.journal_id=i.journal AND h.start_usn=i.start_usn
   AND h.next_usn=i.next_usn AND h.source_batch_sha256=decode(i.digest,'hex')
  ORDER BY h.source_record_id LIMIT 2
 ) h
), header_counts AS (
 SELECT id,count(*) AS n FROM headers GROUP BY id
), exact_headers AS MATERIALIZED (
 SELECT h.* FROM headers h JOIN header_counts hc USING(id) WHERE hc.n=1
), requested AS MATERIALIZED (
 SELECT i.id,t.usn::numeric AS usn,t.ordinality::integer AS ordinal
 FROM input i CROSS JOIN LATERAL jsonb_array_elements_text(i.triggers)
 WITH ORDINALITY AS t(usn,ordinality)
), requested_counts AS (
 SELECT id,usn,count(*) AS claimed FROM requested GROUP BY id,usn
), original_counts AS (
 SELECT r.id,r.usn,count(*) AS available
 FROM requested_counts r
 JOIN exact_headers h ON h.id=r.id
 JOIN input i ON i.id=r.id
 JOIN fi.ntfs_object obj ON obj.ntfs_object_id=i.object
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
  AND original.usn=r.usn
 JOIN fi.source_record sr ON sr.source_record_id=original.source_record_id
 JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
 JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
 WHERE obj.ntfs_volume_id=h.ntfs_volume_id
   AND rg.source_id=h.source_id
   AND sr.record_kind='USNVolumeChange' AND sr.scope_id=h.capture_scope_id
 GROUP BY r.id,r.usn
), proven AS (
 SELECT r.id,bool_and(COALESCE(o.available,0)>=r.claimed) AS ok
 FROM requested_counts r LEFT JOIN original_counts o USING(id,usn)
 GROUP BY r.id
), guard AS MATERIALIZED (
 SELECT count(*)=$3 AND count(DISTINCT i.id)=$3
 AND COALESCE(bool_and(COALESCE(h.n,0)=1 AND COALESCE(p.ok,false)),false) AS ok
 FROM input i LEFT JOIN header_counts h USING(id) LEFT JOIN proven p USING(id)
), inserted_observation AS (
 INSERT INTO fi.usn_selective_observation(
 source_record_id,original_capture_source_record_id,capture_scope_id,governed_scope_id,
 ntfs_volume_id,root_ntfs_object_id,file_ntfs_object_id,
 journal_id,start_usn,next_usn,source_batch_sha256,observed_at,
 observation_status,reason_code,error_text,has_ntfs_observation,has_content_hashes,trigger_count)
 SELECT i.id,h.source_record_id,i.capture,i.scope,i.volume,i.root,i.object,
 i.journal,i.start_usn,i.next_usn,decode(i.digest,'hex'),i.observed_at,
 i.status,i.reason,i.error_text,i.has_ntfs,i.has_hashes,jsonb_array_length(i.triggers)
 FROM input i JOIN exact_headers h USING(id) WHERE (SELECT ok FROM guard)
 RETURNING source_record_id
), inserted_triggers AS (
 INSERT INTO fi.usn_selective_observation_trigger(source_record_id,trigger_ordinal,usn)
 SELECT o.source_record_id,r.ordinal,r.usn FROM requested r
 JOIN inserted_observation o ON o.source_record_id=r.id
 RETURNING source_record_id
)
SELECT (SELECT ok FROM guard),(SELECT count(*) FROM inserted_observation),
 (SELECT count(*) FROM inserted_triggers)
`

func c1ProjectSelectiveBulk(ctx context.Context,tx pgx.Tx,sourceID string,
    items []c1SelectiveBulkItem,nested *fileObservationBulkState)error{
    limits,err:=c1SelectiveLimits()
    if err!=nil{return err}
    return c1ProjectSelectiveBulkWithLimits(ctx,tx,sourceID,items,nested,limits)
}

func c1ProjectSelectiveBulkWithLimits(ctx context.Context,tx pgx.Tx,sourceID string,
    items []c1SelectiveBulkItem,nested *fileObservationBulkState,limits c1SelectiveBulkLimits)error{
    if ctx==nil||tx==nil||sourceID==""||nested==nil||len(items)==0||len(items)>limits.rows{
        return errors.New("FI C1 selective bulk: invalid bounded input")
    }
    input:=make([]c1SelectiveBulkInput,0,len(items))
    var bytes,expected int64
    seen:=make(map[int64]bool,len(items))
    for _,item:=range items{
        p:=item.prepared
        v:=p.value
        if item.id<=0||seen[item.id]||item.bytes<=0||item.scope!=v.GovernedScopeID||
            (v.Status=="Observed")!=(p.proof!=nil)||len(v.TriggerUSNs)==0||len(v.TriggerUSNs)>65536{
            return errors.New("FI C1 selective bulk: invalid validated observation")
        }
        seen[item.id]=true
        bytes+=int64(item.bytes)
        if bytes>int64(limits.signedBytes){return errors.New("FI C1 selective bulk: byte bound exceeded")}
        expected+=int64(len(v.TriggerUSNs))
        if expected>int64(limits.triggers){return errors.New("FI C1 selective bulk: trigger bound exceeded")}
        volume,err:=ensureNTFSVolume(ctx,tx,sourceID,v.VolumeIdentity)
        if err!=nil{return err}
        root,err:=ensureNTFSObject(ctx,tx,volume,v.RootIdentity)
        if err!=nil{return err}
        object,err:=ensureNTFSObject(ctx,tx,volume,v.FileIdentity)
        if err!=nil{return err}
        at,err:=time.Parse(time.RFC3339Nano,v.ObservedAt)
        if err!=nil{return err}
        input=append(input,c1SelectiveBulkInput{ID:item.id,Capture:v.CaptureScopeID,Scope:item.scope,
            Volume:volume,Root:root,Object:object,Journal:v.JournalID,Start:v.StartUSN,End:v.NextUSN,
            Digest:v.SourceBatchSHA256,At:at,Status:v.Status,Reason:v.ReasonCode,Error:v.Error,
            HasNTFS:v.NTFS!=nil,HasHashes:v.ContentHashes!=nil,Triggers:v.TriggerUSNs})
    }
    encoded,err:=json.Marshal(input)
    if err!=nil{return err}
    // Projected parameters can be larger than very small source fixtures.
    // Bound the actual SQL input separately from original signed bytes.
    if len(encoded)>limits.parameterBytes{
        // Encoding expansion must not reject otherwise valid evidence.
        // No observation has been inserted yet. Split into smaller groups;
        // the original singleton path handles the final oversized item.
        if len(items)==1{
            item:=items[0]
            one:=context.WithValue(ctx,fileObservationBulkContextKey{},nested)
            one=context.WithValue(one,fileObservationBulkBytesContextKey{},item.bytes)
            return projectValidatedUSNSelectiveObservation(one,tx,sourceID,item.id,item.scope,
                item.prepared.value,item.prepared.proof)
        }
        mid:=len(items)/2
        if err:=c1ProjectSelectiveBulkWithLimits(ctx,tx,sourceID,items[:mid],nested,limits);err!=nil{return err}
        return c1ProjectSelectiveBulkWithLimits(ctx,tx,sourceID,items[mid:],nested,limits)
    }
    var proven bool
    var parents,triggers int64
    if err=tx.QueryRow(ctx,c1SelectiveBulkSQL,sourceID,string(encoded),int64(len(items))).Scan(&proven,&parents,&triggers);err!=nil{
        return fmt.Errorf("FI C1 selective bulk SQL: %w",err)
    }
    if !proven||parents!=int64(len(items))||triggers!=expected{
        return fmt.Errorf("FI C1 selective bulk: exact header or trigger proof failed parents=%d/%d triggers=%d/%d",
            parents,len(items),triggers,expected)
    }
    for _,item:=range items{
        p:=item.prepared
        if p.proof==nil{continue}
        if err=nested.add(ctx,tx,fileObservationBulkRecord{sourceID:sourceID,sourceRecordID:item.id,
            value:p.proof.observation,hashes:p.value.ContentHashes,bytes:int64(item.bytes),validatedSource:p.proof});err!=nil{
            return err
        }
    }
    return nil
}
