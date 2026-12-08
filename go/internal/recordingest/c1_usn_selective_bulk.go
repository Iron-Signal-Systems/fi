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
), header_keys AS MATERIALIZED (
 SELECT DISTINCT capture,volume,journal,start_usn,next_usn,digest FROM input
), resolved_headers AS MATERIALIZED (
 SELECT k.*,h.source_record_id
 FROM header_keys k CROSS JOIN LATERAL (
  SELECT min(candidate.source_record_id) AS source_record_id
  FROM (
   SELECT h.source_record_id FROM fi.usn_volume_header h
   JOIN fi.source_record sr ON sr.source_record_id=h.source_record_id
   JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
   JOIN fi.recorded_generation rg ON rg.recorded_generation_id=sb.recorded_generation_id
   WHERE rg.source_id=$1 AND h.source_id=$1
    AND sr.record_kind='USNVolumeHeader' AND sr.scope_id=k.capture
    AND h.capture_scope_id=k.capture AND h.ntfs_volume_id=k.volume
    AND h.journal_id=k.journal AND h.start_usn=k.start_usn
    AND h.next_usn=k.next_usn AND h.source_batch_sha256=decode(k.digest,'hex')
   ORDER BY h.source_record_id LIMIT 2
  ) candidate HAVING count(*)=1
 ) h
), exact_headers AS MATERIALIZED (
 SELECT i.id,h.source_record_id
 FROM input i JOIN resolved_headers h USING(capture,volume,journal,start_usn,next_usn,digest)
), requested AS MATERIALIZED (
 SELECT i.id,t.usn::numeric AS usn,t.ordinality::integer AS ordinal
 FROM input i CROSS JOIN LATERAL jsonb_array_elements_text(i.triggers)
 WITH ORDINALITY AS t(usn,ordinality)
), requested_counts AS MATERIALIZED (
 SELECT id,usn,count(*) AS claimed FROM requested GROUP BY id,usn
), identities AS MATERIALIZED (
 SELECT i.id,h.source_record_id AS header_id,obj.identity_method_version AS method,
        obj.file_reference_number AS frn,obj.sequence_number AS seq
 FROM input i JOIN exact_headers h USING(id)
 CROSS JOIN LATERAL (
  SELECT obj.identity_method_version,obj.file_reference_number,obj.sequence_number
  FROM fi.ntfs_object obj WHERE obj.ntfs_object_id=i.object AND obj.ntfs_volume_id=i.volume
  OFFSET 0
 ) obj
), original_events AS MATERIALIZED (
 -- Scan each required original interval once per statement. Fenced
 -- ledger lookups prevent stale estimates from reordering the proof.
 SELECT h.source_record_id AS header_id,c.file_identity_method AS method,
        c.file_reference_number AS frn,c.file_sequence_number::numeric AS seq,c.usn
 FROM (SELECT DISTINCT source_record_id FROM exact_headers) needed
 CROSS JOIN LATERAL (
  SELECT h.* FROM fi.usn_volume_header h
  WHERE h.source_record_id=needed.source_record_id OFFSET 0
 ) h
 CROSS JOIN LATERAL (
  SELECT c.source_record_id,c.file_identity_method,c.file_reference_number,c.file_sequence_number,c.usn
  FROM fi.usn_volume_change c
  WHERE c.source_id=h.source_id AND c.capture_scope_id=h.capture_scope_id
   AND c.journal_id=h.journal_id AND c.start_usn=h.start_usn AND c.next_usn=h.next_usn
   AND c.source_batch_sha256=h.source_batch_sha256 AND c.source_record_count=h.source_record_count
  OFFSET 0
 ) c
 CROSS JOIN LATERAL (
  SELECT sr.source_batch_id FROM fi.source_record sr
  WHERE sr.source_record_id=c.source_record_id AND sr.record_kind='USNVolumeChange'
   AND sr.scope_id=h.capture_scope_id OFFSET 0
 ) sr
 CROSS JOIN LATERAL (
  SELECT sb.recorded_generation_id FROM fi.source_batch sb
  WHERE sb.source_batch_id=sr.source_batch_id OFFSET 0
 ) sb
 CROSS JOIN LATERAL (
  SELECT rg.recorded_generation_id FROM fi.recorded_generation rg
  WHERE rg.recorded_generation_id=sb.recorded_generation_id AND rg.source_id=h.source_id OFFSET 0
 ) rg
), combined AS (
 SELECT i.header_id,i.method,i.frn,i.seq,r.usn,r.id,r.claimed,0::bigint AS available
 FROM requested_counts r JOIN identities i USING(id)
 UNION ALL
 SELECT header_id,method,frn,seq,usn,NULL::bigint,0::bigint,1::bigint
 FROM original_events
), counted AS (
 SELECT id,claimed,sum(available) OVER(PARTITION BY header_id,method,frn,seq,usn) AS available
 FROM combined
), proven AS (
 SELECT id,bool_and(available>=claimed) AS ok
 FROM counted WHERE id IS NOT NULL GROUP BY id
), guard AS MATERIALIZED (
 SELECT count(*)=$3 AND count(DISTINCT i.id)=$3
 AND COALESCE(bool_and(h.source_record_id IS NOT NULL AND COALESCE(p.ok,false)),false) AS ok
 FROM input i LEFT JOIN exact_headers h USING(id) LEFT JOIN proven p USING(id)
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
    query:=c1SelectiveBulkSQL
    args:=[]any{sourceID,string(encoded),int64(len(items))}
    if batchID,ok:=ctx.Value(asa1ProjectionBatchKey{}).(int64);ok{
        if batchID<=0{return errors.New("ASA-1 selective: invalid native batch identity")}
        query=asa1SelectiveBulkSQL
        args=append(args,batchID)
    }
    if err=tx.QueryRow(ctx,query,args...).Scan(&proven,&parents,&triggers);err!=nil{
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

// Same typed INSERT and trigger multiplicity as legacy bulk, but exact
// native batch provenance and independently accepted external origins.
const asa1SelectiveBulkSQL = `
WITH input AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset($2::jsonb) AS i(
 id bigint,capture text,scope text,volume bigint,root bigint,object bigint,
 journal numeric,start_usn numeric,next_usn numeric,digest text,observed_at timestamptz,
 status text,reason text,error_text text,has_ntfs boolean,has_hashes boolean,triggers jsonb)
), header_keys AS MATERIALIZED (
 SELECT DISTINCT capture,volume,journal,start_usn,next_usn,digest FROM input
), resolved_headers AS MATERIALIZED (
 SELECT k.*,h.source_record_id
 FROM header_keys k CROSS JOIN LATERAL (
  SELECT min(candidate.source_record_id) AS source_record_id
  FROM (
   SELECT h.source_record_id FROM fi.usn_volume_header h
   JOIN fi.source_record sr ON sr.source_record_id=h.source_record_id
   JOIN fi.source_batch sb ON sb.source_batch_id=sr.source_batch_id
   WHERE h.source_id=$1
    AND ((sb.source_batch_id=$4 AND sb.rolling_source_id=$1)
      OR EXISTS(SELECT 1 FROM fi.asa1_accepted_batch_origin a
        WHERE a.source_batch_id=sb.source_batch_id AND a.source_id=$1))
    AND sr.record_kind='USNVolumeHeader' AND sr.scope_id=k.capture
    AND h.capture_scope_id=k.capture AND h.ntfs_volume_id=k.volume
    AND h.journal_id=k.journal AND h.start_usn=k.start_usn
    AND h.next_usn=k.next_usn AND h.source_batch_sha256=decode(k.digest,'hex')
   ORDER BY h.source_record_id LIMIT 2
  ) candidate HAVING count(*)=1
 ) h
), exact_headers AS MATERIALIZED (
 SELECT i.id,h.source_record_id
 FROM input i JOIN resolved_headers h USING(capture,volume,journal,start_usn,next_usn,digest)
), requested AS MATERIALIZED (
 SELECT i.id,t.usn::numeric AS usn,t.ordinality::integer AS ordinal
 FROM input i CROSS JOIN LATERAL jsonb_array_elements_text(i.triggers)
 WITH ORDINALITY AS t(usn,ordinality)
), requested_counts AS MATERIALIZED (
 SELECT id,usn,count(*) AS claimed FROM requested GROUP BY id,usn
), identities AS MATERIALIZED (
 SELECT i.id,h.source_record_id AS header_id,obj.identity_method_version AS method,
        obj.file_reference_number AS frn,obj.sequence_number AS seq
 FROM input i JOIN exact_headers h USING(id)
 CROSS JOIN LATERAL (
  SELECT obj.identity_method_version,obj.file_reference_number,obj.sequence_number
  FROM fi.ntfs_object obj WHERE obj.ntfs_object_id=i.object AND obj.ntfs_volume_id=i.volume
  OFFSET 0
 ) obj
), original_events AS MATERIALIZED (
 -- Scan each required original interval once per statement. Fenced
 -- ledger lookups prevent stale estimates from reordering the proof.
 SELECT h.source_record_id AS header_id,c.file_identity_method AS method,
        c.file_reference_number AS frn,c.file_sequence_number::numeric AS seq,c.usn
 FROM (SELECT DISTINCT source_record_id FROM exact_headers) needed
 CROSS JOIN LATERAL (
  SELECT h.* FROM fi.usn_volume_header h
  WHERE h.source_record_id=needed.source_record_id OFFSET 0
 ) h
 CROSS JOIN LATERAL (
  SELECT c.source_record_id,c.file_identity_method,c.file_reference_number,c.file_sequence_number,c.usn
  FROM fi.usn_volume_change c
  WHERE c.source_id=h.source_id AND c.capture_scope_id=h.capture_scope_id
   AND c.journal_id=h.journal_id AND c.start_usn=h.start_usn AND c.next_usn=h.next_usn
   AND c.source_batch_sha256=h.source_batch_sha256 AND c.source_record_count=h.source_record_count
  OFFSET 0
 ) c
 CROSS JOIN LATERAL (
  SELECT sr.source_batch_id FROM fi.source_record sr
  WHERE sr.source_record_id=c.source_record_id AND sr.record_kind='USNVolumeChange'
   AND sr.scope_id=h.capture_scope_id OFFSET 0
 ) sr
 CROSS JOIN LATERAL (
  SELECT sb.source_batch_id,sb.rolling_source_id FROM fi.source_batch sb
  WHERE sb.source_batch_id=sr.source_batch_id OFFSET 0
 ) sb
 WHERE (sb.source_batch_id=$4 AND sb.rolling_source_id=$1)
    OR EXISTS(SELECT 1 FROM fi.asa1_accepted_batch_origin a
        WHERE a.source_batch_id=sb.source_batch_id AND a.source_id=$1)
), combined AS (
 SELECT i.header_id,i.method,i.frn,i.seq,r.usn,r.id,r.claimed,0::bigint AS available
 FROM requested_counts r JOIN identities i USING(id)
 UNION ALL
 SELECT header_id,method,frn,seq,usn,NULL::bigint,0::bigint,1::bigint
 FROM original_events
), counted AS (
 SELECT id,claimed,sum(available) OVER(PARTITION BY header_id,method,frn,seq,usn) AS available
 FROM combined
), proven AS (
 SELECT id,bool_and(available>=claimed) AS ok
 FROM counted WHERE id IS NOT NULL GROUP BY id
), guard AS MATERIALIZED (
 SELECT count(*)=$3 AND count(DISTINCT i.id)=$3
 AND COALESCE(bool_and(h.source_record_id IS NOT NULL AND COALESCE(p.ok,false)
   AND EXISTS(SELECT 1 FROM fi.source_record cr JOIN fi.source_batch cb USING(source_batch_id)
       WHERE cr.source_record_id=i.id AND cr.record_kind='USNSelectiveObservation'
       AND cr.scope_id=i.scope AND cb.source_batch_id=$4 AND cb.rolling_source_id=$1)),false) AS ok
 FROM input i LEFT JOIN exact_headers h USING(id) LEFT JOIN proven p USING(id)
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
