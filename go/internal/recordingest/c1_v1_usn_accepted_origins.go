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

// All numeric identity components are returned by numeric(20,0)::text,
// preserving exact values without integer narrowing or float conversion.
type c1OriginEventKey struct {
    header int64
    method,frn,seq,usn string
}
type c1OriginClaimKey struct {
    observation int64
    event c1OriginEventKey
}
type c1OriginOccurrenceKey struct {
    event c1OriginEventKey
    generation int64
}

// The individual indexed lookups are fenced from join reordering; Go counts
// exact occurrences once per original interval, without a claims x events
// join. All reads use the same independent repeatable-read SQL snapshot.
func verifyC1V1AcceptedOrigins(ctx context.Context,tx pgx.Tx,generationID int64)error{
    started:=time.Now()
    defer func(){fmt.Fprintf(os.Stderr,"FI C1 USN ACCEPTED ORIGIN TIMING recorded_generation_id=%d elapsed_seconds=%.3f\n",generationID,time.Since(started).Seconds())}()
    if ctx==nil||tx==nil||generationID<=0{return errors.New("FI v1 B: exact generation SQL context required")}
    claims:=make(map[c1OriginClaimKey]int64)
    wanted:=make(map[c1OriginEventKey]int64)
    headerOrigins:=make(map[int64]int64)
    originIDs:=make(map[int64]struct{})
    rows,err:=tx.Query(ctx,`
SELECT o.source_record_id,h.source_record_id,hb.recorded_generation_id,
 obj.identity_method_version,obj.file_reference_number::text,obj.sequence_number::text,
 t.usn::text,obj.ntfs_volume_id=h.ntfs_volume_id
FROM fi.source_batch sb
CROSS JOIN LATERAL (
 SELECT sr.source_record_id FROM fi.source_record sr
 WHERE sr.source_batch_id=sb.source_batch_id AND sr.record_kind='USNSelectiveObservation'
 OFFSET 0
) sr
CROSS JOIN LATERAL (
 SELECT o.source_record_id,o.original_capture_source_record_id,o.file_ntfs_object_id
 FROM fi.usn_selective_observation o WHERE o.source_record_id=sr.source_record_id OFFSET 0
) o
CROSS JOIN LATERAL (
 SELECT h.source_record_id,h.ntfs_volume_id FROM fi.usn_volume_header h
 WHERE h.source_record_id=o.original_capture_source_record_id OFFSET 0
) h
CROSS JOIN LATERAL (
 SELECT hs.source_batch_id FROM fi.source_record hs WHERE hs.source_record_id=h.source_record_id OFFSET 0
) hs
CROSS JOIN LATERAL (
 SELECT hb.recorded_generation_id FROM fi.source_batch hb WHERE hb.source_batch_id=hs.source_batch_id OFFSET 0
) hb
CROSS JOIN LATERAL (
 SELECT obj.identity_method_version,obj.file_reference_number,obj.sequence_number,obj.ntfs_volume_id
 FROM fi.ntfs_object obj WHERE obj.ntfs_object_id=o.file_ntfs_object_id OFFSET 0
) obj
LEFT JOIN LATERAL (
 SELECT t.usn FROM fi.usn_selective_observation_trigger t WHERE t.source_record_id=o.source_record_id OFFSET 0
) t ON true
WHERE sb.recorded_generation_id=$1
`,generationID)
    if err!=nil{return err}
    total:=0
    for rows.Next(){
        var claim c1OriginClaimKey
        var origin int64
        var usn *string
        var sameVolume bool
        if err:=rows.Scan(&claim.observation,&claim.event.header,&origin,&claim.event.method,&claim.event.frn,&claim.event.seq,&usn,&sameVolume);err!=nil{
            rows.Close();return err
        }
        if !sameVolume||usn==nil{rows.Close();return fmt.Errorf("FI v1 B: selective observation %d lacks exact original identity/triggers",claim.observation)}
        claim.event.usn=*usn
        total++
        if total>c1V1MaxTriggers{rows.Close();return errors.New("FI v1 B: selective origin trigger bound exceeded")}
        claims[claim]++
        wanted[claim.event]=0
        headerOrigins[claim.event.header]=origin
        if origin!=generationID{originIDs[origin]=struct{}{}}
    }
    err=rows.Err();rows.Close()
    if err!=nil{return err}
    if len(claims)==0{return nil}
    headers:=make([]int64,0,len(headerOrigins))
    for id:=range headerOrigins{headers=append(headers,id)}
    // Scan each distinct interval once with the existing complete interval
    // prefix index. Ledger provenance stays authoritative, and only wanted
    // event identities are retained in memory. Every original ordinal is
    // counted independently even when numeric USN values repeat.
    rows,err=tx.Query(ctx,`
SELECT h.source_record_id,c.file_identity_method,c.file_reference_number::text,
 c.file_sequence_number::text,c.usn::text,cb.recorded_generation_id
FROM unnest($1::bigint[]) AS w(header_id)
CROSS JOIN LATERAL (
 SELECT h.* FROM fi.usn_volume_header h WHERE h.source_record_id=w.header_id OFFSET 0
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
 SELECT cs.source_batch_id FROM fi.source_record cs WHERE cs.source_record_id=c.source_record_id
 AND cs.record_kind='USNVolumeChange' AND cs.scope_id=h.capture_scope_id OFFSET 0
) cs
CROSS JOIN LATERAL (
 SELECT cb.recorded_generation_id FROM fi.source_batch cb WHERE cb.source_batch_id=cs.source_batch_id OFFSET 0
) cb
CROSS JOIN LATERAL (
 SELECT cg.recorded_generation_id FROM fi.recorded_generation cg
 WHERE cg.recorded_generation_id=cb.recorded_generation_id AND cg.source_id=h.source_id OFFSET 0
) cg
`,headers)
    if err!=nil{return err}
    occurrences:=make(map[c1OriginOccurrenceKey]int64)
    for rows.Next(){
        var k c1OriginOccurrenceKey
        if err:=rows.Scan(&k.event.header,&k.event.method,&k.event.frn,&k.event.seq,&k.event.usn,&k.generation);err!=nil{
            rows.Close();return err
        }
        if _,ok:=wanted[k.event];!ok{continue}
        if k.generation==generationID{wanted[k.event]++;continue}
        occurrences[k]++
        originIDs[k.generation]=struct{}{}
    }
    err=rows.Err();rows.Close()
    if err!=nil{return err}
    external:=make([]int64,0,len(originIDs))
    for id:=range originIDs{external=append(external,id)}
    accepted:=make(map[int64]bool,len(external))
    if len(external)>0{
        rows,err=tx.Query(ctx,`
SELECT g.recorded_generation_id
FROM fi.recorded_generation g
JOIN fi.recorded_generation current_generation
 ON current_generation.recorded_generation_id=$1 AND current_generation.source_id=g.source_id
JOIN fi.ingest_journal j ON j.source_id=g.source_id AND j.generation_id=g.generation_id
 AND j.outcome='Accepted'
WHERE g.recorded_generation_id=ANY($2::bigint[])
GROUP BY g.recorded_generation_id,g.transfer_sha256,g.record_count
HAVING count(*)=1 AND count(*) FILTER (
 WHERE j.transfer_sha256=g.transfer_sha256 AND j.records_committed=g.record_count
)=1
`,generationID,external)
        if err!=nil{return err}
        for rows.Next(){
            var id int64
            if err:=rows.Scan(&id);err!=nil{rows.Close();return err}
            accepted[id]=true
        }
        err=rows.Err();rows.Close()
        if err!=nil{return err}
    }
    for k,n:=range occurrences{if accepted[k.generation]{wanted[k.event]+=n}}
    for claim,n:=range claims{
        origin:=headerOrigins[claim.event.header]
        if (origin!=generationID&&!accepted[origin])||wanted[claim.event]<n{
            return fmt.Errorf("FI v1 B: selective observation %d depends on unaccepted external original USN evidence",claim.observation)
        }
    }
    return nil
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
