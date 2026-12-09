//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "bytes"
    "context"
    "crypto/sha256"
    "errors"
    "fmt"
    "hash"
    "strconv"
    "time"

    "github.com/jackc/pgx/v5"
)

// Header and selective metadata commitments are separate from raw event
// proof. The selective trigger vector is a third independent commitment.
// All are accumulated before A dispatch; no additional payload decode.
type asa1USNMetadataEvidence struct{
    Headers,Selective,Triggers asa1RawUSNEvidence
}
type asa1USNMetadataAccumulator struct{
    source,receipt string
    header,selective,trigger hash.Hash
    headers,observations,triggers int64
}
func asa1MetadataDomain(h hash.Hash,domain,receipt string){
    asa1HashString(h,"FI-ASA1-B-USN-METADATA/1")
    asa1HashString(h,domain)
    asa1HashString(h,receipt)
}
func newASA1USNMetadataAccumulator(receipt,source string)*asa1USNMetadataAccumulator{
    a:=&asa1USNMetadataAccumulator{source:source,receipt:receipt,header:sha256.New(),selective:sha256.New(),trigger:sha256.New()}
    asa1MetadataDomain(a.header,"header",receipt)
    asa1MetadataDomain(a.selective,"selective",receipt)
    asa1MetadataDomain(a.trigger,"trigger",receipt)
    return a
}
func asa1HashMetadata(h hash.Hash,ordinal int64,at time.Time,fields []string){
    asa1HashInt(h,ordinal)
    asa1HashInt(h,at.UTC().UnixMicro())
    for _,f:=range fields{asa1HashString(h,f)}
}
func asa1HashTrigger(h hash.Hash,ordinal,index int64,usn string){
    asa1HashInt(h,ordinal)
    asa1HashInt(h,index)
    asa1HashString(h,usn)
}
func(a *asa1USNMetadataAccumulator)add(r rollingPreparedRecord)error{
    switch r.source.Record.RecordKind{
    case "USNVolumeHeader":
        p:=r.source.privateC1ValidatedUSNHeader
        if p==nil||p.CaptureScopeID!=r.source.Record.ScopeID{return errors.New("ASA-1 B header: missing exact typed payload")}
        at,err:=time.Parse(time.RFC3339Nano,p.ObservedAt)
        if err!=nil{return err}
        v:=p.VolumeIdentity
        fields:=[]string{a.source,p.CaptureScopeID,p.CollectionMethod,v.MethodVersion,v.VolumeGUID,v.VolumeSerial,
            p.JournalID,p.StartUSN,p.NextUSN,p.SourceBatchSHA256,strconv.Itoa(p.SourceRecordCount),p.Version}
        asa1HashMetadata(a.header,r.ordinal,at,fields)
        a.headers++
    case "USNSelectiveObservation":
        p:=r.source.privateC1ValidatedUSNSelective
        if p==nil||p.value.GovernedScopeID!=r.source.Record.ScopeID{return errors.New("ASA-1 B selective: missing exact typed payload")}
        v:=p.value
        at,err:=time.Parse(time.RFC3339Nano,v.ObservedAt)
        if err!=nil{return err}
        fields:=[]string{a.source,v.CaptureScopeID,v.GovernedScopeID,
            v.VolumeIdentity.MethodVersion,v.VolumeIdentity.VolumeGUID,v.VolumeIdentity.VolumeSerial,
            v.RootIdentity.MethodVersion,v.RootIdentity.FileReferenceNumber,v.RootIdentity.SequenceNumber,
            v.FileIdentity.MethodVersion,v.FileIdentity.FileReferenceNumber,v.FileIdentity.SequenceNumber,
            v.JournalID,v.StartUSN,v.NextUSN,v.SourceBatchSHA256,v.Status,v.ReasonCode,v.Error,
            strconv.FormatBool(v.NTFS!=nil),strconv.FormatBool(v.ContentHashes!=nil),strconv.Itoa(len(v.TriggerUSNs))}
        asa1HashMetadata(a.selective,r.ordinal,at,fields)
        a.observations++
        for i,u:=range v.TriggerUSNs{asa1HashTrigger(a.trigger,r.ordinal,int64(i+1),u);a.triggers++}
    }
    return nil
}
func(a *asa1USNMetadataAccumulator)finish()asa1USNMetadataEvidence{
    makeEvidence:=func(h hash.Hash,n int64)asa1RawUSNEvidence{
        e:=asa1RawUSNEvidence{Rows:n}
        copy(e.Commitment[:],h.Sum(nil))
        return e
    }
    return asa1USNMetadataEvidence{Headers:makeEvidence(a.header,a.headers),Selective:makeEvidence(a.selective,a.observations),Triggers:makeEvidence(a.trigger,a.triggers)}
}

// LEFT joins keep a malformed or missing related identity observable.
// The boolean checks exact source and scope relationships in addition
// to reading actual persisted fields; no A-assigned SQL IDs are hashed.
const asa1USNHeaderReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,
 coalesce(sr.scope_id=h.capture_scope_id AND v.source_id=h.source_id AND h.source_id=$2,false),
 h.captured_at,h.source_id,h.capture_scope_id,h.collection_method,
 v.identity_method_version,v.volume_guid,v.volume_serial::text,h.journal_id::text,
 h.start_usn::text,h.next_usn::text,encode(h.source_batch_sha256,'hex'),
 h.source_record_count::text,h.source_contract_version
FROM fi.source_record sr JOIN fi.usn_volume_header h ON h.source_record_id=sr.source_record_id
LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=h.ntfs_volume_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`

// Verify the actual referenced header, not merely a header that happens
// to exist elsewhere with matching interval facts. Its source identity
// must be current or independently accepted. Root and file identities
// must belong to the same physical volume. Nested file child proof and
// independent raw interval occurrence proof are separate requirements.
const asa1USNSelectiveReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,
 coalesce(sr.scope_id=o.governed_scope_id AND v.source_id=$2
 AND root.ntfs_volume_id=o.ntfs_volume_id AND obj.ntfs_volume_id=o.ntfs_volume_id
 AND h.source_id=$2 AND h.capture_scope_id=o.capture_scope_id
 AND h.ntfs_volume_id=o.ntfs_volume_id AND h.journal_id=o.journal_id
 AND h.start_usn=o.start_usn AND h.next_usn=o.next_usn
 AND h.source_batch_sha256=o.source_batch_sha256
 AND hs.record_kind='USNVolumeHeader' AND hs.scope_id=o.capture_scope_id
 AND ((hb.source_batch_id=$1 AND hb.rolling_source_id=$2)
 OR EXISTS(SELECT 1 FROM fi.asa1_accepted_batch_origin a
   WHERE a.source_batch_id=hb.source_batch_id AND a.source_id=$2)),false),
 o.observed_at,v.source_id,o.capture_scope_id,o.governed_scope_id,
 v.identity_method_version,v.volume_guid,v.volume_serial::text,
 root.identity_method_version,root.file_reference_number::text,root.sequence_number::text,
 obj.identity_method_version,obj.file_reference_number::text,obj.sequence_number::text,
 o.journal_id::text,o.start_usn::text,o.next_usn::text,encode(o.source_batch_sha256,'hex'),
 o.observation_status,o.reason_code,o.error_text,o.has_ntfs_observation::text,
 o.has_content_hashes::text,o.trigger_count::text
FROM fi.source_record sr JOIN fi.usn_selective_observation o ON o.source_record_id=sr.source_record_id
LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=o.ntfs_volume_id
LEFT JOIN fi.ntfs_object root ON root.ntfs_object_id=o.root_ntfs_object_id
LEFT JOIN fi.ntfs_object obj ON obj.ntfs_object_id=o.file_ntfs_object_id
LEFT JOIN fi.usn_volume_header h ON h.source_record_id=o.original_capture_source_record_id
LEFT JOIN fi.source_record hs ON hs.source_record_id=h.source_record_id
LEFT JOIN fi.source_batch hb ON hb.source_batch_id=hs.source_batch_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1USNTriggerReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,t.trigger_ordinal::bigint,t.usn::text
FROM fi.source_record sr JOIN fi.usn_selective_observation_trigger t ON t.source_record_id=sr.source_record_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,t.trigger_ordinal
`

func verifyASA1USNMetadataRows(ctx context.Context,tx pgx.Tx,batchID int64,receipt,source,domain,kind,query string,nFields int,e asa1RawUSNEvidence)error{
    if ctx==nil||tx==nil||batchID<1||e.Rows<0||e.Commitment==([32]byte{}){return errors.New("ASA-1 B USN metadata: invalid proof input")}
    rows,err:=tx.Query(ctx,query,batchID,source)
    if err!=nil{return err}
    defer rows.Close()
    h:=sha256.New()
    asa1MetadataDomain(h,domain,receipt)
    var ordinal,last,count int64
    var actualKind string
    var bound bool
    var at time.Time
    fields:=make([]string,nFields)
    args:=[]any{&ordinal,&actualKind,&bound,&at}
    for i:=range fields{args=append(args,&fields[i])}
    for rows.Next(){
        if err=rows.Scan(args...);err!=nil{return err}
        if !bound||actualKind!=kind||ordinal<=last||count>=e.Rows||fields[0]!=source{
            return fmt.Errorf("ASA-1 B %s: invalid typed relationship at ordinal %d",domain,ordinal)
        }
        asa1HashMetadata(h,ordinal,at,fields)
        count++;last=ordinal
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){return fmt.Errorf("ASA-1 B %s: exact typed values differ",domain)}
    return nil
}

func verifyASA1USNMetadataSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt,source string,e asa1USNMetadataEvidence)error{
    if err:=verifyASA1USNMetadataRows(ctx,tx,batchID,receipt,source,"header","USNVolumeHeader",asa1USNHeaderReadbackSQL,12,e.Headers);err!=nil{return err}
    if err:=verifyASA1USNMetadataRows(ctx,tx,batchID,receipt,source,"selective","USNSelectiveObservation",asa1USNSelectiveReadbackSQL,22,e.Selective);err!=nil{return err}
    if e.Triggers.Rows<0||e.Triggers.Commitment==([32]byte{}){return errors.New("ASA-1 B trigger: invalid commitment")}
    rows,err:=tx.Query(ctx,asa1USNTriggerReadbackSQL,batchID)
    if err!=nil{return err}
    defer rows.Close()
    h:=sha256.New()
    asa1MetadataDomain(h,"trigger",receipt)
    var count,last,index int64
    for rows.Next(){
        var ordinal,i int64
        var kind,usn string
        if err=rows.Scan(&ordinal,&kind,&i,&usn);err!=nil{return err}
        if ordinal<1||ordinal<last||kind!="USNSelectiveObservation"||count>=e.Triggers.Rows{return errors.New("ASA-1 B trigger: unexpected child identity")}
        if ordinal!=last{index=0}
        if i!=index+1{return errors.New("ASA-1 B trigger: noncontiguous ordered vector")}
        asa1HashTrigger(h,ordinal,i,usn)
        last=ordinal;index=i;count++
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Triggers.Rows||!bytes.Equal(h.Sum(nil),e.Triggers.Commitment[:]){return errors.New("ASA-1 B trigger: exact ordered vector differs")}
    return nil
}
