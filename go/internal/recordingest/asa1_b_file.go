//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "hash"
    "strconv"
    "time"

    "github.com/jackc/pgx/v5"
)

type asa1FileAccumulator struct{
    h hash.Hash
    source string
    count int64
    children *asa1FileChildAccumulator
}
func newASA1FileAccumulator(receipt,source string)*asa1FileAccumulator{
    a:=&asa1FileAccumulator{h:sha256.New(),source:source,children:newASA1FileChildAccumulator(receipt)}
    asa1MetadataDomain(a.h,"file-parent-metadata",receipt)
    return a
}
func asa1FileHash(h hash.Hash,ordinal int64,kind string,fields []string){
    asa1HashInt(h,ordinal)
    asa1HashString(h,kind)
    asa1HashInt(h,int64(len(fields)))
    for _,v:=range fields{asa1HashString(h,v)}
}
func(a *asa1FileAccumulator)add(r rollingPreparedRecord)error{
    kind:=r.source.Record.RecordKind
    var p *validatedSourceFileObservation
    switch kind{
    case "FileObservation":
        p=r.source.privateC1ValidatedFile
    case "USNSelectiveObservation":
        q:=r.source.privateC1ValidatedUSNSelective
        if q==nil{return errors.New("ASA-1 B File: missing selective typed source")}
        if q.value.NTFS==nil{
            if q.proof!=nil{return errors.New("ASA-1 B File: unexpected selective proof")}
            return nil
        }
        p=q.proof
    default:return nil
    }
    if p==nil||p.descriptors==nil||r.ordinal<1{return errors.New("ASA-1 B File: original validated observation required")}
    d:=p.descriptors
    v:=p.observation
    if !d.PathsAndStreamsValidated||!d.MetadataValidated||v.GovernedRoot.ScopeID!=r.source.Record.ScopeID||v.VolumeIdentity!=v.GovernedRoot.VolumeIdentity{
        return errors.New("ASA-1 B File: incomplete original identity evidence")
    }
    vol,root,obj:=v.VolumeIdentity,v.GovernedRoot,v.ObjectIdentity
    m:=d.Metadata
    ts:=func(t time.Time)string{return strconv.FormatInt(t.UnixMicro(),10)}
    num:=func(n uint64)string{return strconv.FormatUint(n,10)}
    serial,err:=asa1SecurityDecimal(vol.VolumeSerial);if err!=nil{return err}
    rootRef,err:=asa1SecurityDecimal(root.ObjectIdentity.FileReferenceNumber);if err!=nil{return err}
    rootSeq,err:=asa1SecurityDecimal(root.ObjectIdentity.SequenceNumber);if err!=nil{return err}
    objRef,err:=asa1SecurityDecimal(obj.FileReferenceNumber);if err!=nil{return err}
    objSeq,err:=asa1SecurityDecimal(obj.SequenceNumber);if err!=nil{return err}
    parentMethod,parentRef,parentSeq:="","",""
    if parent:=v.ParentBinding.ObjectIdentity;parent!=nil{
        parentMethod=parent.MethodVersion
        parentRef,err=asa1SecurityDecimal(parent.FileReferenceNumber);if err!=nil{return err}
        parentSeq,err=asa1SecurityDecimal(parent.SequenceNumber);if err!=nil{return err}
    }
    fields:=[]string{a.source,root.ScopeID,vol.MethodVersion,vol.VolumeGUID,serial,
        root.MethodVersion,root.ObjectIdentity.MethodVersion,rootRef,rootSeq,
        hex.EncodeToString(d.RootPaths.Requested),hex.EncodeToString(d.RootPaths.Resolved),
        obj.MethodVersion,objRef,objSeq,string(v.ParentBinding.State),parentMethod,parentRef,parentSeq,
        strconv.FormatBool(v.ParentBinding.ReasonCode!=""),v.ParentBinding.ReasonCode,
        string(v.SubjectKind),hex.EncodeToString(d.FilePaths.Requested),hex.EncodeToString(d.FilePaths.Resolved),
        ts(d.ObservedAt),v.Containment.MethodVersion,string(v.CollectionEntryMethod),string(v.CollectionMethod),string(v.ObservationStatus),
        num(m.LogicalSize),num(m.AllocatedSize),ts(m.CreationTime),ts(m.LastWriteTime),ts(m.ChangeTime),ts(m.LastAccessTime),num(m.RawAttributes),num(m.LinkCount)}
    asa1FileHash(a.h,r.ordinal,kind,fields)
    a.count++
    return a.children.add(r.ordinal,kind,p)
}
func(a *asa1FileAccumulator)finish()asa1RawUSNEvidence{
    e:=asa1RawUSNEvidence{Rows:a.count};copy(e.Commitment[:],a.h.Sum(nil));return e
}
// Read actual canonical identities rather than A's allocated SQL keys.
// LEFT JOIN keeps broken/missing metadata or identity bindings visible.
const asa1FileReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,
 coalesce(g.source_id=$2 AND v.source_id=$2 AND g.scope_id=sr.scope_id
 AND ro.ntfs_volume_id=g.ntfs_volume_id AND o.ntfs_volume_id=g.ntfs_volume_id
 AND (f.parent_ntfs_object_id IS NULL OR p.ntfs_volume_id=g.ntfs_volume_id)
 AND m.source_record_id IS NOT NULL,false),
 ARRAY[g.source_id,g.scope_id,v.identity_method_version,v.volume_guid,v.volume_serial::text,
 g.containment_method_version,ro.identity_method_version,ro.file_reference_number::text,ro.sequence_number::text,
 encode(g.requested_path_utf16le,'hex'),encode(g.resolved_path_utf16le,'hex'),
 o.identity_method_version,o.file_reference_number::text,o.sequence_number::text,f.parent_state,
 coalesce(p.identity_method_version,''),coalesce(p.file_reference_number::text,''),coalesce(p.sequence_number::text,''),
 (f.parent_reason_code IS NOT NULL)::text,coalesce(f.parent_reason_code,''),f.subject_kind,
 encode(f.requested_path_utf16le,'hex'),encode(f.resolved_path_utf16le,'hex'),
 ((extract(epoch FROM f.observed_at)*1000000)::bigint)::text,
 f.containment_method_version,f.collection_entry_method,f.collection_method,f.observation_status,
 m.logical_size::text,m.allocated_size::text,
 ((extract(epoch FROM m.creation_time)*1000000)::bigint)::text,
 ((extract(epoch FROM m.last_write_time)*1000000)::bigint)::text,
 ((extract(epoch FROM m.change_time)*1000000)::bigint)::text,
 ((extract(epoch FROM m.last_access_time)*1000000)::bigint)::text,m.raw_attributes::text,m.link_count::text]
FROM fi.source_record sr JOIN fi.file_observation f USING(source_record_id)
LEFT JOIN fi.file_metadata_observation m USING(source_record_id)
LEFT JOIN fi.governed_root g ON g.governed_root_id=f.governed_root_id
LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=g.ntfs_volume_id
LEFT JOIN fi.ntfs_object ro ON ro.ntfs_object_id=g.ntfs_object_id
LEFT JOIN fi.ntfs_object o ON o.ntfs_object_id=f.ntfs_object_id
LEFT JOIN fi.ntfs_object p ON p.ntfs_object_id=f.parent_ntfs_object_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
func verifyASA1FileSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt,source string,e asa1RawUSNEvidence)error{
    if ctx==nil||tx==nil||batchID<1||source==""||e.Rows<0||e.Commitment==([32]byte{}){
        return errors.New("ASA-1 B File: invalid evidence")
    }
    rows,err:=tx.Query(ctx,asa1FileReadbackSQL,batchID,source)
    if err!=nil{return err};defer rows.Close()
    h:=sha256.New();asa1MetadataDomain(h,"file-parent-metadata",receipt)
    var last,count int64
    for rows.Next(){
        var ordinal int64
        var kind string
        var bound bool
        var fields []string
        if err=rows.Scan(&ordinal,&kind,&bound,&fields);err!=nil{return err}
        if !bound||ordinal<=last||count>=e.Rows||len(fields)!=36||(kind!="FileObservation"&&kind!="USNSelectiveObservation"){
            return fmt.Errorf("ASA-1 B File: invalid canonical identity at ordinal %d",ordinal)
        }
        asa1FileHash(h,ordinal,kind,fields)
        last=ordinal;count++
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){
        return errors.New("ASA-1 B File: exact parent or metadata values differ")
    }
    return nil
}
