//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package recordingest

import(
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "errors"
    "hash"
    "strconv"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

type asa1USNAdditionalEvidence struct{
    Exclusions,Scoped,Changes asa1RawUSNEvidence
}
type asa1USNAdditionalAccumulator struct{
    source string
    exclusion,scoped,change hash.Hash
    exclusions,captures,changes int64
}
func newASA1USNAdditionalAccumulator(receipt,source string)*asa1USNAdditionalAccumulator{
    a:=&asa1USNAdditionalAccumulator{source:source,exclusion:sha256.New(),scoped:sha256.New(),change:sha256.New()}
    asa1MetadataDomain(a.exclusion,"exclusion",receipt)
    asa1MetadataDomain(a.scoped,"scoped",receipt)
    asa1MetadataDomain(a.change,"scoped-change",receipt)
    return a
}
func asa1ObjectFields(v records.NTFSObjectIdentity)[]string{return []string{v.MethodVersion,v.FileReferenceNumber,v.SequenceNumber}}
func asa1OptionalObjectFields(v *records.NTFSObjectIdentity)[]string{
    if v==nil{return []string{"","",""}}
    return asa1ObjectFields(*v)
}
func(a *asa1USNAdditionalAccumulator)add(r rollingPreparedRecord)error{
    switch r.source.Record.RecordKind{
    case "USNCustodyExclusion":
        p:=r.source.privateC1ValidatedUSNExclusion
        if p==nil||p.CaptureScopeID!=r.source.Record.ScopeID{return errors.New("ASA-1 B exclusion: missing prepared receipt")}
        at,err:=time.Parse(time.RFC3339Nano,p.ObservedAt)
        if err!=nil{return err}
        v:=p.VolumeIdentity
        fields:=[]string{a.source,p.CaptureScopeID,v.MethodVersion,v.VolumeGUID,v.VolumeSerial,
            p.JournalID,p.StartUSN,p.NextUSN,p.OriginalReadSHA256,p.RetainedBatchSHA256,p.ExcludedRecordsSHA256,
            strconv.Itoa(p.OriginalRecordCount),strconv.Itoa(p.RetainedRecordCount),strconv.Itoa(p.ExcludedRecordCount),p.Policy,p.Version}
        fields=append(fields,asa1OptionalObjectFields(p.CustodyRootIdentity)...)
        fields=append(fields,p.NativeWitnessSHA256,p.BeforeStateSHA256,p.AfterStateSHA256)
        fields=append(fields,asa1OptionalObjectFields(p.SenderPoolRootIdentity)...)
        asa1HashMetadata(a.exclusion,r.ordinal,at,fields)
        a.exclusions++
    case "USNScopedCapture":
        p:=r.source.privateC1ValidatedUSNScoped
        if p==nil||p.GovernedScopeID!=r.source.Record.ScopeID{return errors.New("ASA-1 B scoped: missing prepared capture")}
        at,err:=time.Parse(time.RFC3339Nano,p.CapturedAt)
        if err!=nil{return err}
        v:=p.VolumeIdentity
        fields:=[]string{a.source,p.CaptureScopeID,p.GovernedScopeID,p.CollectionMethod,v.MethodVersion,v.VolumeGUID,v.VolumeSerial}
        fields=append(fields,asa1ObjectFields(p.RootIdentity)...)
        fields=append(fields,p.JournalID,p.StartUSN,p.NextUSN,p.SourceBatchSHA256,strconv.Itoa(p.SourceRecordCount),strconv.Itoa(p.IncludedRecordCount),strconv.Itoa(p.GovernedRecordCount),strconv.Itoa(p.UnresolvedRecordCount),strconv.Itoa(p.ProvenOutsideRecordCount))
        asa1HashMetadata(a.scoped,r.ordinal,at,fields)
        a.captures++
        for i,e:=range p.Included{
            s:=e.Source
            at,err:=time.Parse(time.RFC3339Nano,s.Timestamp);if err!=nil{return err}
            name,err:=base64.RawURLEncoding.DecodeString(s.FileNameUTF16LEBase64URL);if err!=nil{return err}
            f:=asa1ObjectFields(s.FileIdentity)
            f=append(f,asa1ObjectFields(s.ParentIdentity)...)
            f=append(f,s.USN,s.MajorVersion,s.MinorVersion,e.Class,e.Reason,s.ReasonRaw,s.SourceInfoRaw,s.SecurityID,s.FileAttributesRaw,hex.EncodeToString(name))
            asa1HashInt(a.change,int64(i+1))
            asa1HashMetadata(a.change,r.ordinal,at,f)
            a.changes++
        }
    }
    return nil
}
func(a *asa1USNAdditionalAccumulator)finish()asa1USNAdditionalEvidence{
    e:=asa1USNAdditionalEvidence{}
    e.Exclusions.Rows=a.exclusions;copy(e.Exclusions.Commitment[:],a.exclusion.Sum(nil))
    e.Scoped.Rows=a.captures;copy(e.Scoped.Commitment[:],a.scoped.Sum(nil))
    e.Changes.Rows=a.changes;copy(e.Changes.Commitment[:],a.change.Sum(nil))
    return e
}

// Optional fields are either absent or nonempty under the validated
// receipt contract. SQL NULL maps to the original absent representation.
// These are sender-attested omitted facts, not recovered omitted events.
const asa1ExclusionReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,
 coalesce(sr.scope_id=x.capture_scope_id AND v.source_id=x.source_id AND x.source_id=$2,false),
 x.observed_at,x.source_id,x.capture_scope_id,v.identity_method_version,v.volume_guid,v.volume_serial::text,
 x.journal_id::text,x.start_usn::text,x.next_usn::text,encode(x.original_read_sha256,'hex'),
 encode(x.retained_batch_sha256,'hex'),encode(x.excluded_records_sha256,'hex'),
 x.original_record_count::text,x.retained_record_count::text,x.excluded_record_count::text,x.policy,x.receipt_version,
 coalesce(x.custody_root_identity_method,''),coalesce(x.custody_root_file_reference_number::text,''),
 coalesce(x.custody_root_file_sequence_number::text,''),coalesce(encode(x.native_witness_sha256,'hex'),''),
 coalesce(encode(x.before_state_sha256,'hex'),''),coalesce(encode(x.after_state_sha256,'hex'),''),
 coalesce(x.sender_pool_root_identity_method,''),coalesce(x.sender_pool_root_file_reference_number::text,''),
 coalesce(x.sender_pool_root_file_sequence_number::text,'')
FROM fi.source_record sr JOIN fi.usn_custody_exclusion x USING(source_record_id)
LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=x.ntfs_volume_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1ScopedReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,
 coalesce(sr.scope_id=c.governed_scope_id AND v.source_id=$2 AND root.ntfs_volume_id=c.ntfs_volume_id,false),
 c.captured_at,v.source_id,c.capture_scope_id,c.governed_scope_id,c.collection_method,
 v.identity_method_version,v.volume_guid,v.volume_serial::text,
 root.identity_method_version,root.file_reference_number::text,root.sequence_number::text,
 c.journal_id::text,c.start_usn::text,c.next_usn::text,encode(c.source_batch_sha256,'hex'),
 c.source_record_count::text,c.included_record_count::text,c.governed_record_count::text,
 c.unresolved_record_count::text,c.proven_outside_record_count::text
FROM fi.source_record sr JOIN fi.usn_scoped_capture c USING(source_record_id)
LEFT JOIN fi.ntfs_volume v ON v.ntfs_volume_id=c.ntfs_volume_id
LEFT JOIN fi.ntfs_object root ON root.ntfs_object_id=c.root_ntfs_object_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1ScopedChangeReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,c.change_ordinal::bigint,
 coalesce(f.ntfs_volume_id=p.ntfs_volume_id AND par.ntfs_volume_id=p.ntfs_volume_id,false),
 c.event_timestamp,f.identity_method_version,f.file_reference_number::text,f.sequence_number::text,
 par.identity_method_version,par.file_reference_number::text,par.sequence_number::text,
 c.usn::text,c.major_version::text,c.minor_version::text,c.scope_class,c.scope_reason,
 c.reason_raw::text,c.source_info_raw::text,c.security_id::text,c.file_attributes_raw::text,encode(c.file_name_utf16le,'hex')
FROM fi.source_record sr JOIN fi.usn_scoped_change c USING(source_record_id)
LEFT JOIN fi.usn_scoped_capture p ON p.source_record_id=c.source_record_id
LEFT JOIN fi.ntfs_object f ON f.ntfs_object_id=c.file_ntfs_object_id
LEFT JOIN fi.ntfs_object par ON par.ntfs_object_id=c.parent_ntfs_object_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,c.change_ordinal
`
func verifyASA1USNAdditionalSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt,source string,e asa1USNAdditionalEvidence)error{
    if err:=verifyASA1USNMetadataRows(ctx,tx,batchID,receipt,source,"exclusion","USNCustodyExclusion",asa1ExclusionReadbackSQL,25,e.Exclusions);err!=nil{return err}
    if err:=verifyASA1USNMetadataRows(ctx,tx,batchID,receipt,source,"scoped","USNScopedCapture",asa1ScopedReadbackSQL,19,e.Scoped);err!=nil{return err}
    if e.Changes.Rows<0||e.Changes.Commitment==([32]byte{}){return errors.New("ASA-1 B scoped child: missing commitment")}
    rows,err:=tx.Query(ctx,asa1ScopedChangeReadbackSQL,batchID)
    if err!=nil{return err}
    defer rows.Close()
    h:=sha256.New()
    asa1MetadataDomain(h,"scoped-change",receipt)
    var ordinal,last,index,child,count int64
    var kind string
    var bound bool
    var at time.Time
    var f [16]string
    args:=[]any{&ordinal,&kind,&child,&bound,&at}
    for i:=range f{args=append(args,&f[i])}
    for rows.Next(){
        if err=rows.Scan(args...);err!=nil{return err}
        if ordinal<1||ordinal<last||!bound||kind!="USNScopedCapture"||count>=e.Changes.Rows{return errors.New("ASA-1 B scoped child: wrong relation or ordinal")}
        if ordinal!=last{index=0}
        if child!=index+1{return errors.New("ASA-1 B scoped child: noncontiguous child")}
        asa1HashInt(h,child)
        asa1HashMetadata(h,ordinal,at,f[:])
        count++;last=ordinal;index=child
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Changes.Rows||!bytes.Equal(h.Sum(nil),e.Changes.Commitment[:]){return errors.New("ASA-1 B scoped child: original values differ")}
    return nil
}
