//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package recordingest

import(
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "hash"
    "math/big"
    "strconv"
    "time"

    "github.com/jackc/pgx/v5"
)

type asa1SecurityEvidence struct{
    Events,Scopes,Fields asa1RawUSNEvidence
}
type asa1SecurityAccumulator struct{
    event,scope,field hash.Hash
    events,scopes,fields int64
}
func newASA1SecurityAccumulator(receipt string)*asa1SecurityAccumulator{
    a:=&asa1SecurityAccumulator{event:sha256.New(),scope:sha256.New(),field:sha256.New()}
    asa1MetadataDomain(a.event,"security-event",receipt)
    asa1MetadataDomain(a.scope,"security-scope",receipt)
    asa1MetadataDomain(a.field,"security-field",receipt)
    return a
}
func asa1SecurityPresent(h hash.Hash,v string){
    asa1HashInt(h,1)
    asa1HashString(h,v)
}
func asa1SecurityOptional(h hash.Hash,v string){
    if v==""{asa1HashInt(h,0);return}
    asa1SecurityPresent(h,v)
}
func asa1SecurityDecimal(v string)(string,error){
    n,ok:=new(big.Int).SetString(v,10)
    if !ok||n.Sign()<0{return "",errors.New("ASA-1 B Security: invalid original decimal")}
    return n.String(),nil
}
func(a *asa1SecurityAccumulator)add(r rollingPreparedRecord)error{
    if r.source.Record.RecordKind!="WindowsSecurityEvent"{return nil}
    if r.security==nil||!r.selectedSinglePass{return errors.New("ASA-1 B Security: original typed event required")}
    v:=r.security.value
    observed,err:=time.Parse(time.RFC3339Nano,v.ObservedAt);if err!=nil{return err}
    created,err:=time.Parse(time.RFC3339Nano,v.TimeCreated);if err!=nil{return err}
    eventID,err:=asa1SecurityDecimal(v.EventID);if err!=nil{return err}
    recordID,err:=asa1SecurityDecimal(v.EventRecordID);if err!=nil{return err}
    xml:=sha256.Sum256([]byte(v.RawXML))
    // Original source values, not the COPY row or its resolved FK.
    asa1HashInt(a.event,r.ordinal)
    asa1HashInt(a.event,observed.UnixMicro())
    asa1HashInt(a.event,created.UnixMicro())
    asa1SecurityPresent(a.event,string(v.CollectionMethod))
    asa1SecurityPresent(a.event,string(v.Channel))
    asa1SecurityPresent(a.event,string(v.Provider))
    asa1SecurityPresent(a.event,eventID)
    asa1SecurityOptional(a.event,string(v.Version))
    asa1SecurityPresent(a.event,recordID)
    asa1SecurityPresent(a.event,string(v.Computer))
    asa1SecurityOptional(a.event,string(v.Keywords))
    asa1SecurityPresent(a.event,string(v.AuditResult))
    asa1SecurityPresent(a.event,string(v.ScopeBasis))
    asa1SecurityOptional(a.event,string(v.SubjectUserSID))
    asa1SecurityOptional(a.event,string(v.SubjectUserName))
    asa1SecurityOptional(a.event,string(v.SubjectDomainName))
    asa1SecurityOptional(a.event,string(v.SubjectLogonID))
    asa1SecurityOptional(a.event,string(v.ObjectServer))
    asa1SecurityOptional(a.event,string(v.ObjectType))
    asa1SecurityOptional(a.event,string(v.ObjectName))
    asa1SecurityOptional(a.event,string(v.HandleID))
    asa1SecurityOptional(a.event,string(v.ProcessID))
    asa1SecurityOptional(a.event,string(v.ProcessName))
    asa1SecurityOptional(a.event,string(v.AccessMask))
    asa1SecurityOptional(a.event,string(v.AccessList))
    asa1SecurityOptional(a.event,string(v.AccessReason))
    asa1SecurityOptional(a.event,string(v.TransactionID))
    asa1SecurityOptional(a.event,string(v.FileName))
    asa1SecurityOptional(a.event,string(v.LinkName))
    asa1SecurityOptional(a.event,string(v.SourceIP))
    asa1SecurityOptional(a.event,string(v.SourcePort))
    asa1SecurityOptional(a.event,string(v.ShareName))
    asa1SecurityOptional(a.event,string(v.ShareLocalPath))
    asa1SecurityOptional(a.event,string(v.RelativeTargetName))
    asa1SecurityOptional(a.event,string(v.OldSecurityDescriptor))
    asa1SecurityOptional(a.event,string(v.NewSecurityDescriptor))
    asa1SecurityOptional(a.event,string(v.SubcategoryGUID))
    asa1SecurityOptional(a.event,string(v.AuditPolicyChanges))
    asa1SecurityPresent(a.event,strconv.Itoa(len(v.RawXML)))
    asa1SecurityPresent(a.event,hex.EncodeToString(xml[:]))
    a.events++
    for i,s:=range v.MatchedScopes{
        asa1HashInt(a.scope,r.ordinal);asa1HashInt(a.scope,int64(i+1))
        asa1HashString(a.scope,s.ScopeID);asa1HashString(a.scope,s.GovernedRoot)
        a.scopes++
    }
    for i,f:=range v.Fields{
        asa1HashInt(a.field,r.ordinal);asa1HashInt(a.field,int64(i+1))
        asa1HashString(a.field,f.Name);asa1HashString(a.field,f.Value)
        a.fields++
    }
    return nil
}
func(a *asa1SecurityAccumulator)finish()asa1SecurityEvidence{
    makeEvidence:=func(h hash.Hash,n int64)asa1RawUSNEvidence{
        e:=asa1RawUSNEvidence{Rows:n}
        copy(e.Commitment[:],h.Sum(nil));return e
    }
    return asa1SecurityEvidence{makeEvidence(a.event,a.events),makeEvidence(a.scope,a.scopes),makeEvidence(a.field,a.fields)}
}
const asa1SecurityEventReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,e.observed_at,e.time_created,
 e.collection_method,
 e.channel,
 e.provider,
 e.event_id::text,
 e.version,
 e.event_record_id::text,
 e.computer,
 e.keywords,
 e.audit_result,
 e.scope_basis,
 e.subject_user_sid,
 e.subject_user_name,
 e.subject_domain_name,
 e.subject_logon_id,
 e.object_server,
 e.object_type,
 e.object_name,
 e.handle_id,
 e.process_id,
 e.process_name,
 e.access_mask,
 e.access_list,
 e.access_reason,
 e.transaction_id,
 e.file_name,
 e.link_name,
 e.source_ip,
 e.source_port,
 e.share_name,
 e.share_local_path,
 e.relative_target_name,
 e.old_security_descriptor,
 e.new_security_descriptor,
 e.subcategory_guid,
 e.audit_policy_changes,
 e.raw_xml_bytes::text,
 encode(e.raw_xml_sha256,'hex')
FROM fi.source_record sr JOIN fi.windows_security_event e USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1SecurityScopeReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,s.scope_ordinal::bigint,s.scope_id,s.governed_root
FROM fi.source_record sr JOIN fi.windows_security_event_scope s USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,s.scope_ordinal
`
const asa1SecurityFieldReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,f.field_ordinal::bigint,f.name,f.value
FROM fi.source_record sr JOIN fi.windows_security_event_field f USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,f.field_ordinal
`
func verifyASA1SecuritySnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt string,e asa1SecurityEvidence)error{
    if ctx==nil||tx==nil||batchID<1{return errors.New("ASA-1 B Security: invalid proof input")}
    if err:=verifyASA1SecurityEvents(ctx,tx,batchID,receipt,e.Events);err!=nil{return err}
    if err:=verifyASA1SecurityChildren(ctx,tx,batchID,receipt,"security-scope",asa1SecurityScopeReadbackSQL,e.Scopes);err!=nil{return err}
    return verifyASA1SecurityChildren(ctx,tx,batchID,receipt,"security-field",asa1SecurityFieldReadbackSQL,e.Fields)
}
func verifyASA1SecurityEvents(ctx context.Context,tx pgx.Tx,batchID int64,receipt string,e asa1RawUSNEvidence)error{
    if e.Rows<0||e.Commitment==([32]byte{}){return errors.New("ASA-1 B Security: missing event commitment")}
    rows,err:=tx.Query(ctx,asa1SecurityEventReadbackSQL,batchID)
    if err!=nil{return err}
    defer rows.Close()
    h:=sha256.New();asa1MetadataDomain(h,"security-event",receipt)
    var ordinal,last,count int64
    var kind string
    var observed,created time.Time
    var fields [37]*string
    args:=[]any{&ordinal,&kind,&observed,&created}
    for i:=range fields{args=append(args,&fields[i])}
    for rows.Next(){
        if err=rows.Scan(args...);err!=nil{return err}
        if ordinal<=last||kind!="WindowsSecurityEvent"||count>=e.Rows{return errors.New("ASA-1 B Security: invalid source relationship")}
        asa1HashInt(h,ordinal);asa1HashInt(h,observed.UnixMicro());asa1HashInt(h,created.UnixMicro())
        for _,v:=range fields{
            if v==nil{asa1HashInt(h,0)}else{asa1SecurityPresent(h,*v)}
        }
        count++;last=ordinal
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){return errors.New("ASA-1 B Security: exact event fields differ")}
    return nil
}
func verifyASA1SecurityChildren(ctx context.Context,tx pgx.Tx,batchID int64,receipt,domain,query string,e asa1RawUSNEvidence)error{
    if e.Rows<0||e.Commitment==([32]byte{}){return errors.New("ASA-1 B Security: missing child commitment")}
    rows,err:=tx.Query(ctx,query,batchID)
    if err!=nil{return err}
    defer rows.Close()
    h:=sha256.New();asa1MetadataDomain(h,domain,receipt)
    var last,index,count int64
    for rows.Next(){
        var ordinal,child int64
        var kind,name,value string
        if err=rows.Scan(&ordinal,&kind,&child,&name,&value);err!=nil{return err}
        if ordinal<1||ordinal<last||kind!="WindowsSecurityEvent"||count>=e.Rows{return fmt.Errorf("ASA-1 B %s: invalid child relationship",domain)}
        if ordinal!=last{index=0}
        if child!=index+1{return fmt.Errorf("ASA-1 B %s: missing or unordered child",domain)}
        asa1HashInt(h,ordinal);asa1HashInt(h,child);asa1HashString(h,name);asa1HashString(h,value)
        last=ordinal;index=child;count++
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){return fmt.Errorf("ASA-1 B %s: exact child values differ",domain)}
    return nil
}
