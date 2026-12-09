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

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

type asa1CoverageEvidence struct {
    Coverage, Policies, Roots, Gaps asa1RawUSNEvidence
}
type asa1CoverageAccumulator struct {
    coverage, policy, root, gap hash.Hash
    coverages, policies, roots, gaps int64
}
func newASA1CoverageAccumulator(receipt string) *asa1CoverageAccumulator {
    a:=&asa1CoverageAccumulator{coverage:sha256.New(),policy:sha256.New(),root:sha256.New(),gap:sha256.New()}
    asa1MetadataDomain(a.coverage,"security-coverage",receipt)
    asa1MetadataDomain(a.policy,"security-coverage-policy",receipt)
    asa1MetadataDomain(a.root,"security-coverage-root",receipt)
    asa1MetadataDomain(a.gap,"security-continuity-gap",receipt)
    return a
}
func asa1CoverageRow(h hash.Hash, ordinal, child int64, required []string, optional *string) {
    asa1HashInt(h,ordinal)
    asa1HashInt(h,child)
    for _,v:=range required {asa1SecurityPresent(h,v)}
    if optional!=nil {asa1SecurityPresent(h,*optional)} else {asa1HashInt(h,0)}
}
func asa1CoverageReason(v string)*string {
    if v=="" {return nil};return &v
}
func(a *asa1CoverageAccumulator)add(r rollingPreparedRecord)error {
    if r.source.Record.RecordKind=="WindowsSecurityContinuityGap" {
        return a.addGap(r)
    }
    if r.source.Record.RecordKind!="WindowsSecurityCoverage" {return nil}
    p:=r.source.PrivateFamilyP3Coverage
    if p==nil || p.observedAt.IsZero() || r.ordinal<1 {return errors.New("ASA-1 B Coverage: original typed observation required")}
    v:=p.value
    asa1CoverageRow(a.coverage,r.ordinal,0,[]string{strconv.FormatInt(p.observedAt.UnixMicro(),10),v.CollectionMethod,strconv.FormatBool(v.SecurityLogReadable),string(v.Status)},nil)
    a.coverages++
    // Fixed canonical order by policy identity, independent of A's COPY order.
    for i,item:=range []struct{kind string; p records.WindowsSecurityAuditPolicyObservation}{
        {"AuditPolicyChange",v.AuditPolicyChangePolicy},
        {"DetailedFileShare",v.DetailedFileSharePolicy},
        {"FileSystem",v.FileSystemPolicy},
        {"HandleManipulation",v.HandleManipulationPolicy},
    }{
        q:=item.p
        asa1CoverageRow(a.policy,r.ordinal,int64(i+1),[]string{item.kind,q.SubcategoryGUID,q.AuditingInformation,strconv.FormatBool(q.SuccessEnabled),strconv.FormatBool(q.FailureEnabled)},asa1CoverageReason(q.ReasonCode))
        a.policies++
    }
    for i,q:=range v.Roots{
        asa1CoverageRow(a.root,r.ordinal,int64(i+1),[]string{q.ScopeID,q.GovernedRoot,q.SACLState,strconv.FormatBool(q.RecommendedChangeAuditPresent),strconv.FormatBool(q.RecommendedReadAuditPresent)},asa1CoverageReason(q.ReasonCode))
        a.roots++
    }
    return nil
}
func(a *asa1CoverageAccumulator)finish()asa1CoverageEvidence {
    evidence:=func(h hash.Hash,n int64)asa1RawUSNEvidence{
        e:=asa1RawUSNEvidence{Rows:n};copy(e.Commitment[:],h.Sum(nil));return e
    }
    return asa1CoverageEvidence{evidence(a.coverage,a.coverages),evidence(a.policy,a.policies),evidence(a.root,a.roots),evidence(a.gap,a.gaps)}
}
const asa1CoverageReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 ((extract(epoch FROM c.observed_at)*1000000)::bigint)::text,
 c.collection_method,c.security_log_readable::text,c.status,NULL::text
FROM fi.source_record sr JOIN fi.windows_security_coverage c USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1CoveragePolicyReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,
 (CASE p.policy_kind WHEN 'AuditPolicyChange' THEN 1 WHEN 'DetailedFileShare' THEN 2 WHEN 'FileSystem' THEN 3 WHEN 'HandleManipulation' THEN 4 ELSE 0 END)::bigint AS child,
 p.policy_kind,p.subcategory_guid,p.auditing_information,p.success_enabled::text,p.failure_enabled::text,p.reason_code
FROM fi.source_record sr JOIN fi.windows_security_audit_policy p USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,child
`
const asa1CoverageRootReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,r.root_ordinal::bigint,
 r.scope_id,r.governed_root,r.sacl_state,r.recommended_change_audit_present::text,r.recommended_read_audit_present::text,r.reason_code
FROM fi.source_record sr JOIN fi.windows_security_root_coverage r USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,r.root_ordinal
`
func verifyASA1CoverageSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt string,e asa1CoverageEvidence)error{
    if ctx==nil||tx==nil||batchID<1||e.Coverage.Rows<0||e.Policies.Rows<0||e.Policies.Rows/4!=e.Coverage.Rows||e.Policies.Rows%4!=0{
        return errors.New("ASA-1 B Coverage: invalid evidence")
    }
    for _,p:=range []struct{domain,query,kind string; fields int; parent bool; evidence asa1RawUSNEvidence}{
        {"security-coverage",asa1CoverageReadbackSQL,"WindowsSecurityCoverage",4,true,e.Coverage},
        {"security-coverage-policy",asa1CoveragePolicyReadbackSQL,"WindowsSecurityCoverage",5,false,e.Policies},
        {"security-coverage-root",asa1CoverageRootReadbackSQL,"WindowsSecurityCoverage",5,false,e.Roots},
        {"security-continuity-gap",asa1SecurityGapReadbackSQL,"WindowsSecurityContinuityGap",10,true,e.Gaps},
    }{
        if err:=verifyASA1CoverageRows(ctx,tx,batchID,receipt,p.domain,p.query,p.kind,p.fields,p.parent,p.evidence);err!=nil{return err}
    }
    return nil
}
func verifyASA1CoverageRows(ctx context.Context,tx pgx.Tx,batchID int64,receipt,domain,query,expectedKind string,fields int,parent bool,e asa1RawUSNEvidence)error{
    if e.Rows<0||e.Commitment==([32]byte{}) {return errors.New("ASA-1 B Coverage: missing commitment")}
    rows,err:=tx.Query(ctx,query,batchID)
    if err!=nil{return err};defer rows.Close()
    h:=sha256.New();asa1MetadataDomain(h,domain,receipt)
    var ordinal,child,last,index,count int64
    var kind string
    values:=make([]string,fields)
    var reason *string
    args:=[]any{&ordinal,&kind,&child}
    for i:=range values{args=append(args,&values[i])}
    args=append(args,&reason)
    for rows.Next(){
        if err=rows.Scan(args...);err!=nil{return err}
        if ordinal<1||ordinal<last||kind!=expectedKind||count>=e.Rows{
            return fmt.Errorf("ASA-1 B %s: invalid source relationship",domain)
        }
        if parent {
            if child!=0||ordinal==last{return fmt.Errorf("ASA-1 B %s: duplicate parent",domain)}
        }else{
            if ordinal!=last{index=0}
            if child!=index+1{return fmt.Errorf("ASA-1 B %s: invalid child order",domain)}
        }
        asa1CoverageRow(h,ordinal,child,values,reason)
        last,index=ordinal,child;count++
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){
        return fmt.Errorf("ASA-1 B %s: exact committed values differ",domain)
    }
    return nil
}

func(a *asa1CoverageAccumulator)addGap(r rollingPreparedRecord)error{
    v:=r.source.privateASA1SecurityGap
    if v==nil||r.ordinal<1{return errors.New("ASA-1 B Security gap: original typed observation required")}
    at,err:=parseRFC3339(v.ObservedAt,"windows_security_continuity_gap.observed_at")
    if err!=nil{return err}
    checkpoint,err:=asa1SecurityDecimal(v.CheckpointEventRecordID);if err!=nil{return err}
    oldest,err:=asa1SecurityDecimal(v.CurrentOldestEventRecordID);if err!=nil{return err}
    newest,err:=asa1SecurityDecimal(v.CurrentNewestEventRecordID);if err!=nil{return err}
    asa1CoverageRow(a.gap,r.ordinal,0,[]string{strconv.FormatInt(at.UnixMicro(),10),v.CollectionMethod,v.Channel,v.ScopeID,v.ReasonCode,checkpoint,oldest,newest,v.CoverageState,v.ReconciliationAction},nil)
    a.gaps++
    return nil
}
const asa1SecurityGapReadbackSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 ((extract(epoch FROM g.observed_at)*1000000)::bigint)::text,
 g.collection_method,g.channel,g.scope_id,g.reason_code,
 g.checkpoint_event_record_id::text,g.current_oldest_event_record_id::text,
 g.current_newest_event_record_id::text,g.coverage_state,g.reconciliation_action,NULL::text
FROM fi.source_record sr JOIN fi.windows_security_continuity_gap g USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
