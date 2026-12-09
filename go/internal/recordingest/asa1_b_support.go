//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "bytes"
    "context"
    "crypto/sha256"
    "errors"
    "fmt"
    "hash"
    "strconv"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

// Only the native preparer sets this immutable typed proof. Legacy
// projectors keep their ordinary strict decode and validation fallback.
func prepareASA1Support(s *SourceRecord)error{
    switch s.Record.RecordKind{
    case "USNContinuityGap":
        var v records.USNContinuityGapObservation
        if err:=decodeStrictPayload(s.Record.Payload,&v);err!=nil{return err}
        if err:=records.ValidateUSNContinuityGapObservation(v);err!=nil{return err}
        if v.ScopeID!=s.Record.ScopeID{return errors.New("ASA-1 B USN gap: original scope mismatch")}
        s.privateASA1Support=&v
    case "ServerBaselineObservation","ServerBaselineCollectionError","ServerBaselineReceipt":
        return prepareASA1BaselineSupport(s)
    case "DirectoryPrincipalSnapshot":
        var v records.DirectoryPrincipalSnapshot
        if err:=decodeStrictPayload(s.Record.Payload,&v);err!=nil{return err}
        if err:=records.ValidateDirectoryPrincipalSnapshot(v);err!=nil{return err}
        s.privateASA1Support=&v
    case "LocalPrincipalSnapshot":
        var v records.LocalPrincipalSnapshot
        if err:=decodeStrictPayload(s.Record.Payload,&v);err!=nil{return err}
        if err:=records.ValidateLocalPrincipalSnapshot(v);err!=nil{return err}
        s.privateASA1Support=&v
    case "SMBShareSnapshot":
        var v records.SMBShareSnapshot
        if err:=decodeStrictPayload(s.Record.Payload,&v);err!=nil{return err}
        if err:=records.ValidateSMBShareSnapshot(v);err!=nil{return err}
        s.privateASA1Support=&v
    case "CollectorIdentity":
        var v records.ProcessIdentityObservation
        if err:=decodeStrictPayload(s.Record.Payload,&v);err!=nil{return err}
        if err:=records.ValidateProcessIdentityObservation(v);err!=nil{return err}
        s.privateASA1Support=&v
    case "NTFSCollectionError":
        var v ntfsCollectionErrorPayload
        if err:=decodeStrictPayload(s.Record.Payload,&v);err!=nil{return err}
        if v.PathDisplay==""||v.PathUTF16LEBase64URL==""||v.Error==""{return errors.New("ASA-1 NTFS collection error: required fields absent")}
        s.privateASA1Support=&v
    case "SupportingSourceCollectionError":
        var v supportingSourceCollectionErrorPayload
        if err:=decodeStrictPayload(s.Record.Payload,&v);err!=nil{return err}
        if v.Source==""||v.Error==""{return errors.New("ASA-1 supporting source error: required fields absent")}
        s.privateASA1Support=&v
    }
    return nil
}
const(
    asa1SupportCollector=iota
    asa1SupportTokenGroup
    asa1SupportTokenPrivilege
    asa1SupportNTFSError
    asa1SupportSourceError
    asa1SupportDirectory
    asa1SupportDirectoryRequested
    asa1SupportDirectoryPrincipal
    asa1SupportDirectoryClass
    asa1SupportDirectoryMembership
    asa1SupportDirectoryNotFound
    asa1SupportLocal
    asa1SupportLocalUser
    asa1SupportLocalGroup
    asa1SupportLocalMembership
    asa1SupportSMB
    asa1SupportSMBShare
    asa1SupportSMBACE
    asa1SupportBaselineObservation
    asa1SupportBaselineError
    asa1SupportBaselineReceipt
    asa1SupportUSNGap
    asa1SupportKinds
)
type asa1SupportEvidence [asa1SupportKinds]asa1RawUSNEvidence
type asa1SupportAccumulator struct{
    h [asa1SupportKinds]hash.Hash
    counts [asa1SupportKinds]int64
    source string
}
var asa1SupportDomains=[asa1SupportKinds]string{"collector-identity","collector-token-group","collector-token-privilege","ntfs-collection-error","supporting-source-collection-error","directory_principal_snapshot","directory_requested_sid","directory_principal","directory_principal_class","directory_membership","directory_not_found_sid","local_principal_snapshot","local_user","local_group","local_group_membership","smb_share_snapshot","smb_share","smb_share_ace","server-baseline-observation","server-baseline-error","server-baseline-receipt","usn-continuity-gap"}
func newASA1SupportAccumulator(receipt,source string)*asa1SupportAccumulator{
    a:=&asa1SupportAccumulator{source:source}
    for i,d:=range asa1SupportDomains{a.h[i]=sha256.New();asa1MetadataDomain(a.h[i],d,receipt)}
    return a
}
func(a *asa1SupportAccumulator)row(family int,r rollingPreparedRecord,child int64,fields ...*string){
    asa1HashFileChild(a.h[family],r.ordinal,r.source.Record.RecordKind,child,fields)
    a.counts[family]++
}
func asa1SupportBool(v bool)*string{return asa1FilePresent(strconv.FormatBool(v))}
func asa1SupportUint(s string,bits int,optional bool)(*string,error){
    if optional&&s==""{return nil,nil}
    n,err:=strconv.ParseUint(s,10,bits);if err!=nil{return nil,err}
    return asa1FilePresent(strconv.FormatUint(n,10)),nil
}
func(a *asa1SupportAccumulator)add(r rollingPreparedRecord)error{
    p,o:=asa1FilePresent,asa1FileOptional
    switch r.source.Record.RecordKind{
    case "USNContinuityGap":
        v,ok:=r.source.privateASA1Support.(*records.USNContinuityGapObservation)
        if !ok||v==nil||v.ScopeID!=r.source.Record.ScopeID{return errors.New("ASA-1 B USN gap: missing original or wrong scope")}
        at,err:=asa1BaselineTime(v.ObservedAt);if err!=nil{return err}
        a.row(asa1SupportUSNGap,r,0,p("true"),at,p(v.CollectionMethod),p(v.ScopeID),p(v.GovernedRoot),p(v.ReasonCode),
            p(v.CheckpointJournalID),p(v.CheckpointNextUSN),p(v.CurrentJournalID),p(v.CurrentFirstUSN),p(v.CurrentLowestValidUSN),p(v.CurrentNextUSN),p(v.CoverageState),p(v.ReconciliationAction))
    case "DirectoryPrincipalSnapshot","LocalPrincipalSnapshot","SMBShareSnapshot":
        return a.addPrincipalShare(r)
    case "ServerBaselineObservation","ServerBaselineCollectionError","ServerBaselineReceipt":
        return a.addBaseline(r)
    case "CollectorIdentity":
        v,ok:=r.source.privateASA1Support.(*records.ProcessIdentityObservation)
        if !ok||v==nil{return errors.New("ASA-1 B collector: missing validated original")}
        at,err:=time.Parse(time.RFC3339Nano,v.ObservedAt);if err!=nil{return err}
        t,u:=v.Token,v.Token.User
        nu,err:=asa1SupportUint(u.NameUseRaw,32,true);if err!=nil{return err}
        a.row(asa1SupportCollector,r,0,p(strconv.FormatInt(at.UnixMicro(),10)),p(v.CollectionMethod),
            p(v.Computer.NetBIOSName),o(v.Computer.DNSHostName),o(v.Computer.DNSDomain),o(v.Computer.DNSFQDN),
            p(u.SID),o(u.AccountName),o(u.DomainName),nu,o(u.NameUseName),
            p(t.TokenTypeRaw),p(t.TokenTypeName),p(t.ElevationTypeRaw),p(t.ElevationTypeName),asa1SupportBool(t.Elevated))
        for i,g:=range t.Groups{
            if g.Index!=strconv.Itoa(i){return errors.New("ASA-1 B collector: invalid group order")}
            x:=g.Principal
            use,err:=asa1SupportUint(x.NameUseRaw,32,true);if err!=nil{return err}
            attrs,err:=asa1SupportUint(g.AttributesRaw,32,false);if err!=nil{return err}
            a.row(asa1SupportTokenGroup,r,int64(i+1),p(x.SID),o(x.AccountName),o(x.DomainName),use,o(x.NameUseName),attrs,
                asa1SupportBool(g.Mandatory),asa1SupportBool(g.EnabledByDefault),asa1SupportBool(g.Enabled),asa1SupportBool(g.Owner),
                asa1SupportBool(g.DenyOnly),asa1SupportBool(g.Integrity),asa1SupportBool(g.IntegrityEnabled),asa1SupportBool(g.LogonID),asa1SupportBool(g.Resource))
        }
        for i,x:=range t.Privileges{
            if x.Index!=strconv.Itoa(i){return errors.New("ASA-1 B collector: invalid privilege order")}
            low,err:=asa1SupportUint(x.LUIDLow,32,false);if err!=nil{return err}
            high,err:=strconv.ParseInt(x.LUIDHigh,10,32);if err!=nil{return err}
            attrs,err:=asa1SupportUint(x.AttributesRaw,32,false);if err!=nil{return err}
            a.row(asa1SupportTokenPrivilege,r,int64(i+1),low,p(strconv.FormatInt(high,10)),o(x.Name),attrs,
                asa1SupportBool(x.EnabledByDefault),asa1SupportBool(x.Enabled),asa1SupportBool(x.Removed),asa1SupportBool(x.UsedForAccess))
        }
    case "NTFSCollectionError":
        v,ok:=r.source.privateASA1Support.(*ntfsCollectionErrorPayload)
        if !ok||v==nil{return errors.New("ASA-1 B NTFS error: missing validated original")}
        a.row(asa1SupportNTFSError,r,0,p(v.PathDisplay),p(v.PathUTF16LEBase64URL),p(v.Error))
    case "SupportingSourceCollectionError":
        v,ok:=r.source.privateASA1Support.(*supportingSourceCollectionErrorPayload)
        if !ok||v==nil{return errors.New("ASA-1 B supporting error: missing validated original")}
        a.row(asa1SupportSourceError,r,0,p(v.Source),p(v.Error))
    }
    return nil
}
func(a *asa1SupportAccumulator)finish()asa1SupportEvidence{
    var e asa1SupportEvidence
    for i,h:=range a.h{e[i].Rows=a.counts[i];copy(e[i].Commitment[:],h.Sum(nil))}
    return e
}
var asa1SupportReadbacks=[asa1SupportKinds]struct{kind,sql string;fields int;vector bool}{
    {"CollectorIdentity",`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
    ((extract(epoch FROM c.observed_at)*1000000)::bigint)::text,c.collection_method,c.computer_netbios_name,c.computer_dns_host_name,c.computer_dns_domain,c.computer_dns_fqdn,
    c.token_user_sid,c.token_user_account_name,c.token_user_domain_name,c.token_user_name_use_raw::text,c.token_user_name_use_name,c.token_type_raw::text,c.token_type_name,
    c.elevation_type_raw::text,c.elevation_type_name,c.elevated::text
    FROM fi.source_record sr JOIN fi.collector_identity c USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,16,false},
    {"CollectorIdentity",`SELECT sr.record_ordinal::bigint,sr.record_kind,g.group_ordinal::bigint+1,
    g.principal_sid,g.account_name,g.domain_name,g.name_use_raw::text,g.name_use_name,g.attributes_raw::text,
    g.mandatory::text,g.enabled_by_default::text,g.enabled::text,g.owner::text,g.deny_only::text,g.integrity::text,g.integrity_enabled::text,g.logon_id::text,g.resource::text
    FROM fi.source_record sr JOIN fi.collector_token_group g USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,g.group_ordinal`,15,true},
    {"CollectorIdentity",`SELECT sr.record_ordinal::bigint,sr.record_kind,p.privilege_ordinal::bigint+1,
    p.luid_low::text,p.luid_high::text,p.name,p.attributes_raw::text,p.enabled_by_default::text,p.enabled::text,p.removed::text,p.used_for_access::text
    FROM fi.source_record sr JOIN fi.collector_token_privilege p USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,p.privilege_ordinal`,8,true},
    {"NTFSCollectionError",`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,e.path_display,
    translate(encode(e.path_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),e.error_text
    FROM fi.source_record sr JOIN fi.ntfs_collection_error e USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,3,false},
    {"SupportingSourceCollectionError",`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,e.source,e.error_text
    FROM fi.source_record sr JOIN fi.supporting_source_collection_error e USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,2,false},
    {"DirectoryPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
    ((extract(epoch FROM x.observed_at)*1000000)::bigint)::text,x.collection_method,x.domain_dns_name,x.server_dns_name,x.naming_context
    FROM fi.source_record sr JOIN fi.directory_principal_snapshot x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,5,false},
    {"DirectoryPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.sid_ordinal::bigint,
    x.sid
    FROM fi.source_record sr JOIN fi.directory_requested_sid x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.sid_ordinal`,1,true},
    {"DirectoryPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.principal_ordinal::bigint,
    x.sid,translate(encode(x.sid_raw,'base64'),'+/='||chr(10)||chr(13),'-_'),x.object_guid::text,translate(encode(x.object_guid_raw,'base64'),'+/='||chr(10)||chr(13),'-_'),x.distinguished_name,x.sam_account_name,x.user_principal_name,x.user_account_control_raw::text,x.account_disabled::text,x.primary_group_id_raw::text
    FROM fi.source_record sr JOIN fi.directory_principal x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.principal_ordinal`,10,true},
    {"DirectoryPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,row_number() OVER(PARTITION BY sr.record_ordinal ORDER BY x.principal_ordinal,x.class_ordinal),
    x.principal_ordinal::text,x.class_ordinal::text,x.object_class
    FROM fi.source_record sr JOIN fi.directory_principal_class x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.principal_ordinal,x.class_ordinal`,3,true},
    {"DirectoryPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.membership_ordinal::bigint,
    x.member_sid,x.group_sid,x.source
    FROM fi.source_record sr JOIN fi.directory_membership x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.membership_ordinal`,3,true},
    {"DirectoryPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.sid_ordinal::bigint,
    x.sid
    FROM fi.source_record sr JOIN fi.directory_not_found_sid x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.sid_ordinal`,1,true},
    {"LocalPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
    ((extract(epoch FROM x.observed_at)*1000000)::bigint)::text,x.collection_method,x.computer_name
    FROM fi.source_record sr JOIN fi.local_principal_snapshot x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,3,false},
    {"LocalPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.user_ordinal::bigint,
    x.sid,translate(encode(x.sid_raw,'base64'),'+/='||chr(10)||chr(13),'-_'),x.name_display,translate(encode(x.name_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.full_name_display,translate(encode(x.full_name_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.comment_display,translate(encode(x.comment_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.flags_raw::text,x.account_disabled::text,x.account_locked::text
    FROM fi.source_record sr JOIN fi.local_user x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.user_ordinal`,11,true},
    {"LocalPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.group_ordinal::bigint,
    x.sid,translate(encode(x.sid_raw,'base64'),'+/='||chr(10)||chr(13),'-_'),x.account_domain,x.name_display,translate(encode(x.name_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.comment_display,translate(encode(x.comment_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.membership_state,x.membership_reason_code,x.membership_detail
    FROM fi.source_record sr JOIN fi.local_group x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.group_ordinal`,10,true},
    {"LocalPrincipalSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.membership_ordinal::bigint,
    x.group_sid,x.member_sid,translate(encode(x.member_sid_raw,'base64'),'+/='||chr(10)||chr(13),'-_'),x.member_domain_name_display,translate(encode(x.member_domain_name_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.sid_name_use_raw::text,x.sid_name_use_name
    FROM fi.source_record sr JOIN fi.local_group_membership x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.membership_ordinal`,7,true},
    {"SMBShareSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
    ((extract(epoch FROM x.observed_at)*1000000)::bigint)::text,x.collection_method
    FROM fi.source_record sr JOIN fi.smb_share_snapshot x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,2,false},
    {"SMBShareSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,x.share_ordinal::bigint,
    x.name_display,translate(encode(x.name_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.type_raw::text,x.type_name,x.special::text,x.temporary::text,x.remark_display,translate(encode(x.remark_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.local_path_display,translate(encode(x.local_path_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),x.permissions_raw::text,x.max_uses_raw::text,x.current_uses::text,x.security_state,x.security_data_format,translate(encode(x.security_raw_descriptor,'base64'),'+/='||chr(10)||chr(13),'-_'),x.security_revision::text,x.security_control::text,x.security_owner_sid,x.security_primary_group_sid,x.dacl_state,x.dacl_revision::text,x.dacl_size::text,x.security_reason_code
    FROM fi.source_record sr JOIN fi.smb_share x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.share_ordinal`,24,true},
    {"SMBShareSnapshot",`SELECT sr.record_ordinal::bigint,sr.record_kind,row_number() OVER(PARTITION BY sr.record_ordinal ORDER BY x.share_ordinal,x.ace_ordinal),
    x.share_ordinal::text,x.ace_ordinal::text,x.ace_type::text,x.type_name,x.flags::text,x.ace_size::text,translate(encode(x.raw_ace,'base64'),'+/='||chr(10)||chr(13),'-_'),x.access_mask::text,x.object_flags::text,x.object_type_guid::text,x.inherited_object_type_guid::text,x.sid
    FROM fi.source_record sr JOIN fi.smb_share_ace x USING(source_record_id)
    WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,x.share_ordinal,x.ace_ordinal`,12,true},
    {"ServerBaselineObservation",asa1BaselineObservationSQL,15,false},
    {"ServerBaselineCollectionError",asa1BaselineErrorSQL,8,false},
    {"ServerBaselineReceipt",asa1BaselineReceiptSQL,21,false},
    {"USNContinuityGap",`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
     (g.scope_id=sr.scope_id)::text,((extract(epoch FROM g.observed_at)*1000000)::bigint)::text,
     g.collection_method,g.scope_id,g.governed_root,g.reason_code,g.checkpoint_journal_id::text,g.checkpoint_next_usn::text,
     g.current_journal_id::text,g.current_first_usn::text,g.current_lowest_valid_usn::text,g.current_next_usn::text,g.coverage_state,g.reconciliation_action
     FROM fi.source_record sr JOIN fi.usn_continuity_gap g USING(source_record_id)
     WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,14,false},
}
func verifyASA1SupportSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt string,e asa1SupportEvidence)error{
    if ctx==nil||tx==nil||batchID<1{return errors.New("ASA-1 B support: invalid input")}
    for i,q:=range asa1SupportReadbacks{
        if err:=verifyASA1SupportRows(ctx,tx,batchID,receipt,asa1SupportDomains[i],q.kind,q.sql,q.fields,q.vector,e[i]);err!=nil{return err}
    }
    return nil
}
func verifyASA1SupportRows(ctx context.Context,tx pgx.Tx,batchID int64,receipt,domain,expectedKind,query string,nFields int,vector bool,e asa1RawUSNEvidence)error{
    if e.Rows<0||e.Commitment==([32]byte{}){return errors.New("ASA-1 B support: missing commitment")}
    rows,err:=tx.Query(ctx,query,batchID);if err!=nil{return err};defer rows.Close()
    h:=sha256.New();asa1MetadataDomain(h,domain,receipt)
    var ordinal,child,last,index,count int64
    var kind string
    fields:=make([]*string,nFields)
    args:=[]any{&ordinal,&kind,&child}
    for i:=range fields{args=append(args,&fields[i])}
    for rows.Next(){
        if err=rows.Scan(args...);err!=nil{return err}
        if ordinal<1||ordinal<last||count>=e.Rows||kind!=expectedKind{return fmt.Errorf("ASA-1 B %s: wrong source relationship",domain)}
        if vector{
            if ordinal!=last{index=0}
            if child!=index+1{return fmt.Errorf("ASA-1 B %s: wrong child order",domain)}
        }else if ordinal==last||child!=0{return fmt.Errorf("ASA-1 B %s: duplicate parent",domain)}
        if err=asa1NormalizeBaselineReadback(domain,fields);err!=nil{return err}
        asa1HashFileChild(h,ordinal,kind,child,fields)
        last,index=ordinal,child;count++
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){return fmt.Errorf("ASA-1 B %s: exact committed values differ",domain)}
    return nil
}
