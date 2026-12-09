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

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

const (
    asa1FileHashChild=iota
    asa1FilePrefixChild
    asa1FileInventoryChild
    asa1FileStreamChild
    asa1FileWarningChild
    asa1FileReparseChild
    asa1FileDACLChild
    asa1FileSACLChild
    asa1FileAccessACEChild
    asa1FileAuditACEChild
    asa1FileChildKinds
)
var asa1FileChildDomains=[asa1FileChildKinds]string{"file-content-hash","file-content-prefix","file-stream-inventory","file-stream","file-warning","file-reparse","file-dacl","file-sacl","file-access-ace","file-audit-ace"}
type asa1FileChildEvidence [asa1FileChildKinds]asa1RawUSNEvidence
type asa1FileChildAccumulator struct{
    hashes [asa1FileChildKinds]hash.Hash
    counts [asa1FileChildKinds]int64
}
func newASA1FileChildAccumulator(receipt string)*asa1FileChildAccumulator{
    a:=&asa1FileChildAccumulator{}
    for i,domain:=range asa1FileChildDomains{
        a.hashes[i]=sha256.New();asa1MetadataDomain(a.hashes[i],domain,receipt)
    }
    return a
}
func asa1FilePresent(s string)*string{return &s}
func asa1FileOptional(s string)*string{if s==""{return nil};return &s}
func asa1FileBinary(b []byte)*string{
    if b==nil{return nil};return asa1FilePresent(hex.EncodeToString(b))
}
func asa1HashFileChild(h hash.Hash,ordinal int64,kind string,child int64,fields []*string){
    asa1HashInt(h,ordinal);asa1HashString(h,kind);asa1HashInt(h,child)
    asa1HashInt(h,int64(len(fields)))
    for _,f:=range fields{
        if f==nil{asa1HashInt(h,0)}else{asa1SecurityPresent(h,*f)}
    }
}
func(a *asa1FileChildAccumulator)row(family int,ordinal int64,kind string,child int64,fields ...*string){
    asa1HashFileChild(a.hashes[family],ordinal,kind,child,fields)
    a.counts[family]++
}
func(a *asa1FileChildAccumulator)add(ordinal int64,kind string,p *validatedSourceFileObservation)error{
    if p==nil||p.descriptors==nil{return errors.New("ASA-1 B File children: missing source proof")}
    d,v:=p.descriptors,p.observation
    if x:=v.ContentHashes;x!=nil{
        if !d.HashCountValidated{return errors.New("ASA-1 B File children: missing original hash proof")}
        var count,md5,sha1,sha256sum *string
        if x.State==records.ContentHashPresent{
            count=asa1FilePresent(strconv.FormatUint(d.HashBytes,10))
            md5,sha1,sha256sum=asa1FilePresent(x.MD5),asa1FilePresent(x.SHA1),asa1FilePresent(x.SHA256)
        }
        a.row(asa1FileHashChild,ordinal,kind,0,asa1FilePresent(string(x.State)),count,md5,sha1,sha256sum,asa1FileOptional(x.ReasonCode),asa1FileOptional(x.Detail))
    }
    if x:=v.ContentPrefix;x!=nil{
        if !d.ContentPrefixValidated{return errors.New("ASA-1 B File children: missing original prefix proof")}
        var count *string
        if x.State==records.ContentPrefixPresent{
            if d.ContentPrefix==nil{return errors.New("ASA-1 B File children: absent present sample")}
            count=asa1FilePresent(strconv.Itoa(len(d.ContentPrefix)))
        }
        a.row(asa1FilePrefixChild,ordinal,kind,0,asa1FilePresent(string(x.State)),count,asa1FileBinary(d.ContentPrefix),asa1FileOptional(x.ReasonCode),asa1FileOptional(x.Detail))
    }
    if !d.PathsAndStreamsValidated||len(d.StreamNames)!=len(v.StreamInventory.Streams){
        return errors.New("ASA-1 B File children: missing original stream proof")
    }
    a.row(asa1FileInventoryChild,ordinal,kind,0,asa1FilePresent(string(v.StreamInventory.State)),asa1FileOptional(v.StreamInventory.ReasonCode))
    for i,x:=range v.StreamInventory.Streams{
        n:=d.StreamNames[i]
        a.row(asa1FileStreamChild,ordinal,kind,int64(i+1),asa1FilePresent(string(x.Identity.Kind)),asa1FileBinary(n.Name),asa1FileOptional(x.Identity.StreamType),asa1FileBinary(n.RawName),asa1FilePresent(x.LogicalSize),asa1FilePresent(x.AllocatedSize))
    }
    for i,x:=range v.Warnings{
        a.row(asa1FileWarningChild,ordinal,kind,int64(i+1),asa1FilePresent(x.Code),asa1FileOptional(x.Detail))
    }
    return a.addSecurity(ordinal,kind,p)
}
func(a *asa1FileChildAccumulator)finish()asa1FileChildEvidence{
    var out asa1FileChildEvidence
    for i,h:=range a.hashes{out[i].Rows=a.counts[i];copy(out[i].Commitment[:],h.Sum(nil))}
    return out
}
var asa1FileChildReadbacks=[asa1FileChildKinds]struct{sql string;fields int;vector bool}{
    {`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
      h.state,h.bytes_hashed::text,encode(h.md5,'hex'),encode(h.sha1,'hex'),encode(h.sha256,'hex'),h.reason_code,h.detail
      FROM fi.source_record sr JOIN fi.content_hash_observation h USING(source_record_id)
      WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,7,false},
    {`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
      p.state,p.bytes_observed::text,encode(p.prefix_bytes,'hex'),p.reason_code,p.detail
      FROM fi.source_record sr JOIN fi.content_prefix_observation p USING(source_record_id)
      WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,5,false},
    {`SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
      i.state,i.reason_code FROM fi.source_record sr JOIN fi.stream_inventory i USING(source_record_id)
      WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal`,2,false},
    {`SELECT sr.record_ordinal::bigint,sr.record_kind,s.stream_ordinal::bigint,
      s.kind,encode(s.name_utf16le,'hex'),s.stream_type,encode(s.raw_name_utf16le,'hex'),s.logical_size::text,s.allocated_size::text
      FROM fi.source_record sr JOIN fi.stream_observation s USING(source_record_id)
      WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,s.stream_ordinal`,6,true},
    {`SELECT sr.record_ordinal::bigint,sr.record_kind,w.warning_ordinal::bigint,w.code,w.detail
      FROM fi.source_record sr JOIN fi.observation_warning w USING(source_record_id)
      WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,w.warning_ordinal`,2,true},
    {asa1FileReparseSQL,10,false},
    {asa1FileDACLSQL,11,false},
    {asa1FileSACLSQL,9,false},
    {asa1FileAccessACESQL,10,true},
    {asa1FileAuditACESQL,10,true},
}
func verifyASA1FileChildrenSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt string,e asa1FileChildEvidence)error{
    if ctx==nil||tx==nil||batchID<1{return errors.New("ASA-1 B File children: invalid input")}
    for i,q:=range asa1FileChildReadbacks{
        if err:=verifyASA1FileChildRows(ctx,tx,batchID,receipt,asa1FileChildDomains[i],q.sql,q.fields,q.vector,e[i]);err!=nil{return err}
    }
    return nil
}
func verifyASA1FileChildRows(ctx context.Context,tx pgx.Tx,batchID int64,receipt,domain,query string,nFields int,vector bool,e asa1RawUSNEvidence)error{
    if e.Rows<0||e.Commitment==([32]byte{}){return errors.New("ASA-1 B File children: missing evidence")}
    rows,err:=tx.Query(ctx,query,batchID);if err!=nil{return err};defer rows.Close()
    h:=sha256.New();asa1MetadataDomain(h,domain,receipt)
    var ordinal,child,last,index,count int64
    var kind string
    fields:=make([]*string,nFields)
    args:=[]any{&ordinal,&kind,&child}
    for i:=range fields{args=append(args,&fields[i])}
    for rows.Next(){
        if err=rows.Scan(args...);err!=nil{return err}
        if ordinal<1||ordinal<last||count>=e.Rows||(kind!="FileObservation"&&kind!="USNSelectiveObservation"){
            return fmt.Errorf("ASA-1 B %s: wrong source relationship",domain)
        }
        if vector{
            if ordinal!=last{index=0}
            if child!=index+1{return fmt.Errorf("ASA-1 B %s: wrong child order",domain)}
        }else if ordinal==last||child!=0{return fmt.Errorf("ASA-1 B %s: duplicate parent",domain)}
        asa1HashFileChild(h,ordinal,kind,child,fields)
        last,index=ordinal,child;count++
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){return fmt.Errorf("ASA-1 B %s: exact committed children differ",domain)}
    return nil
}
