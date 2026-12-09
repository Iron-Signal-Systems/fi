//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "errors"
    "fmt"
    "hash"
    "strconv"
    "time"

    "github.com/jackc/pgx/v5"
)

// Raw USN B proof binds each original source ordinal to all persisted
// event fields and the source_record FK. It is NOT a proof of completeness
// of an entire Windows journal interval or any other typed family.
type asa1RawUSNEvidence struct {
    Rows int64
    Commitment [32]byte
}

type asa1RawUSNAccumulator struct {
    h hash.Hash
    source string
    rows,lastOrdinal int64
}

func newASA1RawUSNAccumulator(receipt,source string)*asa1RawUSNAccumulator{
    a:=&asa1RawUSNAccumulator{h:sha256.New(),source:source}
    asa1RawUSNDomain(a.h,receipt)
    return a
}
func asa1RawUSNDomain(h hash.Hash,receipt string){
    _,_=h.Write([]byte("FI-ASA1-B-USN-RAW/1\x00"))
    asa1HashString(h,receipt)
}

// Field order is part of the versioned proof. Decimal identities stay
// strings, not narrowed signed integers or floating point. Raw filename
// bytes are losslessly hex encoded, never interpreted as Unicode text.
func asa1HashRawUSN(h hash.Hash,ordinal int64,at time.Time,fields [22]string){
    asa1HashInt(h,ordinal)
    asa1HashInt(h,at.UTC().UnixMicro())
    for _,v:=range fields{asa1HashString(h,v)}
}
func(a *asa1RawUSNAccumulator)add(r rollingPreparedRecord)error{
    if r.source.Record.RecordKind!="USNVolumeChange"{return nil}
    if a==nil||a.h==nil||r.ordinal<=a.lastOrdinal||r.source.privateC1ValidatedUSNChange==nil{
        return errors.New("ASA-1 B raw USN: missing original typed event or invalid ordinal")
    }
    // Read original typed payload, NOT A's converted COPY candidate
    // numeric fields, SQL IDs, or projector output. No second JSON decode.
    p:=r.source.privateC1ValidatedUSNChange.payload
    if p.CaptureScopeID!=r.source.Record.ScopeID{return errors.New("ASA-1 B raw USN: scope mismatch")}
    v:=p.Change
    at,err:=time.Parse(time.RFC3339Nano,v.Timestamp)
    if err!=nil{return err}
    name,err:=base64.RawURLEncoding.DecodeString(v.FileNameUTF16LEBase64URL)
    if err!=nil{return err}
    fields:=[22]string{
        a.source,p.CaptureScopeID,p.JournalID,p.StartUSN,p.NextUSN,
        p.SourceBatchSHA256,strconv.Itoa(p.SourceRecordCount),strconv.Itoa(p.RecordOrdinal),
        v.FileIdentity.MethodVersion,v.FileIdentity.FileReferenceNumber,v.FileIdentity.SequenceNumber,
        v.ParentIdentity.MethodVersion,v.ParentIdentity.FileReferenceNumber,v.ParentIdentity.SequenceNumber,
        v.USN,v.MajorVersion,v.MinorVersion,v.ReasonRaw,v.SourceInfoRaw,v.SecurityID,
        v.FileAttributesRaw,hex.EncodeToString(name),
    }
    asa1HashRawUSN(a.h,r.ordinal,at,fields)
    a.lastOrdinal=r.ordinal
    a.rows++
    return nil
}
func(a *asa1RawUSNAccumulator)finish()asa1RawUSNEvidence{
    var e asa1RawUSNEvidence
    e.Rows=a.rows
    copy(e.Commitment[:],a.h.Sum(nil))
    a.h=nil
    return e
}

// Read the canonical public relation, including the normalized readback
// view when installed. Include every raw child associated with this batch,
// even one incorrectly attached to a non-USN source record. A missing,
// extra or misbound child changes the ordinal commitment or row count.
const asa1RawUSNReadbackSQL = `
SELECT sr.record_ordinal::bigint,sr.record_kind,sr.scope_id,c.event_timestamp,
 c.source_id,c.capture_scope_id,c.journal_id::text,c.start_usn::text,c.next_usn::text,
 encode(c.source_batch_sha256,'hex'),c.source_record_count::text,c.change_ordinal::text,
 c.file_identity_method,c.file_reference_number::text,c.file_sequence_number::text,
 c.parent_identity_method,c.parent_reference_number::text,c.parent_sequence_number::text,
 c.usn::text,c.major_version::text,c.minor_version::text,c.reason_raw::text,
 c.source_info_raw::text,c.security_id::text,c.file_attributes_raw::text,encode(c.file_name_utf16le,'hex')
FROM fi.source_record sr
JOIN fi.usn_volume_change c ON c.source_record_id=sr.source_record_id
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`

// Internal constituent, called inside the already checked read-only
// repeatable-read B snapshot. No second SQL snapshot or write.
func verifyASA1RawUSNSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,receipt,source string,e asa1RawUSNEvidence)error{
    if ctx==nil||tx==nil||batchID<1||e.Rows<0||e.Commitment==([32]byte{}){
        return errors.New("ASA-1 B raw USN: incomplete evidence")
    }
    rows,err:=tx.Query(ctx,asa1RawUSNReadbackSQL,batchID)
    if err!=nil{return err}
    defer rows.Close()
    h:=sha256.New()
    asa1RawUSNDomain(h,receipt)
    var count,last int64
    var fields [22]string
    var ordinal int64
    var kind,scope string
    var at time.Time
    args:=make([]any,0,26)
    args=append(args,&ordinal,&kind,&scope,&at)
    for i:=range fields{args=append(args,&fields[i])}
    for rows.Next(){
        if err=rows.Scan(args...);err!=nil{return err}
        if ordinal<=last||count>=e.Rows||kind!="USNVolumeChange"||scope!=fields[1]||fields[0]!=source{
            return fmt.Errorf("ASA-1 B raw USN: unexpected child or relationship at ordinal %d",ordinal)
        }
        asa1HashRawUSN(h,ordinal,at,fields)
        last=ordinal
        count++
    }
    if err=rows.Err();err!=nil{return err}
    if count!=e.Rows||!bytes.Equal(h.Sum(nil),e.Commitment[:]){
        return errors.New("ASA-1 B raw USN: committed typed values differ from original evidence")
    }
    return nil
}
