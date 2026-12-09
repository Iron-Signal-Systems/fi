//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

// Only fully validated source observations can receive this proof. The
// regular ingest path never fabricates a reuse marker from a row counter.
func validateSourceFileObservation(value ntfs.Observation) (*validatedSourceFileObservation,error) {
    descriptors,err:=ntfs.ValidateObservationWithDescriptors(value)
    if err!=nil{
        return nil,fmt.Errorf("C1 original source validation: %w",err)
    }
    return &validatedSourceFileObservation{observation:value,descriptors:&descriptors},nil
}

// Bind one original source validation proof to its exact signed SQL identity.
// The normal File bulk projector consumes the same validated observation.
func fileBulkRecordFromValidatedSource(
    sourceID string,sourceRecordID,ordinal int64,
    proof *validatedSourceFileObservation,
    hashes *records.ContentHashObservation,recordBytes int64,
)(fileObservationBulkRecord,error){
    if sourceID==""||sourceRecordID<=0||ordinal<=0||proof==nil||recordBytes<=0 {
        return fileObservationBulkRecord{},errors.New("FI C1 File: original signed identity and validated source required")
    }
    return fileObservationBulkRecord{
        sourceID:sourceID,sourceRecordID:sourceRecordID,ordinal:ordinal,
        value:proof.observation,hashes:hashes,bytes:recordBytes,
        validatedSource:proof,
    },nil
}

var c1FileEnvelopePrefix=[]byte(`{"version":"fi-spool-record/0.1","record_kind":"FileObservation","scope_id":`)
var c1BaselineEnvelopePrefix=[]byte(`{"version":"fi-spool-record/0.1","record_kind":"ServerBaselineObservation","scope_id":`)

// Canonical emitter header fields are short JSON strings. Only admit the
// exact emitted order and unescaped strings here. Escaped or noncanonical
// records keep the established strict envelope decoder.
func c1FileHeaderString(raw []byte)(string,[]byte,bool){
    if len(raw)<2||raw[0]!='"'{return "",nil,false}
    end:=bytes.IndexByte(raw[1:],'"')
    if end<0{return "",nil,false}
    end++
    if bytes.IndexByte(raw[1:end],'\\')>=0{return "",nil,false}
    var value string
    if err:=json.Unmarshal(raw[:end+1],&value);err!=nil{return "",nil,false}
    return value,raw[end+1:],true
}

// Native C1's canonical File path consumes the owned signed bytes once:
// decode the small header, then the exact typed payload directly. There is
// no RawMessage allocation or second full-payload JSON traversal. On unusual
// envelope layout retain the original strict decoder and acceptance semantics.
func tryPrepareC1FileOnce(raw []byte)(SourceRecord,fileObservationPayload,bool){
    var value fileObservationPayload
    source,ok:=tryPrepareC1TypedEnvelope(raw,c1FileEnvelopePrefix,"FileObservation",&value)
    if !ok{return SourceRecord{},fileObservationPayload{},false}
    return source,value,true
}

// Shared canonical envelope reader. The typed destination is owned by the
// preparation worker. The raw payload aliases only the immutable signed
// record, never the block reader's reusable buffer.
func tryPrepareC1TypedEnvelope(raw,prefix []byte,kind string,value any)(SourceRecord,bool){
    var empty SourceRecord
    if len(raw)<=len(prefix)+2||
        !bytes.HasPrefix(raw,prefix)||raw[len(raw)-1]!='\n'||
        raw[len(raw)-2]!='}'||bytes.IndexByte(raw[:len(raw)-1],'\n')>=0{
        return empty,false
    }
    scope,rest,ok:=c1FileHeaderString(raw[len(prefix):])
    if !ok||scope==""||!bytes.HasPrefix(rest,securityWrittenAtKey){return empty,false}
    written,rest,ok:=c1FileHeaderString(rest[len(securityWrittenAtKey):])
    if !ok||written==""||!bytes.HasPrefix(rest,securityPayloadKey){return empty,false}
    rest=rest[len(securityPayloadKey):]
    if len(rest)<4||rest[0]!='{'||rest[len(rest)-3]!='}'{return empty,false}
    payload:=rest[:len(rest)-2]
    if err:=decodeStrictPayload(json.RawMessage(payload),value);err!=nil{return empty,false}
    at,err:=time.Parse(time.RFC3339Nano,written)
    if err!=nil{return empty,false}
    digest:=sha256.Sum256(raw)
    return SourceRecord{
        Record:spool.Record{Version:SpoolRecordVersion,RecordKind:kind,
            ScopeID:scope,WrittenAt:written,Payload:json.RawMessage(payload)},
        RawRecordBytes:raw,RecordBytes:len(raw),RecordDigest:digest,
        RecordSHA256:hex.EncodeToString(digest[:]),WrittenAtUTC:at.UTC(),
    },true
}

func privateC1PrepareBaselineOnce(raw []byte)(SourceRecord,error){
    var value serverBaselineObservationPayload
    source,fast:=tryPrepareC1TypedEnvelope(raw,c1BaselineEnvelopePrefix,"ServerBaselineObservation",&value)
    if !fast{
        var err error
        source,err=prepareOwnedSourceRecord(raw)
        if err!=nil{return SourceRecord{},err}
        if source.Record.RecordKind!="ServerBaselineObservation"{
            return SourceRecord{},errors.New("FI C1 baseline kind changed after decode")
        }
        // A declined fast-path decode may have partially populated value.
        // Start fresh before the original strict fallback.
        value=serverBaselineObservationPayload{}
        if err=decodeStrictPayload(source.Record.Payload,&value);err!=nil{
            return SourceRecord{},projectionDecodeError(source.Record.RecordKind,err)
        }
    }
    if err:=validateServerBaselineObservation(source.Record.ScopeID,value);err!=nil{
        return SourceRecord{},projectionValidationError(source.Record.RecordKind,err)
    }
    source.privateC1ValidatedBaseline=&value
    return source,nil
}

// Prepare on the existing adaptive P5 lane, before a SQL job or transaction
// is admitted. File and ServerBaseline use one typed decode; other kinds retain their existing path.
func privateC1PrepareFileOnce(raw []byte,kind string,family spoolDispatchFamily)(
    SourceRecord,securityBulkRecord,bool,error,
){
    if family==spoolDispatchUSN{
        switch kind{
        case "USNScopedCapture","USNVolumeHeader","USNVolumeChange","USNSelectiveObservation","USNCustodyExclusion":
            source,err:=privateC1PrepareUSNOnce(raw,kind)
            return source,securityBulkRecord{},false,err
        }
    }
    if kind=="ServerBaselineObservation"&&family==spoolDispatchOther{
        source,err:=privateC1PrepareBaselineOnce(raw)
        return source,securityBulkRecord{},false,err
    }
    if kind!="FileObservation"||family!=spoolDispatchFile{
        return privateHeaderFirstPrepare(raw,kind,family)
    }
    var emptySecurity securityBulkRecord
    source,value,fast:=tryPrepareC1FileOnce(raw)
    if !fast{
        var err error
        source,err=prepareOwnedSourceRecord(raw)
        if err!=nil{return SourceRecord{},emptySecurity,false,err}
        if source.Record.RecordKind!=kind{return SourceRecord{},emptySecurity,false,errors.New("FI C1 File kind changed after decode")}
        if err=decodeStrictPayload(source.Record.Payload,&value);err!=nil{
            return SourceRecord{},emptySecurity,false,projectionDecodeError(kind,err)
        }
    }
    value.NTFS.ContentHashes=&value.ContentHashes
    proof,err:=validateSourceFileObservation(value.NTFS)
    if err!=nil{return SourceRecord{},emptySecurity,false,projectionValidationError(kind,err)}
    if proof.observation.GovernedRoot.ScopeID!=source.Record.ScopeID{
        return SourceRecord{},emptySecurity,false,errors.New("FI C1 File governed-root scope differs from signed source")
    }
    source.privateC1ValidatedFile=proof
    return source,emptySecurity,false,nil
}
