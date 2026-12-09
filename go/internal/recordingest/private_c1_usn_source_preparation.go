//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "errors"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

var (
    c1USNExclusionEnvelopePrefix=[]byte(`{"version":"fi-spool-record/0.1","record_kind":"USNCustodyExclusion","scope_id":`)
    c1USNScopedEnvelopePrefix=[]byte(`{"version":"fi-spool-record/0.1","record_kind":"USNScopedCapture","scope_id":`)
    c1USNHeaderEnvelopePrefix=[]byte(`{"version":"fi-spool-record/0.1","record_kind":"USNVolumeHeader","scope_id":`)
    c1USNChangeEnvelopePrefix=[]byte(`{"version":"fi-spool-record/0.1","record_kind":"USNVolumeChange","scope_id":`)
    c1USNSelectiveEnvelopePrefix=[]byte(`{"version":"fi-spool-record/0.1","record_kind":"USNSelectiveObservation","scope_id":`)
)

// Canonical typed decode owns the original record, not the block reader.
// A failed fast path must discard any partially decoded destination.
func c1DecodeTypedUSN[T any](raw,prefix []byte,kind string)(SourceRecord,T,error){
    var value T
    source,ok:=tryPrepareC1TypedEnvelope(raw,prefix,kind,&value)
    if ok{return source,value,nil}
    var empty T
    source,err:=prepareOwnedSourceRecord(raw)
    if err!=nil{return SourceRecord{},empty,err}
    if source.Record.RecordKind!=kind{return SourceRecord{},empty,errors.New("FI C1 USN: source kind changed after decode")}
    value=empty
    if err=decodeStrictPayload(source.Record.Payload,&value);err!=nil{
        return SourceRecord{},empty,projectionDecodeError(kind,err)
    }
    return source,value,nil
}

// Perform source-only checks in P5. No SQL identity, accepted-origin
// decision, or original trigger proof is fabricated in the CPU worker.
func privateC1PrepareUSNOnce(raw []byte,kind string)(SourceRecord,error){
    switch kind{
    case "USNCustodyExclusion":
        source,value,err:=c1DecodeTypedUSN[records.USNCustodyExclusionReceipt](raw,c1USNExclusionEnvelopePrefix,kind)
        if err!=nil{return SourceRecord{},err}
        if value.CaptureScopeID!=source.Record.ScopeID{return SourceRecord{},errors.New("FI C1 USN: exclusion scope mismatch")}
        if err=records.ValidateUSNCustodyExclusionReceipt(value);err!=nil{return SourceRecord{},projectionValidationError(kind,err)}
        source.privateC1ValidatedUSNExclusion=&value
        return source,nil
    case "USNScopedCapture":
        source,value,err:=c1DecodeTypedUSN[usnScopedCapturePayload](raw,c1USNScopedEnvelopePrefix,kind)
        if err!=nil{return SourceRecord{},err}
        if err=validateUSNScopedCapture(source.Record.ScopeID,value);err!=nil{return SourceRecord{},projectionValidationError(kind,err)}
        source.privateC1ValidatedUSNScoped=&value
        return source,nil
    case "USNVolumeHeader":
        source,value,err:=c1DecodeTypedUSN[usnVolumeHeaderPayload](raw,c1USNHeaderEnvelopePrefix,kind)
        if err!=nil{return SourceRecord{},err}
        if err=validateUSNVolumeHeader(source.Record.ScopeID,value);err!=nil{return SourceRecord{},projectionValidationError(kind,err)}
        source.privateC1ValidatedUSNHeader=&value
        return source,nil
    case "USNVolumeChange":
        source,value,err:=c1DecodeTypedUSN[usnVolumeChangePayload](raw,c1USNChangeEnvelopePrefix,kind)
        if err!=nil{return SourceRecord{},err}
        if err=validateUSNVolumeChange(source.Record.ScopeID,value);err!=nil{return SourceRecord{},projectionValidationError(kind,err)}
        native,err:=prepareUSNVolumeNative(value)
        if err!=nil{return SourceRecord{},projectionValidationError(kind,err)}
        source.privateC1ValidatedUSNChange=&native
        return source,nil
    case "USNSelectiveObservation":
        source,value,err:=c1DecodeTypedUSN[usnSelectiveObservationPayload](raw,c1USNSelectiveEnvelopePrefix,kind)
        if err!=nil{return SourceRecord{},err}
        p:=c1PreparedSelective{value:value}
        if err=validateUSNSelectiveObservationWithProof(source.Record.ScopeID,value,&p.proof);err!=nil{return SourceRecord{},projectionValidationError(kind,err)}
        source.privateC1ValidatedUSNSelective=&p
        return source,nil
    default:
        return SourceRecord{},errors.New("FI C1 USN: unsupported typed preparation")
    }
}

func c1SelectivePayloadForProjection(source SourceRecord)(c1PreparedSelective,error){
    var p c1PreparedSelective
    if source.Record.RecordKind!="USNSelectiveObservation"{return p,errors.New("FI C1 USN: selective kind mismatch")}
    if proof:=source.privateC1ValidatedUSNSelective;proof!=nil{
        if proof.value.GovernedScopeID!=source.Record.ScopeID||
            (proof.value.Status=="Observed")!=(proof.proof!=nil){
            return p,errors.New("FI C1 USN: prepared selective identity or status mismatch")
        }
        return *proof,nil
    }
    if err:=decodeStrictPayload(source.Record.Payload,&p.value);err!=nil{return p,err}
    if err:=validateUSNSelectiveObservationWithProof(source.Record.ScopeID,p.value,&p.proof);err!=nil{return p,err}
    return p,nil
}

 // The P5 worker has already validated the full original source digest.
 // Keep strict fallback for historical, standalone and test callers.
func c1ScopedPayloadForProjection(source SourceRecord)(usnScopedCapturePayload,error){
    var v usnScopedCapturePayload
    if source.Record.RecordKind!="USNScopedCapture"{return v,errors.New("FI C1 USN: scoped kind mismatch")}
    if p:=source.privateC1ValidatedUSNScoped;p!=nil{
        if p.GovernedScopeID!=source.Record.ScopeID{return v,errors.New("FI C1 USN: prepared scoped identity mismatch")}
        return *p,nil
    }
    if err:=decodeStrictPayload(source.Record.Payload,&v);err!=nil{return v,err}
    if err:=validateUSNScopedCapture(source.Record.ScopeID,v);err!=nil{return v,err}
    return v,nil
}
