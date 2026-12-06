//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import (
    "bytes"
    "encoding/json"
    "reflect"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func c1USNPreparationFixture(t *testing.T,kind,scope,at string,value any)[]byte{
    t.Helper()
    payload,err:=json.Marshal(value)
    if err!=nil{t.Fatal(err)}
    raw,err:=json.Marshal(spool.Record{Version:SpoolRecordVersion,RecordKind:kind,ScopeID:scope,WrittenAt:at,Payload:payload})
    if err!=nil{t.Fatal(err)}
    return append(raw,'\n')
}
func TestC1USNSinglePassPreparation(t *testing.T){
    capture:=testUSNScopedCapturePayload()
    header:=testOriginalVolumeSourceHeader(t)
    change:=usnVolumeChangePayload{Version:header.Version,CaptureScopeID:header.CaptureScopeID,
        JournalID:header.JournalID,StartUSN:header.StartUSN,NextUSN:header.NextUSN,
        SourceBatchSHA256:header.SourceBatchSHA256,SourceRecordCount:header.SourceRecordCount,
        RecordOrdinal:0,Change:capture.Included[0].Source}
    selective:=testUSNSelectiveSourceOutcome()
    for _,test:=range []struct{kind,scope string;value any}{
        {"USNScopedCapture",capture.GovernedScopeID,capture},
        {"USNVolumeHeader",header.CaptureScopeID,header},
        {"USNVolumeChange",header.CaptureScopeID,change},
        {"USNSelectiveObservation",selective.GovernedScopeID,selective},
    }{
        t.Run(test.kind,func(t *testing.T){
            raw:=c1USNPreparationFixture(t,test.kind,test.scope,header.ObservedAt,test.value)
            source,_,selected,err:=privateC1PrepareFileOnce(raw,test.kind,spoolDispatchUSN)
            if err!=nil||selected{t.Fatalf("USN preparation: %v",err)}
            original,err:=prepareOwnedSourceRecord(raw)
            if err!=nil{t.Fatal(err)}
            if source.RecordDigest!=original.RecordDigest||!bytes.Equal(source.Record.Payload,original.Record.Payload){t.Fatal("signed record changed")}
            offset:=bytes.Index(raw,source.Record.Payload)
            if offset<0||&source.Record.Payload[0]!=&raw[offset]{t.Fatal("canonical payload copied")}
            switch test.kind{
            case "USNScopedCapture":
                if source.privateC1ValidatedUSNScoped==nil{t.Fatal("missing prepared scoped capture")}
                p,err:=c1ScopedPayloadForProjection(source)
                if err!=nil||!reflect.DeepEqual(p,capture){t.Fatalf("scoped capture changed: %v",err)}
                fallback,err:=c1ScopedPayloadForProjection(original)
                if err!=nil||!reflect.DeepEqual(p,fallback){t.Fatal("scoped fallback differs")}
                source.Record.ScopeID="wrong"
                if _,err=c1ScopedPayloadForProjection(source);err==nil{t.Fatal("changed scoped identity admitted")}
            case "USNVolumeHeader":
                if source.privateC1ValidatedUSNHeader==nil||!reflect.DeepEqual(*source.privateC1ValidatedUSNHeader,header){t.Fatal("header changed")}
            case "USNVolumeChange":
                expected,err:=prepareUSNVolumeNative(change)
                if err!=nil{t.Fatal(err)}
                if source.privateC1ValidatedUSNChange==nil||!reflect.DeepEqual(*source.privateC1ValidatedUSNChange,expected){t.Fatal("native event changed")}
                if !source.privateC1ValidatedUSNChange.nativeInterval||source.privateC1ValidatedUSNChange.sourceRecordID!=0||source.privateC1ValidatedUSNChange.sourceID!=""{t.Fatal("CPU preparation fabricated SQL authority")}
            case "USNSelectiveObservation":
                if source.privateC1ValidatedUSNSelective==nil{t.Fatal("missing prepared selective outcome")}
                p,err:=c1SelectivePayloadForProjection(source)
                if err!=nil||p.proof!=nil||!reflect.DeepEqual(p.value,selective){t.Fatalf("unavailable outcome changed: %v",err)}
                fallback,err:=c1SelectivePayloadForProjection(original)
                if err!=nil||!reflect.DeepEqual(p,fallback){t.Fatal("strict fallback differs")}
                source.Record.ScopeID="wrong"
                if _,err=c1SelectivePayloadForProjection(source);err==nil{t.Fatal("changed scope admitted")}
            }
            invalid:=c1USNPreparationFixture(t,test.kind,"wrong-scope",header.ObservedAt,test.value)
            if _,err:=privateC1PrepareUSNOnce(invalid,test.kind);err==nil{t.Fatal("invalid evidence admitted")}
        })
    }
}

func TestC1ScopedPreparationRejectsCorruptedOriginalDigest(t *testing.T){
    capture:=testUSNScopedCapturePayload()
    capture.Included[0].Source.ReasonRaw="512"
    raw:=c1USNPreparationFixture(t,"USNScopedCapture",capture.GovernedScopeID,capture.CapturedAt,capture)
    source,_,_,err:=privateC1PrepareFileOnce(raw,"USNScopedCapture",spoolDispatchUSN)
    if err==nil||source.privateC1ValidatedUSNScoped!=nil{t.Fatal("corrupt original admitted to SQL lane")}
}
