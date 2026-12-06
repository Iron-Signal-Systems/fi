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
    "reflect"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func c1BaselinePreparationFixture(t *testing.T)[]byte{
    t.Helper()
    const now="2026-12-06T11:00:00.123456789Z"
    file,err:=backlogFileObservation(1,now)
    if err!=nil{t.Fatal(err)}
    v:=file.NTFS.VolumeIdentity
    sum:=sha256.Sum256([]byte("fi-volume-usn-capture/1\x00"+v.MethodVersion+"\x00"+strings.ToLower(v.VolumeGUID)+"\x00"+v.VolumeSerial))
    scope:="volume-"+hex.EncodeToString(sum[:16])
    file.NTFS.GovernedRoot.ScopeID=scope
    p:=serverBaselineObservationPayload{Version:serverBaselineObservationVersion,
        RunID:"baseline-fixture",SourceVolumeScopeID:scope,Root:"C:\\",Evidence:file}
    payload,err:=json.Marshal(p)
    if err!=nil{t.Fatal(err)}
    raw,err:=json.Marshal(spool.Record{Version:SpoolRecordVersion,RecordKind:"ServerBaselineObservation",
        ScopeID:scope,WrittenAt:now,Payload:payload})
    if err!=nil{t.Fatal(err)}
    return append(raw,'\n')
}

func TestC1BaselineSingleDecodeMatchesOriginalProjection(t *testing.T){
    raw:=c1BaselinePreparationFixture(t)
    source,_,selected,err:=privateC1PrepareFileOnce(raw,"ServerBaselineObservation",spoolDispatchOther)
    if err!=nil||selected||source.privateC1ValidatedBaseline==nil{t.Fatalf("baseline preparation: %v",err)}
    original,err:=prepareOwnedSourceRecord(raw)
    if err!=nil{t.Fatal(err)}
    want,err:=c1BaselinePayloadForProjection(original)
    if err!=nil{t.Fatal(err)}
    got,err:=c1BaselinePayloadForProjection(source)
    if err!=nil||!reflect.DeepEqual(want,got){t.Fatalf("prepared payload differs: %v",err)}
    if source.RecordDigest!=original.RecordDigest||source.RecordBytes!=len(raw)||
        !bytes.Equal(source.Record.Payload,original.Record.Payload)||
        &source.RawRecordBytes[0]!=&raw[0]{
        t.Fatal("original signed source identity changed")
    }
    at:=bytes.Index(raw,source.Record.Payload)
    if at<0||&source.Record.Payload[0]!=&raw[at]{t.Fatal("canonical payload copied instead of aliasing owned bytes")}
    source.Record.ScopeID="wrong-scope"
    if _,err=c1BaselinePayloadForProjection(source);err==nil{t.Fatal("prepared scope mismatch admitted")}
}

func TestC1BaselinePreparationRejectsInvalidEvidence(t *testing.T){
    raw:=c1BaselinePreparationFixture(t)
    invalid:=bytes.Replace(raw,[]byte(`"run_id":"baseline-fixture"`),[]byte(`"run_id":""`),1)
    source,err:=privateC1PrepareBaselineOnce(invalid)
    if err==nil||source.privateC1ValidatedBaseline!=nil{t.Fatal("invalid baseline received validation proof")}
}
