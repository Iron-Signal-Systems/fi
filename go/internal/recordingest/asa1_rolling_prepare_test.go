//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "errors"
    "testing"
)

// Validate the existing P5-to-family boundary without inventing collector
// JSON fixtures or replacing the native typed parser. The real retained
// collector corpus will be used for the physical typed preparation test.
func TestASA1RollingPreparedIdentity(t *testing.T){
    raw:=[]byte("original signed bytes\n")
    var line privateParallelLine
    line.raw=raw
    line.ordinal=1
    line.headerKind="USNVolumeChange"
    line.source.RecordBytes=len(raw)
    line.source.RawRecordBytes=raw
    line.source.Record.RecordKind=line.headerKind
    line.source.Record.ScopeID="scope"
    line.source.Record.Version=SpoolRecordVersion
    record,err:=rollingPreparedFromLine(line,1)
    if err!=nil{t.Fatal(err)}
    if record.family!=privateP6USN||record.ordinal!=1{t.Fatal("typed family or ordinal lost")}
    if _,err=record.bindSQLIdentity(0,0);err==nil{t.Fatal("unassigned SQL identity admitted")}
    row,err:=record.bindSQLIdentity(0,42)
    if err!=nil||row.sourceBatchID!=42||row.ordinal!=1{t.Fatalf("bound record: %v",err)}
    if _,err=rollingPreparedFromLine(line,2);err==nil{t.Fatal("wrong signed ordinal admitted")}
    broken:=line
    broken.source.RecordBytes--
    if _,err=rollingPreparedFromLine(broken,1);err==nil{t.Fatal("wrong prepared byte count admitted")}
    broken=line
    broken.source.Record.RecordKind="FileObservation"
    if _,err=rollingPreparedFromLine(broken,1);err==nil{t.Fatal("wrong family admitted")}
    broken=line
    broken.prepareErr=errors.New("typed validator rejected")
    if _,err=rollingPreparedFromLine(broken,1);!errors.Is(err,broken.prepareErr){t.Fatal("typed validation error lost")}
}

func TestASA1NativeKindAdmission(t *testing.T){
    count:=0
    for kind:=range supportedRecordKinds{
        err:=asa1NativeKindAdmission(kind)
        switch kind{
        case "USNReadBoundary","USNObjectObservation":
            if err==nil{t.Fatalf("legacy stateful kind admitted: %s",kind)}
        default:
            if err!=nil{t.Fatalf("reviewed native kind rejected: %s: %v",kind,err)}
            count++
        }
    }
    if count!=19||len(supportedRecordKinds)!=21{t.Fatalf("record-kind review changed: %d/%d",count,len(supportedRecordKinds))}
    if err:=asa1NativeKindAdmission("UnknownFutureKind");err==nil{t.Fatal("unreviewed record admitted")}
}
