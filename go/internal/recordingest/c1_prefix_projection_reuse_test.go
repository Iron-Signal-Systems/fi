// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "reflect"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func TestC1PrefixProjectionReusesValidatedEvidence(t *testing.T){
    for _,v:=range []records.ContentPrefixObservation{
        {State:records.ContentPrefixPresent,BytesObserved:"3",PrefixBase64URL:"AAH_"},
        {State:records.ContentPrefixPresent,BytesObserved:"0"},
        {State:records.ContentPrefixNotApplicable},
        {State:records.ContentPrefixError,ReasonCode:"ReadFailed"},
    }{
        raw,err:=records.ValidateContentPrefixObservationRaw(v)
        if err!=nil{t.Fatal(err)}
        reference:=fileObservationBulkRecord{sourceRecordID:42}
        reference.value.ContentPrefix=&v
        proof:=&validatedSourceFileObservation{observation:reference.value,
            descriptors:&ntfs.ValidatedDescriptors{ContentPrefix:raw,ContentPrefixValidated:true}}
        prepared:=reference
        prepared.validatedSource=proof
        var a,b []any
        if err:=visitFileChildRows(reference,0,func(row []any)error{a=row;return nil});err!=nil{t.Fatal(err)}
        if err:=visitFileChildRows(prepared,0,func(row []any)error{b=row;return nil});err!=nil{t.Fatal(err)}
        if !reflect.DeepEqual(a,b){t.Fatalf("prefix row changed: %v %v",a,b)}
        if v.State==records.ContentPrefixPresent{
            if b[2]!=int16(len(raw))||b[3].([]byte)==nil{t.Fatal("present prefix lost observed byte count")}
        }else if b[2]!=nil||b[3].([]byte)!=nil{
            t.Fatal("nonpresent prefix fabricated binary evidence")
        }
    }
    for _,bad:=range []records.ContentPrefixObservation{
        {State:records.ContentPrefixPresent,BytesObserved:"1",PrefixBase64URL:"AA=="},
        {State:records.ContentPrefixPresent,BytesObserved:"2",PrefixBase64URL:"AA"},
        {State:records.ContentPrefixNotApplicable,PrefixBase64URL:"AA"},
    }{
        if _,_,err:=prepareContentPrefixProjection(bad);err==nil{t.Fatal("invalid prefix accepted")}
    }
}
