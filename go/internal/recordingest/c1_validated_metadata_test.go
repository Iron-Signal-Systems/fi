// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "reflect"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
    "github.com/jackc/pgx/v5/pgtype"
)

func TestC1ValidatedMetadataMatchesReference(t *testing.T){
    p,err:=backlogFileObservation(1,"2026-12-06T00:00:00.123456789Z")
    if err!=nil{t.Fatal(err)}
    v:=p.NTFS
    v.Metadata.LogicalSize="18446744073709551615"
    v.Metadata.AllocatedSize="9223372036854775808"
    v.Metadata.RawAttributes="4294967295"
    m,err:=records.ValidateMetadataObservationValues(v.Metadata)
    if err!=nil{t.Fatal(err)}
    at,err:=records.ValidateObservedAtValue(v.ObservedAt)
    if err!=nil{t.Fatal(err)}
    proof:=&ntfs.ValidatedDescriptors{Metadata:m,ObservedAt:at,MetadataValidated:true}
    a,ref,err:=prepareFileBulkMetadata(42,v,nil)
    if err!=nil{t.Fatal(err)}
    b,got,err:=prepareFileBulkMetadata(42,v,proof)
    if err!=nil{t.Fatal(err)}
    if !a.Equal(b)||!reflect.DeepEqual(ref,got){t.Fatalf("metadata projection changed: %v / %v",ref,got)}
    proof.Metadata.LinkCount=1<<32
    if _,_,err:=prepareFileBulkMetadata(42,v,proof);err==nil{t.Fatal("SQL uint32 bound bypassed")}
}

func TestC1ValidatedHashCountMatchesReference(t *testing.T){
    for _,v:=range []records.ContentHashObservation{
        {State:records.ContentHashPresent,BytesHashed:"18446744073709551615",MD5:strings.Repeat("a",32),SHA1:strings.Repeat("b",40),SHA256:strings.Repeat("c",64)},
        {State:records.ContentHashPresent,BytesHashed:"0",MD5:strings.Repeat("0",32),SHA1:strings.Repeat("0",40),SHA256:strings.Repeat("0",64)},
        {State:records.ContentHashNotApplicable},
        {State:records.ContentHashError,ReasonCode:"ReadFailed"},
    }{
        count,err:=records.ValidateContentHashObservationValues(v)
        if err!=nil{t.Fatal(err)}
        a,b:=newContentHashCopyState(),newContentHashCopyState()
        ctxA:=context.WithValue(context.Background(),contentHashCopyContextKey{},a)
        ctxB:=context.WithValue(context.Background(),contentHashCopyContextKey{},b)
        if err:=projectContentHashes(ctxA,nil,42,v);err!=nil{t.Fatal(err)}
        if err:=projectContentHashesWithProof(ctxB,nil,42,v,&ntfs.ValidatedDescriptors{HashBytes:count,HashCountValidated:true});err!=nil{t.Fatal(err)}
        if !reflect.DeepEqual(a.rows,b.rows){t.Fatalf("hash evidence differs: %v / %v",a.rows,b.rows)}
        if v.State==records.ContentHashPresent{
            if got:=b.rows[0][2].(pgtype.Numeric).Int.Uint64();got!=count{t.Fatal("unsigned byte count changed")}
        }else if b.rows[0][2]!=nil{t.Fatal("nonpresent hash fabricated byte count")}
    }
}
