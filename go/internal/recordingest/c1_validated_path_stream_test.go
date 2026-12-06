// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "encoding/base64"
    "reflect"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func TestC1ValidatedPathAndStreamEvidence(t *testing.T){
    payload,err:=backlogFileObservation(1,"2026-12-06T00:00:00.000000000Z")
    if err!=nil{t.Fatal(err)}
    v:=payload.NTFS
    root,err:=records.ValidateGovernedRootIdentityRaw(v.GovernedRoot)
    if err!=nil{t.Fatal(err)}
    paths,err:=records.ValidatePathBindingRaw(v.PathBinding)
    if err!=nil{t.Fatal(err)}
    for _,p:=range []struct{encoded string; raw []byte}{
        {v.GovernedRoot.RequestedPathUTF16LEBase64URL,root.Requested},
        {v.GovernedRoot.ResolvedPathUTF16LEBase64URL,root.Resolved},
        {v.PathBinding.RequestedPathUTF16LEBase64URL,paths.Requested},
        {v.PathBinding.ResolvedPathUTF16LEBase64URL,paths.Resolved},
    }{
        want,err:=base64.RawURLEncoding.DecodeString(p.encoded)
        if err!=nil||!reflect.DeepEqual(want,p.raw){t.Fatal("path evidence changed")}
    }
    names,err:=records.ValidateStreamInventoryRaw(v.StreamInventory)
    if err!=nil{t.Fatal(err)}
    if len(names)==0{t.Fatal("fixture lacks stream evidence")}
    ref:=fileObservationBulkRecord{sourceRecordID:42,value:v}
    reused:=ref
    reused.validatedSource=&validatedSourceFileObservation{observation:v,
        descriptors:&ntfs.ValidatedDescriptors{RootPaths:root,FilePaths:paths,
            StreamNames:names,PathsAndStreamsValidated:true}}
    var a,b [][]any
    if err:=visitFileChildRows(ref,3,func(row []any)error{a=append(a,row);return nil});err!=nil{t.Fatal(err)}
    if err:=visitFileChildRows(reused,3,func(row []any)error{b=append(b,row);return nil});err!=nil{t.Fatal(err)}
    if !reflect.DeepEqual(a,b){t.Fatal("validated stream rows differ from reference")}
    reused.validatedSource.descriptors.StreamNames=nil
    if err:=visitFileChildRows(reused,3,func([]any)error{return nil});err==nil{
        t.Fatal("missing stream proof accepted")
    }
    bad:=v.PathBinding
    bad.RequestedPathUTF16LEBase64URL="AA"
    if _,err:=records.ValidatePathBindingRaw(bad);err==nil{t.Fatal("odd UTF16LE byte count accepted")}
}
