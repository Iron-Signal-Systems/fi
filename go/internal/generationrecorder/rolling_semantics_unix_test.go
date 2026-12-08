// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "bytes"
    "encoding/json"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestRollingSemanticGateExactCollectorPair(t *testing.T){
    id:="20260918T160000.000000000Z-0011223344556677"
    data:=[]byte("{\"record\":1}\n{\"record\":2}\n")
    for _,tc:=range []struct{name,hash string;max uint64;want bool}{
        {"exact","",1<<20,true},
        {"manifest data digest mismatch",strings.Repeat("0",64),1<<20,false},
        {"manifest limit","",32,false},
    }{
        t.Run(tc.name,func(t *testing.T){
            manifest:=recorderManifest(id,data,tc.hash)
            raw,err:=json.Marshal(manifest)
            if err!=nil{t.Fatal(err)}
            entry:=transportgeneration.BatchInventoryEntry{BatchID:id,DataBytes:uint64(len(data)),ManifestBytes:uint64(len(raw))}
            original:=transportgeneration.RollingOriginalReceipt{Entry:entry}
            gate:=&rollingSemanticGate{config:Config{MaxManifestBytes:tc.max}}
            m,d:=bytes.NewReader(raw),bytes.NewReader(data)
            if err=gate.consume(entry,true,m);err!=nil{t.Fatal(err)}
            if err=gate.consume(entry,false,d);err!=nil{t.Fatal(err)}
            if m.Len()!=0||d.Len()!=0{t.Fatal("failed semantic gate did not drain original")}
            result,err:=gate.result(original)
            if tc.want{
                if err!=nil||result.Records!=2||result.DataBytes!=uint64(len(data)){t.Fatalf("exact pair failed: %v",err)}
            }else if err==nil||result.Records!=0{t.Fatal("invalid collector semantics accepted")}
        })
    }
}
