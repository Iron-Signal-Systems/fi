// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "bytes"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestBufferedWriterDurableBoundary(t *testing.T){
    dir:=filepath.Join(t.TempDir(),"spool")
    w,err:=NewWriter(dir,1024,CollectorIdentity{ExecutablePath:"CI",ExecutableSHA256:strings.Repeat("a",64)})
    if err!=nil{t.Fatal(err)}
    for i:=0;i<128;i++{
        if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
    }
    if w.buffer==nil||w.buffer.Buffered()==0{t.Fatal("small writes were not coalesced")}
    info,err:=os.Stat(w.openPath)
    if err!=nil{t.Fatal(err)}
    if info.Size()!=0{t.Fatalf("expected buffered open data, got %d bytes",info.Size())}
    if err:=w.Flush();err!=nil{t.Fatal(err)}
    batches:=w.FinalizedBatches()
    if len(batches)!=1{t.Fatalf("unexpected published batches %d",len(batches))}
    v,err:=VerifyManifest(batches[0].ManifestPath)
    if err!=nil||!v.Verified||v.Manifest.RecordCount!=128{t.Fatalf("durable checkpoint: %+v %v",v,err)}
    if err:=w.Append("Fixture","scope",map[string]int{"i":128});err!=nil{t.Fatal(err)}
    path:=w.openPath
    if err:=w.Abandon();err!=nil{t.Fatal(err)}
    raw,err:=os.ReadFile(path)
    if err!=nil||!bytes.Contains(raw,[]byte(`"i":128`)){t.Fatalf("abandoned open work lost: %v",err)}
    if len(w.FinalizedBatches())!=1{t.Fatal("abandoned work published")}
}

func TestBufferedWriterFailedFlushCannotPublish(t *testing.T){
    dir:=filepath.Join(t.TempDir(),"spool")
    w,err:=NewWriter(dir,1024,CollectorIdentity{ExecutablePath:"CI",ExecutableSHA256:strings.Repeat("a",64)})
    if err!=nil{t.Fatal(err)}
    if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
    if err:=w.file.Close();err!=nil{t.Fatal(err)}
    if err:=w.Flush();err==nil{t.Fatal("failed write was accepted")}
    if len(w.FinalizedBatches())!=0{t.Fatal("failed flush published")}
    manifests,err:=filepath.Glob(filepath.Join(dir,"*.manifest.json"))
    if err!=nil||len(manifests)!=0{t.Fatalf("failed flush visible: %v %v",manifests,err)}
    _=w.Abandon()
}
