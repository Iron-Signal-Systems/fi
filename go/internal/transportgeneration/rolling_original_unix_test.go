// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package transportgeneration

import (
    "bytes"
    "os"
    "path/filepath"
    "testing"
    "time"
)

func TestRollingOriginalCustodyIndependentRetryAndConflict(t *testing.T){
    const sourceID="iss-fs-01.iss.local"
    root,issuer,leaf,key,crl,source:=testGenerationReceiveTrust(t,sourceID)
    cfg:=ReceiveConfig{Root:root,BatchIssuer:issuer,BatchCRL:crl,Source:source,CurrentTime:time.Now(),MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20}
    data:=[]byte("{\"record\":1}\n")
    manifest:=[]byte("{\"batch\":\"a\"}\n")
    a:=BatchInventoryEntry{BatchID:"a",DataBytes:uint64(len(data)),DataSHA256:rollingSHA(data),ManifestBytes:uint64(len(manifest)),ManifestSHA256:rollingSHA(manifest)}
    b:=a;b.BatchID="b"
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    makeStore:=func(envelope string,entries ...BatchInventoryEntry)*RollingOriginalStore{
        t.Helper()
        signed,err:=SignBatchInventory(BatchInventory{Version:BatchInventoryVersion,SourceID:sourceID,EnvelopeID:envelope,Batches:entries},leaf,key)
        if err!=nil{t.Fatal(err)}
        verified,err:=VerifyBatchInventory(signed,cfg,1<<16,1<<16)
        if err!=nil{t.Fatal(err)}
        s,err:=NewRollingOriginalStore(dir,verified)
        if err!=nil{t.Fatal(err)}
        return s
    }
    frame:=func(entry BatchInventoryEntry,p []byte)[]byte{
        t.Helper()
        var w bytes.Buffer
        if err:=WriteRollingBatchFrame(&w,entry,bytes.NewReader(manifest),bytes.NewReader(p),1<<20);err!=nil{t.Fatal(err)}
        return w.Bytes()
    }
    store:=makeStore("first",a,b)
    first,err:=store.Receive(bytes.NewReader(frame(a,data)),1<<20,4)
    if err!=nil{t.Fatal(err)}
    target:=filepath.Join(dir,rollingBatchObjectName(sourceID,"a"))
    if p,err:=os.ReadFile(filepath.Join(target,"data.jsonl"));err!=nil||!bytes.Equal(p,data){t.Fatalf("original data: %v",err)}
    broken:=frame(b,data)
    if _,err=store.Receive(bytes.NewReader(broken[:len(broken)-1]),1<<20,4);err==nil{t.Fatal("interrupted batch accepted")}
    if _,err=os.Stat(filepath.Join(dir,rollingBatchObjectName(sourceID,"b")));!os.IsNotExist(err){t.Fatal("failed batch published")}
    // Reopen with fresh signed envelope. Stable original identity survives.
    retry:=makeStore("retry",a)
    got,err:=retry.Receive(bytes.NewReader(frame(a,data)),1<<20,1)
    if err!=nil||got!=first{t.Fatalf("exact retry did not preserve original receipt: %v",err)}
    changed:=[]byte("{\"record\":2}\n")
    conflict:=a;conflict.DataSHA256=rollingSHA(changed)
    if _,err=makeStore("conflict",conflict).Receive(bytes.NewReader(frame(conflict,changed)),1<<20,1);err==nil{t.Fatal("conflicting stable identity accepted")}
    if p,err:=os.ReadFile(filepath.Join(target,"data.jsonl"));err!=nil||!bytes.Equal(p,data){t.Fatal("original overwritten")}
    entries,err:=os.ReadDir(dir)
    if err!=nil{t.Fatal(err)}
    for _,e:=range entries{if e.Name()[0]=='.'{t.Fatalf("provisional object leaked: %s",e.Name())}}
    // Same-size corruption of a retained artifact cannot authorize a retry.
    path:=filepath.Join(target,"data.jsonl")
    if err=os.Chmod(path,0600);err!=nil{t.Fatal(err)}
    if err=os.WriteFile(path,changed,0600);err!=nil{t.Fatal(err)}
    if err=os.Chmod(path,0400);err!=nil{t.Fatal(err)}
    if _,err=retry.Receive(bytes.NewReader(frame(a,data)),1<<20,4);err==nil{t.Fatal("corrupted original reused")}
}
