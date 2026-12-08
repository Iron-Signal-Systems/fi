// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import (
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "io"
    "testing"
)

func TestRollingBatchFrameIndependentAndBounded(t *testing.T){
    data:=bytes.Repeat([]byte("{\"record\":123}\n"),30000)
    manifest:=[]byte("{\"batch\":\"a\"}\n")
    digest:=func(p []byte)string{h:=sha256.Sum256(p);return hex.EncodeToString(h[:])}
    a:=BatchInventoryEntry{BatchID:"a",DataBytes:uint64(len(data)),DataSHA256:digest(data),ManifestBytes:uint64(len(manifest)),ManifestSHA256:digest(manifest)}
    b:=a;b.BatchID="b"
    v:=&VerifiedBatchInventory{entries:map[string]BatchInventoryEntry{"a":a,"b":b}}
    const limit=1<<20
    var first,second bytes.Buffer
    if err:=WriteRollingBatchFrame(&first,a,bytes.NewReader(manifest),bytes.NewReader(data),limit);err!=nil{t.Fatal(err)}
    if err:=WriteRollingBatchFrame(&second,b,bytes.NewReader(manifest),bytes.NewReader(data),limit);err!=nil{t.Fatal(err)}
    wire:=append(append([]byte(nil),first.Bytes()...),second.Bytes()...)
    for _,concurrency:=range []int{1,4}{
        r:=bytes.NewReader(wire)
        var m,d bytes.Buffer
        got,err:=v.ReadRollingBatchFrame(r,&m,&d,limit,concurrency)
        if err!=nil||got!=a||!bytes.Equal(m.Bytes(),manifest)||!bytes.Equal(d.Bytes(),data){t.Fatalf("first batch: %v",err)}
        if r.Len()!=second.Len(){t.Fatal("read consumed next independent frame")}
        got,err=v.ReadRollingBatchFrame(r,io.Discard,io.Discard,limit,concurrency)
        if err!=nil||got!=b||r.Len()!=0{t.Fatalf("second batch: %v",err)}
    }
    // A later truncated batch cannot invalidate the completed first frame.
    interrupted:=bytes.NewReader(wire[:first.Len()+second.Len()-1])
    if _,err:=v.ReadRollingBatchFrame(interrupted,io.Discard,io.Discard,limit,4);err!=nil{t.Fatal(err)}
    if _,err:=v.ReadRollingBatchFrame(interrupted,io.Discard,io.Discard,limit,4);err==nil{t.Fatal("truncated second batch accepted")}
    for _,n:=range []int{0,8,first.Len()-1}{
        if _,err:=v.ReadRollingBatchFrame(bytes.NewReader(first.Bytes()[:n]),io.Discard,io.Discard,limit,4);err==nil{t.Fatalf("truncation %d accepted",n)}
    }
    changed:=append([]byte(nil),first.Bytes()...)
    changed[10]^=1 // first manifest byte
    if _,err:=v.ReadRollingBatchFrame(bytes.NewReader(changed),io.Discard,io.Discard,limit,4);err==nil{t.Fatal("manifest corruption accepted")}
    wrong:=a;wrong.DataSHA256=digest([]byte("wrong"))
    mismatch:=&VerifiedBatchInventory{entries:map[string]BatchInventoryEntry{"a":wrong}}
    if _,err:=mismatch.ReadRollingBatchFrame(bytes.NewReader(first.Bytes()),io.Discard,io.Discard,limit,4);err==nil{t.Fatal("decoded data mismatch accepted")}
    if _,err:=v.ReadRollingBatchFrame(bytes.NewReader(first.Bytes()),io.Discard,io.Discard,4,4);err==nil{t.Fatal("encoded limit bypassed")}
    if err:=WriteRollingBatchFrame(io.Discard,a,bytes.NewReader(manifest),bytes.NewReader(data),4);err==nil{t.Fatal("sender limit bypassed")}
    if err:=WriteRollingBatchFrame(io.Discard,wrong,bytes.NewReader(manifest),bytes.NewReader(data),limit);err==nil{t.Fatal("sender source mutation accepted")}
}

func TestRollingBatchFrameInlineConsumer(t *testing.T){
    data:=[]byte("{\"record\":1}\n")
    manifest:=[]byte("{\"batch\":\"a\"}\n")
    digest:=func(p []byte)string{h:=sha256.Sum256(p);return hex.EncodeToString(h[:])}
    a:=BatchInventoryEntry{BatchID:"a",DataBytes:uint64(len(data)),DataSHA256:digest(data),ManifestBytes:uint64(len(manifest)),ManifestSHA256:digest(manifest)}
    v:=&VerifiedBatchInventory{entries:map[string]BatchInventoryEntry{"a":a}}
    var wire bytes.Buffer
    if err:=WriteRollingBatchFrame(&wire,a,bytes.NewReader(manifest),bytes.NewReader(data),1<<20);err!=nil{t.Fatal(err)}
    var m,d bytes.Buffer
    calls:=0
    consume:=func(entry BatchInventoryEntry,isManifest bool,r io.Reader)error{
        calls++
        got,err:=io.ReadAll(r)
        if err!=nil{return err}
        want:=data
        if isManifest{want=manifest}
        if entry!=a||!bytes.Equal(got,want){t.Fatal("consumer did not receive exact original")}
        return nil
    }
    got,err:=v.ReadRollingBatchFrameArtifacts(bytes.NewReader(wire.Bytes()),&m,&d,1<<20,4,consume)
    if err!=nil||got!=a||calls!=2||!bytes.Equal(m.Bytes(),manifest)||!bytes.Equal(d.Bytes(),data){t.Fatalf("inline consumer: %v",err)}
    if _,err=v.ReadRollingBatchFrameArtifacts(bytes.NewReader(wire.Bytes()),io.Discard,io.Discard,1<<20,1,func(BatchInventoryEntry,bool,io.Reader)error{return nil});err==nil{t.Fatal("partial consumer accepted")}
}
