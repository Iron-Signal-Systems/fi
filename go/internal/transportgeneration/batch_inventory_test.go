// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import(
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "io"
    "strings"
    "testing"
    "time"
)

func TestBatchInventoryIndependentArtifactAuthorization(t *testing.T){
    const sourceID="iss-fs-01.iss.local"
    root,issuer,leaf,key,crl,source:=testGenerationReceiveTrust(t,sourceID)
    cfg:=ReceiveConfig{Root:root,BatchIssuer:issuer,BatchCRL:crl,Source:source,CurrentTime:time.Now(),MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20}
    data,manifest:=[]byte("{\"record\":1}\n"),[]byte("{\"batch\":\"a\"}\n")
    hash:=func(b []byte)string{h:=sha256.Sum256(b);return hex.EncodeToString(h[:])}
    a:=BatchInventoryEntry{BatchID:"a",DataBytes:uint64(len(data)),DataSHA256:hash(data),ManifestBytes:uint64(len(manifest)),ManifestSHA256:hash(manifest)}
    b:=a
    b.BatchID="b"
    v:=BatchInventory{Version:BatchInventoryVersion,SourceID:sourceID,EnvelopeID:"envelope-1",Batches:[]BatchInventoryEntry{a,b}}
    signed,err:=SignBatchInventory(v,leaf,key)
    if err!=nil{t.Fatal(err)}
    verified,err:=VerifyBatchInventory(signed,cfg,1<<16,1<<16)
    if err!=nil{t.Fatal(err)}
    // Batch a does not depend on receipt of batch b.
    var dataOut,manifestOut bytes.Buffer
    got,err:=verified.VerifyBatchArtifacts("a",bytes.NewReader(data),bytes.NewReader(manifest),&dataOut,&manifestOut)
    if err!=nil||got!=a||!bytes.Equal(data,dataOut.Bytes())||!bytes.Equal(manifest,manifestOut.Bytes()){t.Fatalf("exact batch failed: %v",err)}
    for _,tc:=range []struct{name,id string;data,manifest []byte}{
        {"unknown","unknown",data,manifest},
        {"truncated","a",data[:len(data)-1],manifest},
        {"extra","a",append(append([]byte(nil),data...),0),manifest},
        {"data mutation","a",bytes.Repeat([]byte("x"),len(data)),manifest},
        {"manifest mutation","a",data,bytes.Repeat([]byte("x"),len(manifest))},
    }{
        t.Run(tc.name,func(t *testing.T){if _,err:=verified.VerifyBatchArtifacts(tc.id,bytes.NewReader(tc.data),bytes.NewReader(tc.manifest),io.Discard,io.Discard);err==nil{t.Fatal("invalid batch authorized")}})
    }
    // Mutation after verification cannot change receiver authorization.
    signed.Inventory.Batches[0].DataSHA256=strings.Repeat("0",64)
    if _,err=VerifyBatchInventory(signed,cfg,1<<16,1<<16);err==nil{t.Fatal("mutated signed inventory verified")}
    if _,err=verified.VerifyBatchArtifacts("a",bytes.NewReader(data),bytes.NewReader(manifest),io.Discard,io.Discard);err!=nil{t.Fatal(err)}
    clean,err:=SignBatchInventory(v,leaf,key)
    if err!=nil{t.Fatal(err)}
    if _,err=VerifyBatchInventory(clean,cfg,1,1<<16);err==nil{t.Fatal("oversize batch accepted")}
    denied:=cfg
    denied.Source.BatchSigning.CertificateSHA256=strings.Repeat("0",64)
    if _,err=VerifyBatchInventory(clean,denied,1<<16,1<<16);err==nil{t.Fatal("unenrolled signer accepted")}
    v.Batches=append(v.Batches,a)
    if _,err=SignBatchInventory(v,leaf,key);err==nil{t.Fatal("duplicate batch identity signed")}
}
