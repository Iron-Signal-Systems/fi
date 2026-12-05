// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build freebsd

package transportreceiver

import (
    "bytes"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationready"
)

func TestAcceptedGenerationReclamationExactReadyAndRetry(t *testing.T){
    f:=newGenerationTransactionFixture(t,false)
    f.config.Recorder.VerifiedBatchRoot=t.TempDir()
    if err:=os.Chmod(f.config.Recorder.VerifiedBatchRoot,0700);err!=nil{t.Fatal(err)}
    first,err:=ReceiveGenerationAndAcknowledge(bytes.NewReader(f.transactionBytes),new(bytes.Buffer),f.config)
    if err!=nil{t.Fatal(err)}
    c:=Config{
        GenerationReadyRoot:f.config.ReadyRoot,
        GenerationCustodyRoot:f.config.Custody.RootDir,
        GenerationRecordedRoot:f.config.Recorder.RootDir,
        GenerationVerifiedCacheRoot:f.config.Recorder.VerifiedBatchRoot,
        GenerationSourceNamespaces:f.config.Recorder.SourceNamespaces,
    }
    a:=generationready.Acceptance{SourceID:first.Recorder.Receipt.Descriptor.SourceID,
        GenerationID:first.Recorder.Receipt.Descriptor.GenerationID,
        ReceiptSHA256:first.Recorder.ReceiptSHA256}
    name,err:=a.Name();if err!=nil{t.Fatal(err)}
    cache:=filepath.Join(c.GenerationVerifiedCacheRoot,"receipt-"+a.ReceiptSHA256)
    retiring:=filepath.Join(c.GenerationVerifiedCacheRoot,".fi-reclaim-"+a.ReceiptSHA256)
    paths:=[]string{first.Custody.CustodyPath,first.Recorder.ReceiptPath,cache}
    exists:=func(){
        t.Helper()
        for _,p:=range paths{if _,err:=os.Stat(p);err!=nil{t.Fatalf("custody missing %s: %v",p,err)}}
    }
    if err=generationready.PublishAcceptance(c.GenerationReadyRoot,a);err!=nil{t.Fatal(err)}
    if err=reclaimAcceptedGeneration(c,a);err!=nil{t.Fatal(err)}
    exists() // READY still present, no reclamation is authorized.
    if err=generationready.RemoveReceiptNamesForSource(c.GenerationReadyRoot,a.SourceID,[]string{name});err!=nil{t.Fatal(err)}
    wrong:=a;wrong.ReceiptSHA256=strings.Repeat("0",64)
    if err=reclaimAcceptedGeneration(c,wrong);err==nil{t.Fatal("wrong receipt accepted")}
    exists()
    // Emulate a crash after cache retirement and before original removal.
    if err=os.Rename(cache,retiring);err!=nil{t.Fatal(err)}
    if _,err=ReceiveGenerationAndAcknowledge(bytes.NewReader(f.transactionBytes),new(bytes.Buffer),f.config);err!=nil{t.Fatal(err)}
    if err=generationready.RemoveReceiptNamesForSource(c.GenerationReadyRoot,a.SourceID,[]string{name});err!=nil{t.Fatal(err)}
    if err=reclaimAcceptedGeneration(c,a);err!=nil{t.Fatal(err)}
    for _,p:=range append(paths,retiring){
        if _,err=os.Lstat(p);!os.IsNotExist(err){t.Fatalf("retained custody %s: %v",p,err)}
    }
    // Simulate a crash after receipt removal but before completion retirement.
    if err=generationready.PublishAcceptance(c.GenerationReadyRoot,a);err!=nil{t.Fatal(err)}
    if err=reclaimAcceptedGeneration(c,a);err!=nil{t.Fatal(err)}
    pending,err:=generationready.ReadAcceptances(c.GenerationReadyRoot)
    if err!=nil||len(pending)!=0{t.Fatalf("pending=%v err=%v",pending,err)}
}
