// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "os"
    "path/filepath"
    "strings"
    "sync"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func rollingRecordedFixture()RollingSemanticResult{
    return RollingSemanticResult{
        Original:transportgeneration.RollingOriginalReceipt{
            Version:"fi-rolling-original/1",SourceID:"iss-fs-01.iss.local",
            Entry:transportgeneration.BatchInventoryEntry{BatchID:"batch-a",DataBytes:100,ManifestBytes:200,DataSHA256:strings.Repeat("1",64),ManifestSHA256:strings.Repeat("2",64)},
            ProofSHA256:strings.Repeat("3",64),
        },Records:10,DataBytes:100,
    }
}
func TestRollingRecordedLedgerImmutableRestartRetry(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    l,err:=NewRollingRecordedLedger(dir)
    if err!=nil{t.Fatal(err)}
    fixture:=rollingRecordedFixture()
    entry:=fixture.Original.Entry
    source:=fixture.Original.SourceID
    if _,found,err:=l.LookupExact(source,entry);err!=nil||found{t.Fatalf("unexpected receipt: %v",err)}
    want,err:=l.publish(fixture)
    if err!=nil{t.Fatal(err)}
    // Reopen only the receipt ledger; no original files are required for
    // exact retry lookup (e.g. after independent B-authorized retirement).
    l,err=NewRollingRecordedLedger(dir)
    if err!=nil{t.Fatal(err)}
    if got,found,err:=l.LookupExact(source,entry);err!=nil||!found||got!=want{t.Fatalf("recovery lookup: %v",err)}
    if got,err:=l.publish(fixture);err!=nil||got!=want{t.Fatalf("exact publish retry: %v",err)}
    conflict:=entry;conflict.DataSHA256=strings.Repeat("4",64)
    if _,_,err:=l.LookupExact(source,conflict);err==nil{t.Fatal("conflicting original accepted")}
    wrong:=fixture;wrong.Records++
    if _,err:=l.publish(wrong);err==nil{t.Fatal("conflicting semantic receipt overwritten")}
    bad:=fixture;bad.Records=0
    if _,err:=l.publish(bad);err==nil{t.Fatal("empty semantic success accepted")}
    if got,found,err:=l.LookupExact(source,entry);err!=nil||!found||got!=want{t.Fatal("immutable original changed")}
    path:=filepath.Join(dir,rollingRecordedName(source,entry.BatchID))
    raw,err:=os.ReadFile(path)
    if err!=nil{t.Fatal(err)}
    if err=os.Chmod(path,0600);err!=nil{t.Fatal(err)}
    // Unknown metadata cannot be silently ignored.
    raw=append([]byte("{\"unknown\":true,"),raw[1:]...)
    if err=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
    if err=os.Chmod(path,0400);err!=nil{t.Fatal(err)}
    if _,_,err=l.LookupExact(source,entry);err==nil{t.Fatal("noncanonical receipt accepted")}
}
func TestRollingRecordedLedgerConcurrentPublication(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    l,err:=NewRollingRecordedLedger(dir)
    if err!=nil{t.Fatal(err)}
    fixture:=rollingRecordedFixture()
    var wg sync.WaitGroup
    errs:=make(chan error,8)
    for i:=0;i<8;i++{
        wg.Add(1)
        go func(){defer wg.Done();_,err:=l.publish(fixture);errs<-err}()
    }
    wg.Wait();close(errs)
    for err:=range errs{if err!=nil{t.Fatal(err)}}
    objects,err:=os.ReadDir(dir)
    if err!=nil||len(objects)!=1{t.Fatalf("expected one receipt only: %v, %d",err,len(objects))}
}
