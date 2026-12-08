// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "os"
    "path/filepath"
    "testing"
)

func TestRollingReadyExactHardLinkAndRestart(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    l,err:=NewRollingRecordedLedger(dir)
    if err!=nil{t.Fatal(err)}
    q,err:=NewRollingReadyQueue(l)
    if err!=nil{t.Fatal(err)}
    fixture:=rollingRecordedFixture()
    receipt:=RollingRecordedReceipt{Version:RollingRecordedVersion,Original:fixture.Original,Records:fixture.Records,DataBytes:fixture.DataBytes}
    if _,err=q.publish(receipt);err==nil{t.Fatal("READY without durable semantic ledger")}
    receipt,err=l.publish(fixture)
    if err!=nil{t.Fatal(err)}
    // A historical/recorded-only receipt is not automatically READY.
    names,err:=q.Names(1)
    if err!=nil||len(names)!=0{t.Fatalf("ledger leaked into READY: %v",err)}
    entry,err:=q.publish(receipt)
    if err!=nil||entry.Receipt!=receipt||len(entry.ReceiptSHA256)!=64{t.Fatalf("publish: %v",err)}
    if got,err:=q.publish(receipt);err!=nil||got!=entry{t.Fatalf("idempotent publication: %v",err)}
    q,err=OpenRollingReadyQueue(l)
    if err!=nil{t.Fatal(err)}
    names,err=q.Names(1)
    if err!=nil||len(names)!=1{t.Fatalf("restart active inventory: %v",err)}
    got,err:=q.Read(names[0])
    if err!=nil||got!=entry{t.Fatalf("restart exact receipt: %v",err)}
    src,err:=os.Stat(filepath.Join(dir,names[0]))
    if err!=nil{t.Fatal(err)}
    ready,err:=os.Stat(filepath.Join(q.dir,names[0]))
    if err!=nil||!os.SameFile(src,ready){t.Fatal("READY is not the original receipt inode")}
    conflict:=receipt;conflict.Records++
    if _,err=q.publish(conflict);err==nil{t.Fatal("conflicting READY accepted")}
    // Exact byte copy is not an authorized link to the immutable ledger.
    raw,err:=os.ReadFile(filepath.Join(q.dir,names[0]))
    if err!=nil{t.Fatal(err)}
    if err=os.Remove(filepath.Join(q.dir,names[0]));err!=nil{t.Fatal(err)}
    if err=os.WriteFile(filepath.Join(q.dir,names[0]),raw,0400);err!=nil{t.Fatal(err)}
    if _,err=q.Read(names[0]);err==nil{t.Fatal("detached READY copy accepted")}
    if _,err=q.publish(receipt);err==nil{t.Fatal("detached READY replaced or authorized")}
    if _,err=q.Read("../"+names[0]);err==nil{t.Fatal("unsafe name accepted")}
}
func TestRollingReadyInventoryBound(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    l,err:=NewRollingRecordedLedger(dir)
    if err!=nil{t.Fatal(err)}
    q,err:=NewRollingReadyQueue(l)
    if err!=nil{t.Fatal(err)}
    fixture:=rollingRecordedFixture()
    for _,id:=range []string{"a","b"}{
        fixture.Original.Entry.BatchID=id
        receipt,err:=l.publish(fixture)
        if err!=nil{t.Fatal(err)}
        if _,err=q.publish(receipt);err!=nil{t.Fatal(err)}
    }
    if _,err=q.Names(1);err==nil{t.Fatal("overbound inventory accepted")}
    if names,err:=q.Names(2);err!=nil||len(names)!=2{t.Fatalf("inventory at bound: %v",err)}
}
