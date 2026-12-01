// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package rooteval

import (
    "fmt"
    "path/filepath"
    "testing"
)

func TestReadWindowPreservesCommittedOrderAndRecoveryBoundary(t *testing.T){
    root:="G:\\FI-Test"
    dir:=filepath.Join(t.TempDir(),"queue")
    journal,err:=Open(dir,root,"run-verified-window","2026-12-01T14:00:00Z")
    if err!=nil{t.Fatal(err)}
    first,err:=journal.ReadWindow(512)
    if err!=nil||len(first)!=1||first[0].Path!=root{
        t.Fatalf("initial task not visible: %+v %v",first,err)
    }
    for n:=0;n<650;n++{
        if err:=journal.AppendChild(fmt.Sprintf("%s\\object-%04d",root,n));err!=nil{t.Fatal(err)}
    }
    // Only the old committed tail is visible before Commit.
    before,err:=journal.ReadWindow(512)
    if err!=nil||len(before)!=1||before[0].Next!=first[0].Next{
        t.Fatalf("window read uncommitted child tasks: %+v %v",before,err)
    }
    if err:=journal.Commit(first[0].Next,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
    window,err:=journal.ReadWindow(512)
    if err!=nil||len(window)!=512{t.Fatalf("incorrect bounded window len=%d: %v",len(window),err)}
    for i,task:=range window{
        expected:=fmt.Sprintf("%s\\object-%04d",root,i)
        if task.Path!=expected||task.Next<=journal.Status().Head||
           i>0&&task.Next<=window[i-1].Next{
            t.Fatalf("task order or cursor changed at %d: %+v",i,task)
        }
        priorPath,priorNext,ok,err:=journal.NextAt(
            func()int64{if i==0{return journal.Status().Head};return window[i-1].Next}())
        if err!=nil||!ok||priorPath!=task.Path||priorNext!=task.Next{
            t.Fatalf("bulk window differs from original cursor read at %d: %q %d %v",i,priorPath,priorNext,err)
        }
    }
    if err:=journal.Commit(window[511].Next,Counters{Entries:512},nil);err!=nil{t.Fatal(err)}
    tailWindow,err:=journal.ReadWindow(512)
    if err!=nil||len(tailWindow)!=138{
        t.Fatalf("remaining committed tasks lost: len=%d err=%v",len(tailWindow),err)
    }
    // An uncommitted append must not become source authority after restart.
    if err:=journal.AppendChild("G:\\FI-Test\\UNCOMMITTED");err!=nil{t.Fatal(err)}
    if err:=journal.Close();err!=nil{t.Fatal(err)}
    resumed,err:=Open(dir,root,"run-verified-window","2026-12-01T14:00:00Z")
    if err!=nil{t.Fatal(err)}
    defer resumed.Close()
    reopened,err:=resumed.ReadWindow(512)
    if err!=nil||len(reopened)!=138{t.Fatalf("recovery lost committed queue interval: %d %v",len(reopened),err)}
    if reopened[len(reopened)-1].Path=="G:\\FI-Test\\UNCOMMITTED"{
        t.Fatal("recovery promoted uncommitted task to authoritative queue")
    }
    if _,err:=resumed.ReadWindow(0);err==nil{t.Fatal("unbounded zero-sized task window accepted")}
    if _,err:=resumed.ReadWindow(4097);err==nil{t.Fatal("oversized task window accepted")}
}
