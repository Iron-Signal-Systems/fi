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


func TestReadWindowFromStreamingCursorNeverCrossesCommittedTail(t *testing.T){
    root:=`G:\FI-Test`
    j,err:=Open(filepath.Join(t.TempDir(),"queue"),root,"run-stream-read","2026-12-01T17:25:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    first,err:=j.ReadWindow(1)
    if err!=nil||len(first)!=1{t.Fatalf("missing root: %v %v",first,err)}
    for i:=0;i<40;i++{
        if err:=j.AppendChild(fmt.Sprintf("%s\\task-%02d",root,i));err!=nil{t.Fatal(err)}
    }
    // An appended but uncommitted task is not dispatchable.
    zero,err:=j.ReadWindowFrom(first[0].Next,20)
    if err!=nil||len(zero)!=0{t.Fatalf("stream read uncommitted children: %v %v",zero,err)}
    if err:=j.Commit(first[0].Next,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
    all,err:=j.ReadWindow(40)
    if err!=nil||len(all)!=40{t.Fatalf("first committed batch: %v %v",len(all),err)}
    afterFirst,err:=j.ReadWindowFrom(all[6].Next,11)
    if err!=nil||len(afterFirst)!=11{t.Fatalf("stream offset read: %v %v",afterFirst,err)}
    for i,task:=range afterFirst{
        if task!=all[i+7]{t.Fatalf("stream cursor mismatch at %d: %+v expected %+v",i,task,all[i+7])}
    }
    if _,err:=j.ReadWindowFrom(j.Status().Head-1,1);err==nil{t.Fatal("dispatch below committed head accepted")}
    if _,err:=j.ReadWindowFrom(j.Status().Tail+1,1);err==nil{t.Fatal("dispatch beyond committed tail accepted")}
    if err:=j.Commit(all[9].Next,Counters{Entries:10},nil);err!=nil{t.Fatal(err)}
    if _,err:=j.ReadWindowFrom(all[3].Next,1);err==nil{
        t.Fatal("replayed already checkpointed tasks through stale streaming cursor")
    }
    newWindow,err:=j.ReadWindowFrom(all[9].Next,30)
    if err!=nil||len(newWindow)!=30{t.Fatalf("lost uncommitted suffix during prefix checkpoint: %v %v",len(newWindow),err)}
}

func TestStagedDispatchDoesNotAdvanceDurableRecoveryBoundary(t *testing.T){
    root:=`G:\FI-Test`
    dir:=filepath.Join(t.TempDir(),"queue")
    j,err:=Open(dir,root,"run-staged","2026-12-01T19:30:00Z")
    if err!=nil{t.Fatal(err)}
    first,err:=j.ReadWindow(1)
    if err!=nil||len(first)!=1{t.Fatalf("missing root task: %v %v",first,err)}
    view,err:=j.NewDispatchView()
    if err!=nil{t.Fatal(err)}
    if err:=j.AppendChild(root+`\child`);err!=nil{t.Fatal(err)}
    if view.Tail()!=j.Status().Tail{t.Fatal("partial child staging was exposed prematurely")}
    if err:=j.ExposeStagedTasks(view);err!=nil{t.Fatal(err)}
    child,err:=view.ReadWindowFrom(first[0].Next,1)
    if err!=nil||len(child)!=1||child[0].Path!=root+`\child`{
        t.Fatalf("dispatcher cannot read exposed child before publication: %+v %v",child,err)
    }
    before:=j.Status()
    if before.Head!=0||before.Tail!=first[0].Next||before.Entries!=0{
        t.Fatalf("dispatch changed durable progress: %+v",before)
    }
    if err:=j.Commit(child[0].Next,Counters{Entries:2},nil);err==nil{
        t.Fatal("ordinary recovery commit accepted uncommitted staged tail")
    }
    if err:=j.Close();err!=nil{t.Fatal(err)}
    j,err=Open(dir,root,"run-staged","2026-12-01T19:30:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    if got:=j.Status();got!=before{t.Fatalf("uncommitted staged dispatch survived crash: %+v",got)}
    if err:=j.AppendChild(root+`\child`);err!=nil{t.Fatal(err)}
    view,err=j.NewDispatchView()
    if err!=nil{t.Fatal(err)}
    if err:=j.ExposeStagedTasks(view);err!=nil{t.Fatal(err)}
    child,err=view.ReadWindowFrom(first[0].Next,1)
    if err!=nil||len(child)!=1{t.Fatalf("missing replayed child: %+v %v",child,err)}
    if err:=j.CommitStaged(child[0].Next,Counters{Entries:2,FileObservations:2},nil);err!=nil{t.Fatal(err)}
    if got:=j.Status();got.Head!=got.Tail||got.Entries!=2||got.FileObservations!=2{
        t.Fatalf("verified staged prefix failed to commit atomically: %+v",got)
    }
}
