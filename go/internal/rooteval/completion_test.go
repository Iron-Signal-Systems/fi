// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package rooteval

import (
    "fmt"
    "path/filepath"
    "strings"
    "testing"
)

func TestSparseCompletionRecoverySkipsVerifiedLaterTasks(t *testing.T){
    root:=`G:\FI-Test`
    dir:=filepath.Join(t.TempDir(),"run")
    j,err:=Open(dir,root,"sparse","2026-12-01T20:30:00Z")
    if err!=nil{t.Fatal(err)}
    for i:=0;i<800;i++{
        if err:=j.AppendChild(fmt.Sprintf("%s\\task-%03d",root,i));err!=nil{t.Fatal(err)}
    }
    first,err:=j.ReadWindow(1)
    if err!=nil||len(first)!=1{t.Fatalf("initial root %v %v",first,err)}
    if err:=j.Commit(first[0].Next,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
    tasks,err:=j.ReadWindow(800)
    if err!=nil||len(tasks)!=800{t.Fatalf("task inventory: %d %v",len(tasks),err)}
    // Leave the first file open, then complete 799 later observations in
    // deliberately reversed order. The ledger must coalesce into one range.
    for i:=799;i>=1;i--{
        if err:=j.MarkCompleted(tasks[i-1].Next,tasks[i].Next);err!=nil{t.Fatal(err)}
    }
    if len(j.completed)!=1||j.CompletionHead()!=first[0].Next{t.Fatalf("unexpected sparse ledger %+v",j.completed)}
    if err:=j.MarkCompleted(tasks[0].Next,tasks[1].Next);err==nil{t.Fatal("duplicate task was acknowledged")}
    if err:=j.CommitCompleted(Counters{Entries:798},nil);err==nil{t.Fatal("incorrect completion count accepted")}
    if err:=j.CommitCompleted(Counters{Entries:799,FileObservations:799},nil);err!=nil{t.Fatal(err)}
    committed:=j.Status()
    if committed.Head==committed.Tail||committed.Entries!=800||committed.CompletionRanges==""{
        t.Fatalf("slow task was falsely completed: %+v",committed)
    }
    if err:=j.Close();err!=nil{t.Fatal(err)}
    j,err=Open(dir,root,"sparse","2026-12-01T20:30:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    if j.Status()!=committed{t.Fatal("committed sparse authority changed on recovery")}
    view,err:=j.NewDispatchView()
    if err!=nil{t.Fatal(err)}
    if view.SkipCompleted(committed.Head)!=committed.Head||
        view.SkipCompleted(tasks[0].Next)!=committed.Tail{
        t.Fatal("recovery skipped pending task or replayed verified later tasks")
    }
    if err:=j.MarkCompleted(committed.Head,tasks[0].Next);err!=nil{t.Fatal(err)}
    if err:=j.CommitCompleted(Counters{Entries:1,FileObservations:1},nil);err!=nil{t.Fatal(err)}
    final:=j.Status()
    if final.Head!=final.Tail||final.CompletionRanges!=""||final.Entries!=801||final.FileObservations!=800{
        t.Fatalf("final recovery did not reconcile: %+v",final)
    }
}

func TestSparseCompletionBridgesBothAdjacentIntervals(t *testing.T){
    root:=`G:\FI-Test`
    j,err:=Open(filepath.Join(t.TempDir(),"run"),root,"merge","2026-12-01T20:30:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    for i:=0;i<4;i++{if err:=j.AppendChild(fmt.Sprintf("%s\\%d",root,i));err!=nil{t.Fatal(err)}}
    first,err:=j.ReadWindow(1)
    if err!=nil||len(first)!=1{t.Fatal(err)}
    if err:=j.Commit(first[0].Next,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
    tasks,err:=j.ReadWindow(4)
    if err!=nil||len(tasks)!=4{t.Fatal(err)}
    for _,i:=range []int{1,3,2,0}{
        start:=first[0].Next
        if i>0{start=tasks[i-1].Next}
        if err:=j.MarkCompleted(start,tasks[i].Next);err!=nil{t.Fatal(err)}
    }
    if j.CompletionHead()!=j.Status().Tail||len(j.completed)!=0{t.Fatalf("interval bridge failed: %+v",j.completed)}
}

func TestBufferedChildStageIsExposedOnlyAfterCompleteAppend(t *testing.T){
    root:=`G:\FI-Test`
    j,err:=Open(filepath.Join(t.TempDir(),"run"),root,"children","2026-12-01T20:30:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    view,err:=j.NewDispatchView()
    if err!=nil{t.Fatal(err)}
    stage,err:=NewChildStage(j.Dir())
    if err!=nil{t.Fatal(err)}
    defer stage.Close()
    for i:=0;i<1000;i++{if err:=stage.Append(fmt.Sprintf("%s\\child-%04d",root,i));err!=nil{t.Fatal(err)}}
    if err:=j.AppendChildStage(stage);err==nil{t.Fatal("unsealed children accepted")}
    if err:=stage.Seal();err!=nil{t.Fatal(err)}
    if err:=j.AppendChildStage(stage);err!=nil{t.Fatal(err)}
    if view.Tail()!=j.Status().Tail{t.Fatal("staging advanced dispatch before exposure")}
    if err:=j.MarkCompleted(0,j.Status().Tail);err!=nil{t.Fatal(err)}
    if err:=j.ExposeStagedTasks(view);err!=nil{t.Fatal(err)}
    tasks,err:=view.ReadWindowFrom(j.Status().Tail,1000)
    if err!=nil||len(tasks)!=1000{t.Fatalf("child staging lost tasks: %d %v",len(tasks),err)}
    if err:=j.CommitCompleted(Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
    if j.Status().Head>=j.Status().Tail{t.Fatal("children falsely completed with parent")}
}

func TestChildStageSpillsOnlyAboveBoundAndPreservesExactTasks(t *testing.T){
    root:=`G:\FI-Test`
    j,err:=Open(filepath.Join(t.TempDir(),"run"),root,"spill","2026-12-01T20:30:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    stage,err:=NewChildStage(j.Dir())
    if err!=nil{t.Fatal(err)}
    defer stage.Close()
    small:=root+`\small`
    if err:=stage.Append(small);err!=nil{t.Fatal(err)}
    if stage.file!=nil{t.Fatal("small directory created a staging file")}
    for i:=0;i<1000;i++{
        if err:=stage.Append(fmt.Sprintf("%s\\%04d-%s",root,i,strings.Repeat("x",100)));err!=nil{t.Fatal(err)}
    }
    if stage.file==nil||len(stage.memory)!=0{t.Fatal("large directory did not spill bounded memory")}
    if err:=stage.Seal();err!=nil{t.Fatal(err)}
    if err:=j.AppendChildStage(stage);err!=nil{t.Fatal(err)}
    view,err:=j.NewDispatchView()
    if err!=nil{t.Fatal(err)}
    if err:=j.ExposeStagedTasks(view);err!=nil{t.Fatal(err)}
    children,err:=view.ReadWindowFrom(j.Status().Tail,1001)
    if err!=nil||len(children)!=1001||children[0].Path!=small{
        t.Fatalf("spill lost staged children: len=%d err=%v",len(children),err)
    }
    for i:=0;i<1000;i++{
        want:=fmt.Sprintf("%s\\%04d-%s",root,i,strings.Repeat("x",100))
        if children[i+1].Path!=want{t.Fatalf("spill changed child %d",i)}
    }
}
