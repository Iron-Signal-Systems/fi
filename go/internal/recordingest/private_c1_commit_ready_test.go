//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "testing"
)

func c1SparseReadyTestTracker(n int)*privateC1CommitReady{
    tracker:=&privateC1CommitReady{
        start:1,lastSeal:1,groups:make([]privateC1CommittedGroup,n),
        notifications:make(chan int,n),
    }
    for i:=range tracker.groups{
        tracker.groups[i]=privateC1CommittedGroup{firstBatch:i*2,endBatch:i*2+2,expected:3}
    }
    return tracker
}
func c1SparseReadyRows(batches ...int)[]privateP6Record{
    rows:=make([]privateP6Record,len(batches))
    for i,batch:=range batches{rows[i].signedBatchIndex=batch}
    return rows
}
func TestC1SparseCommitReadyDisjointAndRevisitedGroups(t *testing.T){
    tracker:=c1SparseReadyTestTracker(4096)
    for i:=1;i<=4096;i++{if err:=tracker.Seal(i);err!=nil{t.Fatal(err)}}
    rows:=c1SparseReadyRows(8190,0,818,8191,1,819,8190,0,818)
    if err:=tracker.CommitSource(rows);err!=nil{t.Fatal(err)}
    if len(tracker.notifications)!=0{t.Fatal("parent-only group announced")}
    if err:=tracker.CommitFamily(rows);err!=nil{t.Fatal(err)}
    for _,want:=range []int{1,410,4096}{
        select{
        case got:=<-tracker.notifications:if got!=want{t.Fatalf("group=%d want=%d",got,want)}
        default:t.Fatalf("missing group %d",want)
        }
    }
    if len(tracker.notifications)!=0{t.Fatal("untouched or duplicate group announced")}
    for i,g:=range tracker.groups{
        if i==0||i==409||i==4095{
            if g.source!=3||g.typed!=3||!g.ready{t.Fatalf("group %d incomplete: %+v",i,g)}
        }else if g.source!=0||g.typed!=0||g.ready{t.Fatalf("untouched group %d changed",i)}
    }
}
func TestC1SparseCommitReadyRejectsInvalidAndOvercommitAtomically(t *testing.T){
    tracker:=c1SparseReadyTestTracker(3)
    if err:=tracker.CommitSource(c1SparseReadyRows(0,6));err==nil{t.Fatal("out-of-range batch admitted")}
    if tracker.groups[0].source!=0{t.Fatal("invalid receipt changed earlier group")}
    if err:=tracker.CommitSource(c1SparseReadyRows(4,4,5));err!=nil{t.Fatal(err)}
    if err:=tracker.CommitSource(c1SparseReadyRows(0,4));err==nil{t.Fatal("overcommit admitted")}
    if tracker.groups[0].source!=0||tracker.groups[2].source!=3||len(tracker.notifications)!=0{
        t.Fatal("overcommit partially changed group accounting")
    }
    if err:=tracker.CommitFamily(c1SparseReadyRows(0));err==nil{t.Fatal("failed tracker admitted later receipt")}
}

func BenchmarkC1SparseCommitReadySingleGroup(b *testing.B){
    for _,n:=range []int{16,4096}{
        name:="16 groups"
        if n==4096{name="4096 groups"}
        b.Run(name,func(b *testing.B){
            tracker:=c1SparseReadyTestTracker(n)
            rows:=make([]privateP6Record,8192)
            for i:=range rows{rows[i].signedBatchIndex=n*2-1}
            tracker.groups[n-1].expected=int64(len(rows))
            b.ReportAllocs()
            b.ResetTimer()
            for i:=0;i<b.N;i++{
                tracker.groups[n-1].source=0
                if err:=tracker.CommitSource(rows);err!=nil{b.Fatal(err)}
            }
        })
    }
}

func TestC1SingleGroupCommitReceiptAvoidsAllocation(t *testing.T){
    tracker:=c1SparseReadyTestTracker(16)
    rows:=make([]privateP6Record,8192)
    for i:=range rows{rows[i].signedBatchIndex=30+i%2}
    tracker.groups[15].expected=int64(len(rows))
    allocs:=testing.AllocsPerRun(50,func(){
        tracker.groups[15].source=0
        if err:=tracker.CommitSource(rows);err!=nil{t.Fatal(err)}
    })
    if allocs!=0{t.Fatalf("single-group receipt allocates %.2f times",allocs)}
    if tracker.groups[15].source!=8192{t.Fatal("receipt count changed")}
    if err:=tracker.Seal(1);err!=nil{t.Fatal(err)}
    if len(tracker.notifications)!=0{t.Fatal("uncommitted family announced")}
}

func TestC1CommitReceiptRevisitedGroupRuns(t *testing.T){
    tracker:=c1SparseReadyTestTracker(3)
    tracker.groups[0].expected=5
    tracker.groups[2].expected=3
    rows:=c1SparseReadyRows(0,1,4,5,1,0,1,4)
    if err:=tracker.CommitSource(rows);err!=nil{t.Fatal(err)}
    if tracker.groups[0].source!=5||tracker.groups[2].source!=3||tracker.groups[1].source!=0{
        t.Fatal("revisited group run counts changed")
    }
    if err:=tracker.CommitFamily(c1SparseReadyRows(0,1,6));err==nil{
        t.Fatal("invalid later group accepted")
    }
    if tracker.groups[0].typed!=0{t.Fatal("invalid receipt partially advanced group")}
}

func TestC1ValidateDrainedDoesNotReleaseFinalOrWaitOnMissingGroup(t *testing.T){
    tracker:=c1SparseReadyTestTracker(1)
    if err:=tracker.ValidateDrained();err==nil{t.Fatal("unsealed group validated")}
    if err:=tracker.Seal(1);err!=nil{t.Fatal(err)}
    if err:=tracker.CommitSource(c1SparseReadyRows(0,0,1));err!=nil{t.Fatal(err)}
    if err:=tracker.ValidateDrained();err==nil{t.Fatal("missing typed receipt validated")}
    if err:=tracker.CommitFamily(c1SparseReadyRows(0,0,1));err!=nil{t.Fatal(err)}
    if err:=tracker.ValidateDrained();err!=nil{t.Fatal(err)}
    select{
    case got,ok:=<-tracker.notifications:
        if !ok||got!=1{t.Fatalf("group notification: %d %t",got,ok)}
    default:t.Fatal("missing durable group notification")
    }
    select{
    case <-tracker.notifications:t.Fatal("validation released FINAL before fence")
    default:
    }
    if err:=tracker.FinishCommitted();err!=nil{t.Fatal(err)}
    if _,ok:=<-tracker.notifications;ok{t.Fatal("terminal drain did not close notifications")}
    if err:=tracker.ValidateDrained();err==nil{t.Fatal("completed tracker validated again")}
}
