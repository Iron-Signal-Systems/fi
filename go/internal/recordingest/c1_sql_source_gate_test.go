//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "testing"
    "time"
)

func TestC1SourceGateDoesNotAdmitBlockedOrFailedParents(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    executor:=&privateC1FiveSQL{ctx:ctx,maxWorkers:1,workerCount:1,
        jobs:make(chan privateC1SQLJob,2),readyByteBudget:newC1SQLByteBudget(1024)}
    w:=&privateC1FiveSQL{ctx:ctx,maxWorkers:1,sharedExecutor:executor,jobs:executor.jobs,
        sourceGatedJobs:make(chan privateC1SQLJob,2),sourceGateSlots:make(chan struct{},3)}
    w.lanes[privateP6Other]=&privateC1SQLLane{family:privateP6Other}
    w.sourceGateWG.Add(1)
    go w.runSourceGate()
    defer func(){cancel();close(w.sourceGatedJobs);w.sourceGateWG.Wait()}()
    makeJob:=func(parent *privateC1SourceAck)privateC1SQLJob{
        return privateC1SQLJob{family:privateP6Other,source:parent,
            rows:[]privateP6Record{{prepared:SourceRecord{RecordBytes:100}}},
            committed:&privateC1SourceAck{done:make(chan struct{})},done:make(chan error,1)}
    }
    parent:=&privateC1SourceAck{done:make(chan struct{})}
    job:=makeJob(parent)
    if err:=w.submitSQLJob(ctx,job);err!=nil{t.Fatal(err)}
    select{
    case <-executor.jobs:t.Fatal("uncommitted parent occupied SQL queue")
    case <-time.After(10*time.Millisecond):
    }
    if used,_,_:=executor.readyByteBudget.snapshot();used!=0{t.Fatal("uncommitted parent consumed ready byte budget")}
    close(parent.done)
    select{
    case admitted:=<-executor.jobs:
        if admitted.owner!=w||admitted.source!=parent||admitted.reservedBytes!=100||admitted.committed!=job.committed{
            t.Fatal("source gate changed job identity or reservation")
        }
        if got:=w.sqlPoolSnapshot()["sql_ready_jobs_current"];got!=1{t.Fatalf("dequeued job lost demand: %d",got)}
        executor.readyByteBudget.release(admitted.reservedBytes)
        executor.releaseReadyDemand()
        w.submittedWG.Done()
    case <-ctx.Done():t.Fatal("committed parent never admitted")
    }
    parentErr:=errors.New("source transaction failed")
    badParent:=&privateC1SourceAck{done:make(chan struct{}),err:parentErr}
    close(badParent.done)
    bad:=makeJob(badParent)
    if err:=w.submitSQLJob(ctx,bad);err!=nil{t.Fatal(err)}
    select{
    case err:=<-bad.done:
        if !errors.Is(err,parentErr){t.Fatalf("parent failure changed: %v",err)}
    case <-ctx.Done():t.Fatal("parent failure not acknowledged")
    }
    if err:=privateC1AwaitSource(ctx,bad.committed);!errors.Is(err,parentErr){t.Fatal("commit fence falsely successful")}
    if len(executor.jobs)!=0{t.Fatal("failed parent reached SQL")}
    if used,_,_:=executor.readyByteBudget.snapshot();used!=0{t.Fatal("failed parent leaked byte budget")}
    if got:=w.sqlPoolSnapshot()["sql_ready_jobs_current"];got!=0{t.Fatalf("failed parent leaked demand: %d",got)}
}

func TestC1SourceGateAdmitsReadyOlderParentBehindBlockedNewerParent(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    executor:=&privateC1FiveSQL{ctx:ctx,maxWorkers:1,workerCount:1,
        jobs:make(chan privateC1SQLJob,3),readyByteBudget:newC1SQLByteBudget(1024)}
    w:=&privateC1FiveSQL{ctx:ctx,maxWorkers:1,sharedExecutor:executor,jobs:executor.jobs,
        sourceGatedJobs:make(chan privateC1SQLJob,2),sourceGateSlots:make(chan struct{},3)}
    w.lanes[privateP6Other]=&privateC1SQLLane{family:privateP6Other}
    w.lanes[privateP6USN]=&privateC1SQLLane{family:privateP6USN}
    w.sourceGateWG.Add(1)
    go w.runSourceGate()
    defer func(){cancel();close(w.sourceGatedJobs);w.sourceGateWG.Wait()}()
    makeJob:=func(f privateP6Family,parent *privateC1SourceAck)privateC1SQLJob{
        return privateC1SQLJob{family:f,source:parent,
            rows:[]privateP6Record{{prepared:SourceRecord{RecordBytes:100}}},
            committed:&privateC1SourceAck{done:make(chan struct{})},done:make(chan error,1)}
    }
    newer:=&privateC1SourceAck{done:make(chan struct{})}
    blocked:=makeJob(privateP6Other,newer)
    if err:=w.submitSQLJob(ctx,blocked);err!=nil{t.Fatal(err)}
    older:=&privateC1SourceAck{done:make(chan struct{})}
    close(older.done)
    ready:=makeJob(privateP6USN,older)
    if err:=w.submitSQLJob(ctx,ready);err!=nil{t.Fatal(err)}
    complete:=func(want privateC1SQLJob){
        t.Helper()
        select{
        case got:=<-executor.jobs:
            if got.committed!=want.committed||got.source!=want.source{
                t.Fatal("gate changed identity or admitted a blocked job")
            }
            executor.releaseReadyDemand()
            executor.readyByteBudget.release(got.reservedBytes)
            w.submittedWG.Done()
        case <-ctx.Done():t.Fatal("ready job held behind unrelated source fence")
        }
    }
    complete(ready)
    close(newer.done)
    complete(blocked)
}

func TestC1SourceGateBoundIncludesHeldJobsAndReleasesOnCancellation(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    executor:=&privateC1FiveSQL{ctx:ctx,maxWorkers:1,workerCount:1,
        jobs:make(chan privateC1SQLJob,1),readyByteBudget:newC1SQLByteBudget(1024)}
    w:=&privateC1FiveSQL{ctx:ctx,maxWorkers:1,sharedExecutor:executor,jobs:executor.jobs,
        sourceGatedJobs:make(chan privateC1SQLJob,1),sourceGateSlots:make(chan struct{},2)}
    w.lanes[privateP6Other]=&privateC1SQLLane{family:privateP6Other}
    w.sourceGateWG.Add(1)
    go w.runSourceGate()
    defer func(){cancel();close(w.sourceGatedJobs);w.sourceGateWG.Wait()}()
    parent:=&privateC1SourceAck{done:make(chan struct{})}
    makeJob:=func()privateC1SQLJob{
        return privateC1SQLJob{family:privateP6Other,source:parent,
            rows:[]privateP6Record{{prepared:SourceRecord{RecordBytes:100}}},
            committed:&privateC1SourceAck{done:make(chan struct{})},done:make(chan error,1)}
    }
    first,second,third:=makeJob(),makeJob(),makeJob()
    for _,job:=range []privateC1SQLJob{first,second}{
        if err:=w.submitSQLJob(ctx,job);err!=nil{t.Fatal(err)}
    }
    short,stop:=context.WithTimeout(ctx,20*time.Millisecond)
    defer stop()
    if err:=w.submitSQLJob(short,third);!errors.Is(err,context.DeadlineExceeded){
        t.Fatalf("gate exceeded original queued plus held limit: %v",err)
    }
    cancel()
    for _,job:=range []privateC1SQLJob{first,second}{
        select{
        case err:=<-job.done:
            if !errors.Is(err,context.Canceled){t.Fatalf("unexpected failure: %v",err)}
        case <-time.After(time.Second):t.Fatal("canceled gate stranded ACK")
        }
        <-job.committed.done
        if !errors.Is(job.committed.err,context.Canceled){t.Fatal("canceled commit fence lost")}
    }
    if len(executor.jobs)!=0||executor.readyDemand!=0{
        t.Fatal("blocked work reached executor")
    }
    if used,_,_:=executor.readyByteBudget.snapshot();used!=0{
        t.Fatal("blocked work used byte budget")
    }
}
