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
        sourceGatedJobs:make(chan privateC1SQLJob,2)}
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
