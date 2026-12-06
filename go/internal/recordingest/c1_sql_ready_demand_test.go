//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "testing"

    "github.com/jackc/pgx/v5"
)

func TestC1SQLReadyDemandIncludesDequeuedAndConcurrentReservations(t *testing.T){
    ctx:=context.Background()
    unavailable:=errors.New("test opener")
    opens:=0
    executor:=&privateC1FiveSQL{ctx:ctx,maxWorkers:2,workerCount:1,
        jobs:make(chan privateC1SQLJob,2),readyByteBudget:newC1SQLByteBudget(1024),
        openSQL:func(context.Context,string,string)(*pgx.Conn,int64,error){
            opens++
            return nil,0,unavailable
        }}
    executor.reserveReadyDemand()
    if err:=executor.growWorkersFor(ctx,1);err!=nil||opens!=0{
        t.Fatalf("first job should fit existing worker: opens=%d err=%v",opens,err)
    }
    // A second admission arrives after a worker dequeued the first job
    // but before it entered busy accounting. Both reservations remain.
    executor.reserveReadyDemand()
    if err:=executor.growWorkersFor(ctx,1);!errors.Is(err,unavailable)||opens!=1{
        t.Fatalf("second admitted job did not trigger growth: opens=%d err=%v",opens,err)
    }
    executor.releaseReadyDemand()
    executor.releaseReadyDemand()
    if executor.readyDemand!=0||executor.peakReadyDemand!=2{
        t.Fatal("shared demand did not converge")
    }
}

func TestC1SQLReadyDemandRollsBackFailedWorkerGrowth(t *testing.T){
    ctx:=context.Background()
    unavailable:=errors.New("test opener")
    executor:=&privateC1FiveSQL{ctx:ctx,maxWorkers:2,workerCount:1,
        jobs:make(chan privateC1SQLJob,2),readyByteBudget:newC1SQLByteBudget(1024),
        openSQL:func(context.Context,string,string)(*pgx.Conn,int64,error){
            return nil,0,unavailable
        }}
    w:=&privateC1FiveSQL{ctx:ctx,sharedExecutor:executor,jobs:executor.jobs,
        sourceGatedJobs:make(chan privateC1SQLJob,1)}
    executor.reserveReadyDemand()
    job:=privateC1SQLJob{rows:[]privateP6Record{{prepared:SourceRecord{RecordBytes:100}}}}
    if err:=w.submitReadySQLJob(ctx,job);!errors.Is(err,unavailable){
        t.Fatalf("expected failed admission: %v",err)
    }
    if executor.readyDemand!=1||len(executor.jobs)!=0{
        t.Fatal("failed admission changed other reserved work")
    }
    if used,_,_:=executor.readyByteBudget.snapshot();used!=0{
        t.Fatal("failed admission leaked signed byte reservation")
    }
    executor.releaseReadyDemand()
}

func TestC1SQLReadyDemandRollsBackCanceledSubmission(t *testing.T){
    ctx,cancel:=context.WithCancel(context.Background())
    executor:=&privateC1FiveSQL{ctx:context.Background(),maxWorkers:1,workerCount:1,
        jobs:make(chan privateC1SQLJob,1),readyByteBudget:newC1SQLByteBudget(1024)}
    w:=&privateC1FiveSQL{ctx:context.Background(),sharedExecutor:executor,jobs:executor.jobs}
    // Keep the channel full, so a canceled admission cannot submit.
    executor.jobs<-privateC1SQLJob{}
    cancel()
    job:=privateC1SQLJob{rows:[]privateP6Record{{prepared:SourceRecord{RecordBytes:100}}}}
    if err:=w.submitReadySQLJob(ctx,job);!errors.Is(err,context.Canceled){
        t.Fatalf("expected cancellation: %v",err)
    }
    if executor.readyDemand!=0||len(executor.jobs)!=1{
        t.Fatal("canceled admission leaked demand or changed queued work")
    }
    if used,_,_:=executor.readyByteBudget.snapshot();used!=0{
        t.Fatal("canceled admission leaked byte reservation")
    }
    w.submittedWG.Wait()
}
