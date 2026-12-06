//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "testing"
)

func TestC1NativeFileHandoffSplitsWithoutAdditionalSourceFence(t *testing.T) {
    ctx:=context.Background()
    source:=&privateC1SourceAck{done:make(chan struct{})}
    w:=&privateC1FiveSQL{ctx:ctx,maxWorkers:32,workerCount:32,
        jobs:make(chan privateC1SQLJob,8),sourceLast:source}
    w.lanes[privateP6File]=&privateC1SQLLane{family:privateP6File}
    rows:=make([]privateP6Record,2*privateC1NativeFileJobRows)
    for i:=range rows{rows[i]=testC1P6USNRow(int64(i+1),"FileObservation")}
    if err:=w.Family(ctx,privateP6File,rows);err!=nil{t.Fatal(err)}
    lane:=w.lanes[privateP6File]
    if len(w.jobs)!=2||len(lane.outstanding)!=2||len(lane.fileReceipts)!=2{
        t.Fatalf("expected two independently acknowledged jobs: jobs=%d outstanding=%d fences=%d",
            len(w.jobs),len(lane.outstanding),len(lane.fileReceipts))
    }
    for i:=0;i<2;i++{
        job:=<-w.jobs
        if job.source!=source||job.committed!=lane.fileReceipts[i]||
            job.done!=lane.outstanding[i]||len(job.rows)!=privateC1NativeFileJobRows||
            job.family!=privateP6File{t.Fatal("source/commit identity or bound changed")}
        for j,r:=range job.rows{
            if r.ordinal!=int64(i*privateC1NativeFileJobRows+j+1)||r.sourceBatchID!=456{t.Fatal("signed row changed")}
        }
    }
    if lane.committed!=0||lane.handoffs!=0||lane.fileReceipts[0]==lane.fileReceipts[1]{
        t.Fatal("admission counted as commit or commit fences shared")
    }
}

func TestC1NativeFileJobByteLimitAndOversize(t *testing.T) {
    rows:=make([]privateP6Record,3)
    for i:=range rows{rows[i].prepared.RecordBytes=privateC1NativeFileJobBytes/2+1}
    if got:=privateC1NativeFileJobEnd(rows);got!=1{t.Fatalf("byte limit: %d",got)}
    rows[0].prepared.RecordBytes=privateC1NativeFileJobBytes+1
    if got:=privateC1NativeFileJobEnd(rows);got!=1{t.Fatalf("oversize singleton: %d",got)}
    rows[0].prepared.RecordBytes=1
    rows[1].prepared.RecordBytes=1
    rows[2].prepared.RecordBytes=1
    if got:=privateC1NativeFileJobEnd(rows);got!=3{t.Fatalf("tail: %d",got)}
}

func TestC1HistoricalCloneFileHandoffRemainsUnsplit(t *testing.T) {
    ctx:=context.Background()
    w:=&privateC1FiveSQL{ctx:ctx,cloneOnly:true,maxWorkers:32,workerCount:32,
        jobs:make(chan privateC1SQLJob,4),sourceLast:&privateC1SourceAck{done:make(chan struct{})}}
    w.lanes[privateP6File]=&privateC1SQLLane{family:privateP6File}
    rows:=make([]privateP6Record,8192)
    for i:=range rows{rows[i]=testC1P6USNRow(int64(i+1),"FileObservation")}
    if err:=w.Family(ctx,privateP6File,rows);err!=nil{t.Fatal(err)}
    if len(w.jobs)!=1||len((<-w.jobs).rows)!=8192{t.Fatal("historical profile changed")}
}
