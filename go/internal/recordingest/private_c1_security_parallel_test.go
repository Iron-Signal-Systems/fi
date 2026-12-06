//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "testing"
)

func TestC1NativeSecurityHandoffSplitsPreservingSignedParents(t *testing.T) {
    for _,clone:=range []bool{false,true}{
        ctx:=context.Background()
        source:=&privateC1SourceAck{done:make(chan struct{})}
        w:=&privateC1FiveSQL{ctx:ctx,cloneOnly:clone,maxWorkers:32,workerCount:32,
            jobs:make(chan privateC1SQLJob,8),sourceLast:source}
        lane:=&privateC1SQLLane{family:privateP6Security}
        w.lanes[privateP6Security]=lane
        rows:=make([]privateP6Record,2*privateC1NativeSecurityJobRows)
        for i:=range rows{rows[i]=testC1P6USNRow(int64(i+1),"WindowsSecurityEvent")}
        if err:=w.Family(ctx,privateP6Security,rows);err!=nil{t.Fatal(err)}
        jobs,size:=2,privateC1NativeSecurityJobRows
        if clone{jobs,size=1,len(rows)}
        if len(w.jobs)!=jobs||len(lane.outstanding)!=jobs{t.Fatalf("clone=%t jobs=%d pending=%d",clone,len(w.jobs),len(lane.outstanding))}
        seen:=make(map[*privateC1SourceAck]bool)
        for i:=0;i<jobs;i++{
            job:=<-w.jobs
            if job.source!=source||job.family!=privateP6Security||job.done!=lane.outstanding[i]||
                len(job.rows)!=size||job.committed==nil||seen[job.committed]{
                t.Fatal("source fence, transaction acknowledgement or size changed")
            }
            seen[job.committed]=true
            for j,r:=range job.rows{
                if r.ordinal!=int64(i*size+j+1)||r.sourceBatchID!=456||
                    r.prepared.Record.RecordKind!="WindowsSecurityEvent"{t.Fatal("signed identity changed")}
            }
        }
        if lane.committed!=0||lane.handoffs!=0{t.Fatal("admission counted as commit")}
    }
}

func TestC1NativeSecurityJobBoundaries(t *testing.T){
    rows:=make([]privateP6Record,3)
    end:=func()int{return privateC1NativeJobEnd(rows,privateC1NativeSecurityJobRows,privateC1NativeSecurityJobBytes)}
    for i:=range rows{rows[i].prepared.RecordBytes=privateC1NativeSecurityJobBytes/2+1}
    if got:=end();got!=1{t.Fatalf("byte bound %d",got)}
    rows[0].prepared.RecordBytes=privateC1NativeSecurityJobBytes+1
    if got:=end();got!=1{t.Fatalf("oversize singleton %d",got)}
    for i:=range rows{rows[i].prepared.RecordBytes=1}
    if got:=end();got!=3{t.Fatalf("final tail %d",got)}
}
