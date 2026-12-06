//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "sync"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

type c1USNVolumeLaneProbe struct {
    sourceCount int
    groups [][]privateP6Record
    waitCalls int
    rejectVolume bool
}
func(p *c1USNVolumeLaneProbe) Source(_ context.Context,rows []privateP6Record)error{
    p.sourceCount+=len(rows)
    return nil
}
func(p *c1USNVolumeLaneProbe) Family(_ context.Context,f privateP6Family,rows []privateP6Record)error{
    if f!=privateP6USN{return errors.New("wrong family")}
    limit:=privateP6StatefulUSNMaxRows
    if privateC1IndependentVolumeChangeJob(privateC1SQLJob{family:f,rows:rows}){
        limit=usnVolumeChangeCopyMaxRows
    }
    if len(rows)==0||len(rows)>limit{return errors.New("unbounded USN handoff")}
    if p.rejectVolume&&rows[0].prepared.Record.RecordKind=="USNVolumeChange"{
        return errors.New("injected USN volume SQL failure")
    }
    cp:=append([]privateP6Record(nil),rows...)
    p.groups=append(p.groups,cp)
    return nil
}
func(p *c1USNVolumeLaneProbe) WaitAll(context.Context)error{
    p.waitCalls++
    return nil
}
func testC1P6USNRow(ordinal int64,kind string)privateP6Record{
    return privateP6Record{
        signedBatchIndex:0,sourceBatchID:456,ordinal:ordinal,
        prepared:SourceRecord{
            Record:spool.Record{RecordKind:kind,Version:SpoolRecordVersion,ScopeID:"volume-test"},
            RecordBytes:128,RawRecordBytes:make([]byte,128),
        },
    }
}

func TestC1P6VolumeUSNSplitPreservesFiveFamiliesAndExactSignedSource(t *testing.T){
    ctx:=context.Background()
    sink:=&c1USNVolumeLaneProbe{}
    b,err:=newPrivateP6Buffers(1,sink)
    if err!=nil{t.Fatal(err)}
    // Exercise two full raw handoffs plus a remainder, with stateful
    // observations interleaved. Capacity flushes must contain only raw rows.
    volumeCount:=int64(2*usnVolumeChangeCopyMaxRows+76)
    total:=0
    for i:=int64(1);i<=volumeCount+3;i++{
        kind:="USNVolumeChange"
        if i==201{kind="USNVolumeHeader"}
        if i==506{kind="USNCustodyExclusion"}
        if i==1002{kind="USNScopedCapture"}
        if err:=b.Add(ctx,testC1P6USNRow(i,kind));err!=nil{t.Fatal(err)}
        total++
    }
    if err:=b.Finish(ctx);err!=nil{t.Fatal(err)}
    if sink.sourceCount!=total||sink.waitCalls!=1||b.total!=int64(total)||
        b.usnVolume.records!=volumeCount||b.lanes[privateP6USN].records!=3 {
        t.Fatalf("source/typed accounting: source=%d waits=%d total=%d volume=%d stateful=%d",
            sink.sourceCount,sink.waitCalls,b.total,b.usnVolume.records,b.lanes[privateP6USN].records)
    }
    seen:=make(map[int64]bool,total)
    volumeHandoffs:=0
    for _,group:=range sink.groups{
        pure:=privateC1IndependentVolumeChangeJob(privateC1SQLJob{
            family:privateP6USN,rows:group,
        })
        if pure{volumeHandoffs++}
        for _,row:=range group{
            if seen[row.ordinal]{t.Fatalf("duplicate original signed source ordinal %d",row.ordinal)}
            seen[row.ordinal]=true
            if pure && row.prepared.Record.RecordKind!="USNVolumeChange"{
                t.Fatal("stateful USN record escaped into parallel volume handoff")
            }
        }
    }
    if len(seen)!=total||volumeHandoffs<3 {
        t.Fatalf("missing signed events or no full parallel volume handoffs: seen=%d volume_handoffs=%d",len(seen),volumeHandoffs)
    }
}

func TestC1P6VolumeUSNFailureRetainsPendingSourceAndForbidsFinish(t *testing.T){
    ctx:=context.Background()
    sink:=&c1USNVolumeLaneProbe{rejectVolume:true}
    b,err:=newPrivateP6Buffers(1,sink)
    if err!=nil{t.Fatal(err)}
    for i:=int64(1);i<int64(usnVolumeChangeCopyMaxRows);i++{
        if err:=b.Add(ctx,testC1P6USNRow(i,"USNVolumeChange"));err!=nil{t.Fatal(err)}
    }
    if err:=b.Add(ctx,testC1P6USNRow(int64(usnVolumeChangeCopyMaxRows),"USNVolumeChange"));err==nil{
        t.Fatal("failed capacity SQL admitted as a committed typed handoff")
    }
    if len(b.usnVolume.pending)!=usnVolumeChangeCopyMaxRows||b.usnVolume.records!=0||sink.waitCalls!=0{
        t.Fatalf("failed volume handoff discarded evidence or advanced completion: pending=%d committed=%d waits=%d",
            len(b.usnVolume.pending),b.usnVolume.records,sink.waitCalls)
    }
    if err:=b.Finish(ctx);err==nil{t.Fatal("incomplete volume SQL allowed final acceptance gate")}
}

func TestC1IndependentUSNVolumeJobsOverlapWithHeaderAndScopedCapture(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    w:=&privateC1FiveSQL{ctx:ctx,maxWorkers:4,workerCount:4,
        jobs:make(chan privateC1SQLJob,8),usnPending:make(chan privateC1SQLJob,8)}
    started:=make(chan string,4)
    release:=make(chan struct{})
    var wg sync.WaitGroup
    for i:=0;i<4;i++{
        wg.Add(1)
        go func(){
            defer wg.Done()
            for job:=range w.jobs{
                started<-job.rows[0].prepared.Record.RecordKind
                select{case <-release:case <-ctx.Done():job.committed.err=ctx.Err()}
                close(job.committed.done)
                job.done<-job.committed.err
                close(job.done)
            }
        }()
    }
    newJob:=func(kind string)privateC1SQLJob{
        return privateC1SQLJob{family:privateP6USN,
            rows:[]privateP6Record{testC1P6USNRow(1,kind)},
            committed:&privateC1SourceAck{done:make(chan struct{})},done:make(chan error,1)}
    }
    jobs:=[]privateC1SQLJob{newJob("USNVolumeChange"),newJob("USNVolumeChange"),
        newJob("USNVolumeHeader"),newJob("USNScopedCapture")}
    w.usnWG.Add(1);go w.runUSNDispatcher()
    for _,job:=range jobs{w.usnPending<-job}
    close(w.usnPending)
    seen:=map[string]int{}
    for i:=0;i<4;i++{
        select{
        case kind:=<-started:seen[kind]++
        case <-ctx.Done():
            close(release);w.usnWG.Wait();close(w.jobs);wg.Wait()
            t.Fatal("independent USN projections were globally serialized")
        }
    }
    close(release);w.usnWG.Wait();close(w.jobs);wg.Wait()
    if seen["USNVolumeChange"]!=2||seen["USNVolumeHeader"]!=1||seen["USNScopedCapture"]!=1{
        t.Fatalf("unexpected parallel job set %v",seen)
    }
    for i,job:=range jobs{if err:=<-job.done;err!=nil{t.Fatalf("job %d: %v",i,err)}}
}
func TestC1USNDependencyClasses(t *testing.T){
    deps:=func(kind string)privateC1USNDependencies{return privateC1USNJobDependencies([]privateP6Record{testC1P6USNRow(1,kind)})}
    for _,kind:=range []string{"USNVolumeChange","USNVolumeHeader","USNCustodyExclusion","USNScopedCapture","USNSelectiveObservation"}{
        rows:=[]privateP6Record{testC1P6USNRow(1,kind)}
        if privateC1USNNeedsFile(rows){t.Fatalf("%s acquired unrelated File fence",kind)}
    }
    if privateC1USNWaitsFor(deps("USNSelectiveObservation"),deps("USNScopedCapture"))||
       !privateC1USNWaitsFor(deps("USNSelectiveObservation"),deps("USNVolumeHeader"))||
       !privateC1USNWaitsFor(deps("USNSelectiveObservation"),deps("USNVolumeChange"))||
       privateC1USNWaitsFor(deps("USNVolumeChange"),deps("USNVolumeHeader"))||
       privateC1USNWaitsFor(deps("USNSelectiveObservation"),deps("USNCustodyExclusion"))||
       !privateC1USNWaitsFor(deps("USNObjectObservation"),deps("USNReadBoundary"))||
       privateC1USNWaitsFor(deps("USNReadBoundary"),deps("USNVolumeChange"))||
       privateC1USNWaitsFor(deps("USNScopedCapture"),deps("USNScopedCapture")){
        t.Fatal("incorrect USN relational dependency")
    }
}
// A volume-only flush must not fragment or wait on a partially populated
// File lane. A stateful capture must still flush and wait for File.
type c1VolumeFileFenceProbe struct {
    families []privateP6Family
    waits int
}
func(p *c1VolumeFileFenceProbe) Source(context.Context,[]privateP6Record)error{return nil}
func(p *c1VolumeFileFenceProbe) Family(_ context.Context,f privateP6Family,_ []privateP6Record)error{
    p.families=append(p.families,f)
    return nil
}
func(p *c1VolumeFileFenceProbe) WaitFamily(_ context.Context,f privateP6Family)error{
    if f!=privateP6File{return errors.New("unexpected family fence")}
    p.waits++
    return nil
}
func TestC1VolumeFlushDoesNotFragmentIndependentFileBuffer(t *testing.T){
    ctx:=context.Background()
    probe:=&c1VolumeFileFenceProbe{}
    b,err:=newPrivateP6Buffers(1,probe)
    if err!=nil{t.Fatal(err)}
    if err=b.Add(ctx,testC1P6USNRow(1,"FileObservation"));err!=nil{t.Fatal(err)}
    for i:=int64(2);i<=int64(usnVolumeChangeCopyMaxRows)+1;i++{
        if err=b.Add(ctx,testC1P6USNRow(i,"USNVolumeChange"));err!=nil{t.Fatal(err)}
    }
    if len(probe.families)!=1||probe.families[0]!=privateP6USN||
        len(b.lanes[privateP6File].pending)!=1||probe.waits!=0{
        t.Fatalf("volume handoff drained unrelated File work: families=%v pending=%d waits=%d",probe.families,len(b.lanes[privateP6File].pending),probe.waits)
    }
    if err=b.Add(ctx,testC1P6USNRow(int64(usnVolumeChangeCopyMaxRows)+2,"USNObjectObservation"));err!=nil{t.Fatal(err)}
    if err=b.flushFamily(ctx,privateP6USN,"capacity");err!=nil{t.Fatal(err)}
    if len(probe.families)!=3||probe.families[1]!=privateP6File||
        probe.families[2]!=privateP6USN||probe.waits!=1{
        t.Fatalf("stateful File dependency lost: families=%v waits=%d",probe.families,probe.waits)
    }
}

func TestC1V1SelectiveFlushSubmitsBufferedVolumeParentsFirst(t *testing.T){
    ctx:=context.Background()
    sink:=&c1USNVolumeLaneProbe{}
    b,err:=newPrivateP6Buffers(1,sink)
    if err!=nil{t.Fatal(err)}
    for i,kind:=range []string{"USNVolumeHeader","USNVolumeChange","USNSelectiveObservation"}{
        if err=b.Add(ctx,testC1P6USNRow(int64(i+1),kind));err!=nil{t.Fatal(err)}
    }
    if err=b.flushFamily(ctx,privateP6USN,"capacity");err!=nil{t.Fatal(err)}
    if len(sink.groups)!=2||sink.groups[0][0].prepared.Record.RecordKind!="USNVolumeChange"||
        sink.groups[1][0].prepared.Record.RecordKind!="USNVolumeHeader"||
        sink.groups[1][1].prepared.Record.RecordKind!="USNSelectiveObservation"{
        t.Fatalf("v1 selective handoff preceded original buffered volume events: %+v",sink.groups)
    }
    if err=b.Finish(ctx);err!=nil{t.Fatal(err)}
    if sink.sourceCount!=3||b.total!=3||sink.waitCalls!=1{t.Fatal("signed source accounting changed")}
}
