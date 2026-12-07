//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import (
    "bufio"
    "context"
    "strings"
    "sync"
    "sync/atomic"
    "testing"
    "time"
)

func TestC1SharedP5BoundsConcurrentStreamsAndPreservesOrder(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    pool,err:=newC1SharedP5RuntimePool(ctx,3)
    if err!=nil{t.Fatal(err)}
    defer pool.Close()
    started:=make(chan struct{},3)
    release:=make(chan struct{})
    var once sync.Once
    unblock:=func(){once.Do(func(){close(release)})}
    prepare:=func(raw []byte,kind string,family spoolDispatchFamily)(SourceRecord,securityBulkRecord,bool,error){
        select{case started<-struct{}{}:default:}
        select{case <-release:case <-ctx.Done():return SourceRecord{},securityBulkRecord{},false,ctx.Err()}
        return SourceRecord{},securityBulkRecord{},false,nil
    }
    line:=`{"version":"fi-spool-record/0.1","record_kind":"FileObservation","scope_id":"fixture","written_at":"2026-12-06T00:00:00Z","payload":{}}`+"\n"
    a,err:=pool.newStream(ctx,bufio.NewReader(strings.NewReader(strings.Repeat(line,24))),prepare)
    if err!=nil{t.Fatal(err)}
    defer a.Close()
    b,err:=pool.newStream(ctx,bufio.NewReader(strings.NewReader(strings.Repeat(line,24))),prepare)
    if err!=nil{unblock();t.Fatal(err)}
    defer b.Close()
    defer unblock()
    for i:=0;i<3;i++{select{case <-started:case <-ctx.Done():t.Fatal("pool did not adapt to ready demand")}}
    live,peak:=pool.shared.live.Load(),pool.shared.peakBusy.Load()
    if live!=3||peak!=3{t.Fatalf("unexpected shared worker capacity live=%d peak=%d",live,peak)}
    unblock()
    for _,stream:=range []*privateParallelPreparedStream{a,b}{
        for i:=int64(1);i<=24;i++{
            row,ok:=stream.Next()
            if !ok||row.ordinal!=i||row.readErr!=nil||row.prepareErr!=nil{t.Fatalf("ordered result %d missing: %+v",i,row)}
        }
        if _,ok:=stream.Next();ok{t.Fatal("duplicate or extra prepared record")}
    }
    if pool.shared.peakBusy.Load()>3||pool.shared.outstanding.Load()!=0||pool.shared.processed.Load()!=48{
        t.Fatalf("shared work did not converge: peak=%d outstanding=%d processed=%d",pool.shared.peakBusy.Load(),pool.shared.outstanding.Load(),pool.shared.processed.Load())
    }
}

func TestC1SharedP5CanceledStreamDrains(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    pool,err:=newC1SharedP5RuntimePool(ctx,2)
    if err!=nil{t.Fatal(err)}
    defer pool.Close()
    line:=`{"version":"fi-spool-record/0.1","record_kind":"USNVolumeChange","scope_id":"fixture","written_at":"2026-12-06T00:00:00Z","payload":{}}`+"\n"
    stream,err:=pool.newStream(ctx,bufio.NewReader(strings.NewReader(strings.Repeat(line,128))),
        func([]byte,string,spoolDispatchFamily)(SourceRecord,securityBulkRecord,bool,error){
            return SourceRecord{},securityBulkRecord{},false,nil
        })
    if err!=nil{t.Fatal(err)}
    stream.Close()
    if pool.shared.outstanding.Load()!=0||pool.shared.busy.Load()!=0{t.Fatal("canceled generation stranded shared work")}
}

func TestC1P5ConcurrentPeakAccounting(t *testing.T){
    var peak atomic.Int64
    var wg sync.WaitGroup
    for i:=int64(1);i<=32;i++{
        wg.Add(1)
        go func(v int64){
            defer wg.Done()
            for j:=0;j<128;j++{c1P5RaisePeak(&peak,v)}
        }(i)
    }
    wg.Wait()
    if got:=peak.Load();got!=32{t.Fatalf("lost peak: %d",got)}
    c1P5RaisePeak(&peak,1)
    if peak.Load()!=32{t.Fatal("peak decreased")}
}

func TestC1P5SessionFamilyCountersRemainExact(t *testing.T){
    s:=&privateP5Session{}
    var wg sync.WaitGroup
    entered:=make(chan struct{},32)
    release:=make(chan struct{})
    for i:=0;i<32;i++{
        wg.Add(1)
        go func(){
            defer wg.Done()
            s.onAssign(spoolDispatchUSN,true,7)
            entered<-struct{}{}
            <-release
            s.onFinished(spoolDispatchUSN)
        }()
    }
    for i:=0;i<32;i++{<-entered}
    if s.active[spoolDispatchUSN].Load()!=32||s.active[spoolDispatchFile].Load()!=0{
        t.Error("family activity count changed")
    }
    close(release)
    wg.Wait()
    if s.active[spoolDispatchUSN].Load()!=0||s.peakBusy[spoolDispatchUSN].Load()!=32||
        s.peakPending[spoolDispatchUSN].Load()!=7||s.scaleUps[spoolDispatchUSN].Load()!=32{
        t.Fatal("family counters did not converge")
    }
}

func TestC1P5TaskWrapperReuseDoesNotMutateDeliveredEvidence(t *testing.T){
    executor:=&c1SharedP5Executor{}
    session:=&privateP5Session{}
    raw:=[]byte("original signed evidence")
    task:=executor.acquireTask(privateParallelLine{
        ordinal:1,raw:raw,source:SourceRecord{RawRecordBytes:raw,RecordBytes:len(raw)},
    },session)
    // Model the value transfer to the result channel before recycling.
    delivered:=task.line
    executor.releaseTask(task)
    if task.stream!=nil||task.line.raw!=nil||task.line.source.RawRecordBytes!=nil{
        t.Fatal("idle wrapper retained generation evidence")
    }
    next:=executor.acquireTask(privateParallelLine{ordinal:2,raw:[]byte("new record")},session)
    if delivered.ordinal!=1||string(delivered.raw)!="original signed evidence"||
        string(delivered.source.RawRecordBytes)!="original signed evidence"{
        t.Fatal("wrapper reuse modified previously delivered evidence")
    }
    if next.line.ordinal!=2||next.line.source.RawRecordBytes!=nil{
        t.Fatal("reused wrapper carried old prepared state")
    }
    executor.releaseTask(next)
}

func BenchmarkC1P5TaskWrapperReuse(b *testing.B){
    executor:=&c1SharedP5Executor{}
    session:=&privateP5Session{}
    line:=privateParallelLine{ordinal:1,raw:[]byte("signed evidence")}
    b.ReportAllocs()
    b.ResetTimer()
    for i:=0;i<b.N;i++{
        task:=executor.acquireTask(line,session)
        executor.releaseTask(task)
    }
}

// Saturate one family's holding cell before submitting another family.
// The next available worker must rotate to the other runnable family,
// not drain the first family's FIFO. Preserve FIFO within each cell.
func TestC1SharedP5IndependentFamilyHoldingCells(t *testing.T){
    e:=&c1SharedP5Executor{stop:make(chan struct{})}
    for i:=range e.tasks{e.tasks[i]=make(chan *privateP5Task,4)}
    for i:=int64(1);i<=4;i++{
        e.tasks[spoolDispatchFile]<-&privateP5Task{line:privateParallelLine{ordinal:i,headerFamily:spoolDispatchFile}}
    }
    e.tasks[spoolDispatchSecurity]<-&privateP5Task{line:privateParallelLine{ordinal:5,headerFamily:spoolDispatchSecurity}}
    next:=int(spoolDispatchFile)
    for _,want:=range []int64{1,5,2,3,4}{
        task,ok:=e.nextTask(&next)
        if !ok||task.line.ordinal!=want{t.Fatalf("family dispatch ordinal=%v expected=%d",task,want)}
    }
    close(e.stop)
    if task,ok:=e.nextTask(&next);ok||task!=nil{t.Fatal("drained executor failed to stop")}
}
