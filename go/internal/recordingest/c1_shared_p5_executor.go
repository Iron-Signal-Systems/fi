//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "runtime"
    "sync"
    "sync/atomic"
    "time"
)

// One CPU budget for all live READY generations, with independent family
// holding cells. Workers rotate among runnable families; no family owns
// a fixed worker population or must wait behind another family's FIFO.
type c1SharedP5Executor struct{
    tasks [spoolDispatchFamilyCount]chan *privateP5Task
    stop chan struct{} // closed only after every generation stream joins
    taskPool sync.Pool // wrapper only; never recycles signed bytes or decoded payload
    mu sync.Mutex // worker creation only; never acquired per completed record
    min,max int
    live,outstanding,busy,peakBusy atomic.Int64
    processed atomic.Uint64
}
func c1SharedP5WorkerLimit()int{
    n:=runtime.GOMAXPROCS(0)
    if n>privateP5MaxWorkers{return privateP5MaxWorkers}
    if n<1{return 1}
    return n
}
func newC1SharedP5RuntimePool(ctx context.Context,max int)(*privateP5Pool,error){
    if ctx==nil||max<1||max>privateP5MaxWorkers{
        return nil,errors.New("FI C1 P5: invalid process preparation budget")
    }
    // As with the original P5 pool, generation streams join canceled
    // work before process shutdown. Do not inherit cancellation here.
    owner,cancel:=context.WithCancel(context.Background())
    min:=2
    if max<min{min=max}
    p:=&privateP5Pool{ctx:owner,cancel:cancel,windowIndex:1,
        shared:&c1SharedP5Executor{min:min,max:max,stop:make(chan struct{})}}
    // Retain the original per-stream signed credit and byte bounds. Each
    // family can hold a full stream's credit window independently.
    for i:=range p.shared.tasks{
        p.shared.tasks[i]=make(chan *privateP5Task,privateFamilyP3Credits)
    }
    p.shared.mu.Lock()
    for p.shared.live.Load()<int64(min){p.spawnSharedP5Locked()}
    p.shared.mu.Unlock()
    fmt.Printf("FI C1 SHARED P5 START workers_min=%d workers_max=%d family_queues=%d queue_per_family=%d process_wide=true fair_dispatch=true\n",min,max,spoolDispatchFamilyCount,privateFamilyP3Credits)
    return p,nil
}

// Caller owns shared.mu. The READY service joins every session before
// closing the pool, so worker additions cannot race its terminal Wait.
func(p *privateP5Pool)spawnSharedP5Locked(){
    e:=p.shared
    id:=int(e.live.Add(1)-1)
    p.wg.Add(1)
    go func(){
        defer p.wg.Done()
        next:=id%int(spoolDispatchFamilyCount)
        for {
            task,ok:=e.nextTask(&next)
            if !ok{return}
            s:=task.stream
            family:=task.line.headerFamily
            busy:=e.busy.Add(1)
            c1P5RaisePeak(&e.peakBusy,busy)
            s.onAssign(family,false,len(e.tasks[family]))
            if s.ctx.Err()==nil{
                stat:=&s.telemetry.Lanes[family].WorkersStats[id]
                started:=time.Now()
                task.line.source,task.line.security,task.line.selected,task.line.prepareErr=
                    s.preparer(task.line.raw,task.line.headerKind,family)
                task.line.prepareTime=time.Since(started)
                stat.Prepare+=task.line.prepareTime
                stat.Records++
                stat.Bytes+=uint64(len(task.line.raw))
                stat.OutputWait+=c1P5DeliverPrepared(s.ctx,s.output,task.line)
            }
            s.onFinished(family)
            e.busy.Add(-1)
            e.outstanding.Add(-1)
            e.processed.Add(1)
            e.releaseTask(task)
            s.wg.Done()
        }
    }()
}

func(p *privateP5Pool)submitSharedP5(task *privateP5Task)error{
    e:=p.shared
    if err:=task.stream.ctx.Err();err!=nil{return err}
    family:=task.line.headerFamily
    if family>=spoolDispatchFamilyCount{return errors.New("FI C1 P5: invalid preparation family")}
    demand:=e.outstanding.Add(1)
    // Once the executor is warm, no reader or worker takes the growth
    // mutex. Recheck under the lock only when a new worker is needed.
    if live:=e.live.Load();demand>live&&live<int64(e.max){
        e.mu.Lock()
        if live=e.live.Load();e.outstanding.Load()>live&&live<int64(e.max){
            p.spawnSharedP5Locked()
        }
        e.mu.Unlock()
    }
    select{
    case e.tasks[family]<-task:return nil
    case <-task.stream.ctx.Done():
        e.outstanding.Add(-1)
        return task.stream.ctx.Err()
    }
}

// Prefer a rotating scan of the independent holding cells. A worker only
// blocks when no family is ready; the blocking select wakes immediately on
// any new family. No queue lock or coordinator serializes preparation.
func(e *c1SharedP5Executor)nextTask(next *int)(*privateP5Task,bool){
    n:=int(spoolDispatchFamilyCount)
    for offset:=0;offset<n;offset++{
        i:=(*next+offset)%n
        select{
        case task:=<-e.tasks[i]:
            *next=(i+1)%n
            return task,true
        default:
        }
    }
    var task *privateP5Task
    select{
    case <-e.stop:return nil,false
    case task=<-e.tasks[spoolDispatchSecurity]:
    case task=<-e.tasks[spoolDispatchFile]:
    case task=<-e.tasks[spoolDispatchCoverage]:
    case task=<-e.tasks[spoolDispatchUSN]:
    case task=<-e.tasks[spoolDispatchOther]:
    }
    *next=(int(task.line.headerFamily)+1)%n
    return task,true
}

// Most records do not establish a new peak. The common path is one load;
// compare-and-swap is used only when the observed maximum increases.
func c1P5RaisePeak(peak *atomic.Int64,value int64){
    for old:=peak.Load();value>old;old=peak.Load(){
        if peak.CompareAndSwap(old,value){return}
    }
}

// The worker transfers a value copy of privateParallelLine to the output
// channel. Only the task wrapper is reusable; all referenced evidence
// stays immutable and owned by the downstream preparation/SQL pipeline.
func(e *c1SharedP5Executor) acquireTask(line privateParallelLine,s *privateP5Session)*privateP5Task{
    task,ok:=e.taskPool.Get().(*privateP5Task)
    if !ok{task=&privateP5Task{}}
    task.line=line
    task.stream=s
    return task
}

func(e *c1SharedP5Executor) releaseTask(task *privateP5Task){
    // Clear every reference, including raw bytes and typed payloads, so
    // idle wrappers cannot retain a completed generation's evidence.
    *task=privateP5Task{}
    e.taskPool.Put(task)
}

// An immediately available output channel has no backpressure interval.
// Measure only a genuinely blocked delivery; retain exact cancellation
// and ordered-consumer semantics without timing every successful send.
func c1P5DeliverPrepared(ctx context.Context,output chan<- privateParallelLine,line privateParallelLine)time.Duration{
    select{
    case <-ctx.Done():return 0
    case output<-line:return 0
    default:
    }
    started:=time.Now()
    select{
    case <-ctx.Done():return 0
    case output<-line:return time.Since(started)
    }
}
