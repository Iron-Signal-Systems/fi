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
    "time"
)

// One CPU budget for all live READY generations and families. Family tags
// still select the exact preparer and telemetry; they do not own workers.
type c1SharedP5Executor struct{
    tasks chan *privateP5Task
    mu sync.Mutex
    min,max,live,outstanding,busy,peakBusy int
    processed uint64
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
        shared:&c1SharedP5Executor{min:min,max:max,tasks:make(chan *privateP5Task,max)}}
    p.shared.mu.Lock()
    for p.shared.live<min{p.spawnSharedP5Locked()}
    p.shared.mu.Unlock()
    fmt.Printf("FI C1 SHARED P5 START workers_min=%d workers_max=%d ready_queue_max=%d family_tags=5 process_wide=true\n",min,max,max)
    return p,nil
}

// Caller owns shared.mu. The READY service joins every session before
// closing the pool, so worker additions cannot race its terminal Wait.
func(p *privateP5Pool)spawnSharedP5Locked(){
    e:=p.shared
    id:=e.live
    e.live++
    p.wg.Add(1)
    go func(){
        defer p.wg.Done()
        for task:=range e.tasks{
            s:=task.stream
            family:=task.line.headerFamily
            e.mu.Lock()
            e.busy++
            if e.busy>e.peakBusy{e.peakBusy=e.busy}
            e.mu.Unlock()
            s.onAssign(family,false,len(e.tasks))
            if s.ctx.Err()==nil{
                stat:=&s.telemetry.Lanes[family].WorkersStats[id]
                started:=time.Now()
                task.line.source,task.line.security,task.line.selected,task.line.prepareErr=
                    s.preparer(task.line.raw,task.line.headerKind,family)
                task.line.prepareTime=time.Since(started)
                stat.Prepare+=task.line.prepareTime
                stat.Records++
                stat.Bytes+=uint64(len(task.line.raw))
                outputStarted:=time.Now()
                select{
                case <-s.ctx.Done():
                case s.output<-task.line:stat.OutputWait+=time.Since(outputStarted)
                }
            }
            s.onFinished(family)
            e.mu.Lock()
            e.busy--
            e.outstanding--
            e.processed++
            e.mu.Unlock()
            s.wg.Done()
        }
    }()
}

func(p *privateP5Pool)submitSharedP5(task *privateP5Task)error{
    e:=p.shared
    if err:=task.stream.ctx.Err();err!=nil{return err}
    e.mu.Lock()
    e.outstanding++
    // Grow only when admitted demand exceeds existing worker capacity.
    // Retain warm CPU goroutines for the process lifetime.
    if e.outstanding>e.live&&e.live<e.max{p.spawnSharedP5Locked()}
    e.mu.Unlock()
    select{
    case e.tasks<-task:return nil
    case <-task.stream.ctx.Done():
        e.mu.Lock();e.outstanding--;e.mu.Unlock()
        return task.stream.ctx.Err()
    }
}
