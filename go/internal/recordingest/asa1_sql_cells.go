//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "context"
    "errors"
    "time"
)

// Each ready family has an independent slot ceiling, separate from worker
// count. All cells still share the existing independent signed-byte budget.
// No dedicated SQL workers, no additional dispatcher goroutine, no duplicate
// record copies. Only dependency-ready jobs belong in these cells.
type asa1SQLHoldingCells struct{
    queues [privateP6FamilyCount]chan privateC1SQLJob
    stop chan struct{}
}
func newASA1SQLHoldingCells(slots int)*asa1SQLHoldingCells{
    c:=&asa1SQLHoldingCells{stop:make(chan struct{})}
    for i:=range c.queues{c.queues[i]=make(chan privateC1SQLJob,slots)}
    return c
}
func(c *asa1SQLHoldingCells)len()int{
    n:=0
    for _,q:=range c.queues{n+=len(q)}
    return n
}
func(c *asa1SQLHoldingCells)capacity()int{
    n:=0
    for _,q:=range c.queues{n+=cap(q)}
    return n
}
// Only the process owner closes after every batch owner has joined its
// submissions. No producer may race shutdown. The worker scans queued jobs
// before honoring stop; callers must not close while work is active.
func(c *asa1SQLHoldingCells)close(){close(c.stop)}
func(c *asa1SQLHoldingCells)put(ctx,owner context.Context,job privateC1SQLJob)error{
    if job.family>=privateP6FamilyCount{return errors.New("ASA-1 SQL cell: invalid family")}
    if err:=ctx.Err();err!=nil{return err}
    if err:=owner.Err();err!=nil{return err}
    select{case <-c.stop:return errors.New("ASA-1 SQL cells closed");default:}
    select{
    case <-ctx.Done():return ctx.Err()
    case <-owner.Done():return owner.Err()
    case <-c.stop:return errors.New("ASA-1 SQL cells closed")
    case c.queues[job.family]<-job:return nil
    }
}
// Round-robin scan prevents an always-ready family monopolizing one
// worker. Blocking select sleeps without polling when all cells are empty.
// Worker owns next, shared only by that worker across its own SQL jobs.
func(c *asa1SQLHoldingCells)next(idle <-chan time.Time,next *int)(privateC1SQLJob,bool,bool){
    n:=int(privateP6FamilyCount)
    for offset:=0;offset<n;offset++{
        i:=(*next+offset)%n
        select{
        case j:=<-c.queues[i]:*next=(i+1)%n;return j,true,false
        default:
        }
    }
    var j privateC1SQLJob
    select{
    case <-c.stop:return j,false,false
    case <-idle:return j,true,true
    case j=<-c.queues[privateP6Security]:
    case j=<-c.queues[privateP6File]:
    case j=<-c.queues[privateP6Coverage]:
    case j=<-c.queues[privateP6USN]:
    case j=<-c.queues[privateP6Other]:
    }
    *next=(int(j.family)+1)%n
    return j,true,false
}
func(w *privateC1FiveSQL)hasSQLQueue()bool{return w.jobs!=nil||w.asa1Cells!=nil}
func(w *privateC1FiveSQL)sqlQueueLen()int{
    if w.asa1Cells!=nil{return w.asa1Cells.len()}
    return len(w.jobs)
}
func(w *privateC1FiveSQL)sqlQueueCapacity()int{
    if w.asa1Cells!=nil{return w.asa1Cells.capacity()}
    return cap(w.jobs)
}
func(w *privateC1FiveSQL)nextSQLJob(idle <-chan time.Time,next *int)(privateC1SQLJob,bool,bool){
    if w.asa1Cells!=nil{return w.asa1Cells.next(idle,next)}
    select{
    case j,ok:=<-w.jobs:return j,ok,false
    case <-idle:return privateC1SQLJob{},true,true
    }
}
func(w *privateC1FiveSQL)enqueueReadySQLJob(ctx context.Context,job privateC1SQLJob)error{
    if w.asa1Cells!=nil{return w.asa1Cells.put(ctx,w.ctx,job)}
    select{
    case <-ctx.Done():return ctx.Err()
    case <-w.ctx.Done():return w.ctx.Err()
    case w.jobs<-job:return nil
    }
}
