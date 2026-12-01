// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "sync"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
)

// A bounded backlog prevents baseline work from growing with tree size. Unlike
// the former 512-task stop-the-world collector, this is only a memory bound:
// workers stay alive and a verified prefix is publishable before the rest
// of the in-flight tasks finish.
const (
    baselineStreamMaxInFlight = 256
    baselineStreamCommitEvery = 128
    baselineStreamCommitInterval = 2 * time.Second
    baselineStreamReadAhead = 128
)

type baselineStreamJob struct {
    sequence uint64
    task baselineQueuedTask
}

type baselineStreamResult struct {
    sequence uint64
    observation baselineTaskObservation
}

func addBaselineCounters(to *rooteval.Counters, from rooteval.Counters) {
    to.Entries += from.Entries
    to.FileObservations += from.FileObservations
    to.IncompleteObservations += from.IncompleteObservations
    to.CollectionErrors += from.CollectionErrors
    to.HashErrors += from.HashErrors
}

// streamBaselineJournal is the shared engine for governed-root and independent
// server-volume baselines. It reads ahead only within the *committed* durable
// queue tail, then pipelines a long-lived bounded worker pool with the serial
// evidence publisher. The publisher alone appends child tasks and evidence.
// An out-of-order completed task cannot move the durable Head past an unfinished
// predecessor; a verified contiguous prefix can commit independently of later
// in-flight work. Recovered runs replay only their uncommitted suffix.
func streamBaselineJournal(
    ctx context.Context,
    journal *rooteval.Journal,
    workers int,
    open func()(baselineTaskObserver,error),
    isExcluded func(string)bool,
    publish func(baselineQueuedTask,baselineTaskObservation)(rooteval.Counters,error),
    commit func(int64,rooteval.Counters)error,
)(returnErr error) {
    if ctx==nil||journal==nil||open==nil||publish==nil||commit==nil||
        isExcluded==nil||workers<1||workers>baselineMaximumWorkers {
        return errors.New("FI baseline stream requires bounded workers, durable queue and publisher")
    }
    if err:=ctx.Err();err!=nil{return err}

    // Open each worker's proved NTFS root context once for the entire run.
    // Root and object identity are still reverified on every observation.
    observers:=make([]baselineTaskObserver,0,workers)
    for i:=0;i<workers;i++ {
        observer,err:=open()
        if err!=nil{
            for _,prior:=range observers {_=prior.Close()}
            return fmt.Errorf("open streaming FI baseline worker %d: %w",i,err)
        }
        if observer==nil {
            for _,prior:=range observers {_=prior.Close()}
            return errors.New("nil streaming baseline observer")
        }
        observers=append(observers,observer)
    }

    workerCtx,cancel:=context.WithCancel(ctx)
    jobs:=make(chan baselineStreamJob,baselineStreamMaxInFlight)
    results:=make(chan baselineStreamResult,baselineStreamMaxInFlight)
    var wait sync.WaitGroup
    for _,observer:=range observers{
        wait.Add(1)
        go func(o baselineTaskObserver){
            defer wait.Done()
            for job:=range jobs {
                if workerCtx.Err()!=nil{return}
                value,err:=o.Observe(workerCtx,job.task.Path)
                // The result channel fits every outstanding job even if the
                // coordinator returns on a publication or integrity failure.
                results<-baselineStreamResult{
                    sequence:job.sequence,
                    observation:baselineTaskObservation{
                        Value:value,Err:err,Observed:true,
                    },
                }
            }
        }(observer)
    }
    defer func(){
        cancel()
        close(jobs)
        wait.Wait()
        for _,observer:=range observers{
            if err:=observer.Close();err!=nil {
                returnErr=errors.Join(returnErr,fmt.Errorf("close FI baseline worker: %w",err))
            }
        }
    }()

    status:=journal.Status()
    dispatchCursor:=status.Head
    publishedCursor:=status.Head
    var nextSequence,publishSequence uint64
    inFlight:=make(map[uint64]baselineQueuedTask)
    ready:=make(map[uint64]baselineTaskObservation)
    var uncommitted rooteval.Counters
    uncommittedTasks:=0
    lastCommit:=time.Now()

    checkpoint:=func()error{
        if uncommittedTasks==0{return nil}
        if err:=commit(publishedCursor,uncommitted);err!=nil{return err}
        uncommitted=rooteval.Counters{}
        uncommittedTasks=0
        lastCommit=time.Now()
        return nil
    }

    for {
        if err:=ctx.Err();err!=nil{return err}

        // Deliver in durable task order without a full window barrier. File
        // results may arrive in any order, and only the contiguous finished
        // prefix is published. Each successfully observed directory can stage
        // verified descendants while remaining workers are still hashing.
        for {
            observed,ok:=ready[publishSequence]
            if !ok{break}
            task,exists:=inFlight[publishSequence]
            if !exists{return errors.New("FI baseline stream completion lacks task identity")}
            counts,err:=publish(task,observed)
            if err!=nil{return fmt.Errorf("FI baseline streaming publish %q: %w",task.Path,err)}
            addBaselineCounters(&uncommitted,counts)
            uncommittedTasks++
            publishedCursor=task.Next
            delete(ready,publishSequence)
            delete(inFlight,publishSequence)
            publishSequence++
        }
        if uncommittedTasks>=baselineStreamCommitEvery {
            if err:=checkpoint();err!=nil{return err}
        }
        // At the end of a currently visible queue interval, publish any
        // discovered children before declaring that the run is drained.
        // No sealed receipt may be created while any task is outstanding.
        if len(inFlight)==0&&dispatchCursor==journal.Status().Tail {
            if err:=checkpoint();err!=nil{return err}
            if journal.Status().Head==journal.Status().Tail{return nil}
        }

        capacity:=baselineStreamMaxInFlight-len(inFlight)
        if capacity>0&&dispatchCursor<journal.Status().Tail {
            if capacity>baselineStreamReadAhead{capacity=baselineStreamReadAhead}
            tasks,err:=journal.ReadWindowFrom(dispatchCursor,capacity)
            if err!=nil{return fmt.Errorf("FI baseline streaming queue read: %w",err)}
            if len(tasks)==0{return errors.New("FI baseline stream had a nonempty committed tail but no tasks")}
            for _,item:=range tasks {
                if err:=ctx.Err();err!=nil{return err}
                task:=baselineQueuedTask{
                    Path:item.Path,Next:item.Next,Excluded:isExcluded(item.Path),
                }
                sequence:=nextSequence
                nextSequence++
                inFlight[sequence]=task
                dispatchCursor=task.Next
                if task.Excluded {
                    ready[sequence]=baselineTaskObservation{}
                }else{
                    // Capacity is reserved for the entire result, so this
                    // bounded send cannot prevent the publisher from draining.
                    jobs<-baselineStreamJob{sequence:sequence,task:task}
                }
            }
            continue
        }

        // Every first-result / full-window barrier is gone. An elapsed timer
        // also commits a small completed prefix even if a later file is slow.
        select {
        case <-ctx.Done():
            return ctx.Err()
        case completed:=<-results:
            if completed.sequence<publishSequence {
                return errors.New("FI baseline streaming worker returned a previously published task")
            }
            if _,ok:=inFlight[completed.sequence];!ok {
                return errors.New("FI baseline streaming worker returned unknown task")
            }
            if _,duplicate:=ready[completed.sequence];duplicate {
                return errors.New("FI baseline streaming worker returned duplicate completion")
            }
            ready[completed.sequence]=completed.observation
        case <-time.After(baselineStreamCommitInterval):
            if time.Since(lastCommit)>=baselineStreamCommitInterval{
                if err:=checkpoint();err!=nil{return err}
            }
        }
    }
}
