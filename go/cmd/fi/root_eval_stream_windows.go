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

// These are dispatch memory bounds, NOT evidence batch size limits.
const (
    baselineStreamMaxInFlight = 256
    baselineStreamReadAhead = 128
    baselineStreamCommitInterval = 59 * time.Second
)

type baselineStreamJob struct {
    sequence uint64
    task baselineQueuedTask
}

type baselineStreamResult struct {
    job baselineStreamJob
    observation baselineTaskObservation
}

func addBaselineCounters(to *rooteval.Counters, from rooteval.Counters) {
    to.Entries += from.Entries
    to.FileObservations += from.FileObservations
    to.IncompleteObservations += from.IncompleteObservations
    to.CollectionErrors += from.CollectionErrors
    to.HashErrors += from.HashErrors
}

// streamBaselineJournal is the shared engine for both independent baselines.
// A separate dispatcher owns the read cursor; long-lived observers own their
// NTFS handles; a single ordered publisher owns evidence and durable state.
// Dispatch continues through spool finalization/verification until its bounded
// outstanding-work budget is exhausted. No record-count flush trigger exists.
// Staged children may be dispatched after their parent's complete observation
// and enumeration, but ONLY verified published prefixes become durable.
func streamBaselineJournal(
    ctx context.Context,
    journal *rooteval.Journal,
    workers int,
    open func()(baselineTaskObserver,error),
    isExcluded func(string)bool,
    publish func(baselineQueuedTask,baselineTaskObservation)(rooteval.Counters,error),
    commit func(int64,rooteval.Counters)error,
)(returnErr error) {
    return streamBaselineJournalWithInterval(ctx,journal,workers,open,isExcluded,publish,commit,baselineStreamCommitInterval)
}

func streamBaselineJournalWithInterval(
    ctx context.Context,
    journal *rooteval.Journal,
    workers int,
    open func()(baselineTaskObserver,error),
    isExcluded func(string)bool,
    publish func(baselineQueuedTask,baselineTaskObservation)(rooteval.Counters,error),
    commit func(int64,rooteval.Counters)error,
    interval time.Duration,
)(returnErr error) {
    if ctx==nil||journal==nil||open==nil||publish==nil||commit==nil||
        isExcluded==nil||workers<1||workers>baselineMaximumWorkers||interval<=0 {
        return errors.New("FI baseline stream requires bounded workers, staged queue and publisher")
    }
    if err:=ctx.Err();err!=nil{return err}
    view,err:=journal.NewDispatchView()
    if err!=nil{return err}
    initialHead:=journal.Status().Head
    observers:=make([]baselineTaskObserver,0,workers)
    defer func(){
        for _,observer:=range observers{
            if err:=observer.Close();err!=nil {
                returnErr=errors.Join(returnErr,fmt.Errorf("close FI baseline worker: %w",err))
            }
        }
    }()
    for i:=0;i<workers;i++ {
        observer,err:=open()
        if err!=nil{return fmt.Errorf("open streaming FI baseline worker %d: %w",i,err)}
        if observer==nil{return errors.New("nil streaming baseline observer")}
        observers=append(observers,observer)
    }

    workerCtx,cancel:=context.WithCancel(ctx)
    jobs:=make(chan baselineStreamJob,baselineStreamMaxInFlight)
    results:=make(chan baselineStreamResult,baselineStreamMaxInFlight)
    slots:=make(chan struct{},baselineStreamMaxInFlight)
    discovered:=make(chan struct{},1)
    dispatchErr:=make(chan error,1)
    var wait sync.WaitGroup
    defer func(){
        cancel()
        wait.Wait()
    }()

    // Dispatcher reads immutable bytes from a separate run-local view. It
    // does not read mutable progress or wait for a batch to be finalized.
    wait.Add(1)
    go func(){
        defer wait.Done()
        defer close(jobs)
        cursor:=initialHead
        var sequence uint64
        for {
            if workerCtx.Err()!=nil{return}
            if cursor==view.Tail(){
                select{case <-workerCtx.Done():return;case <-discovered:}
                continue
            }
            tasks,err:=view.ReadWindowFrom(cursor,baselineStreamReadAhead)
            if err!=nil||len(tasks)==0{
                if err==nil{err=errors.New("nonempty exposed baseline queue returned no tasks")}
                dispatchErr<-err
                return
            }
            for _,item:=range tasks{
                select{
                case <-workerCtx.Done():return
                case slots<-struct{}{}:
                }
                job:=baselineStreamJob{sequence:sequence,task:baselineQueuedTask{
                    Path:item.Path,Next:item.Next,Excluded:isExcluded(item.Path),
                }}
                sequence++
                cursor=item.Next
                if job.task.Excluded{
                    select{
                    case <-workerCtx.Done():return
                    case results<-baselineStreamResult{job:job}:
                    }
                }else{
                    select{
                    case <-workerCtx.Done():return
                    case jobs<-job:
                    }
                }
            }
        }
    }()

    for _,observer:=range observers{
        wait.Add(1)
        go func(o baselineTaskObserver){
            defer wait.Done()
            for job:=range jobs{
                if workerCtx.Err()!=nil{return}
                value,err:=o.Observe(workerCtx,job.task.Path)
                select{
                case <-workerCtx.Done():return
                case results<-baselineStreamResult{job:job,observation:baselineTaskObservation{
                    Value:value,Err:err,Observed:true,
                }}:
                }
            }
        }(observer)
    }

    publishedCursor:=initialHead
    var publishSequence uint64
    ready:=make(map[uint64]baselineStreamResult)
    var uncommitted rooteval.Counters
    uncommittedTasks:=0
    lastCommit:=time.Now()
    ticker:=time.NewTicker(interval)
    defer ticker.Stop()

    checkpoint:=func()error{
        if uncommittedTasks==0{return nil}
        if err:=ctx.Err();err!=nil{return err}
        if err:=commit(publishedCursor,uncommitted);err!=nil{return err}
        uncommitted=rooteval.Counters{}
        uncommittedTasks=0
        lastCommit=time.Now()
        ticker.Reset(interval)
        return nil
    }

    for {
        if err:=ctx.Err();err!=nil{return err}
        select{case err:=<-dispatchErr:return fmt.Errorf("FI baseline dispatch: %w",err);default:}

        // Check time after every published task so a continuously ready queue
        // cannot starve the timed flush. Normal size rollover remains owned
        // by spool.Writer.Append, independently of this checkpoint cadence.
        if uncommittedTasks>0&&time.Since(lastCommit)>=interval{
            if err:=checkpoint();err!=nil{return err}
        }
        if publishedCursor==view.Tail(){
            if err:=checkpoint();err!=nil{return err}
            if journal.Status().Head!=journal.Status().Tail{
                return errors.New("FI baseline completed without durable queue drain")
            }
            return nil
        }

        if result,ok:=ready[publishSequence];ok{
            task:=result.job.task
            if task.Next<=publishedCursor||task.Next>view.Tail(){
                return errors.New("FI baseline publisher received invalid task cursor")
            }
            counts,err:=publish(task,result.observation)
            if err!=nil{return fmt.Errorf("FI baseline streaming publish %q: %w",task.Path,err)}
            if err:=ctx.Err();err!=nil{return err}
            // Expose children only AFTER the whole parent publication callback
            // succeeded. They are staging, not durable source acknowledgement.
            previousTail:=view.Tail()
            if err:=journal.ExposeStagedTasks(view);err!=nil{return err}
            if view.Tail()!=previousTail{
                select{case discovered<-struct{}{}:default:}
            }
            addBaselineCounters(&uncommitted,counts)
            uncommittedTasks++
            publishedCursor=task.Next
            delete(ready,publishSequence)
            publishSequence++
            <-slots
            continue
        }

        select{
        case <-ctx.Done():return ctx.Err()
        case err:=<-dispatchErr:return fmt.Errorf("FI baseline dispatch: %w",err)
        case result:=<-results:
            sequence:=result.job.sequence
            if sequence<publishSequence{return errors.New("FI baseline worker returned a previously published task")}
            if _,duplicate:=ready[sequence];duplicate{return errors.New("FI baseline worker returned duplicate completion")}
            ready[sequence]=result
        case <-ticker.C:
            if err:=checkpoint();err!=nil{return err}
        }
    }
}
