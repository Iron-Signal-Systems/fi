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

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const (
    baselineStreamMaxInFlight = 256
    baselineStreamReadAhead = 128
    baselineStreamCommitInterval = 59 * time.Second
    baselineDiscoveryWorkers = 2
)

type baselineStreamJob struct {
    start int64
    task baselineQueuedTask
}

type baselineStreamResult struct {
    job baselineStreamJob
    observation baselineTaskObservation
    children *rooteval.ChildStage
}

type baselineDiscover func(context.Context,baselineQueuedTask,baselineTaskObservation)(*rooteval.ChildStage,int,error)

func addBaselineCounters(to *rooteval.Counters, from rooteval.Counters) {
    to.Entries += from.Entries
    to.FileObservations += from.FileObservations
    to.IncompleteObservations += from.IncompleteObservations
    to.CollectionErrors += from.CollectionErrors
    to.DelegatedNamespaces += from.DelegatedNamespaces
    to.HashErrors += from.HashErrors
}

// Dispatch, object observation, directory enumeration and evidence publication
// are independent bounded stages. Completion order is NOT traversal order.
// A slow object occupies one slot, never the entire outstanding-task window.
// Recovery tracks completed intervals beyond the contiguous prefix and only
// acknowledges them after all corresponding spool evidence is durable.
func streamBaselineJournal(
    ctx context.Context,
    journal *rooteval.Journal,
    workers int,
    open func()(baselineTaskObserver,error),
    isExcluded func(string)bool,
    publish func(baselineQueuedTask,baselineTaskObservation)(rooteval.Counters,error),
    commit func(rooteval.Counters)error,
    discover ...baselineDiscover,
)error {
    interval:=baselineStreamCommitInterval
    if spool.CheckpointReleaseEnabled(){interval=spool.IndependentPublicationInterval}
    return streamBaselineJournalWithInterval(ctx,journal,workers,open,isExcluded,publish,commit,interval,discover...)
}

func streamBaselineJournalWithInterval(
    ctx context.Context,
    journal *rooteval.Journal,
    workers int,
    open func()(baselineTaskObserver,error),
    isExcluded func(string)bool,
    publish func(baselineQueuedTask,baselineTaskObservation)(rooteval.Counters,error),
    commit func(rooteval.Counters)error,
    interval time.Duration,
    discover ...baselineDiscover,
)(returnErr error) {
    if ctx==nil||journal==nil||open==nil||publish==nil||commit==nil||
        isExcluded==nil||workers<1||workers>baselineMaximumWorkers||interval<=0||len(discover)>1{
        return errors.New("FI baseline stream requires bounded workers, staged queue and publisher")
    }
    if err:=ctx.Err();err!=nil{return err}
    admission:=baselineAdmissionFromContext(ctx)
    if admission!=nil&&workers!=admission.controller.Stats().WorkersMax{
        return errors.New("FI baseline pool differs from adaptive worker maximum")
    }
    view,err:=journal.NewDispatchView()
    if err!=nil{return err}
    initialProgress:=journal.Status()
    initialHead:=initialProgress.Head
    observers:=make([]baselineTaskObserver,0,workers)
    defer func(){
        for _,observer:=range observers{
            if err:=observer.Close();err!=nil{
                returnErr=errors.Join(returnErr,fmt.Errorf("close FI baseline worker: %w",err))
            }
        }
    }()
    for i:=0;i<workers;i++{
        observer,err:=open()
        if err!=nil{return fmt.Errorf("open streaming FI baseline worker %d: %w",i,err)}
        if observer==nil{return errors.New("nil streaming baseline observer")}
        observers=append(observers,observer)
    }

    live:=newBaselineLiveThroughput(journal.Dir(),initialProgress.Root,initialProgress.RunID,workers,admission)
    defer func(){live.Close(returnErr==nil)}()

    workerCtx,cancel:=context.WithCancel(ctx)
    jobs:=make(chan baselineStreamJob,baselineStreamMaxInFlight)
    directories:=make(chan baselineStreamResult,baselineStreamMaxInFlight)
    results:=make(chan baselineStreamResult,baselineStreamMaxInFlight)
    slots:=make(chan struct{},baselineStreamMaxInFlight)
    discovered:=make(chan struct{},1)
    dispatchErr:=make(chan error,workers+baselineDiscoveryWorkers+1)
    var wait sync.WaitGroup
    defer func(){
        cancel()
        wait.Wait()
        // Every discovery stage is owned by either a worker or a queued
        // result. Close unconsumed stages after all producers have exited.
        close(results)
        for item:=range results{
            if item.children!=nil{returnErr=errors.Join(returnErr,item.children.Close())}
        }
    }()

    emit:=func(item baselineStreamResult){
        select{
        case <-workerCtx.Done():
            if item.children!=nil{_ =item.children.Close()}
        case results<-item:
        }
    }

    wait.Add(1)
    go func(){
        defer wait.Done()
        defer close(jobs)
        cursor:=initialHead
        for {
            if workerCtx.Err()!=nil{return}
            cursor=view.SkipCompleted(cursor)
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
                start:=cursor
                cursor=item.Next
                if skip:=view.SkipCompleted(start);skip>start{
                    if skip<cursor{dispatchErr<-errors.New("partial committed task interval");return}
                    continue
                }
                select{case <-workerCtx.Done():return;case slots<-struct{}{}:}
                job:=baselineStreamJob{start:start,task:baselineQueuedTask{
                    Path:item.Path,Next:item.Next,Excluded:isExcluded(item.Path),
                }}
                if job.task.Excluded{
                    emit(baselineStreamResult{job:job})
                }else{
                    select{case <-workerCtx.Done():return;case jobs<-job:}
                }
            }
        }
    }()

    // Directory work uses separate bounded consumers. File workers do not
    // enumerate directories or wait for the publisher to discover descendants.
    if len(discover)==1&&discover[0]!=nil{
        for i:=0;i<baselineDiscoveryWorkers;i++{
            wait.Add(1)
            go func(){
                defer wait.Done()
                for{
                    select{
                    case <-workerCtx.Done():return
                    case item:=<-directories:
                        if err:=admission.acquire(workerCtx);err!=nil{return}
                        stage,n,err:=discover[0](workerCtx,item.job.task,item.observation)
                        if finishErr:=admission.finish(0,err!=nil);finishErr!=nil{
                            if stage!=nil{_ =stage.Close()}
                            select{case dispatchErr<-finishErr:case <-workerCtx.Done():}
                            return
                        }
                        item.children=stage
                        item.observation.DirectoryChildren=n
                        item.observation.DirectoryError=err
                        emit(item)
                    }
                }
            }()
        }
    }
    for _,observer:=range observers{
        wait.Add(1)
        go func(o baselineTaskObserver){
            defer wait.Done()
            for job:=range jobs{
                if workerCtx.Err()!=nil{return}
                if err:=admission.acquire(workerCtx);err!=nil{return}
                live.busy.Add(1)
                value,err:=o.Observe(workerCtx,job.task.Path)
                live.busy.Add(-1)
                completed:=uint64(0)
                if err==nil{completed=1}
                if finishErr:=admission.finish(completed,err!=nil);finishErr!=nil{
                    select{case dispatchErr<-finishErr:case <-workerCtx.Done():}
                    return
                }
                live.attempts.Add(1)
                if err==nil{live.observed.Add(1)}else{live.errors.Add(1)}
                item:=baselineStreamResult{job:job,observation:baselineTaskObservation{
                    Value:value,Err:err,Observed:true,
                }}
                if len(discover)==1&&discover[0]!=nil&&err==nil&&
                    value.SubjectKind==records.SubjectDirectory&&value.Reparse.State!=records.ReparseStatePresent{
                    select{case <-workerCtx.Done():return;case directories<-item:}
                }else{emit(item)}
            }
        }(observer)
    }

    publication,_:=ctx.Value(baselinePublicationKey{}).(*baselinePublication)
    var uncommitted rooteval.Counters
    lastCommit:=time.Now()
    lane,bounded:=baselineLaneFromContext(ctx)
    if bounded&&lane.publication.BaselineCheckpointEvery>0{interval=lane.publication.BaselineCheckpointEvery}
    ticker:=time.NewTicker(interval)
    defer ticker.Stop()
    checkpoint:=func()error{
        if uncommitted.Entries==0{return nil}
        if err:=ctx.Err();err!=nil{return err}
        if err:=commit(uncommitted);err!=nil{return err}
        live.committed.Add(uint64(uncommitted.FileObservations))
        uncommitted=rooteval.Counters{}
        lastCommit=time.Now()
        ticker.Reset(interval)
        return nil
    }

    ageTimer:=time.NewTimer(time.Hour)
    ageTimer.Stop()
    defer ageTimer.Stop()
    var ageDeadline time.Time
    var ageC <-chan time.Time
    for{
        if err:=ctx.Err();err!=nil{return err}
        // Release bounded completed work ahead of the five-minute sender
        // rollover when a large baseline is accumulating private batches.
        // This is a producer checkpoint, not an extra transport generation.
        pressure:=bounded&&lane.publication.BaselineCheckpointEntries>0&&uint64(uncommitted.Entries)>=uint64(lane.publication.BaselineCheckpointEntries)
        if uncommitted.Entries>0&&(time.Since(lastCommit)>=interval||pressure){
            if err:=checkpoint();err!=nil{return err}
        }
        if publication!=nil{
            reason,err:=publication.writer.TaskBatchClosure(time.Now(),publication.maxAge)
            if err!=nil{return err}
            if publication.split||reason!=spool.BatchRemainOpen{
                if err:=checkpoint();err!=nil{return err}
                if err:=publication.Seal();err!=nil{return err}
            }
            deadline,err:=publication.writer.TaskBatchDeadline(publication.maxAge)
            if err!=nil{return err}
            if deadline!=ageDeadline{
                ageTimer.Stop()
                select{case <-ageTimer.C:default:}
                ageDeadline=deadline
                ageC=nil
                if !deadline.IsZero(){ageTimer.Reset(max(time.Until(deadline),0));ageC=ageTimer.C}
            }
        }
        if journal.CompletionHead()==view.Tail(){
            if err:=checkpoint();err!=nil{return err}
            if publication!=nil{if err:=publication.Seal();err!=nil{return err}}
            if journal.Status().Head!=journal.Status().Tail||journal.Status().CompletionRanges!=""{
                return errors.New("FI baseline completed without durable queue drain")
            }
            return nil
        }
        select{
        case <-ctx.Done():return ctx.Err()
        case err:=<-dispatchErr:return fmt.Errorf("FI baseline dispatch: %w",err)
        case <-ticker.C:
            if err:=checkpoint();err!=nil{return err}
        case <-ageC:
            ageDeadline=time.Time{}
            ageC=nil
        case item:=<-results:
            task:=item.job.task
            // Accept each completed result immediately. No map of results
            // waiting for an earlier task; only coalesced completion ranges.
            var counts rooteval.Counters
            var err error
            if publication!=nil{err=publication.BeginTask()}
            if err==nil{counts,err=publish(task,item.observation)}
            if err==nil&&counts.Entries!=1{err=errors.New("baseline publisher must account for exactly one task")}
            if err==nil{err=ctx.Err()}
            if err==nil&&publication!=nil{err=publication.AdmitTask(checkpoint)}
            if item.children!=nil{
                if err==nil{err=journal.AppendChildStage(item.children)}
                err=errors.Join(err,item.children.Close())
            }
            if err!=nil{return fmt.Errorf("FI baseline streaming publish %q: %w",task.Path,err)}
            if err:=journal.MarkCompleted(item.job.start,task.Next);err!=nil{return err}
            previousTail:=view.Tail()
            if err:=journal.ExposeStagedTasks(view);err!=nil{return err}
            if view.Tail()!=previousTail{select{case discovered<-struct{}{}:default:}}
            addBaselineCounters(&uncommitted,counts)
            live.prepared.Add(uint64(counts.FileObservations))
            <-slots
        }
    }
}
