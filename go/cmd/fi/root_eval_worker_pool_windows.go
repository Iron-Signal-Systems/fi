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

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

const baselineMaximumWorkers = 32

type baselineQueuedTask struct {
    Path string
    Next int64
    Excluded bool
}

type baselineTaskObservation struct {
    Value ntfs.Observation
    Err error
    Observed bool
    DirectoryChildren int
    DirectoryError error
}

type baselineTaskObserver interface {
    Observe(context.Context,string)(ntfs.Observation,error)
    Close()error
}

type baselineWorkerResult struct {
    Index int
    Observation ntfs.Observation
    Err error
}

// collectBaselineWindow executes only the next bounded, previously committed
// journal window. A worker retains its own root context and finishes the entire
// NTFS observation, three hashes and verification before returning. Results
// are indexed by original journal order; the single coordinator publishes
// them in that order. No worker may append a child or advance the journal.
// A worker failure/cancellation discards the in-memory window, not its
// previous durable checkpoint. Existing source records are never fabricated.
func collectBaselineWindow(ctx context.Context,tasks []baselineQueuedTask,
    workerLimit int,open func()(baselineTaskObserver,error),
)([]baselineTaskObservation,error){
    if ctx==nil||open==nil||workerLimit<1||workerLimit>baselineMaximumWorkers||
        len(tasks)>rootEvaluationCheckpointEvery{
        return nil,errors.New("baseline worker pool requires bounded task and worker authority")
    }
    if err:=ctx.Err();err!=nil{return nil,err}
    output:=make([]baselineTaskObservation,len(tasks))
    indices:=make([]int,0,len(tasks))
    for index,task:=range tasks{
        if task.Path==""{return nil,errors.New("baseline queued task has empty path")}
        if !task.Excluded{indices=append(indices,index)}
    }
    if len(indices)==0{return output,nil}
    count:=workerLimit
    if count>len(indices){count=len(indices)}
    observers:=make([]baselineTaskObserver,0,count)
    closeObservers:=func()error{
        var closeErr error
        for _,item:=range observers{
            closeErr=errors.Join(closeErr,item.Close())
        }
        return closeErr
    }
    for i:=0;i<count;i++{
        observer,err:=open()
        if err!=nil{
            return nil,errors.Join(fmt.Errorf("open independent baseline worker %d: %w",i,err),closeObservers())
        }
        if observer==nil{
            return nil,errors.Join(errors.New("baseline worker factory returned nil"),closeObservers())
        }
        observers=append(observers,observer)
    }

    workerCtx,cancel:=context.WithCancel(ctx)
    jobs:=make(chan int)
    results:=make(chan baselineWorkerResult,len(indices))
    var wg sync.WaitGroup
    for _,observer:=range observers{
        wg.Add(1)
        go func(worker baselineTaskObserver){
            defer wg.Done()
            for index:=range jobs{
                if workerCtx.Err()!=nil{return}
                value,err:=worker.Observe(workerCtx,tasks[index].Path)
                // The window bounds this channel; send cannot block even if
                // cancellation occurs while another worker is mid-read.
                results<-baselineWorkerResult{Index:index,Observation:value,Err:err}
            }
        }(observer)
    }
    submitted:=make(chan struct{})
    go func(){
        defer close(submitted)
        defer close(jobs)
        for _,index:=range indices{
            select{
            case <-workerCtx.Done():return
            case jobs<-index:
            }
        }
    }()
    var runErr error
    for completed:=0;completed<len(indices);completed++{
        select{
        case <-ctx.Done():
            runErr=ctx.Err()
        case result:=<-results:
            if result.Index<0||result.Index>=len(tasks)||output[result.Index].Observed{
                runErr=errors.New("baseline worker returned duplicate or invalid task identity")
            }else{
                output[result.Index]=baselineTaskObservation{
                    Value:result.Observation,Err:result.Err,Observed:true,
                }
            }
        }
        if runErr!=nil{break}
    }
    cancel()
    <-submitted
    wg.Wait()
    closeErr:=closeObservers()
    if runErr!=nil{return nil,errors.Join(runErr,closeErr)}
    if closeErr!=nil{return nil,fmt.Errorf("close baseline worker root contexts: %w",closeErr)}
    for _,index:=range indices{
        if !output[index].Observed{
            return nil,fmt.Errorf("baseline task %d has no complete worker result",index)
        }
    }
    return output,nil
}
