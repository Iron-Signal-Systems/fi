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
    "sync/atomic"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

type fixtureBaselineObserver struct {
    observe func(context.Context,string)(ntfs.Observation,error)
    close func()error
}
func (x *fixtureBaselineObserver)Observe(ctx context.Context,path string)(ntfs.Observation,error){
    return x.observe(ctx,path)
}
func (x *fixtureBaselineObserver)Close()error{
    if x.close!=nil{return x.close()}
    return nil
}

func TestBaselineParallelWorkersPreserveOrderAndBoundedContexts(t *testing.T){
    const count=32
    const workers=4
    tasks:=make([]baselineQueuedTask,count)
    for i:=range tasks{tasks[i]=baselineQueuedTask{Path:fmt.Sprintf("task-%02d",i),Next:int64(i+1)}}
    var opened,closed,active,peak,first atomic.Int32
    started:=make(chan struct{},workers)
    release:=make(chan struct{})
    var mu sync.Mutex
    seen:=make(map[string]int)
    factory:=func()(baselineTaskObserver,error){
        opened.Add(1)
        return &fixtureBaselineObserver{
            observe:func(ctx context.Context,path string)(ntfs.Observation,error){
                n:=active.Add(1)
                for {
                    p:=peak.Load()
                    if n<=p||peak.CompareAndSwap(p,n){break}
                }
                if first.Add(1)<=workers{started<-struct{}{}}
                select{
                case <-ctx.Done():active.Add(-1);return ntfs.Observation{},ctx.Err()
                case <-release:
                }
                // Out-of-order completions must never reorder the task index.
                mu.Lock();seen[path]++;mu.Unlock()
                active.Add(-1)
                return ntfs.Observation{ObservedAt:path},nil
            },
            close:func()error{closed.Add(1);return nil},
        },nil
    }
    resultCh:=make(chan []baselineTaskObservation,1)
    failureCh:=make(chan error,1)
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    go func(){
        out,err:=collectBaselineWindow(ctx,tasks,workers,factory)
        resultCh<-out
        failureCh<-err
    }()
    for i:=0;i<workers;i++{
        select{
        case <-started:
        case <-ctx.Done():
            close(release)
            t.Fatalf("worker pool failed to achieve concurrency: %v",ctx.Err())
        }
    }
    close(release)
    out:=<-resultCh
    if err:=<-failureCh;err!=nil{t.Fatal(err)}
    if opened.Load()!=workers||closed.Load()!=workers{
        t.Fatalf("contexts opened=%d closed=%d expected %d",opened.Load(),closed.Load(),workers)
    }
    if peak.Load()<2||peak.Load()>workers{
        t.Fatalf("unbounded or serial file workers: peak=%d",peak.Load())
    }
    for i,task:=range tasks{
        if !out[i].Observed||out[i].Value.ObservedAt!=task.Path||out[i].Err!=nil{
            t.Fatalf("task %d reordered or incomplete: %+v",i,out[i])
        }
        if seen[task.Path]!=1{t.Fatalf("task %d observed %d times",i,seen[task.Path])}
    }
}

func TestBaselineExcludedPathsNeverReachWorker(t *testing.T){
    tasks:=[]baselineQueuedTask{
        {Path:"C:\\Windows",Next:10},
        {Path:"C:\\ProgramData\\FI\\custody",Next:20,Excluded:true},
        {Path:"C:\\Users",Next:30},
    }
    var observed []string
    var mu sync.Mutex
    out,err:=collectBaselineWindow(context.Background(),tasks,2,
        func()(baselineTaskObserver,error){
            return &fixtureBaselineObserver{
                observe:func(_ context.Context,path string)(ntfs.Observation,error){
                    mu.Lock()
                    observed=append(observed,path)
                    mu.Unlock()
                    return ntfs.Observation{ObservedAt:path},nil
                },
            },nil
        })
    if err!=nil{t.Fatal(err)}
    if out[1].Observed||len(observed)!=2{
        t.Fatalf("excluded FI custody was observed: seen=%q output=%+v",observed,out)
    }
}

func TestBaselineWorkerRetainsIndividualSourceError(t *testing.T){
    sourceErr:=errors.New("source access denied")
    tasks:=[]baselineQueuedTask{{Path:"test1",Next:1},{Path:"test2",Next:2}}
    out,err:=collectBaselineWindow(context.Background(),tasks,2,func()(baselineTaskObserver,error){
        return &fixtureBaselineObserver{observe:func(_ context.Context,path string)(ntfs.Observation,error){
            if path=="test1"{return ntfs.Observation{},sourceErr}
            return ntfs.Observation{ObservedAt:path},nil
        }},nil
    })
    if err!=nil{t.Fatal(err)}
    if !errors.Is(out[0].Err,sourceErr)||!out[0].Observed||
        !out[1].Observed||out[1].Err!=nil{
        t.Fatalf("per-object evidence failure lost or conflated with pool failure: %+v",out)
    }
}

func TestBaselineWorkerStartupFailureClosesAlreadyProvenRoot(t *testing.T){
    var opens,closes atomic.Int32
    _,err:=collectBaselineWindow(context.Background(),
        []baselineQueuedTask{{Path:"a"},{Path:"b"}},2,func()(baselineTaskObserver,error){
            if opens.Add(1)==2{return nil,errors.New("second root context failed")}
            return &fixtureBaselineObserver{close:func()error{closes.Add(1);return nil}},nil
        })
    if err==nil||closes.Load()!=1{t.Fatalf("root context leaked on startup failure: closes=%d err=%v",closes.Load(),err)}
}

func TestBaselineWindowCancellationFailsClosed(t *testing.T){
    ctx,cancel:=context.WithCancel(context.Background())
    started:=make(chan struct{},1)
    finished:=make(chan error,1)
    go func(){
        _,err:=collectBaselineWindow(ctx,
            []baselineQueuedTask{{Path:"a",Next:1},{Path:"b",Next:2}},1,
            func()(baselineTaskObserver,error){
                return &fixtureBaselineObserver{observe:func(ctx context.Context,_ string)(ntfs.Observation,error){
                    select{case started<-struct{}{}:default:}
                    <-ctx.Done()
                    return ntfs.Observation{},ctx.Err()
                }},nil
            })
        finished<-err
    }()
    <-started
    cancel()
    select{
    case err:=<-finished:
        if !errors.Is(err,context.Canceled){t.Fatalf("cancellation accepted as verified source: %v",err)}
    case <-time.After(3*time.Second):
        t.Fatal("baseline worker pool did not drain on cancellation")
    }
}

func TestBaselineWorkerLimitsFailClosed(t *testing.T){
    tasks:=[]baselineQueuedTask{{Path:"a"}}
    open:=func()(baselineTaskObserver,error){
        return &fixtureBaselineObserver{observe:func(context.Context,string)(ntfs.Observation,error){
            return ntfs.Observation{},nil
        }},nil
    }
    for _,n:=range []int{-1,0,baselineMaximumWorkers+1}{
        if _,err:=collectBaselineWindow(context.Background(),tasks,n,open);err==nil{
            t.Fatalf("worker count %d was accepted",n)
        }
    }
    tooMany:=make([]baselineQueuedTask,rootEvaluationCheckpointEvery+1)
    if _,err:=collectBaselineWindow(context.Background(),tooMany,1,open);err==nil{
        t.Fatal("oversized in-memory task window accepted")
    }
}
