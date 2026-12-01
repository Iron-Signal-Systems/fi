// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "path/filepath"
    "strings"
    "sync"
    "sync/atomic"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func TestFIStreamingPoolPublishesBeyondOutstandingLimitWhileFirstHashIsBlocked(t *testing.T) {
    const root = `G:\FI-Test`
    j,err:=rooteval.Open(filepath.Join(t.TempDir(),"root"),root,
        "run-pipelined","2026-12-01T17:25:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    initial,err:=j.ReadWindow(1)
    if err!=nil||len(initial)!=1{t.Fatalf("initial durable root: %v %+v",err,initial)}
    for i:=0;i<800;i++{
        if err:=j.AppendChild(fmt.Sprintf("%s\\task-%03d",root,i));err!=nil{t.Fatal(err)}
    }
    if err:=j.Commit(initial[0].Next,rooteval.Counters{Entries:1},nil);err!=nil{t.Fatal(err)}

    hold:=make(chan struct{})
    defer func(){select{case <-hold:default:close(hold)}}()
    blocked:=make(chan struct{})
    later:=make(chan struct{})
    var blockOnce,laterOnce sync.Once
    var opened,closed atomic.Int32
    factory:=func()(baselineTaskObserver,error){
        opened.Add(1)
        return &fixtureBaselineObserver{
            observe:func(ctx context.Context,path string)(ntfs.Observation,error){
                if strings.HasSuffix(path,"task-000"){
                    blockOnce.Do(func(){close(blocked)})
                    select{
                    case <-hold:
                    case <-ctx.Done():return ntfs.Observation{},ctx.Err()
                    }
                }
                if strings.HasSuffix(path,"task-799"){
                    laterOnce.Do(func(){close(later)})
                }
                return ntfs.Observation{ObservedAt:path},nil
            },
            close:func()error{closed.Add(1);return nil},
        },nil
    }
    commits:=make(chan int64,20)
    ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second)
    defer cancel()
    done:=make(chan error,1)
    go func(){
        done<-streamBaselineJournalWithInterval(ctx,j,4,factory,func(string)bool{return false},
            func(task baselineQueuedTask,result baselineTaskObservation)(rooteval.Counters,error){
                if !result.Observed||result.Err!=nil||result.Value.ObservedAt!=task.Path{
                    return rooteval.Counters{},fmt.Errorf("incorrect result for %s: %+v",task.Path,result)
                }
                return rooteval.Counters{Entries:1,FileObservations:1},nil
            },
            func(count rooteval.Counters)error{
                if err:=j.CommitCompleted(count,nil);err!=nil{return err}
                select{case commits<-j.Status().Entries:default:}
                return nil
            },100*time.Millisecond)
    }()
    // All 799 later tasks must publish and checkpoint while the first hash remains blocked.
    select {
    case <-blocked:
    case <-ctx.Done():t.Fatalf("slow task never entered worker: %v",ctx.Err())
    }
    sawPrefix:=false
    for !sawPrefix {
        select {
        case count:=<-commits:
            if count>=800{sawPrefix=true}
        case err:=<-done:
            t.Fatalf("stream terminated before blocked hash resumed: %v",err)
        case <-ctx.Done():
            t.Fatalf("later evidence did not commit before slow file was released: %v",ctx.Err())
        }
    }
    select{
    case <-later: // Other workers executed 799 later tasks while the first hash blocked.
    case <-ctx.Done():t.Fatalf("slow hash blocked all other source workers: %v",ctx.Err())
    }
    close(hold)
    select{
    case err:=<-done:if err!=nil{t.Fatal(err)}
    case <-ctx.Done():t.Fatalf("stream did not finish after slow file resumed: %v",ctx.Err())
    }
    status:=j.Status()
    if status.Head!=status.Tail||status.Entries!=801||status.FileObservations!=800{
        t.Fatalf("lost or duplicated source task during streaming commit: %+v",status)
    }
    if opened.Load()!=4||closed.Load()!=4{
        t.Fatalf("worker source context leaks or per-window reopen: open=%d close=%d",opened.Load(),closed.Load())
    }
}

func TestFIStreamingPoolPublishesDiscoveredChildrenAndExclusions(t *testing.T){
    const root = `C:\`
    j,err:=rooteval.Open(filepath.Join(t.TempDir(),"server"),root,
        "server-stream","2026-12-01T17:25:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    var processed []string
    var actualCalls atomic.Int32
    err=streamBaselineJournal(context.Background(),j,2,
        func()(baselineTaskObserver,error){
            return &fixtureBaselineObserver{
                observe:func(_ context.Context,path string)(ntfs.Observation,error){
                    actualCalls.Add(1)
                    return ntfs.Observation{ObservedAt:path},nil
                },
            },nil
        },
        func(path string)bool{return strings.Contains(path,"FI-custody")},
        func(task baselineQueuedTask,result baselineTaskObservation)(rooteval.Counters,error){
            processed=append(processed,task.Path)
            if task.Path==root{
                if err:=j.AppendChild(`C:\FI-custody`);err!=nil{return rooteval.Counters{},err}
                if err:=j.AppendChild(`C:\Windows`);err!=nil{return rooteval.Counters{},err}
            }
            if task.Excluded{
                if result.Observed{return rooteval.Counters{},errors.New("excluded FI custody was read by worker")}
                return rooteval.Counters{Entries:1,CollectionErrors:1},nil
            }
            if !result.Observed||result.Err!=nil{
                return rooteval.Counters{},errors.New("nonexcluded task was not observed")
            }
            return rooteval.Counters{Entries:1,FileObservations:1},nil
        },
        func(c rooteval.Counters)error{return j.CommitCompleted(c,nil)})
    if err!=nil{t.Fatal(err)}
    s:=j.Status()
    if s.Head!=s.Tail||s.Entries!=3||s.FileObservations!=2||
        s.CollectionErrors!=1||actualCalls.Load()!=2{
        t.Fatalf("lost child or observed excluded FI custody: status=%+v calls=%d",s,actualCalls.Load())
    }
    if len(processed)!=3||processed[0]!=root{
        t.Fatalf("parent or child observations missing: %q",processed)
    }
    children:=map[string]bool{processed[1]:true,processed[2]:true}
    if !children[`C:\FI-custody`]||!children[`C:\Windows`]{t.Fatalf("incorrect child results: %q",processed)}
}

func TestFIStreamingPoolCancellationDoesNotCommitPendingTask(t *testing.T){
    j,err:=rooteval.Open(filepath.Join(t.TempDir(),"root"),`G:\FI-Test`,
        "cancel-stream","2026-12-01T17:25:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    ctx,cancel:=context.WithCancel(context.Background())
    started:=make(chan struct{})
    var once sync.Once
    result:=make(chan error,1)
    go func(){
        result<-streamBaselineJournal(ctx,j,1,
            func()(baselineTaskObserver,error){
                return &fixtureBaselineObserver{
                    observe:func(ctx context.Context,_ string)(ntfs.Observation,error){
                        once.Do(func(){close(started)})
                        <-ctx.Done()
                        return ntfs.Observation{},ctx.Err()
                    },
                },nil
            },
            func(string)bool{return false},
            func(baselineQueuedTask,baselineTaskObservation)(rooteval.Counters,error){
                return rooteval.Counters{},errors.New("unverified observation was published")
            },
            func(counts rooteval.Counters)error{return j.CommitCompleted(counts,nil)})
    }()
    select{case <-started:case <-time.After(3*time.Second):cancel();t.Fatal("worker never started")}
    cancel()
    select{
    case err:=<-result:if !errors.Is(err,context.Canceled){t.Fatalf("cancellation accepted: %v",err)}
    case <-time.After(3*time.Second):t.Fatal("worker pool did not stop")
    }
    if s:=j.Status();s.Head!=0||s.Entries!=0{
        t.Fatalf("cancellation advanced unverified durable cursor: %+v",s)
    }
}

func TestFIStreamingDispatcherContinuesDuringPublicationAndDoesNotFlushAt128(t *testing.T){
    const root=`G:\FI-Test`
    j,err:=rooteval.Open(filepath.Join(t.TempDir(),"root"),root,
        "dispatch-independent","2026-12-01T19:30:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    first,err:=j.ReadWindow(1)
    if err!=nil||len(first)!=1{t.Fatalf("root task: %v",err)}
    for i:=0;i<400;i++{
        if err:=j.AppendChild(fmt.Sprintf("%s\\task-%03d",root,i));err!=nil{t.Fatal(err)}
    }
    if err:=j.Commit(first[0].Next,rooteval.Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
    ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
    defer cancel()
    publicationBlocked:=make(chan struct{})
    observedLater:=make(chan struct{})
    release:=make(chan struct{})
    var once sync.Once
    var commits atomic.Int32
    done:=make(chan error,1)
    go func(){
        done<-streamBaselineJournalWithInterval(ctx,j,4,
            func()(baselineTaskObserver,error){
                return &fixtureBaselineObserver{
                    observe:func(ctx context.Context,path string)(ntfs.Observation,error){
                        if strings.HasSuffix(path,"task-200"){
                            once.Do(func(){close(observedLater)})
                        }
                        return ntfs.Observation{ObservedAt:path},nil
                    },
                },nil
            },func(string)bool{return false},
            func(task baselineQueuedTask,r baselineTaskObservation)(rooteval.Counters,error){
                if !r.Observed||r.Err!=nil||r.Value.ObservedAt!=task.Path{
                    return rooteval.Counters{},errors.New("invalid fixture observation")
                }
                if strings.HasSuffix(task.Path,"task-000"){
                    close(publicationBlocked)
                    select{case <-release:case <-ctx.Done():return rooteval.Counters{},ctx.Err()}
                }
                return rooteval.Counters{Entries:1,FileObservations:1},nil
            },
            func(c rooteval.Counters)error{
                commits.Add(1)
                return j.CommitCompleted(c,nil)
            },time.Hour)
    }()
    select{case <-publicationBlocked:case <-ctx.Done():t.Fatal("publisher did not enter blocked callback")}
    select{case <-observedLater:case <-ctx.Done():t.Fatal("dispatcher/observers stopped behind publisher")}
    if commits.Load()!=0{t.Fatal("source checkpoint advanced during blocked publication")}
    close(release)
    select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-ctx.Done():t.Fatal("stream did not finish")}
    status:=j.Status()
    if status.Head!=status.Tail||status.FileObservations!=400||commits.Load()!=1{
        t.Fatalf("unexpected artificial flush or incomplete traversal: commits=%d status=%+v",commits.Load(),status)
    }
}

func TestFIStreamingDirectoryDiscoveryDoesNotBlockOtherDirectoryOrFileWorkers(t *testing.T){
    const root=`G:\FI-Test`
    j,err:=rooteval.Open(filepath.Join(t.TempDir(),"run"),root,"discovery","2026-12-01T20:30:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    first,err:=j.ReadWindow(1)
    if err!=nil||len(first)!=1{t.Fatalf("initial task: %v",err)}
    for _,name:=range []string{"slow-dir","fast-dir","file"}{
        if err:=j.AppendChild(root+"\\"+name);err!=nil{t.Fatal(err)}
    }
    if err:=j.Commit(first[0].Next,rooteval.Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
    ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
    defer cancel()
    hold:=make(chan struct{})
    blocked:=make(chan struct{})
    childPublished:=make(chan struct{})
    done:=make(chan error,1)
    go func(){
        done<-streamBaselineJournalWithInterval(ctx,j,2,
            func()(baselineTaskObserver,error){
                return &fixtureBaselineObserver{
                    observe:func(_ context.Context,path string)(ntfs.Observation,error){
                        value:=ntfs.Observation{ObservedAt:path}
                        if strings.HasSuffix(path,"-dir"){value.SubjectKind=records.SubjectDirectory}
                        return value,nil
                    },
                },nil
            },func(string)bool{return false},
            func(task baselineQueuedTask,result baselineTaskObservation)(rooteval.Counters,error){
                if !result.Observed||result.Err!=nil||result.DirectoryError!=nil{
                    return rooteval.Counters{},errors.New("invalid fixture result")
                }
                if strings.HasSuffix(task.Path,`fast-dir\child`){close(childPublished)}
                return rooteval.Counters{Entries:1,FileObservations:1},nil
            },
            func(counts rooteval.Counters)error{return j.CommitCompleted(counts,nil)},
            100*time.Millisecond,
            func(discoveryCtx context.Context,task baselineQueuedTask,_ baselineTaskObservation)(*rooteval.ChildStage,int,error){
                if strings.HasSuffix(task.Path,"slow-dir"){
                    close(blocked)
                    select{case <-hold:case <-discoveryCtx.Done():return nil,0,discoveryCtx.Err()}
                }
                stage,err:=rooteval.NewChildStage(j.Dir())
                if err!=nil{return nil,0,err}
                if err:=stage.Append(task.Path+`\child`);err!=nil{_ =stage.Close();return nil,0,err}
                if err:=stage.Seal();err!=nil{_ =stage.Close();return nil,0,err}
                return stage,1,nil
            })
    }()
    select{case <-blocked:case <-ctx.Done():t.Fatal("slow directory never reached discovery")}
    select{
    case <-childPublished:
    case <-ctx.Done():t.Fatal("slow directory blocked unrelated directory discovery and child publication")
    }
    close(hold)
    select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-ctx.Done():t.Fatal("discovery did not drain")}
    p:=j.Status()
    if p.Head!=p.Tail||p.CompletionRanges!=""||p.Entries!=6||p.FileObservations!=5{
        t.Fatalf("directory staging failed to reconcile: %+v",p)
    }
}
