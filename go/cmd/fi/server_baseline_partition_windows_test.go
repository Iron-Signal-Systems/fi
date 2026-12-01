// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "os"
    "sync/atomic"
    "path/filepath"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func TestGovernedDelegationDoesNotSuppressSiblingOrCaseDistinctPath(t *testing.T){
    roots:=[]string{`G:\FI-Test`}
    for _,path:=range []string{`G:\FI-Test`,`G:\FI-Test\nested\item.txt`}{
        if !delegatedGovernedNamespace(path,roots){t.Fatalf("governed path not delegated: %q",path)}
    }
    for _,path:=range []string{`G:\`,`G:\FI-Test-Other`,`G:\FI-Test2\item.txt`,`G:\fi-test\case-sensitive.txt`,`C:\FI-Test`}{
        if delegatedGovernedNamespace(path,roots){t.Fatalf("unrelated path delegated: %q",path)}
    }
    if !delegatedGovernedNamespace(`G:\file.txt`,[]string{`G:\`}){t.Fatal("whole governed volume not delegated")}
}

func TestServerPartitionWitnessFencesOldAndChangedWork(t *testing.T){
    old:=t.TempDir()
    if err:=os.WriteFile(filepath.Join(old,"progress.json"),[]byte("{}"),0600);err!=nil{t.Fatal(err)}
    first:=serverBaselinePartition{Version:"fi-server-baseline-partition/1",
        Server:ntfs.BaselineNamespace{Requested:`G:\`},
        Governed:[]ntfs.BaselineNamespace{},Delegated:[]string{`G:\FI-Test`}}
    if err:=verifyServerBaselinePartition(old,first);err==nil{t.Fatal("legacy queue accepted without ownership witness")}
    fresh:=filepath.Join(t.TempDir(),"new-run")
    if err:=verifyServerBaselinePartition(fresh,first);err!=nil{t.Fatal(err)}
    if err:=verifyServerBaselinePartition(fresh,first);err!=nil{t.Fatalf("same scope cannot resume: %v",err)}
    changed:=first
    changed.Delegated=[]string{`G:\different`}
    if err:=verifyServerBaselinePartition(fresh,changed);err==nil{t.Fatal("changed ownership accepted on resume")}
    if err:=verifyServerBaselinePartition(fresh,first);err!=nil{t.Fatalf("original witness mutated: %v",err)}
}

func TestServerDelegationNeverDispatchesGovernedObjects(t *testing.T){
    const root=`G:\`
    j,err:=rooteval.Open(filepath.Join(t.TempDir(),"run"),root,"partition-test","2026-12-01T23:00:00Z")
    if err!=nil{t.Fatal(err)}
    defer j.Close()
    var seen atomic.Int32
    var delegated atomic.Int32
    roots:=[]string{`G:\FI-Test`}
    err=streamBaselineJournal(context.Background(),j,2,
        func()(baselineTaskObserver,error){
            return &fixtureBaselineObserver{observe:func(_ context.Context,path string)(ntfs.Observation,error){
                if delegatedGovernedNamespace(path,roots){return ntfs.Observation{},errors.New("governed object reached server worker")}
                seen.Add(1)
                return ntfs.Observation{ObservedAt:path},nil
            }},nil
        },
        func(path string)bool{return delegatedGovernedNamespace(path,roots)},
        func(task baselineQueuedTask,result baselineTaskObservation)(rooteval.Counters,error){
            if task.Path==root{
                for _,child:=range []string{`G:\FI-Test`,`G:\FI-Test\nested.txt`,`G:\FI-Test2`,`G:\outside.txt`}{
                    if err:=j.AppendChild(child);err!=nil{return rooteval.Counters{},err}
                }
            }
            if task.Excluded{
                if result.Observed{return rooteval.Counters{},errors.New("delegated task produced a server observation")}
                delegated.Add(1)
                return rooteval.Counters{Entries:1,CollectionErrors:1},nil
            }
            if !result.Observed||result.Err!=nil{return rooteval.Counters{},errors.New("unrelated namespace observation lost")}
            return rooteval.Counters{Entries:1,FileObservations:1},nil
        },
        func(c rooteval.Counters)error{return j.CommitCompleted(c,nil)})
    if err!=nil{t.Fatal(err)}
    status:=j.Status()
    if seen.Load()!=3||delegated.Load()!=2||status.Entries!=5||status.FileObservations!=3||
        status.CollectionErrors!=2||status.Head!=status.Tail||status.CompletionRanges!=""{
        t.Fatalf("server/governed ownership reconciliation failed: seen=%d delegated=%d status=%+v",seen.Load(),delegated.Load(),status)
    }
}
