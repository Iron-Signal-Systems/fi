// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

// Governed collection is an independent policy and data path. It never uses
// server-volume authorization or server baseline evidence. FI internal
// namespace exclusion is common; scheduling and custody remain independent.
// the worker owns each entire object observation before evidence publication.
func runIndependentGovernedEvaluationQueue(ctx context.Context,root,scope string,
    j *rooteval.Journal,gate func(context.Context)error,minFreeBytes uint64,
    configuredWorkers ...int)(rooteval.Progress,error){
    return runIndependentGovernedEvaluationQueueWithExclusions(ctx,root,scope,j,gate,minFreeBytes,nil,configuredWorkers...)
}

func runIndependentGovernedEvaluationQueueWithExclusions(ctx context.Context,root,scope string,
    j *rooteval.Journal,gate func(context.Context)error,minFreeBytes uint64,excludedPaths []string,
    configuredWorkers ...int)(rooteval.Progress,error){
    workers,err:=validatedBaselineWorkers(ctx,root,scope,j,gate,configuredWorkers)
    if err!=nil{return rooteval.Progress{},err}
    writer,err:=openBaselinePublication(ctx,j,gate)
    if err!=nil{return j.Status(),err}
    finished:=false
    defer func(){if !finished{_ =writer.Abandon()}}()
    observationContext:=ntfs.WithBackgroundIOGate(writer.Context(ctx),gate)
    err=streamBaselineJournal(observationContext,j,workers,
        func()(baselineTaskObserver,error){
            return ntfs.OpenBaselineObserver(observationContext,scope,root,ntfs.DefaultBaselineSACLReader)
        },
        func(path string)bool{return config.WindowsFIInternalNamespace(path,excludedPaths)},
        func(task baselineQueuedTask,result baselineTaskObservation)(rooteval.Counters,error){
            counts:=rooteval.Counters{Entries:1}
            if err:=gate(ctx);err!=nil{return counts,err}
            if task.Excluded{
                exact,err:=pathUTF16LEBase64URL(task.Path)
                if err!=nil{return counts,err}
                counts.CollectionErrors++
                err=writer.Append("NTFSCollectionError",scope,spooledCollectionError{
                    PathDisplay:task.Path,PathUTF16LEBase64URL:exact,Error:"FIInternalNamespaceExplicitlyExcludedFromGovernedBaselineToPreventFeedback",
                })
                return counts,err
            }
            if !result.Observed{return counts,errors.New("governed collection missing complete worker outcome")}
            if result.Err!=nil{
                exact,err:=pathUTF16LEBase64URL(task.Path)
                if err!=nil{return counts,err}
                counts.CollectionErrors++
                err=writer.Append("NTFSCollectionError",scope,spooledCollectionError{
                    PathDisplay:task.Path,PathUTF16LEBase64URL:exact,Error:result.Err.Error(),
                })
                return counts,err
            }
            observation:=result.Value
            if observation.ContentHashes==nil{return counts,fmt.Errorf("governed observation %q missing integrated hashes",task.Path)}
            hashes:=*observation.ContentHashes
            if err:=records.ValidateContentHashObservation(hashes);err!=nil{return counts,err}
            if hashes.State==records.ContentHashError{counts.HashErrors++}
            if observation.ObservationStatus!=records.ObservationComplete{counts.IncompleteObservations++}
            observation.ContentHashes=nil
            if err:=writer.Append("FileObservation",scope,spooledFileObservation{
                NTFS:observation,ContentHashes:hashes,
            });err!=nil{return counts,err}
            counts.FileObservations++
            if result.DirectoryError!=nil{
                recorded,err:=recordBaselineDirectoryAccessGap(ctx,result.DirectoryError,
                    scope,root,task.Path,j.Status().RunID,"NTFSCollectionError",
                    result.DirectoryChildren,&counts,writer.Append)
                if err!=nil{return counts,err}
                if !recorded{return counts,fmt.Errorf("governed directory %q could not be fully enumerated: %w",task.Path,result.DirectoryError)}
            }
            return counts,nil
        },
        writer.Commit,baselineDirectoryDiscovery(j,minFreeBytes))
    if err!=nil{return j.Status(),err}
    if err:=writer.Close();err!=nil{return j.Status(),err}
    finished=true
    return j.Status(),nil
}
