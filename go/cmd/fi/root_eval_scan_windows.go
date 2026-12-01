// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usnbroker"
)

const rootEvaluationCheckpointEvery=512

// A denied ORIGINAL directory read leaves an explicitly incomplete subtree
// witness, but does not prevent the evaluator from processing sibling tasks.
// Never confuse denial from FI's queue writer, pressure gate, or integrity
// checks with a source-read denial: those must stop without checkpointing.
func recordBaselineDirectoryAccessGap(ctx context.Context,enumerationErr error,
 scope,root,path,runID,errorKind string,stagedChildren int,
 counts *rooteval.Counters,appendRecord func(string,string,any)error)(bool,error){
 if ctx==nil||ctx.Err()!=nil||enumerationErr==nil||
    !errors.Is(enumerationErr,ntfs.ErrDirectoryEnumerationSource)||
    !errors.Is(enumerationErr,os.ErrPermission){return false,nil}
 if counts==nil||appendRecord==nil{return false,errors.New("FI baseline access gap lacks durable record writer")}
 if errorKind!="ServerBaselineCollectionError"&&errorKind!="NTFSCollectionError"{
  return false,fmt.Errorf("unknown FI baseline source gap record kind %q",errorKind)
 }
 exact,err:=pathUTF16LEBase64URL(path)
 if err!=nil{return false,err}
 detail:=fmt.Sprintf("DirectoryEnumerationIncomplete: AccessDenied; children_staged_before_error=%d; unobserved_descendants=unknown; original_error=%v",stagedChildren,enumerationErr)
 observed:=spooledCollectionError{PathDisplay:path,PathUTF16LEBase64URL:exact,Error:detail}
 if errorKind=="ServerBaselineCollectionError"{
  err=appendRecord(errorKind,scope,serverBaselineErrorEnvelope{
   Version:"fi-server-baseline-error/1",RunID:runID,SourceVolumeScopeID:scope,
   Root:root,ObservedAt:serviceNow(),Error:observed,
  })
 }else{err=appendRecord(errorKind,scope,observed)}
 if err!=nil{return false,err}
 counts.CollectionErrors++
 return true,nil
}



// Distinct signed-file provenance: a server-wide observation is NOT a
// governed-root policy observation, even when the observed file is inside
// a governed directory. Run identity is immutable across durable resume.
type serverBaselineObservationEnvelope struct{
    Version string `json:"version"`
    RunID string `json:"run_id"`
    SourceVolumeScopeID string `json:"source_volume_scope_id"`
    Root string `json:"root"`
    Evidence spooledFileObservation `json:"evidence"`
}
type serverBaselineErrorEnvelope struct{
    Version string `json:"version"`
    RunID string `json:"run_id"`
    SourceVolumeScopeID string `json:"source_volume_scope_id"`
    Root string `json:"root"`
    ObservedAt string `json:"observed_at"`
    Error spooledCollectionError `json:"error"`
}
// runRootEvaluationQueue is a SEPARATE-process evidence writer. The original
// USN capture, independent USN processor and FISender do not depend on its
// checkpoint or completion. The persistent task queue is evaluator staging:
// it is NEVER an FI source cursor and cannot rebase a journal.
func runRootEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,configuredWorkers ...int)(rooteval.Progress,error){
 return runEvaluationQueue(ctx,root,scope,j,gate,minFreeBytes,
   "FileObservation","NTFSCollectionError",nil,nil,configuredWorkers...)
}

// Server baseline is a separate process and separate source provenance.
func runServerEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,excludedPaths []string,configuredWorkers ...int)(rooteval.Progress,error){
 return runEvaluationQueue(ctx,root,scope,j,gate,minFreeBytes,
   "ServerBaselineObservation","ServerBaselineCollectionError",excludedPaths,nil,configuredWorkers...)
}

func runServerPartitionedEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,excludedPaths,delegatedPaths []string,configuredWorkers ...int)(rooteval.Progress,error){
 return runEvaluationQueue(ctx,root,scope,j,gate,minFreeBytes,
   "ServerBaselineObservation","ServerBaselineCollectionError",excludedPaths,delegatedPaths,configuredWorkers...)
}

func runEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,observationKind,errorKind string,excludedPaths,delegatedPaths []string,
 configuredWorkers ...int)(rooteval.Progress,error){
 if ctx==nil||j==nil||gate==nil||root==""||scope==""{
  return rooteval.Progress{},errors.New("root evaluator requires explicit independent workload authority")
 }
 workers:=config.DefaultBaselineWorkers
 if len(configuredWorkers)>1{return j.Status(),errors.New("baseline worker count specified more than once")}
 if len(configuredWorkers)==1{workers=configuredWorkers[0]}
 if workers<1||workers>baselineMaximumWorkers{
  return j.Status(),fmt.Errorf("invalid bounded baseline worker count %d",workers)
 }
 if observationKind!="FileObservation" && observationKind!="ServerBaselineObservation"{
  return j.Status(),fmt.Errorf("invalid baseline record family %q",observationKind)
 }
 dir,err:=spool.DefaultDir()
 if err!=nil{return j.Status(),err}
 exe,err:=runtimeidentity.CurrentExecutable()
 if err!=nil{return j.Status(),err}
 writer,err:=spool.NewWriter(dir,spool.DefaultBatchSize,spool.CollectorIdentity{
  ExecutablePath:exe.Path,ExecutableSHA256:exe.SHA256,
 })
 if err!=nil{return j.Status(),err}
 finished:=false
 defer func(){if !finished{_ =writer.Abandon()}}()
 lastPublished:=0
 // Commit completed tasks, including sparse ranges beyond slow tasks, only
 // after full manifest verification and queue synchronization.
 commit:=func(counts rooteval.Counters)error{
  if err:=writer.Flush();err!=nil{return err}
  all:=writer.FinalizedBatches()
  if lastPublished>len(all){return errors.New("root evaluation spool publication count regressed")}
  var batches []rooteval.Batch
  for _,item:=range all[lastPublished:]{
   if err:=gate(ctx);err!=nil{return err}
   // The writer independently verifies the prepared data/manifest pair,
   // captures its exact digest under the spool publication boundary, then
   // returns only after successful publication. Sender rollover may already
   // have moved the old active path. Never reread that mutable pathname as
   // a prerequisite to committing an already verified batch.
   if len(item.ManifestSHA256)!=64{return errors.New("baseline spool batch lacks verified publication witness")}
   batches=append(batches,rooteval.Batch{
    ManifestPath:item.ManifestPath,ManifestSHA256:item.ManifestSHA256,
    DataSHA256:item.Manifest.DataSHA256,RecordCount:item.Manifest.RecordCount,
   })
  }
  if err:=j.CommitCompleted(counts,batches);err!=nil{return err}
  lastPublished=len(all)
  return nil
 }
 runID:=j.Status().RunID
 // Server-wide SACL authority retains its independently verified volume/run
 // identity, including for concurrent broker requests. Governed-root reads
 // use the original FIUSNReader SACL path with no privilege broadening.
 var readSACL ntfs.SACLDescriptorReader
 if observationKind=="ServerBaselineObservation"{
  readSACL=func(readCtx context.Context,brokerRoot string,
   fileReference uint64,sequence uint16)([]byte,error){
   if !strings.EqualFold(brokerRoot,root){
    return nil,errors.New("server baseline SACL broker attempted to change volume root")
   }
   return usnbroker.ReadServerBaselineSACL(readCtx,root,scope,runID,
     fileReference,sequence)
  }
 }else{
  readSACL=ntfs.DefaultBaselineSACLReader
 }
 observationContext:=ntfs.WithBackgroundIOGate(ctx,gate)
 // Independent observation and directory workers; the publisher accepts
 // completed evidence in arrival order and stages children in bulk.
 err=streamBaselineJournal(observationContext,j,workers,
  func()(baselineTaskObserver,error){
   return ntfs.OpenBaselineObserver(observationContext,scope,root,readSACL)
  },
  func(path string)bool{
   return observationKind=="ServerBaselineObservation" &&
    (baselineInternalNamespace(path,excludedPaths)||delegatedGovernedNamespace(path,delegatedPaths))
  },
  func(task baselineQueuedTask,result baselineTaskObservation)(rooteval.Counters,error){
   var counts rooteval.Counters
   if err:=gate(ctx);err!=nil{return counts,err}
   path:=task.Path
   counts.Entries++
   if task.Excluded {
    exact,encErr:=pathUTF16LEBase64URL(path)
    if encErr!=nil{return counts,encErr}
    counts.CollectionErrors++
    reason:="FIInternalNamespaceExplicitlyExcludedFromServerBaselineToPreventFeedback"
    if delegatedGovernedNamespace(path,delegatedPaths){reason="GovernedNamespaceDelegatedToIndependentRootCollector; server baseline makes no coverage claim for this subtree"}
    if err:=writer.Append("ServerBaselineCollectionError",scope,serverBaselineErrorEnvelope{
      Version:"fi-server-baseline-error/1",RunID:runID,
      SourceVolumeScopeID:scope,Root:root,ObservedAt:serviceNow(),
      Error:spooledCollectionError{
        PathDisplay:path,PathUTF16LEBase64URL:exact,
        Error:reason,
      },
    });err!=nil{return counts,err}
    return counts,nil
   }
   if !result.Observed{
    return counts,fmt.Errorf("baseline task %q has no worker observation",path)
   }
   observation:=result.Value
   collectErr:=result.Err
   if collectErr!=nil{
    exact,encErr:=pathUTF16LEBase64URL(path)
    if encErr!=nil{return counts,encErr}
    counts.CollectionErrors++
    errValue:=spooledCollectionError{
       PathDisplay:path,PathUTF16LEBase64URL:exact,
       Error:collectErr.Error(),
    }
    if errorKind=="ServerBaselineCollectionError"{
        if err:=writer.Append(errorKind,scope,serverBaselineErrorEnvelope{
            Version:"fi-server-baseline-error/1",
            RunID:runID,SourceVolumeScopeID:scope,
            Root:root,ObservedAt:serviceNow(),Error:errValue,
        });err!=nil{return counts,err}
    }else if err:=writer.Append(errorKind,scope,errValue);err!=nil{return counts,err}
    return counts,nil
   }
   if observation.ContentHashes==nil{
    return counts,fmt.Errorf("root evaluation observation %q lacks integrated content result",path)
   }
   hashes:=*observation.ContentHashes
   if err:=records.ValidateContentHashObservation(hashes);err!=nil{return counts,err}
   if hashes.State==records.ContentHashError{counts.HashErrors++}
   if observation.ObservationStatus!=records.ObservationComplete{
    counts.IncompleteObservations++
   }
   spooled:=observation
   spooled.ContentHashes=nil
   fileValue:=spooledFileObservation{NTFS:spooled,ContentHashes:hashes}
   if observationKind=="ServerBaselineObservation"{
    if err:=writer.Append(observationKind,scope,serverBaselineObservationEnvelope{
      Version:"fi-server-baseline-observation/1",
      RunID:runID,SourceVolumeScopeID:scope,Root:root,
      Evidence:fileValue,
    });err!=nil{return counts,err}
   }else if err:=writer.Append(observationKind,scope,fileValue);err!=nil{return counts,err}
   counts.FileObservations++
   if result.DirectoryError!=nil{
      recorded,recordErr:=recordBaselineDirectoryAccessGap(ctx,result.DirectoryError,
       scope,root,path,runID,errorKind,result.DirectoryChildren,
       &counts,writer.Append)
      if recordErr!=nil{return counts,fmt.Errorf("persist incomplete directory source coverage at %q: %w",path,recordErr)}
      if !recorded{
       return counts,fmt.Errorf("directory %q could not be fully enumerated; no checkpoint advanced: %w",path,result.DirectoryError)
      }
   }
   return counts,nil
  },
  commit,
  func(discoveryCtx context.Context,task baselineQueuedTask,result baselineTaskObservation)(*rooteval.ChildStage,int,error){
   // Directory workers independently prove the directory identity and
   // enumerate into a private buffered file. Publisher never enumerates.
   stage,err:=rooteval.NewChildStage(j.Dir())
   if err!=nil{return nil,0,err}
   childCount:=0
   enumerateErr:=ntfs.EnumerateObservedDirectory(discoveryCtx,task.Path,result.Value,func(child string)error{
     if childCount%128==0{
       free,err:=volumeSourceAvailableFreeBytes(filepath.Dir(j.Dir()))
       if err!=nil{return fmt.Errorf("baseline queue free-space check: %w",err)}
       if free<=minFreeBytes+(64<<20){
         return fmt.Errorf("baseline evaluator queue paused: insufficient state volume free space (%d)",free)
       }
     }
     if err:=stage.Append(child);err!=nil{return err}
     childCount++
     return nil
   })
   if enumerateErr!=nil&&(!errors.Is(enumerateErr,ntfs.ErrDirectoryEnumerationSource)||!errors.Is(enumerateErr,os.ErrPermission)){
     _=stage.Close()
     return nil,childCount,enumerateErr
   }
   if err:=stage.Seal();err!=nil{
     _=stage.Close()
     return nil,childCount,fmt.Errorf("seal baseline child staging: %w",err)
   }
   return stage,childCount,enumerateErr
  },
 )
 if err!=nil{return j.Status(),err}
 if err:=writer.Close();err!=nil{return j.Status(),err}
 finished=true
 return j.Status(),nil
}

// baselineInternalNamespace does not filter original USN journal events.
// Intentional exclusion of FI state/spool from server-wide tree enumeration
// is published as an explicit collection gap, never silent completeness.
func baselineInternalNamespace(path string,excludedPaths []string)bool{
 current:=strings.TrimSuffix(strings.ToLower(filepath.Clean(path)),string(filepath.Separator))
 for _,excluded:=range excludedPaths{
  if excluded==""||!filepath.IsAbs(excluded){continue}
  base:=strings.TrimSuffix(strings.ToLower(filepath.Clean(excluded)),string(filepath.Separator))
  if current==base||strings.HasPrefix(current,base+string(filepath.Separator)){return true}
 }
 return false
}
