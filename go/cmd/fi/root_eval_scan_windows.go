// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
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
   "FileObservation","NTFSCollectionError",nil,configuredWorkers...)
}

// Server baseline is a separate process and separate source provenance.
func runServerEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,excludedPaths []string,configuredWorkers ...int)(rooteval.Progress,error){
 return runEvaluationQueue(ctx,root,scope,j,gate,minFreeBytes,
   "ServerBaselineObservation","ServerBaselineCollectionError",excludedPaths,configuredWorkers...)
}

func runEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,observationKind,errorKind string,excludedPaths []string,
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
 // No task cursor moves before the full ordered window is published,
 // its cryptographic manifests checked, and queue additions fsynced.
 commit:=func(cursor int64,counts rooteval.Counters)error{
  if err:=writer.Flush();err!=nil{return err}
  all:=writer.FinalizedBatches()
  if lastPublished>len(all){return errors.New("root evaluation spool publication count regressed")}
  var batches []rooteval.Batch
  for _,item:=range all[lastPublished:]{
   if err:=gate(ctx);err!=nil{return err}
   verified,err:=spool.VerifyManifest(item.ManifestPath)
   if err!=nil{return fmt.Errorf("verify baseline spool batch %q: %w",item.ManifestPath,err)}
   if !verified.Verified{return fmt.Errorf("baseline spool batch %q was not verified",item.ManifestPath)}
   raw,err:=os.ReadFile(item.ManifestPath)
   if err!=nil{return err}
   digest:=sha256.Sum256(raw)
   batches=append(batches,rooteval.Batch{
    ManifestPath:item.ManifestPath,ManifestSHA256:hex.EncodeToString(digest[:]),
    DataSHA256:verified.Manifest.DataSHA256,RecordCount:verified.Manifest.RecordCount,
   })
  }
  if err:=j.Commit(cursor,counts,batches);err!=nil{return err}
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
 for{
  if err:=ctx.Err();err!=nil{return j.Status(),err}
  progress:=j.Status()
  if progress.Head==progress.Tail{break}
  // Read only the previously committed queue tail. Children discovered while
  // committing this window are staged for a LATER window, never guessed.
  cursor:=progress.Head
  tasks:=make([]baselineQueuedTask,0,rootEvaluationCheckpointEvery)
  for n:=0;n<rootEvaluationCheckpointEvery;n++{
   path,next,ok,err:=j.NextAt(cursor)
   if err!=nil{return j.Status(),err}
   if !ok{break}
   if err:=gate(ctx);err!=nil{return j.Status(),err}
   tasks=append(tasks,baselineQueuedTask{Path:path,Next:next,
    Excluded:observationKind=="ServerBaselineObservation" && baselineInternalNamespace(path,excludedPaths),
   })
   cursor=next
   if cursor==progress.Tail{break}
  }
  if len(tasks)==0{return j.Status(),errors.New("baseline queue made no forward progress")}
  // Workers own NTFS source handles and complete observe->hash->verify;
  // the coordinator alone appends signed-source evidence or children.
  observed,err:=collectBaselineWindow(observationContext,tasks,workers,
   func()(baselineTaskObserver,error){
    return ntfs.OpenBaselineObserver(observationContext,scope,root,readSACL)
   })
  if err!=nil{return j.Status(),fmt.Errorf("baseline observation window failed before publication: %w",err)}
  var counts rooteval.Counters
  for index,task:=range tasks{
   if err:=gate(ctx);err!=nil{return j.Status(),err}
   path:=task.Path
   counts.Entries++
   if task.Excluded {
    exact,encErr:=pathUTF16LEBase64URL(path)
    if encErr!=nil{return j.Status(),encErr}
    counts.CollectionErrors++
    if err:=writer.Append("ServerBaselineCollectionError",scope,serverBaselineErrorEnvelope{
      Version:"fi-server-baseline-error/1",RunID:runID,
      SourceVolumeScopeID:scope,Root:root,ObservedAt:serviceNow(),
      Error:spooledCollectionError{
        PathDisplay:path,PathUTF16LEBase64URL:exact,
        Error:"FIInternalNamespaceExplicitlyExcludedFromServerBaselineToPreventFeedback",
      },
    });err!=nil{return j.Status(),err}
    continue
   }
   if !observed[index].Observed{
    return j.Status(),fmt.Errorf("baseline task %d has no worker observation",index)
   }
   observation:=observed[index].Value
   collectErr:=observed[index].Err
   if collectErr!=nil{
    exact,encErr:=pathUTF16LEBase64URL(path)
    if encErr!=nil{return j.Status(),encErr}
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
        });err!=nil{return j.Status(),err}
    }else if err:=writer.Append(errorKind,scope,errValue);err!=nil{return j.Status(),err}
    continue
   }
   if observation.ContentHashes==nil{
    return j.Status(),fmt.Errorf("root evaluation observation %q lacks integrated content result",path)
   }
   hashes:=*observation.ContentHashes
   if err:=records.ValidateContentHashObservation(hashes);err!=nil{return j.Status(),err}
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
    });err!=nil{return j.Status(),err}
   }else if err:=writer.Append(observationKind,scope,fileValue);err!=nil{return j.Status(),err}
   counts.FileObservations++
   if observation.SubjectKind==records.SubjectDirectory &&
      observation.Reparse.State!=records.ReparseStatePresent{
    // Serial directory enumeration runs only AFTER this directory was fully
    // verified by its worker. Children are appended to the durable task queue,
    // not published as observations or counted until individually processed.
    childCount:=0
    enumerateErr:=ntfs.EnumerateObservedDirectory(
      observationContext,path,observation,func(child string)error{
        childCount++
        if childCount%128==1{
          free,err:=volumeSourceAvailableFreeBytes(filepath.Dir(j.Dir()))
          if err!=nil{return fmt.Errorf("baseline queue free-space check: %w",err)}
          if free<=minFreeBytes+(64<<20){
            return fmt.Errorf("baseline evaluator queue paused: insufficient state volume free space (%d)",free)
          }
        }
        return j.AppendChild(child)
      })
    if enumerateErr!=nil{
      recorded,recordErr:=recordBaselineDirectoryAccessGap(ctx,enumerateErr,
       scope,root,path,runID,errorKind,childCount,
       &counts,writer.Append)
      if recordErr!=nil{return j.Status(),fmt.Errorf("persist incomplete directory source coverage at %q: %w",path,recordErr)}
      if !recorded{
       return j.Status(),fmt.Errorf("directory %q could not be fully enumerated; no checkpoint advanced: %w",path,enumerateErr)
      }
    }
   }
  }
  // All 512-or-fewer source tasks completed; never leapfrog or skip one.
  if err:=commit(tasks[len(tasks)-1].Next,counts);err!=nil{return j.Status(),err}
 }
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
