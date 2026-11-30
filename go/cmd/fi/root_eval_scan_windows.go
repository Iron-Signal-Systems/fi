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
 minFreeBytes uint64)(rooteval.Progress,error){
 return runEvaluationQueue(ctx,root,scope,j,gate,minFreeBytes,
   "FileObservation","NTFSCollectionError",nil)
}

// Server baseline is a distinct process and separate evidence provenance.
// It can reuse the bounded observation loop, never the capture cursor.
func runServerEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,excludedPaths []string)(rooteval.Progress,error){
 return runEvaluationQueue(ctx,root,scope,j,gate,minFreeBytes,
   "ServerBaselineObservation","ServerBaselineCollectionError",excludedPaths)
}
func runEvaluationQueue(ctx context.Context,root,scope string,
 j *rooteval.Journal,gate func(context.Context)error,
 minFreeBytes uint64,observationKind,errorKind string,excludedPaths []string)(rooteval.Progress,error){
 if ctx==nil||j==nil||gate==nil||root==""||scope==""{
  return rooteval.Progress{},errors.New("root evaluator requires explicit independent workload authority")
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
 // A checkpoint is written only AFTER all of its FI batches are durably
 // published and their content/manifests cryptographically verified.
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
 for{
  if err:=ctx.Err();err!=nil{return j.Status(),err}
  progress:=j.Status()
  if progress.Head==progress.Tail{break}
  cursor:=progress.Head
  var counts rooteval.Counters
  for n:=0;n<rootEvaluationCheckpointEvery;n++{
   path,next,ok,err:=j.NextAt(cursor)
   if err!=nil{return j.Status(),err}
   if !ok{break}
   if err:=gate(ctx);err!=nil{return j.Status(),err}
   counts.Entries++
   if observationKind=="ServerBaselineObservation" && baselineInternalNamespace(path,excludedPaths){
    exact,encErr:=pathUTF16LEBase64URL(path)
    if encErr!=nil{return j.Status(),encErr}
    counts.CollectionErrors++
    if err:=writer.Append("ServerBaselineCollectionError",scope,serverBaselineErrorEnvelope{
      Version:"fi-server-baseline-error/1",RunID:j.Status().RunID,
      SourceVolumeScopeID:scope,Root:root,ObservedAt:serviceNow(),
      Error:spooledCollectionError{
        PathDisplay:path,PathUTF16LEBase64URL:exact,
        Error:"FIInternalNamespaceExplicitlyExcludedFromServerBaselineToPreventFeedback",
      },
    });err!=nil{return j.Status(),err}
    // Raw USN capture remains unfiltered. Explicitly mark partial coverage.
    cursor=next
    if cursor==progress.Tail{break}
    continue
   }
   var observation ntfs.Observation
   var collectErr error
   if observationKind=="ServerBaselineObservation"{
    // This is a distinct, audited request tied to the current immutable
    // server baseline run. Normal governed-root reads never use this route.
    reader:=func(readCtx context.Context,brokerRoot string,
     fileReference uint64,sequence uint16)([]byte,error){
     if !strings.EqualFold(brokerRoot,root){
      return nil,errors.New("server baseline SACL broker attempted to change volume root")
     }
     return usnbroker.ReadServerBaselineSACL(readCtx,root,scope,j.Status().RunID,
       fileReference,sequence)
    }
    observation,collectErr=ntfs.CollectPathWithSACLReader(
       ntfs.WithBackgroundIOGate(ctx,gate),scope,root,path,reader)
   }else{
    observation,collectErr=ntfs.CollectPath(
       ntfs.WithBackgroundIOGate(ctx,gate),scope,root,path)
   }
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
            RunID:j.Status().RunID,SourceVolumeScopeID:scope,
            Root:root,ObservedAt:serviceNow(),Error:errValue,
        });err!=nil{return j.Status(),err}
    }else if err:=writer.Append(errorKind,scope,errValue);err!=nil{return j.Status(),err}
   }else{
    if observation.ContentHashes==nil{
     return j.Status(),fmt.Errorf("root evaluation observation %q lacks integrated content result",path)
    }
    hashes:=*observation.ContentHashes
    if err:=records.ValidateContentHashObservation(hashes);err!=nil{return j.Status(),err}
    if hashes.State==records.ContentHashError{counts.HashErrors++}
    // A partially observed object is not a complete baseline observation,
    // even when CollectPath returned evidence rather than a hard error.
    if observation.ObservationStatus!=records.ObservationComplete{
     counts.IncompleteObservations++
    }
    spooled:=observation
    spooled.ContentHashes=nil
    fileValue:=spooledFileObservation{NTFS:spooled,ContentHashes:hashes}
    if observationKind=="ServerBaselineObservation"{
        if err:=writer.Append(observationKind,scope,serverBaselineObservationEnvelope{
            Version:"fi-server-baseline-observation/1",
            RunID:j.Status().RunID,SourceVolumeScopeID:scope,Root:root,
            Evidence:fileValue,
        });err!=nil{return j.Status(),err}
    }else if err:=writer.Append(observationKind,scope,fileValue);err!=nil{return j.Status(),err}
    counts.FileObservations++
    if observation.SubjectKind==records.SubjectDirectory &&
       observation.Reparse.State!=records.ReparseStatePresent{
      // Stage paths on disk; never hold millions of names in RAM. The parent
      // cursor is not committed until ALL children are enqueued and synced.
      childCount:=0
      enumerateErr:=ntfs.EnumerateObservedDirectory(
       ntfs.WithBackgroundIOGate(ctx,gate),path,observation,func(child string)error{
        childCount++
        // The FI state volume may be different from the governed data
        // volume. Preserve a reserve for the OS, capture queue and sender.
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
        scope,root,path,j.Status().RunID,errorKind,childCount,
        &counts,writer.Append)
       if recordErr!=nil{return j.Status(),fmt.Errorf("persist incomplete directory source coverage at %q: %w",path,recordErr)}
       if !recorded{
        return j.Status(),fmt.Errorf("directory %q could not be fully enumerated; no checkpoint advanced: %w",path,enumerateErr)
       }
       // Children already staged before a partial read are synced by Commit;
       // unknown children are NEVER counted as observed. The durable gap
       // forces TraversalOutcome=Partial even when all known tasks finish.
      }
    }
   }
   cursor=next
   if cursor==progress.Tail{break}
  }
  if counts.Entries==0{return j.Status(),errors.New("root evaluation queue made no forward progress")}
  if err:=commit(cursor,counts);err!=nil{return j.Status(),err}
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
