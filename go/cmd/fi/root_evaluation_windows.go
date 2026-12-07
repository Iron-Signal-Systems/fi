// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "crypto/rand"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "os"
    "os/exec"
    "path/filepath"
    "runtime"
    "strings"
    "syscall"
    "sync"
    "time"
    "unsafe"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
    "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

const rootEvaluationRunVersion="fi-root-evaluation/1"

// A child can stay alive for days under a production file-server load.
// Never accumulate its console output unbounded in FICollector RAM.
type boundedRootEvalOutput struct{
 mu sync.Mutex
 data []byte
}
const maxRootEvalOutput=64*1024
func (w *boundedRootEvalOutput)Write(data []byte)(int,error){
 w.mu.Lock()
 defer w.mu.Unlock()
 length:=len(data)
 if length>=maxRootEvalOutput{
  w.data=append(w.data[:0],data[length-maxRootEvalOutput:]...)
  return length,nil
 }
 if len(w.data)+length>maxRootEvalOutput{
  excess:=len(w.data)+length-maxRootEvalOutput
  copy(w.data,w.data[excess:])
  w.data=w.data[:len(w.data)-excess]
 }
 w.data=append(w.data,data...)
 return length,nil
}
func (w *boundedRootEvalOutput)String()string{
 w.mu.Lock()
 defer w.mu.Unlock()
 return string(w.data)
}


func rootEvaluationStateDir(stateDir,root string)string{
    return filepath.Join(stateDir,"root-evaluations",configuredScopeID(root))
}
// Windows uses the image basename as the process identity in Task Manager.
// The evaluator is built and signed separately even though it shares source
// with FICollector, and MUST never launch as a second fi-collector.exe.
func rootEvaluationWorkerImage(collectorImage string)string{
    return filepath.Join(filepath.Dir(collectorImage),"fi-governed-root-collector.exe")
}
func durableRootEvalJSON(path string,value any)error{
    raw,err:=json.Marshal(value)
    if err!=nil{return err}
    file,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
    if err!=nil{return err}
    if _,err=file.Write(append(raw,'\n'));err!=nil{_ =file.Close();return err}
    if err=file.Sync();err!=nil{_ =file.Close();return err}
    return file.Close()
}
func appendRootEvaluationEvent(stateDir string,entry map[string]any)error{
    if err:=os.MkdirAll(stateDir,0700);err!=nil{return err}
    raw,err:=json.Marshal(entry)
    if err!=nil{return err}
    file,err:=os.OpenFile(filepath.Join(stateDir,"events.jsonl"),os.O_APPEND|os.O_CREATE|os.O_WRONLY,0600)
    if err!=nil{return err}
    if _,err=file.Write(append(raw,'\n'));err!=nil{_ =file.Close();return err}
    if err=file.Sync();err!=nil{_ =file.Close();return err}
    return file.Close()
}
var(
    evalKernel=syscall.NewLazyDLL("kernel32.dll")
    procEvalCreateMutex=evalKernel.NewProc("CreateMutexW")
    procEvalWait=evalKernel.NewProc("WaitForSingleObject")
    procEvalReleaseMutex=evalKernel.NewProc("ReleaseMutex")
    procEvalCloseHandle=evalKernel.NewProc("CloseHandle")
)
func acquireRootEvaluationMutex(scope string)(func(),error){
    name,err:=syscall.UTF16PtrFromString("Global\\FI-Root-Evaluation-"+scope)
    if err!=nil{return nil,err}
    // Win32 mutex ownership is thread-affine. In-process bounded evaluators
    // must release it on the same OS thread even after blocking I/O.
    runtime.LockOSThread()
    handle,_,callErr:=procEvalCreateMutex.Call(0,0,uintptr(unsafe.Pointer(name)))
    if handle==0{runtime.UnlockOSThread();return nil,fmt.Errorf("create baseline exclusive mutex: %w",callErr)}
    state,_,_:=procEvalWait.Call(handle,0)
    if state!=0 && state!=0x80{
        _,_,_=procEvalCloseHandle.Call(handle)
        runtime.UnlockOSThread()
        return nil,errors.New("another governed-root evaluation already owns the root")
    }
    return func(){
        _,_,_=procEvalReleaseMutex.Call(handle)
        _,_,_=procEvalCloseHandle.Call(handle)
        runtime.UnlockOSThread()
    },nil
}
type initialEvaluationAttempt struct{
 Version string `json:"version"`
 Root string `json:"root"`
 RunID string `json:"run_id"`
 StartedUTC string `json:"started_utc"`
 Status string `json:"status"`
 SourceConfig string `json:"source_config"`
}
func newEvaluationAttempt(root,configPath string)(initialEvaluationAttempt,error){
 entropy:=make([]byte,8)
 if _,err:=rand.Read(entropy);err!=nil{return initialEvaluationAttempt{},err}
 started:=time.Now().UTC()
 return initialEvaluationAttempt{
  Version:rootEvaluationRunVersion,Root:root,
  RunID:started.Format("20060102T150405.000000000Z")+"-"+hex.EncodeToString(entropy),
  StartedUTC:started.Format(time.RFC3339Nano),
  Status:"StartedNotYetVerified",SourceConfig:configPath,
 },nil
}
func acquireInitialEvaluationAttempt(stateDir,root,configPath string,
 explicit bool)(initialEvaluationAttempt,bool,error){
 return acquireInitialEvaluationAttemptContext(context.Background(),stateDir,root,configPath,explicit)
}
func acquireInitialEvaluationAttemptContext(ctx context.Context,stateDir,root,configPath string,explicit bool)(initialEvaluationAttempt,bool,error){
 if l,ok:=baselineLaneFromContext(ctx);ok&&!baselineStateContains(l.state,stateDir){return initialEvaluationAttempt{},false,errors.New("attempt outside admitted baseline lane")}
 marker:=filepath.Join(stateDir,"initial.started.json")
 if explicit{
  a,err:=newEvaluationAttempt(root,configPath)
  return a,false,err
 }
 raw,err:=os.ReadFile(marker)
 if err==nil{
  var previous initialEvaluationAttempt
  if err:=json.Unmarshal(raw,&previous);err!=nil{return previous,false,err}
  if previous.Version!=rootEvaluationRunVersion||previous.Root!=root||
    previous.SourceConfig!=configPath||previous.RunID==""||
    previous.StartedUTC==""||previous.Status!="StartedNotYetVerified"{
   return previous,false,errors.New("root evaluation attempt identity changed; no inferred restart or reset")
  }
  return previous,true,nil
 }
 if !errors.Is(err,os.ErrNotExist){return initialEvaluationAttempt{},false,err}
 a,err:=newEvaluationAttempt(root,configPath)
 if err!=nil{return a,false,err}
 if err:=writeBaselineMetadata(ctx,marker,a);err!=nil{return a,false,err}
 return a,false,nil
}
// All previously committed baseline batches must survive a reboot intact.
// The evaluator cannot use a checkpoint that references lost or changed spool
// data, nor can it silently re-hash a new file to replace missing evidence.
func verifyRootEvaluationRecordedBatches(ctx context.Context,
 journal *rooteval.Journal,gate func(context.Context)error)error{
 return journal.ForEachBatch(func(b rooteval.Batch)error{
  if err:=gate(ctx);err!=nil{return err}
  // A finalized spool batch may have been sent and reclaimed by FISender
  // while the one-shot root evaluator was still running. Its IMMUTABLE
  // committed catalog is the historical completion evidence, not a demand
  // that sender-owned transient spool files still exist.
  raw,err:=os.ReadFile(b.ManifestPath)
  if errors.Is(err,os.ErrNotExist){return nil}
  if err!=nil{return err}
  digest:=sha256.Sum256(raw)
  if hex.EncodeToString(digest[:])!=b.ManifestSHA256{
   return fmt.Errorf("root evaluation manifest digest changed: %s",b.ManifestPath)
  }
  verified,err:=spool.VerifyManifest(b.ManifestPath)
  if errors.Is(err,os.ErrNotExist){return nil}
  if err!=nil{return fmt.Errorf("verify retained root spool %q: %w",b.ManifestPath,err)}
  if !verified.Verified||verified.Manifest.DataSHA256!=b.DataSHA256||
      verified.Manifest.RecordCount!=b.RecordCount{
   return fmt.Errorf("retained root spool differs from original verified catalog: %s",b.ManifestPath)
  }
  return nil
 })
}
func runOneShotRootEvaluation(ctx context.Context,root string,explicit bool)error{
 if ctx==nil{return errors.New("evaluation context required")}
 value,configPath,err:=config.LoadDefault()
 if err!=nil{return err}
 if value.VersionID!=config.Version11||value.Collector.USNMode!="volume-source-v1"{
  return errors.New("root evaluation requires current governed volume-source-v1 config")
 }
 if value.BoundedStorage.Configured(){return errors.New("bounded governed baseline requires admitted service execution")}
 independent:=value.Storage.Layout==config.IndependentStorageLayout
 if independent{
  p,err:=prepareIndependentProducerRuntime(value,ficustody.GovernedProducer)
  if err!=nil{return err}
  value=p.operational
  if err:=journalExecutableStart();err!=nil{return err}
 }
 ctx,workers,err:=prepareBaselineAdaptiveChild(ctx,value,value.ProducerResources.Governed,value.Baseline.GovernedWorkers)
 if err!=nil{return err}
 return runGovernedBaselineEvaluation(ctx,value,configPath,root,explicit,workers)
}

func runBoundedGovernedBaselineEvaluation(ctx context.Context,base config.Config,configPath,root string,explicit bool,workers int)error{
 value,err:=boundedBaselineConfig(ctx,base,ficustody.GovernedProducer)
 if err!=nil{return err}
 if baselineAdmissionFromContext(ctx)==nil{return ficustody.ErrAccountingAccess}
 return runGovernedBaselineEvaluation(ctx,value,configPath,root,explicit,workers)
}

func runGovernedBaselineEvaluation(ctx context.Context,value config.Config,configPath,root string,explicit bool,workers int)error{
 independent:=value.Storage.Layout==config.IndependentStorageLayout
 index:=-1
 for i,candidate:=range value.GovernedRoots{
  if strings.EqualFold(filepath.Clean(candidate),filepath.Clean(root)){index=i;break}
 }
 if index<0{return fmt.Errorf("root %q is not an authorized governed root",root)}
 root=value.GovernedRoots[index]
 if _,ok:=baselineLaneFromContext(ctx);ok{
  native,err:=ntfs.ResolveBaselineNamespace(ctx,root)
  if err!=nil{return err}
  if err:=verifyBaselineLaneVolume(ctx,ficustody.GovernedProducer,native.Volume.VolumeGUID);err!=nil{return err}
 }
 scope:=configuredScopeID(root)
 stateDir:=rootEvaluationStateDir(value.Storage.StateDir,root)
 if err:=os.MkdirAll(stateDir,0700);err!=nil{return err}
 unlock,err:=acquireRootEvaluationMutex(scope)
 if err!=nil{return err}
 defer unlock()
 if !explicit && value.RootBaselines[index].Baseline{
  return errors.New("root evaluation already completed; only an explicit reevaluation can start another run")
 }
 // The attempt marker is a durable identity for this one-shot work, NOT a
 // block on resuming an interrupted run. Completed attempts stay done.
 attempt,resumed,err:=acquireInitialEvaluationAttemptContext(ctx,stateDir,root,configPath,explicit)
 if err!=nil{return err}
 receiptPath:=filepath.Join(stateDir,"run-"+attempt.RunID+".json")
 if raw,err:=os.ReadFile(receiptPath);err==nil{
  sum:=sha256.Sum256(raw)
  completion:="sha256:"+hex.EncodeToString(sum[:])
  if receiptOutcome(raw)=="Partial"{
   checked,checkErr:=completedGovernedRootEvaluationOutcome(stateDir,root)
   if checkErr!=nil{return fmt.Errorf("previous partial baseline receipt invalid: %w",checkErr)}
   if checked!="Partial"{return errors.New("prior baseline partial outcome changed after receipt verification")}
   // An already sealed Partial witness is a completed scan attempt, not
   // a command failure or permission to claim complete root coverage.
   // Never repeat it silently: an operator must request reevaluation.
   fmt.Fprintf(os.Stdout,"FI ROOT EVALUATION PREVIOUS PARTIAL RECEIPT root=%s receipt=%s; missing coverage retained; explicit re-evaluation required for rescan\n",root,completion)
   return nil
  }
  if err:=verifyRootEvaluationCompletionReference(stateDir,root,
      receiptFinishedUTC(raw),completion);err!=nil{return err}
  // The independent SYSTEM-only config status publisher reconciles this
  // exact receipt. The gMSA evaluator NEVER gets write rights to fi.conf.
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 if !value.ProducerResources.Configured(){
  fmt.Fprintf(os.Stdout,"FI BASELINE RESOURCE POLICY: uncapped=true background_priority=false legacy_cpu_percent=%d\n",value.Baseline.MaxCPUPercent)
 }
 if !independent{if err:=applyConfiguredSpoolPolicy(value);err!=nil{return err}}
 runDir:=filepath.Join(stateDir,"runs",attempt.RunID)
 j,err:=openBaselineRunJournal(ctx,runDir,root,attempt.RunID,attempt.StartedUTC)
 if err!=nil{return err}
 defer j.Close()
 if resumed{
  if err:=verifyRootEvaluationRecordedBatches(ctx,j,baselineCPUOnlyGate);err!=nil{
   return fmt.Errorf("original root evaluation checkpoint evidence rejected: %w",err)
  }
 }
 if err:=reportBaselineEvent(ctx,stateDir,map[string]any{
  "run_id":attempt.RunID,"root":root,"at":time.Now().UTC().Format(time.RFC3339Nano),
  "outcome":map[bool]string{true:"ResumedFromDurableCheckpoint",false:"Started"}[resumed],
  "checkpoint_head":j.Status().Head,"checkpoint_tail":j.Status().Tail,
  "explicit_reevaluation":explicit,
 });err!=nil{return err}
 progress,scanErr:=runIndependentGovernedEvaluationQueueWithExclusions(ctx,root,scope,j,baselineCPUOnlyGate,
    value.Collector.USNCaptureMinFreeBytes,value.WindowsSelfExclusionRoots(),workers)
 if scanErr!=nil{
  // An interruption is not a completed evaluation and does not get a
  // completion receipt. The next service start resumes its exact run.
  _ =reportBaselineEvent(ctx,stateDir,map[string]any{
   "run_id":attempt.RunID,"root":root,
   "at":time.Now().UTC().Format(time.RFC3339Nano),
   "outcome":"InterruptedCheckpointRetained",
   "checkpoint_head":progress.Head,"checkpoint_tail":progress.Tail,
   "error":scanErr.Error(),
  })
  return scanErr
 }
 if progress.Head!=progress.Tail||progress.OpenBatch!=(spool.OpenBatchPrefix{}){
  return errors.New("root evaluation cannot complete with durable tasks outstanding")
 }
 if err:=verifyRootEvaluationRecordedBatches(ctx,j,baselineCPUOnlyGate);err!=nil{
  return fmt.Errorf("root evaluation final manifest validation: %w",err)
 }
 outcome:=rooteval.TraversalOutcome(progress)
 catalogSHA,err:=j.CatalogSHA256()
 if err!=nil{return err}
 finished:=time.Now().UTC().Format(time.RFC3339Nano)
 receipt:=map[string]any{
  "version":rootEvaluationRunVersion,"run_id":attempt.RunID,
  "root":root,"scope_id":scope,
  "started_utc":attempt.StartedUTC,"finished_utc":finished,
  "outcome":outcome,"not_point_in_time_snapshot":true,
  "explicit_reevaluation":explicit,
  "file_observations":progress.FileObservations,
  "collection_errors":progress.CollectionErrors,
  "incomplete_observations":progress.IncompleteObservations,
  "hash_errors":progress.HashErrors,
  "verified_batches":progress.BatchCount,
  "batch_catalog_path":j.ManifestPath(),
  "batch_catalog_sha256":catalogSHA,
  "tasks_processed":progress.Entries,
  "journal_task_head":progress.Head,"journal_task_tail":progress.Tail,
 }
 if err:=writeBaselineMetadata(ctx,receiptPath,receipt);err!=nil{return err}
 raw,err:=os.ReadFile(receiptPath)
 if err!=nil{return err}
 sum:=sha256.Sum256(raw)
 completion:="sha256:"+hex.EncodeToString(sum[:])
 if err:=reportBaselineEvent(ctx,stateDir,map[string]any{
  "run_id":attempt.RunID,"root":root,"at":finished,"outcome":outcome,
  "receipt_sha256":completion,
 });err!=nil{return err}
 if outcome!="TraversalCompleted"{
  fmt.Fprintf(os.Stdout,"FI ROOT EVALUATION PARTIAL RECEIPT root=%s receipt=%s errors=%d hash_errors=%d incomplete=%d; inaccessible coverage retained; no complete baseline claim\n",
   root,completion,progress.CollectionErrors,progress.HashErrors,progress.IncompleteObservations)
  return nil
 }
 // Service identity has no authority to rewrite operator-controlled fi.conf.
 // A separate LocalSystem, proof-constrained updater will publish metadata.
 _ =reportBaselineEvent(ctx,stateDir,map[string]any{
  "run_id":attempt.RunID,"root":root,"at":finished,
  "outcome":"VerifiedReceiptAwaitingConfigPublication",
  "receipt_sha256":completion,
 })
 fmt.Fprintf(os.Stdout,"FI ROOT EVALUATION VERIFIED root=%s receipt=%s finished=%s status=pending-config-publisher\n",
  root,completion,finished)
 return nil
}
// Report what the child actually sealed, rather than treating exit 0 as
// permission to claim a complete governed-root baseline. A Partial receipt
// is deliberately distinct from missing or tampered evidence and from the
// fully verified completion required to set baseline=true in fi.conf.
func completedGovernedRootEvaluationOutcome(stateDir,root string)(string,error){
 markerRaw,err:=os.ReadFile(filepath.Join(stateDir,"initial.started.json"))
 if err!=nil{return "",fmt.Errorf("read governed baseline start marker: %w",err)}
 var attempt initialEvaluationAttempt
 if err:=json.Unmarshal(markerRaw,&attempt);err!=nil{return "",err}
 if attempt.Version!=rootEvaluationRunVersion||attempt.Root!=root||
    attempt.RunID==""||attempt.StartedUTC==""||
    attempt.Status!="StartedNotYetVerified"{
  return "",errors.New("governed baseline attempt does not match original root")
 }
 receiptPath:=filepath.Join(stateDir,"run-"+attempt.RunID+".json")
 raw,err:=os.ReadFile(receiptPath)
 if err!=nil{return "",fmt.Errorf("read governed baseline final receipt: %w",err)}
 var receipt struct{
  Version string `json:"version"`
  Root string `json:"root"`
  RunID string `json:"run_id"`
  StartedUTC string `json:"started_utc"`
  FinishedUTC string `json:"finished_utc"`
  Outcome string `json:"outcome"`
  Head int64 `json:"journal_task_head"`
  Tail int64 `json:"journal_task_tail"`
  Entries int64 `json:"tasks_processed"`
  FileObservations int64 `json:"file_observations"`
  CollectionErrors int64 `json:"collection_errors"`
  IncompleteObservations int64 `json:"incomplete_observations"`
  HashErrors int64 `json:"hash_errors"`
  VerifiedBatches int64 `json:"verified_batches"`
  NotPointInTime bool `json:"not_point_in_time_snapshot"`
 }
 if err:=json.Unmarshal(raw,&receipt);err!=nil{return "",err}
 if receipt.Version!=rootEvaluationRunVersion||receipt.RunID!=attempt.RunID||
    receipt.Root!=root||receipt.StartedUTC!=attempt.StartedUTC||
    receipt.FinishedUTC==""||receipt.Head<0||receipt.Head!=receipt.Tail||
    !receipt.NotPointInTime{
  return "",errors.New("governed baseline receipt identity, provenance or queue completion invalid")
 }
 // A receipt cannot override the on-disk counters and call an incomplete
 // walk complete. This mirrors the exact rule used by the baseline worker.
 computed:=rooteval.TraversalOutcome(rooteval.Progress{
  Head:receipt.Head,Tail:receipt.Tail,Entries:receipt.Entries,
  FileObservations:receipt.FileObservations,CollectionErrors:receipt.CollectionErrors,
  IncompleteObservations:receipt.IncompleteObservations,HashErrors:receipt.HashErrors,
  BatchCount:receipt.VerifiedBatches,
 })
 if computed!=receipt.Outcome{
  return "",fmt.Errorf("governed baseline claimed %q but recorded counters prove %q",receipt.Outcome,computed)
 }
 sum:=sha256.Sum256(raw)
 completion:="sha256:"+hex.EncodeToString(sum[:])
 switch receipt.Outcome{
 case "Partial":
  return "Partial",nil
 case "TraversalCompleted":
  if err:=verifyRootEvaluationCompletionReference(stateDir,root,
      receipt.FinishedUTC,completion);err!=nil{return "",err}
  return "VerifiedReceiptAwaitingConfigPublication",nil
 default:
  return "",fmt.Errorf("governed baseline has invalid receipt outcome %q",receipt.Outcome)
 }
}

// Receipt fields are extracted without guessing a completion time. A
// malformed/tampered record cannot become config=true evidence.
func receiptFinishedUTC(raw []byte)string{
 var v struct{Finished string `json:"finished_utc"`}
 if json.Unmarshal(raw,&v)!=nil{return ""}
 return v.Finished
}
func receiptOutcome(raw []byte)string{
 var v struct{Outcome string `json:"outcome"`}
 if json.Unmarshal(raw,&v)!=nil{return ""}
 return v.Outcome
}

// FICollector launches this as a SEPARATE OS process after starting all three
// source worker lanes. It is serial across configured roots (no competing
// inventory storms). A child error is reported but never stops source capture.
func launchGovernedRootEvaluations(ctx context.Context,snapshot serviceOperationalSnapshot,
    appendRecord serviceAppendRecordFunc){
    configValue,_,err:=config.LoadDefault()
    if err!=nil{
        fmt.Fprintf(os.Stderr,"FI root-evaluation launcher config: %v\n",err)
        return
    }
    collectorImage,err:=os.Executable()
    if err!=nil{return}
    // Separate signed PE image names make independent FI workers legible in
    // Windows Task Manager and keep their runtime roles auditable. Never
    // fall back to spawning another undifferentiated fi-collector.exe.
    binary:=rootEvaluationWorkerImage(collectorImage)
    for i,root:=range configValue.GovernedRoots{
        if ctx.Err()!=nil{return}
        if i>=len(configValue.RootBaselines){continue}
        meta:=configValue.RootBaselines[i]
        stateDir:=rootEvaluationStateDir(configValue.Storage.StateDir,root)
        if meta.Baseline{
            if err:=verifyRootEvaluationCompletionReference(stateDir,root,meta.BaselineDate,
                meta.BaselineCompletion);err!=nil{
                _ =appendRecord(serviceRuntimeRecord{
                    Version:serviceRuntimeVersion,RecordKind:"GovernedRootEvaluation",
                    ObservedAt:serviceNow(),ScopeID:configuredScopeID(root),
                    Outcome:serviceOutcomePartial,
                    Error:"configured baseline completion evidence invalid: "+err.Error(),
                })
            }
            continue
        }
        // Existing attempt marker is an invitation to resume verified durable
        // work, NOT a reason to stop monitoring or lose scan progress.
        if _,err:=os.Stat(filepath.Join(stateDir,"initial.started.json"));err!=nil &&
           !errors.Is(err,os.ErrNotExist){
            fmt.Fprintf(os.Stderr,"FI baseline status inspect %s: %v\n",root,err);continue
        }
        command:=exec.CommandContext(ctx,binary,"-root-evaluation",root)
        // The same gMSA starts the child in its own process. Its own code
        // must switch to Windows background CPU/disk priority before work.
        logs:=&boundedRootEvalOutput{}
        command.Stdout=logs
        command.Stderr=logs
        runErr:=command.Run()
        if runErr!=nil && ctx.Err()==nil{
            msg:=fmt.Sprintf("root=%s error=%v output_tail=%s",root,runErr,logs.String())
            _ =appendRecord(serviceRuntimeRecord{
                Version:serviceRuntimeVersion,RecordKind:"GovernedRootEvaluation",
                ObservedAt:serviceNow(),ScopeID:configuredScopeID(root),
                Outcome:serviceOutcomePartial,Error:msg,
            })
        }else if runErr==nil{
            outcome,receiptErr:=completedGovernedRootEvaluationOutcome(stateDir,root)
            if receiptErr!=nil{
                _ =appendRecord(serviceRuntimeRecord{
                    Version:serviceRuntimeVersion,RecordKind:"GovernedRootEvaluation",
                    ObservedAt:serviceNow(),ScopeID:configuredScopeID(root),
                    Outcome:serviceOutcomePartial,Error:"child exited without verified baseline receipt: "+receiptErr.Error(),
                })
            }else{
                _ =appendRecord(serviceRuntimeRecord{
                    Version:serviceRuntimeVersion,RecordKind:"GovernedRootEvaluation",
                    ObservedAt:serviceNow(),ScopeID:configuredScopeID(root),
                    Outcome:outcome,
                })
            }
        }
    }
}
