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
    "strings"
    "syscall"
    "time"
    "unsafe"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const rootEvaluationRunVersion="fi-root-evaluation/1"

func rootEvaluationStateDir(stateDir,root string)string{
    return filepath.Join(stateDir,"root-evaluations",configuredScopeID(root))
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
    handle,_,callErr:=procEvalCreateMutex.Call(0,0,uintptr(unsafe.Pointer(name)))
    if handle==0{return nil,fmt.Errorf("create baseline exclusive mutex: %w",callErr)}
    state,_,_:=procEvalWait.Call(handle,0)
    if state!=0 && state!=0x80{
        _,_,_=procEvalCloseHandle.Call(handle)
        return nil,errors.New("another governed-root evaluation already owns the root")
    }
    return func(){
        _,_,_=procEvalReleaseMutex.Call(handle)
        _,_,_=procEvalCloseHandle.Call(handle)
    },nil
}
func runOneShotRootEvaluation(ctx context.Context,root string,explicit bool)error{
    if ctx==nil{return errors.New("evaluation context required")}
    value,configPath,err:=config.LoadDefault()
    if err!=nil{return err}
    if value.VersionID!=config.Version11||value.Collector.USNMode!="volume-source-v1"{
        return errors.New("root evaluation requires governed volume-source-v1 config")
    }
    index:=-1
    for i,candidate:=range value.GovernedRoots{
        if strings.EqualFold(filepath.Clean(candidate),filepath.Clean(root)){index=i;break}
    }
    if index<0{return fmt.Errorf("root %q is not an authorized governed root",root)}
    // The CLI is not an authority to change roots or source checkpoints.
    root=value.GovernedRoots[index]
    scope:=configuredScopeID(root)
    stateDir:=rootEvaluationStateDir(value.Storage.StateDir,root)
    if err:=os.MkdirAll(stateDir,0700);err!=nil{return err}
    unlock,err:=acquireRootEvaluationMutex(scope)
    if err!=nil{return err}
    defer unlock()
    if !explicit{
        if value.RootBaselines[index].Baseline{
            return errors.New("configured baseline already completed; explicit root reevaluation required")
        }
        if _,err:=os.Lstat(filepath.Join(stateDir,"initial.started.json"));err==nil{
            return errors.New("initial root evaluation already attempted; no automatic restart or duplicate evidence")
        }else if !errors.Is(err,os.ErrNotExist){return err}
    }
    if err:=lowerRootEvaluationPriority();err!=nil{return err}
    probe,err:=openRootPressureProbe(root)
    if err!=nil{return fmt.Errorf("baseline cannot prove safe production load headroom: %w",err)}
    defer probe.Close()
    if err:=applyConfiguredSpoolPolicy(value);err!=nil{return err}
    entropy:=make([]byte,8)
    if _,err:=rand.Read(entropy);err!=nil{return err}
    start:=time.Now().UTC()
    runID:=start.Format("20060102T150405.000000000Z")+"-"+hex.EncodeToString(entropy)
    initialPath:=filepath.Join(stateDir,"initial.started.json")
    // Do not imply completion. A crash leaves this durable attempt evidence,
    // blocking a silent rewalk on reboot until explicit reevaluation.
    if !explicit{
        if err:=durableRootEvalJSON(initialPath,map[string]any{
            "version":rootEvaluationRunVersion,"root":root,
            "run_id":runID,"started_utc":start.Format(time.RFC3339Nano),
            "status":"StartedNotYetVerified","source_config":configPath,
        });err!=nil{return err}
    }
    _ =appendRootEvaluationEvent(stateDir,map[string]any{
        "run_id":runID,"root":root,"at":start.Format(time.RFC3339Nano),
        "outcome":"Started","explicit_reevaluation":explicit,
    })
    gate:=newRootEvaluationGate(probe)
    result,scanErr:=writeSpoolRoot(ctx,scope,root,gate.BeforeIO)
    outcome:="TraversalCompleted"
    if scanErr!=nil {outcome="InterruptedOrFailed"}
    if scanErr==nil&&(result.CollectionErrors>0||result.HashErrors>0||
        result.SupportingSourceErrors>0){outcome="Partial"}
    batches:=make([]map[string]any,0,len(result.Batches))
    verified:=true
    for _,item:=range result.Batches{
        if err:=gate.BeforeIO(ctx);err!=nil{
            scanErr=errors.Join(scanErr,err)
            verified=false
            break
        }
        check,err:=spool.VerifyManifest(item.ManifestPath)
        if err!=nil||!check.Verified {
            scanErr=errors.Join(scanErr,fmt.Errorf("baseline batch %s not verified: %v",item.ManifestPath,err))
            verified=false
            break
        }
        raw,err:=os.ReadFile(item.ManifestPath)
        if err!=nil {scanErr=errors.Join(scanErr,err);verified=false;break}
        digest:=sha256.Sum256(raw)
        batches=append(batches,map[string]any{
            "batch_id":check.Manifest.BatchID,
            "manifest_sha256":hex.EncodeToString(digest[:]),
            "data_sha256":check.Manifest.DataSHA256,
            "record_count":check.Manifest.RecordCount,
        })
    }
    if !verified{outcome="FailedBatchVerification"}
    completed:=time.Now().UTC().Format(time.RFC3339Nano)
    receipt:=map[string]any{
        "version":rootEvaluationRunVersion,"run_id":runID,
        "root":root,"scope_id":scope,
        "started_utc":start.Format(time.RFC3339Nano),
        "finished_utc":completed,
        "outcome":outcome,
        "not_point_in_time_snapshot":true,
        "file_observations":result.FileObservations,
        "collection_errors":result.CollectionErrors,
        "hash_errors":result.HashErrors,
        "supporting_source_errors":result.SupportingSourceErrors,
        "verified_batches":len(batches),
        "batch_evidence":batches,
    }
    if scanErr!=nil{receipt["error"]=scanErr.Error()}
    // The receipt is a fixed record of exactly what was actually observed,
    // not a hash of a continuously changing tree or a claim of older history.
    encoded,err:=json.Marshal(receipt)
    if err!=nil{return errors.Join(scanErr,err)}
    // Hash the exact persisted receipt bytes, including its final newline.
    digest:=sha256.Sum256(append(encoded,'\n'))
    completion:="sha256:"+hex.EncodeToString(digest[:])
    if err:=durableRootEvalJSON(filepath.Join(stateDir,"run-"+runID+".json"),receipt);err!=nil{
        return errors.Join(scanErr,err)
    }
    _ =appendRootEvaluationEvent(stateDir,map[string]any{
        "run_id":runID,"root":root,"at":completed,"outcome":outcome,
        "receipt_sha256":completion,
    })
    if scanErr!=nil{return scanErr}
    if outcome!="TraversalCompleted" {
        return fmt.Errorf("root evaluation is %s; not authorized to claim baseline completion",outcome)
    }
    if err:=reconcileCompletedRootEvaluation(configPath,root,
        filepath.Join(stateDir,"run-"+runID+".json"),completed,completion);err!=nil{
        return fmt.Errorf("verified baseline receipt retained; config status not reconciled: %w",err)
    }
    _ =appendRootEvaluationEvent(stateDir,map[string]any{
        "run_id":runID,"root":root,"at":completed,"outcome":"Complete",
        "receipt_sha256":completion,"config_status":"baseline=true",
    })
    fmt.Fprintf(os.Stdout,"FI ROOT EVALUATION COMPLETE root=%s receipt=%s date=%s\n",root,completion,completed)
    return nil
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
    binary,err:=os.Executable()
    if err!=nil{return}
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
        if _,err:=os.Stat(filepath.Join(stateDir,"initial.started.json"));err==nil{
            _ =appendRecord(serviceRuntimeRecord{
                Version:serviceRuntimeVersion,RecordKind:"GovernedRootEvaluation",
                ObservedAt:serviceNow(),ScopeID:configuredScopeID(root),
                Outcome:serviceOutcomePartial,
                Error:"earlier evaluation attempt exists with no completed config status; source continues, never silently rescan",
            })
            continue
        }
        if err!=nil&&!errors.Is(err,os.ErrNotExist){
            fmt.Fprintf(os.Stderr,"FI baseline status inspect %s: %v\n",root,err);continue
        }
        command:=exec.CommandContext(ctx,binary,"-root-evaluation",root)
        // The same gMSA starts the child in its own process. Its own code
        // must switch to Windows background CPU/disk priority before work.
        output,runErr:=command.CombinedOutput()
        if runErr!=nil && ctx.Err()==nil{
            msg:=fmt.Sprintf("root=%s error=%v output=%s",root,runErr,string(output))
            _ =appendRecord(serviceRuntimeRecord{
                Version:serviceRuntimeVersion,RecordKind:"GovernedRootEvaluation",
                ObservedAt:serviceNow(),ScopeID:configuredScopeID(root),
                Outcome:serviceOutcomePartial,Error:msg,
            })
        }else if runErr==nil{
            _ =appendRecord(serviceRuntimeRecord{
                Version:serviceRuntimeVersion,RecordKind:"GovernedRootEvaluation",
                ObservedAt:serviceNow(),ScopeID:configuredScopeID(root),
                Outcome:serviceOutcomeComplete,
            })
        }
    }
}
