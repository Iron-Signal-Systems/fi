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
 "os/exec"
 "path/filepath"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/serverbaseline"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
)

// Baseline discovery never reads USN queue state, queries journal readiness
// or calls the source exclusion validator. The inventory derives the same
// stable physical-volume identity, but does not authorize journal capture.
func discoverServerBaselineVolumePlan(ctx context.Context)(volumecoverage.Plan,error){
 if ctx==nil{return volumecoverage.Plan{},errors.New("server baseline inventory context required")}
 inventory,err:=volumeinventory.Discover(ctx)
 if err!=nil{return volumecoverage.Plan{},err}
 return volumecoverage.Build(inventory)
}

func serverBaselineWorkerImage(collectorImage string)string{
 return filepath.Join(filepath.Dir(collectorImage),"fi-server-baseline.exe")
}

// Server baseline is an independent native OS process with a separate durable
// per-VOLUME work queue and receipt. In particular, this path contains no raw
// USN reader, anchor initializer, source checkpoint, or governed config write.
func runOneShotServerBaseline(ctx context.Context,root string,explicit bool)error{
 if ctx==nil{return errors.New("server baseline requires context")}
 current,_,err:=config.LoadDefault()
 if err!=nil{return err}
 if current.VersionID!=config.Version11||current.Collector.USNMode!="volume-source-v1"{
  return errors.New("server baseline requires signed volume-source development configuration")
 }
 if current.BoundedStorage.Configured(){return errors.New("bounded server baseline requires admitted service execution")}
 independent:=current.Storage.Layout==config.IndependentStorageLayout
 if independent{
  p,err:=prepareIndependentProducerRuntime(current,ficustody.ServerProducer)
  if err!=nil{return err}
  current=p.operational
  if err:=journalExecutableStart();err!=nil{return err}
 }
 ctx,workers,err:=prepareBaselineAdaptiveChild(ctx,current,current.ProducerResources.Collector,current.Baseline.ServerWorkers)
 if err!=nil{return err}
 return runServerBaselineEvaluation(ctx,current,root,explicit,workers)
}

// Bounded callers supply the service-owned worker admission context and
// admitted native storage lane. No second job or global spool is created.
func runBoundedServerBaselineEvaluation(ctx context.Context,base config.Config,root string,explicit bool,workers int)error{
 current,err:=boundedBaselineConfig(ctx,base,ficustody.ServerProducer)
 if err!=nil{return err}
 if baselineAdmissionFromContext(ctx)==nil{return ficustody.ErrAccountingAccess}
 return runServerBaselineEvaluation(ctx,current,root,explicit,workers)
}

func runServerBaselineEvaluation(ctx context.Context,current config.Config,root string,explicit bool,workers int)error{
 independent:=current.Storage.Layout==config.IndependentStorageLayout
 // Native inventory establishes the baseline workload, NOT a journal
 // anchor. A stopped USN engine, missing seed or journal retention gap
 // must not prevent a separately verified server namespace scan.
 plan,err:=discoverServerBaselineVolumePlan(ctx)
 if err!=nil{return fmt.Errorf("server baseline cannot prove host NTFS sources: %w",err)}
 var source *volumecoverage.Source
 for i:=range plan.Sources{
  candidate:=&plan.Sources[i]
  for _,alias:=range candidate.MountPaths{
   if strings.EqualFold(filepath.Clean(root),filepath.Clean(alias)){
    source=candidate
    break
   }
  }
  if source!=nil{break}
 }
 if source==nil{return fmt.Errorf("server baseline root %q not in current independently discovered local NTFS sources",root)}
 if err:=verifyBaselineLaneVolume(ctx,ficustody.ServerProducer,source.VolumeIdentity.VolumeGUID);err!=nil{return err}
 authoritative:=source.RepresentativeRoot
 partition,err:=resolveServerBaselinePartition(ctx,authoritative,current.GovernedRoots)
 if err!=nil{return fmt.Errorf("server baseline ownership partition: %w",err)}
 if partition.Server.Volume!=source.VolumeIdentity{return errors.New("server baseline partition disagrees with independently discovered volume")}
 workload:=serverbaseline.Source{CaptureScopeID:source.CaptureScopeID,
  VolumeIdentity:source.VolumeIdentity,Root:authoritative}
 stateDir,err:=serverbaseline.SourceStateDir(current.Storage.StateDir,workload)
 if err!=nil{return err}
 unlock,err:=acquireRootEvaluationMutex("server-"+source.CaptureScopeID)
 if err!=nil{return err}
 defer unlock()
 if !independent{if err:=applyConfiguredSpoolPolicy(current);err!=nil{return err}}
 attempt,resumed,err:=openServerBaselineAttempt(ctx,current.Storage.StateDir,workload,explicit)
 if errors.Is(err,serverbaseline.ErrAlreadySealed){
  sealedRunDir,scopeErr:=serverbaseline.RunDir(current.Storage.StateDir,attempt)
  if scopeErr!=nil{return scopeErr}
  if _,scopeErr:=os.Stat(filepath.Join(sealedRunDir,"scope-partition.json"));scopeErr!=nil{
   return fmt.Errorf("sealed server baseline has no verified partition witness; explicit new evaluation required: %w",scopeErr)
  }
  if scopeErr:=verifyServerBaselinePartitionContext(ctx,sealedRunDir,partition);scopeErr!=nil{return scopeErr}
  receipt,digest,verifyErr:=serverbaseline.VerifySealedReceipt(current.Storage.StateDir,attempt)
  if verifyErr!=nil{return fmt.Errorf("previous baseline receipt failed independent verification: %w",verifyErr)}
  if _,err:=publishServerBaselineReceipt(ctx,current.Storage.StateDir,attempt);err!=nil{
   return fmt.Errorf("previous server baseline local receipt publication uncertain: %w",err)
  }
  if receipt.Outcome!="TraversalCompleted"{
   fmt.Fprintf(os.Stdout,"FI SERVER BASELINE PREVIOUS PARTIAL RECEIPT volume=%s run=%s receipt=%s; missing coverage retained; explicit re-evaluation required for rescan; SoR acceptance NOT YET PROVEN\n",
    source.CaptureScopeID,attempt.RunID,digest)
   return nil
  }
  fmt.Fprintf(os.Stdout,"FI SERVER BASELINE VERIFIED PREVIOUS LOCAL RECEIPT volume=%s run=%s receipt=%s; SoR acceptance NOT YET PROVEN\n",
   source.CaptureScopeID,attempt.RunID,digest)
  return nil
 }
 if err!=nil{return err}
 if !current.ProducerResources.Configured(){
  fmt.Fprintf(os.Stdout,"FI BASELINE RESOURCE POLICY: uncapped=true background_priority=false legacy_cpu_percent=%d\n",current.Baseline.MaxCPUPercent)
 }
 runDir,err:=serverbaseline.RunDir(current.Storage.StateDir,attempt)
 if err!=nil{return err}
 if err:=verifyServerBaselinePartitionContext(ctx,runDir,partition);err!=nil{return err}
 journal,err:=openBaselineRunJournal(ctx,runDir,authoritative,attempt.RunID,attempt.StartedUTC)
 if err!=nil{return err}
 defer journal.Close()
 if resumed {
  if err:=verifyRootEvaluationRecordedBatches(ctx,journal,baselineCPUOnlyGate);err!=nil{
   return fmt.Errorf("verify retained server baseline evidence: %w",err)
  }
 }
 if err:=reportBaselineEvent(ctx,stateDir,map[string]any{
  "version":"fi-server-baseline-event/1","run_id":attempt.RunID,
  "source":source.CaptureScopeID,"root":authoritative,
  "outcome":map[bool]string{true:"ResumedFromDurableCheckpoint",false:"Started"}[resumed],
  "observed_utc":time.Now().UTC().Format(time.RFC3339Nano),
 });err!=nil{return err}
 // FI's state, raw-capture queue and spool change as collection runs.
 // We never recursively enumerate them or silently call the scan exhaustive.
 spoolDir,err:=baselineStateSpool(ctx,current.Storage.StateDir)
 if err!=nil{return err}
 auditDir,err:=privilegedaudit.Directory()
 if err!=nil{return fmt.Errorf("cannot locate FI privileged SACL audit boundary: %w",err)}
 // The helper writes outside collector custody. Exclude its changing audit
 // stream from the server baseline with explicit Partial coverage. Original
 // USN source capture remains unfiltered and records these native writes.
 excluded:=[]string{current.Storage.CustodyRoot,current.Storage.StateDir,current.Storage.USNCaptureDir,spoolDir,auditDir}
 if _,ok:=baselineLaneFromContext(ctx);ok{
  working,pool,err:=current.BoundedStorage.RootSpecs()
  if err!=nil{return err}
  for _,w:=range working{excluded=append(excluded,w.Path)}
  excluded=append(excluded,pool.Path)
 }
 progress,scanErr:=runServerPartitionedEvaluationQueue(ctx,authoritative,source.CaptureScopeID,
  journal,baselineCPUOnlyGate,current.Collector.USNCaptureMinFreeBytes,excluded,partition,workers)
 if scanErr!=nil{
  _=reportBaselineEvent(ctx,stateDir,map[string]any{
   "version":"fi-server-baseline-event/1","run_id":attempt.RunID,
   "source":source.CaptureScopeID,"outcome":"InterruptedCheckpointRetained",
   "error":scanErr.Error(),"head":progress.Head,"tail":progress.Tail,
  })
  return scanErr
 }
 latestPartition,err:=resolveServerBaselinePartition(ctx,authoritative,current.GovernedRoots)
 if err!=nil{return err}
 if err:=verifyServerBaselinePartitionContext(ctx,runDir,latestPartition);err!=nil{return fmt.Errorf("server baseline final scope verification: %w",err)}
 if err:=verifyRootEvaluationRecordedBatches(ctx,journal,baselineCPUOnlyGate);err!=nil{
  return fmt.Errorf("server baseline completion cannot verify original batches: %w",err)
 }
 receipt,err:=sealServerBaseline(ctx,current.Storage.StateDir,attempt,journal)
 if err!=nil{return err}
 digest,err:=serverbaseline.ReceiptSHA256(current.Storage.StateDir,attempt)
 if err!=nil{return err}
 proof,err:=publishServerBaselineReceipt(ctx,current.Storage.StateDir,attempt)
 if err!=nil{return fmt.Errorf("durable local server baseline receipt could not be published without duplicate risk: %w",err)}
 if err:=reportBaselineEvent(ctx,stateDir,map[string]any{
  "version":"fi-server-baseline-event/1","run_id":attempt.RunID,
  "source":source.CaptureScopeID,"root":authoritative,
  "outcome":receipt.Outcome,"receipt_sha256":digest,
  "publication_state":proof.Status,
  "observed_utc":receipt.FinishedUTC,
 });err!=nil{return err}
 if receipt.Outcome!="TraversalCompleted"{
  fmt.Fprintf(os.Stdout,"FI SERVER BASELINE PARTIAL RECEIPT volume=%s run=%s receipt=%s incomplete=%d errors=%d hash_errors=%d; missing coverage retained; SoR acceptance NOT YET PROVEN\n",
   source.CaptureScopeID,attempt.RunID,digest,receipt.IncompleteObservations,receipt.CollectionErrors,receipt.HashErrors)
  return nil
 }
 fmt.Fprintf(os.Stdout,"FI SERVER BASELINE LOCAL RECEIPT volume=%s run=%s receipt=%s; SoR acceptance NOT YET PROVEN\n",
  source.CaptureScopeID,attempt.RunID,digest)
 return nil
}

// The collector MAY schedule a server-wide evaluation, but never performs its
// scan itself. Per-volume runs are serial to avoid two inventory storms.
// Errors are operator-visible but must not terminate the live USN source lanes.
func launchServerVolumeBaselines(ctx context.Context,appendRecord serviceAppendRecordFunc){
 if ctx==nil||appendRecord==nil{return}
 plan,err:=discoverServerBaselineVolumePlan(ctx)
 if err!=nil{
  _=appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,
   RecordKind:"ServerBaseline",ObservedAt:serviceNow(),Outcome:serviceOutcomePartial,
   Error:"independent host NTFS volume plan invalid: "+err.Error()})
  return
 }
 for _,gap:=range plan.Gaps{
  _=appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,
   RecordKind:"ServerVolumeCoverageGap",ObservedAt:serviceNow(),Outcome:serviceOutcomePartial,
   ScopeID:gap.NativeVolumeName,Error:gap.Code+": "+gap.Detail})
 }
 collector,err:=os.Executable()
 if err!=nil{return}
 binary:=serverBaselineWorkerImage(collector)
 for _,source:=range plan.Sources{
  if ctx.Err()!=nil{return}
  command:=exec.CommandContext(ctx,binary,"-server-baseline",source.RepresentativeRoot)
  logs:=&boundedRootEvalOutput{}
  command.Stdout=logs
  command.Stderr=logs
  runErr:=command.Run()
  if ctx.Err()!=nil{return}
  status:="AttemptFinished"
  msg:=""
  if runErr!=nil{
   status=serviceOutcomePartial
   msg=fmt.Sprintf("volume=%s process_error=%v output_tail=%s",source.CaptureScopeID,runErr,logs.String())
  }
  _=appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,
   RecordKind:"ServerBaseline",ObservedAt:serviceNow(),ScopeID:source.CaptureScopeID,
   Outcome:status,Error:msg})
 }
}

func publishServerBaselineReceipt(ctx context.Context,stateRoot string,
 attempt serverbaseline.Attempt)(serverbaseline.PublicationProof,error){
 dir,err:=baselineStateSpool(ctx,stateRoot)
 if err!=nil{return serverbaseline.PublicationProof{},err}
 identity,err:=runtimeidentity.CurrentExecutable()
 if err!=nil{return serverbaseline.PublicationProof{},err}
 collector:=spool.CollectorIdentity{ExecutablePath:identity.Path,ExecutableSHA256:identity.SHA256}
 if l,ok:=baselineLaneFromContext(ctx);ok{return serverbaseline.PublishSealedReceiptAccounted(ctx,stateRoot,attempt,dir,collector,l.capacity)}
 return serverbaseline.PublishSealedReceipt(ctx,stateRoot,attempt,dir,collector)
}
