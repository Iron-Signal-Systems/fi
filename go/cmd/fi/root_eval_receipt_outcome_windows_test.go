// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
  "os"
  "path/filepath"
  "strings"
  "testing"
)

func testGovernedRootBaselineReceipt(t *testing.T,outcome string)string {
 t.Helper()
 dir:=t.TempDir()
 attempt:=initialEvaluationAttempt{
  Version:rootEvaluationRunVersion,
  Root:`G:\FI-Test`,
  RunID:"attempt-20261130-denied",
  StartedUTC:"2026-11-30T13:41:23Z",
  Status:"StartedNotYetVerified",
  SourceConfig:`C:\ProgramData\FI\config\fi.conf`,
 }
 if err:=durableRootEvalJSON(filepath.Join(dir,"initial.started.json"),attempt);err!=nil{t.Fatal(err)}
 receipt:=map[string]any{
  "version":rootEvaluationRunVersion,"root":attempt.Root,"run_id":attempt.RunID,
  "started_utc":attempt.StartedUTC,"finished_utc":"2026-11-30T13:51:23Z",
  "outcome":outcome,"journal_task_head":int64(15),"journal_task_tail":int64(15),
  "not_point_in_time_snapshot":true,
  "collection_errors":map[bool]int64{true:1,false:0}[outcome=="Partial"],
  "incomplete_observations":0,"hash_errors":0,
  "tasks_processed":3,"file_observations":2,"verified_batches":1,
 }
 if err:=durableRootEvalJSON(filepath.Join(dir,"run-"+attempt.RunID+".json"),receipt);err!=nil{t.Fatal(err)}
 return dir
}

func TestFIv1RootEvaluationPartialChildExitDoesNotClaimConfigCompletion(t *testing.T){
 dir:=testGovernedRootBaselineReceipt(t,"Partial")
 got,err:=completedGovernedRootEvaluationOutcome(dir,`G:\FI-Test`)
 if err!=nil||got!="Partial"{t.Fatalf("partial baseline must report nonfatal partial coverage, got %q error=%v",got,err)}
}

func TestFIv1RootEvaluationCompletionRequiresMatchingReceipt(t *testing.T){
 dir:=testGovernedRootBaselineReceipt(t,"TraversalCompleted")
 got,err:=completedGovernedRootEvaluationOutcome(dir,`G:\FI-Test`)
 if err!=nil||got!="VerifiedReceiptAwaitingConfigPublication"{
  t.Fatalf("matching complete baseline receipt rejected: outcome=%q error=%v",got,err)
 }
}

func TestFIv1RootEvaluationTamperedOrMissingReceiptsNeverConverge(t *testing.T){
 for _,outcome:=range []string{"Partial","TraversalCompleted"}{
  t.Run(outcome,func(t *testing.T){
   dir:=testGovernedRootBaselineReceipt(t,outcome)
   files,err:=filepath.Glob(filepath.Join(dir,"run-*.json"))
   if err!=nil||len(files)!=1{t.Fatalf("missing fixture receipt: %v files=%v",err,files)}
   if err:=os.WriteFile(files[0],[]byte(`{"version":"fi-root-evaluation/1","root":"G:\\WRONG","outcome":"Partial"}`),0600);err!=nil{t.Fatal(err)}
   if got,err:=completedGovernedRootEvaluationOutcome(dir,`G:\FI-Test`);err==nil{
    t.Fatalf("tampered identity accepted as %q",got)
   }
   if err:=os.Remove(files[0]);err!=nil{t.Fatal(err)}
   if got,err:=completedGovernedRootEvaluationOutcome(dir,`G:\FI-Test`);err==nil{
    t.Fatalf("missing completion receipt accepted as %q",got)
   }
  })
 }
}

func TestFIv1RootEvaluationCannotClaimCompleteAfterDeniedDirectory(t *testing.T){
 dir:=testGovernedRootBaselineReceipt(t,"TraversalCompleted")
 files,err:=filepath.Glob(filepath.Join(dir,"run-*.json"))
 if err!=nil||len(files)!=1{t.Fatalf("missing fixture receipt: %v",err)}
 raw,err:=os.ReadFile(files[0])
 if err!=nil{t.Fatal(err)}
 // Reproduce a false complete receipt that admits one collection error.
 mutated:=strings.Replace(string(raw),"\"collection_errors\":0",
  "\"collection_errors\":1",1)
 if mutated==string(raw){t.Fatalf("fixture lacks expected error counter: %s",raw)}
 if err:=os.WriteFile(files[0],[]byte(mutated),0600);err!=nil{t.Fatal(err)}
 if outcome,err:=completedGovernedRootEvaluationOutcome(dir,`G:\FI-Test`);err==nil{
  t.Fatalf("false complete claim accepted with outcome=%s",outcome)
 }
}
