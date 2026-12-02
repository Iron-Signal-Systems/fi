// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "strings"
    "crypto/sha256"
    "encoding/json"
    "errors"
    "os"
    "path/filepath"
    "testing"
)
func TestRootEvaluationAttemptIsImmutableAndExclusive(t *testing.T){
    file:=filepath.Join(t.TempDir(),"initial.started.json")
    record:=map[string]any{"run_id":"fixed-1","outcome":"StartedNotYetVerified"}
    if err:=durableRootEvalJSON(file,record);err!=nil{t.Fatal(err)}
    if err:=durableRootEvalJSON(file,record);!errors.Is(err,os.ErrExist){
        t.Fatalf("second automatic root evaluation overwrote an earlier attempt: %v",err)
    }
}
func TestRootEvaluationReceiptHashMatchesPersistedBytes(t *testing.T){
    path:=filepath.Join(t.TempDir(),"run-fixed.json")
    receipt:=map[string]any{"version":rootEvaluationRunVersion,"outcome":"TraversalCompletedUnverified"}
    encoded,err:=json.Marshal(receipt)
    if err!=nil{t.Fatal(err)}
    digest:=sha256.Sum256(append(encoded,'\n'))
    if err:=durableRootEvalJSON(path,receipt);err!=nil{t.Fatal(err)}
    persisted,err:=os.ReadFile(path)
    if err!=nil{t.Fatal(err)}
    observed:=sha256.Sum256(persisted)
    if observed!=digest{t.Fatal("completion receipt hash does not match actual durable bytes")}
}

func TestRootEvaluationChildConsoleIsBounded(t *testing.T){
    w:=&boundedRootEvalOutput{}
    data:=strings.Repeat("a",maxRootEvalOutput+4096)+"final-log-tail"
    n,err:=w.Write([]byte(data))
    if err!=nil||n!=len(data){t.Fatalf("writer failed: %d %v",n,err)}
    got:=w.String()
    if len(got)!=maxRootEvalOutput||!strings.HasSuffix(got,"final-log-tail"){
        t.Fatalf("unbounded or missing diagnostic suffix: length=%d",len(got))
    }
}

func TestRootEvaluationUsesDistinctSignedProcessImage(t *testing.T){
    collector:=filepath.Join(`C:\Program Files\FI`,"fi-collector.exe")
    want:=filepath.Join(`C:\Program Files\FI`,"fi-governed-root-collector.exe")
    got:=rootEvaluationWorkerImage(collector)
    if got!=want{t.Fatalf("worker image=%q expected=%q",got,want)}
    if filepath.Base(got)==filepath.Base(collector){t.Fatal("root evaluation spawned under collector image identity")}
}
