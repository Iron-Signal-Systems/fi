// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main
import("crypto/sha256";"encoding/hex";"encoding/json";"os";"path/filepath";"strings";"testing")
func TestRootBaselineCompletionRequiresMatchingImmutableReceipt(t *testing.T){
    dir:=t.TempDir()
    root:="G:\\FI-Test"
    date:="2026-11-29T10:40:00Z"
    value:=map[string]any{
        "version":rootEvaluationRunVersion,"root":root,
        "outcome":"TraversalCompleted","finished_utc":date,
    }
    if err:=durableRootEvalJSON(filepath.Join(dir,"run-test.json"),value);err!=nil{t.Fatal(err)}
    raw,err:=os.ReadFile(filepath.Join(dir,"run-test.json"))
    if err!=nil{t.Fatal(err)}
    digest:=sha256.Sum256(raw)
    good:="sha256:"+hex.EncodeToString(digest[:])
    if err:=verifyRootEvaluationCompletionReference(dir,root,date,good);err!=nil{t.Fatal(err)}
    if err:=verifyRootEvaluationCompletionReference(dir,root,date,"sha256:"+strings.Repeat("0",64));err==nil{
        t.Fatal("forged or missing baseline completion digest was accepted")
    }
    value["outcome"]="Partial"
    changed,_:=json.Marshal(value)
    changed=append(changed,'\n')
    if err:=os.WriteFile(filepath.Join(dir,"run-test.json"),changed,0600);err!=nil{t.Fatal(err)}
    digest=sha256.Sum256(changed)
    if err:=verifyRootEvaluationCompletionReference(dir,root,date,"sha256:"+hex.EncodeToString(digest[:]));err==nil{
        t.Fatal("partial traversal was reported as complete")
    }
}
