// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strings"
)

// baseline:true is merely an operator-readable status. It cannot suppress a
// new scan on the unsupported claim that evidence exists without checking the
// referenced, immutable completion receipt. Validation is read-only and
// NEVER triggers re-enumeration or stops raw USN capture.
func verifyRootEvaluationCompletionReference(stateDir,root,date,hash string)error{
    if !strings.HasPrefix(hash,"sha256:")||len(hash)!=71{
        return errors.New("missing versioned completion digest")
    }
    entries,err:=os.ReadDir(stateDir)
    if err!=nil{return err}
    for _,entry:=range entries{
        if !strings.HasPrefix(entry.Name(),"run-")||
            !strings.HasSuffix(entry.Name(),".json")||!entry.Type().IsRegular(){continue}
        raw,err:=os.ReadFile(filepath.Join(stateDir,entry.Name()))
        if err!=nil{return err}
        digest:=sha256.Sum256(raw)
        if "sha256:"+hex.EncodeToString(digest[:])!=hash{continue}
        var receipt struct{
            Version string `json:"version"`
            Root string `json:"root"`
            Outcome string `json:"outcome"`
            Finished string `json:"finished_utc"`
        }
        if err:=json.Unmarshal(raw,&receipt);err!=nil{return err}
        if receipt.Version!=rootEvaluationRunVersion ||
            receipt.Outcome!="TraversalCompleted"||
            !strings.EqualFold(receipt.Root,root)||
            receipt.Finished!=date{
            return errors.New("root evaluation completion receipt does not authorize claimed status")
        }
        return nil
    }
    return fmt.Errorf("no immutable evaluation receipt matches configured SHA-256 for root %q",root)
}
