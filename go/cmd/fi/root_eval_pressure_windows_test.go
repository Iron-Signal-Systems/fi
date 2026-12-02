// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
    "context"
    "errors"
    "testing"
)

func TestBaselineCPUGateNeverSleepsPerIO(t *testing.T){
    for i:=0;i<10000;i++{
        if err:=baselineCPUOnlyGate(context.Background());err!=nil{
            t.Fatalf("baseline cancellation-only gate failed: %v",err)
        }
    }
    ctx,cancel:=context.WithCancel(context.Background())
    cancel()
    if err:=baselineCPUOnlyGate(ctx);!errors.Is(err,context.Canceled){
        t.Fatalf("baseline I/O did not honor service cancellation: %v",err)
    }
    if err:=baselineCPUOnlyGate(nil);err==nil{
        t.Fatal("baseline cannot run without source context")
    }
}

// FI source/custody directories are not traversed by server-wide baseline,
// while the original NTFS journal is still independently captured.
func TestServerBaselineFIInternalNamespaceIsExplicitAndBounded(t *testing.T){
    excluded:=[]string{`C:\ProgramData\FI\state`,`C:\ProgramData\FI\spool`,
      `C:\ProgramData\FI\usn-capture`}
    for _,path:=range []string{
      `C:\ProgramData\FI\state`,
      `C:\ProgramData\FI\STATE\server-baselines\volume-a\runs\x\tasks.jsonl`,
      `C:\ProgramData\FI\spool\batch.manifest.json`,
      `C:\ProgramData\FI\usn-capture\volume-a\capture.json`,
    }{
      if !baselineInternalNamespace(path,excluded){
        t.Fatalf("FI self-generated namespace %q not identified",path)
      }
    }
    for _,path:=range []string{
      `C:\ProgramData\FI\state-other\file.txt`,
      `C:\ProgramData\FI\install\install.log`,
      `G:\FI-Test\ordinary.txt`,
      `C:\ProgramData\FI\spoolful\ordinary.txt`,
    }{
      if baselineInternalNamespace(path,excluded){
        t.Fatalf("ordinary file %q was mistakenly declared FI-internal",path)
      }
    }
}

