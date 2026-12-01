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

func TestBaselineCPUHardCapIsSharedAndFiftyPercent(t *testing.T){
    info,err:=fiBaselineCPURate(50)
    if err!=nil{t.Fatal(err)}
    if info.ControlFlags!=jobObjectCPURateEnable|jobObjectCPURateHardCap{
        t.Fatalf("Windows job must use ENABLE|HARD_CAP; flags=%#x",info.ControlFlags)
    }
    if info.CpuRate!=5000{
        t.Fatalf("FI baseline must reserve only 50 percent of system CPU: rate=%d",info.CpuRate)
    }
    if fiBaselineCPUJobName!="Global\\ISS-FI-Baseline-CPU-v1"{
        t.Fatalf("workers must share the same named Windows job: %q",fiBaselineCPUJobName)
    }
}
func TestBaselineCPUHardCapRejectsUnsafeRates(t *testing.T){
    for _,percent:=range []uint32{0,101,1000}{
        if _,err:=fiBaselineCPURate(percent);err==nil{
            t.Fatalf("CPU hard cap accepted invalid value %d%%",percent)
        }
    }
    for _,percent:=range []uint32{1,50,100}{
        if _,err:=fiBaselineCPURate(percent);err!=nil{
            t.Fatalf("valid CPU hard cap %d%% rejected: %v",percent,err)
        }
    }
}
func TestBaselineCPUHardCapUsesConfiguredPercentage(t *testing.T){
    for _,tt:=range []struct{percent uint32;want uint32}{
        {1,100},{25,2500},{50,5000},{75,7500},{100,10000},
    }{
        info,err:=fiBaselineCPURate(tt.percent)
        if err!=nil{t.Fatal(err)}
        if info.CpuRate!=tt.want{
            t.Fatalf("baseline %d%% produced job rate %d, want %d",
                tt.percent,info.CpuRate,tt.want)
        }
    }
}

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
