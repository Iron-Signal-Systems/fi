// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "math"
    "os"
    "path/filepath"
    "strings"
    "sync"
    "syscall"
    "time"
    "unsafe"
)

// The one-shot evaluator must run in Windows process BACKGROUND mode.
// This lowers CPU, I/O and memory priority but does not replace load sensing.
const processModeBackgroundBegin=0x00100000
var (
    kernel32Eval=syscall.NewLazyDLL("kernel32.dll")
    getCurrentProcessEval=kernel32Eval.NewProc("GetCurrentProcess")
    setPriorityClassEval=kernel32Eval.NewProc("SetPriorityClass")
    pdhEval=syscall.NewLazyDLL("pdh.dll")
    pdhOpenEval=pdhEval.NewProc("PdhOpenQueryW")
    pdhAddEnglishEval=pdhEval.NewProc("PdhAddEnglishCounterW")
    pdhCollectEval=pdhEval.NewProc("PdhCollectQueryData")
    pdhGetEval=pdhEval.NewProc("PdhGetFormattedCounterValue")
    pdhCloseEval=pdhEval.NewProc("PdhCloseQuery")
)
func lowerRootEvaluationPriority()error{
    process,_,_:=getCurrentProcessEval.Call()
    if process==0{return errors.New("GetCurrentProcess failed")}
    ok,_,err:=setPriorityClassEval.Call(process,processModeBackgroundBegin)
    if ok==0{return fmt.Errorf("FI baseline cannot enter background CPU/disk priority: %w",err)}
    return nil
}
type rootPressure struct{
    CPUPercent float64
    SMBBytesPerSecond float64
    DiskLatencySeconds float64
    DiskQueue float64
}
type rootPressureState int
const(
    rootPressureIdle rootPressureState=iota
    rootPressureThrottle
    rootPressurePause
)
// Conservative development defaults only, subject to actual file-server
// SMB latency and throughput acceptance testing under simultaneous load.
func classifyRootPressure(p rootPressure)rootPressureState{
    if p.CPUPercent>=85 || p.SMBBytesPerSecond>=2*1024*1024 ||
        p.DiskLatencySeconds>=0.045||p.DiskQueue>=4{
        return rootPressurePause
    }
    if p.CPUPercent>=60 || p.SMBBytesPerSecond>=256*1024 ||
        p.DiskLatencySeconds>=0.015||p.DiskQueue>=1.5{
        return rootPressureThrottle
    }
    return rootPressureIdle
}
type pdhFormattedDouble struct{CStatus uint32; _ uint32; Double float64}
type rootPressureProbe struct{
    query uintptr
    cpu uintptr
    smb uintptr
    latency uintptr
    queue uintptr
    closed bool
}
// The governed-root evaluator may scan a subdirectory on G:; logical G:
// measurements correctly apply there. A SERVER volume mounted at
// C:\\Mount\\Data\\ is a different disk from C:. Conservatively read
// PhysicalDisk(_Total) if no separate drive-letter root exists. This can
// over-throttle but must never misread C: as proof that the mounted disk is idle.
func baselineDiskCounterPrefix(root string,serverVolumeRoot bool)(string,error){
    volume:=filepath.VolumeName(root)
    if len(volume)!=2||volume[1]!=':'||!filepath.IsAbs(root){
        return "",errors.New("baseline pressure probe requires absolute local volume path")
    }
    if serverVolumeRoot && len(filepath.Clean(root))>len(volume)+1 {
        return "\\PhysicalDisk(_Total)\\",nil
    }
    return "\\LogicalDisk("+strings.ToUpper(volume)+")\\",nil
}
func openRootPressureProbe(root string)(*rootPressureProbe,error){
    return openRootPressureProbeWithVolumeContext(root,false)
}
func openServerVolumePressureProbe(root string)(*rootPressureProbe,error){
    return openRootPressureProbeWithVolumeContext(root,true)
}
func openRootPressureProbeWithVolumeContext(root string,serverVolumeRoot bool)(*rootPressureProbe,error){
    disk,err:=baselineDiskCounterPrefix(root,serverVolumeRoot)
    if err!=nil{return nil,err}
    var query uintptr
    result,_,_:=pdhOpenEval.Call(0,0,uintptr(unsafe.Pointer(&query)))
    if result!=0{return nil,fmt.Errorf("PdhOpenQueryW error=0x%x",result)}
    g:=&rootPressureProbe{query:query}
    add:=func(path string)(uintptr,error){
        wide,err:=syscall.UTF16PtrFromString(path)
        if err!=nil{return 0,err}
        var counter uintptr
        result,_,_:=pdhAddEnglishEval.Call(query,uintptr(unsafe.Pointer(wide)),0,uintptr(unsafe.Pointer(&counter)))
        if result!=0{return 0,fmt.Errorf("PDH counter %q unavailable: 0x%x",path,result)}
        return counter,nil
    }
    fail:=func(err error)(*rootPressureProbe,error){_ =g.Close();return nil,err}
    if g.cpu,err=add("\\Processor(_Total)\\% Processor Time");err!=nil{return fail(err)}
    // SMB Server Shares is available on Server 2016+ with SMB Server enabled.
    // Never substitute zero if both server-activity counter sources are absent.
    if g.smb,err=add("\\SMB Server Shares(_Total)\\Data Bytes/sec");err!=nil{
        if g.smb,err=add("\\Server\\Bytes Total/sec");err!=nil{return fail(err)}
    }

    if g.latency,err=add(disk+"Avg. Disk sec/Transfer");err!=nil{return fail(err)}
    if g.queue,err=add(disk+"Current Disk Queue Length");err!=nil{return fail(err)}
    if status,_,_:=pdhCollectEval.Call(query);status!=0{
        return fail(fmt.Errorf("PdhCollectQueryData initialization: 0x%x",status))
    }
    return g,nil
}
func (g *rootPressureProbe) Close()error{
    if g==nil||g.closed{return nil}
    g.closed=true
    status,_,_:=pdhCloseEval.Call(g.query)
    if status!=0{return fmt.Errorf("PdhCloseQuery: 0x%x",status)}
    return nil
}
func (g *rootPressureProbe) Sample()(rootPressure,error){
    if g==nil||g.closed{return rootPressure{},errors.New("closed baseline pressure probe")}
    status,_,_:=pdhCollectEval.Call(g.query)
    if status!=0{return rootPressure{},fmt.Errorf("PdhCollectQueryData: 0x%x",status)}
    get:=func(counter uintptr)(float64,error){
        var result pdhFormattedDouble
        status,_,_:=pdhGetEval.Call(counter,0x00000200,0,uintptr(unsafe.Pointer(&result)))
        if status!=0{return 0,fmt.Errorf("PdhGetFormattedCounterValue: 0x%x",status)}
        if result.CStatus!=0&&result.CStatus!=1{
            return 0,fmt.Errorf("PDH returned nonvalid counter state: 0x%x",result.CStatus)
        }
        if math.IsNaN(result.Double)||math.IsInf(result.Double,0)||result.Double<0{
            return 0,errors.New("PDH returned invalid workload measurement")
        }
        return result.Double,nil
    }
    var p rootPressure
    var err error
    if p.CPUPercent,err=get(g.cpu);err!=nil{return p,err}
    if p.SMBBytesPerSecond,err=get(g.smb);err!=nil{return p,err}
    if p.DiskLatencySeconds,err=get(g.latency);err!=nil{return p,err}
    if p.DiskQueue,err=get(g.queue);err!=nil{return p,err}
    return p,nil
}
type baselinePressureReader interface{Sample()(rootPressure,error)}
// Multiple background-I/O checks can occur for a single NTFS observation.
// Throttle by elapsed time rather than sleeping once per API call.
const baselineThrottleYieldInterval = 100 * time.Millisecond
const baselineThrottleYieldDuration = 25 * time.Millisecond
const baselinePressureSensorFailureLimit = 30 * time.Second

type rootEvaluationGate struct{
    mu sync.Mutex
    probe baselinePressureReader
    measured time.Time
    state rootPressureState
    lastError string
    firstSensorFailure time.Time
    lastThrottleYield time.Time
}
func newRootEvaluationGate(probe baselinePressureReader)*rootEvaluationGate{
    return &rootEvaluationGate{probe:probe,state:rootPressureThrottle}
}
func pauseEvaluation(ctx context.Context,period time.Duration)error{
    timer:=time.NewTimer(period)
    defer timer.Stop()
    select{case <-ctx.Done():return ctx.Err();case <-timer.C:return nil}
}
// A single observation can make many gated I/O calls. Yield at most once
// per window in throttle mode; high-pressure mode remains a full pause.
func baselineThrottleYieldDue(now, last time.Time)bool{
    return last.IsZero() || !now.Before(last.Add(baselineThrottleYieldInterval))
}

func (g *rootEvaluationGate) BeforeIO(ctx context.Context)error{
    if ctx==nil||g==nil||g.probe==nil{return errors.New("root evaluation lacks workload sensing")}
    for{
        if err:=ctx.Err();err!=nil{return err}
        now:=time.Now()
        g.mu.Lock()
        if g.measured.IsZero()||now.Sub(g.measured)>=time.Second{
            sample,err:=g.probe.Sample()
            now=time.Now()
            g.measured=now
            if err!=nil{
                g.state=rootPressurePause
                if g.firstSensorFailure.IsZero(){g.firstSensorFailure=now}
                if err.Error()!=g.lastError{
                    fmt.Fprintf(os.Stderr,"FI BASELINE PAUSED: pressure sensors unavailable: %v\n",err)
                }
                g.lastError=err.Error()
                // Do not silently freeze a live worker forever if its PDH
                // sensors fail. Exit without advancing the durable queue;
                // the unchanged run is recoverable after sensor repair.
                if now.Sub(g.firstSensorFailure)>=baselinePressureSensorFailureLimit{
                    g.mu.Unlock()
                    return fmt.Errorf("FI baseline pressure sensors unavailable for >=%s; durable checkpoint retained: %w",
                        baselinePressureSensorFailureLimit,err)
                }
            }else{
                g.state=classifyRootPressure(sample)
                g.lastError=""
                g.firstSensorFailure=time.Time{}
            }
        }
        state:=g.state
        yield:=state==rootPressureThrottle && baselineThrottleYieldDue(now,g.lastThrottleYield)
        if yield{g.lastThrottleYield=now}
        g.mu.Unlock()
        switch state{
        case rootPressureIdle:return nil
        case rootPressureThrottle:
            if yield{return pauseEvaluation(ctx,baselineThrottleYieldDuration)}
            return nil
        case rootPressurePause:
            if err:=pauseEvaluation(ctx,250*time.Millisecond);err!=nil{return err}
        default:return errors.New("unrecognized FI baseline pressure state")
        }
    }
}
