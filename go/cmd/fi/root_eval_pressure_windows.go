// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "runtime"
    "syscall"
    "unsafe"

    "golang.org/x/sys/windows"
)

// Both independent FI baseline workers join ONE named Windows Job Object.
// The limit is operator-configurable (default 50%) ACROSS THE GROUP, not per worker.
// FICollector, FIUSNReader, FISender and foreground file-server workloads
// never join this job. Unlike the old I/O gate there are NO per-file sleeps,
// global-SMB pauses, or unbounded waits for an unavailable PDH counter.
const (
    fiBaselineCPUJobName = "Global\\ISS-FI-Baseline-CPU-v1"
    jobObjectCpuRateControlInformation uintptr = 15
    jobObjectCPURateEnable uint32 = 0x1
    jobObjectCPURateHardCap uint32 = 0x4
    // JOB_OBJECT_ASSIGN_PROCESS | JOB_OBJECT_SET_ATTRIBUTES | JOB_OBJECT_QUERY.
    fiBaselineJobJoinAccess = 0x0007
)

type fiBaselineCPURateInfo struct {
    ControlFlags uint32
    CpuRate uint32
}

var (
    fiBaselineKernel32 = syscall.NewLazyDLL("kernel32.dll")
    fiCreateJobObject = fiBaselineKernel32.NewProc("CreateJobObjectW")
    fiOpenJobObject = fiBaselineKernel32.NewProc("OpenJobObjectW")
    fiSetJobInformation = fiBaselineKernel32.NewProc("SetInformationJobObject")
    fiQueryJobInformation = fiBaselineKernel32.NewProc("QueryInformationJobObject")
    fiAssignToJob = fiBaselineKernel32.NewProc("AssignProcessToJobObject")
    fiIsProcessInJob = fiBaselineKernel32.NewProc("IsProcessInJob")
    fiCurrentProcess = fiBaselineKernel32.NewProc("GetCurrentProcess")
    fiCloseJobHandle = fiBaselineKernel32.NewProc("CloseHandle")
    fiSetPriorityClass = fiBaselineKernel32.NewProc("SetPriorityClass")
)

func fiBaselineCPURate(percent uint32) (fiBaselineCPURateInfo,error) {
    if percent == 0 || percent > 100 {
        return fiBaselineCPURateInfo{},fmt.Errorf("invalid FI baseline CPU hard cap %d%%",percent)
    }
    return fiBaselineCPURateInfo{
        ControlFlags: jobObjectCPURateEnable | jobObjectCPURateHardCap,
        CpuRate: percent*100,
    },nil
}

// Retain OS-managed background CPU and disk priority as an additional
// production-file-server safeguard; it does NOT artificially sleep per read.
func lowerRootEvaluationPriority() error {
    process,_,_:=fiCurrentProcess.Call()
    if process==0{return errors.New("GetCurrentProcess failed")}
    const processModeBackgroundBegin=0x00100000
    ok,_,err:=fiSetPriorityClass.Call(process,processModeBackgroundBegin)
    if ok==0{return fmt.Errorf("FI baseline cannot enter Windows background priority: %w",err)}
    return nil
}

func fiBaselineWin32Error(operation string,err error)error {
    if err==nil{return fmt.Errorf("%s failed",operation)}
    return fmt.Errorf("%s: %w",operation,err)
}

// Both restricted SCM service identities must be able to open the same
// kernel job, regardless of which service creates it first. Grant only the
// rights required to configure, query and join; no terminate or DACL rights.
func baselineJobSecurityAttributes(server,governed *windows.SID)(*windows.SecurityAttributes,error){
    if server==nil||governed==nil||!server.IsValid()||!governed.IsValid()||server.Equals(governed){
        return nil,errors.New("distinct valid FI baseline service SIDs required")
    }
    sddl:="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00000007;;;"+server.String()+")(A;;0x00000007;;;"+governed.String()+")"
    sd,err:=windows.SecurityDescriptorFromString(sddl)
    if err!=nil{return nil,err}
    return &windows.SecurityAttributes{Length:uint32(unsafe.Sizeof(windows.SecurityAttributes{})),SecurityDescriptor:sd},nil
}

func openSharedBaselineJob(name *uint16,attrs *windows.SecurityAttributes)(uintptr,error){
    // CreateJobObjectW requests JOB_OBJECT_ALL_ACCESS for an existing
    // object. OpenJobObjectW requests precisely our three required rights.
    open:=func()(uintptr,error){
        h,_,err:=fiOpenJobObject.Call(fiBaselineJobJoinAccess,0,uintptr(unsafe.Pointer(name)))
        if h==0{return 0,err}
        return h,nil
    }
    h,err:=open()
    if err==nil{return h,nil}
    if !errors.Is(err,windows.ERROR_FILE_NOT_FOUND){return 0,fiBaselineWin32Error("OpenJobObjectW FI shared baseline",err)}
    h,_,err=fiCreateJobObject.Call(uintptr(unsafe.Pointer(attrs)),uintptr(unsafe.Pointer(name)))
    runtime.KeepAlive(attrs)
    runtime.KeepAlive(name)
    if h!=0{return h,nil}
    // Two independent children may race to create the object. If another
    // creator won, try the narrowly scoped open, never relax its DACL.
    if errors.Is(err,windows.ERROR_ACCESS_DENIED){
        return open()
    }
    return 0,fiBaselineWin32Error("CreateJobObjectW FI shared baseline",err)
}

// joinSharedBaselineCPUHardCap must be invoked by BOTH baseline executables
// before any evaluation I/O. It holds its job handle for the full worker
// lifetime. CPU rate control unsupported, a different existing quota, or
// inability to join the job is a hard failure: never run uncapped.
func joinSharedBaselineCPUHardCap(percent int)(func(),error){
    // Recheck at the OS boundary; never cast an invalid signed integer to
    // uint32 and never start a baseline without an enforceable quota.
    if percent<1||percent>100{return nil,fmt.Errorf("invalid FI baseline.max_cpu_percent %d",percent)}
    info,err:=fiBaselineCPURate(uint32(percent))
    if err!=nil{return nil,err}
    name,err:=syscall.UTF16PtrFromString(fiBaselineCPUJobName)
    if err!=nil{return nil,err}
    serverSID,_,_,err:=windows.LookupSID("",`NT SERVICE\FICollector`)
    if err!=nil{return nil,fmt.Errorf("resolve FICollector service SID: %w",err)}
    governedSID,_,_,err:=windows.LookupSID("",`NT SERVICE\FIGovernedRootCollector`)
    if err!=nil{return nil,fmt.Errorf("resolve governed collector service SID: %w",err)}
    attrs,err:=baselineJobSecurityAttributes(serverSID,governedSID)
    if err!=nil{return nil,err}
    job,err:=openSharedBaselineJob(name,attrs)
    if err!=nil{return nil,err}
    release:=func(){_,_,_=fiCloseJobHandle.Call(job)}
    // Both workers may arrive at startup simultaneously. Setting the SAME
    // policy from either process avoids an unconfigured-create race.
    ok,_,callErr:=fiSetJobInformation.Call(job,jobObjectCpuRateControlInformation,
        uintptr(unsafe.Pointer(&info)),unsafe.Sizeof(info))
    if ok==0{
        release()
        return nil,fiBaselineWin32Error("SetInformationJobObject configured baseline CPU hard cap",callErr)
    }
    var verified fiBaselineCPURateInfo
    var returned uint32
    ok,_,callErr=fiQueryJobInformation.Call(job,jobObjectCpuRateControlInformation,
        uintptr(unsafe.Pointer(&verified)),unsafe.Sizeof(verified),
        uintptr(unsafe.Pointer(&returned)))
    if ok==0{
        release()
        return nil,fiBaselineWin32Error("QueryInformationJobObject 50% hard cap",callErr)
    }
    if verified!=info || returned!=uint32(unsafe.Sizeof(verified)){
        release()
        return nil,fmt.Errorf("FI baseline CPU job policy mismatch flags=%#x rate=%d bytes=%d",
            verified.ControlFlags,verified.CpuRate,returned)
    }
    self,_,_:=fiCurrentProcess.Call()
    if self==0{
        release()
        return nil,errors.New("GetCurrentProcess failed before FI baseline CPU job assignment")
    }
    var member int32
    ok,_,callErr=fiIsProcessInJob.Call(self,job,uintptr(unsafe.Pointer(&member)))
    if ok==0{
        release()
        return nil,fiBaselineWin32Error("IsProcessInJob FI shared baseline",callErr)
    }
    if member==0{
        ok,_,callErr=fiAssignToJob.Call(job,self)
        if ok==0{
            release()
            return nil,fiBaselineWin32Error("AssignProcessToJobObject FI baseline worker",callErr)
        }
    }
    member=0
    ok,_,callErr=fiIsProcessInJob.Call(self,job,uintptr(unsafe.Pointer(&member)))
    if ok==0||member==0{
        release()
        return nil,fmt.Errorf("FI baseline worker CPU cap not established: %v",callErr)
    }
    // The OS enforces the shared quota; no expensive or lossy userspace
    // polling, time-based sleeps or forced NTFS/USN cursor changes.
    return release,nil
}

// baselineCPUOnlyGate preserves cancellation for the durable queue and NTFS
// readers. Background scheduling and the shared Windows job, not per-I/O
// sleeps, enforce the operator-configured baseline CPU budget.
func baselineCPUOnlyGate(ctx context.Context)error{
    if ctx==nil{return errors.New("FI baseline context missing")}
    return ctx.Err()
}
