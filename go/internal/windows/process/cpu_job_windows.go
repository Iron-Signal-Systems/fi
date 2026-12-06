// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package process

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	jobCPUInformationClass = 15
	jobCPUControlEnable = 0x1
	jobCPUControlHardCap = 0x4
)

var (
	procCreateCPUJob = kernel32.NewProc("CreateJobObjectW")
	procSetCPUJob = kernel32.NewProc("SetInformationJobObject")
	procQueryCPUJob = kernel32.NewProc("QueryInformationJobObject")
	procAssignCPUJob = kernel32.NewProc("AssignProcessToJobObject")
	procIsInCPUJob = kernel32.NewProc("IsProcessInJob")
)

type jobCPUControl struct {
	Flags uint32
	Rate uint32
}

func producerCPUControl(percent int) (jobCPUControl, error) {
	if percent < 1 || percent > 100 {
		return jobCPUControl{}, errors.New("producer CPU cap must be 1 through 100 percent")
	}
	return jobCPUControl{jobCPUControlEnable | jobCPUControlHardCap,uint32(percent)*100},nil
}

// ApplyCurrentCPUHardCap installs an unnamed, non-inheritable, independent
// Windows CPU-rate job for the current producer process and its future child
// processes. Call once, before starting any producer work or child. Windows
// owns the scheduling limit; admission control is a separate optimization.
// No kill-on-close, breakaway or shared job is configured. An existing job
// is rejected for capped operation because its parent-relative CPU rate
// cannot be claimed to be a verified percentage of the host.
func ApplyCurrentCPUHardCap(percent int) error {
	if percent==100{return nil} // legacy no-additional-cap contract
	return InstallProducerCPUJob(percent)
}

// InstallProducerCPUJob establishes the producer-wide accounting domain,
// including when configured at 100 percent (no effective FI CPU restriction).
// Descendants must verify the inherited job rather than install another job.
// Call exactly once in the admitted service process before starting work.
func InstallProducerCPUJob(percent int) error {
	control,err:=producerCPUControl(percent)
	if err!=nil{return err}
	current,err:=syscall.GetCurrentProcess()
	if err!=nil{return fmt.Errorf("get producer process: %w",err)}
	var inJob int32
	ok,_,callErr:=procIsInCPUJob.Call(uintptr(current),0,uintptr(unsafe.Pointer(&inJob)))
	if ok==0{return windowsCallError("IsProcessInJob",callErr)}
	if inJob!=0{return errors.New("producer already belongs to a job; independent host-relative CPU cap not established")}
	h,_,callErr:=procCreateCPUJob.Call(0,0)
	if h==0{return windowsCallError("CreateJobObjectW",callErr)}
	defer syscall.CloseHandle(syscall.Handle(h))
	ok,_,callErr=procSetCPUJob.Call(h,jobCPUInformationClass,uintptr(unsafe.Pointer(&control)),unsafe.Sizeof(control))
	if ok==0{return windowsCallError("SetInformationJobObject(CPU hard cap)",callErr)}
	var actual jobCPUControl
	var returned uint32
	ok,_,callErr=procQueryCPUJob.Call(h,jobCPUInformationClass,uintptr(unsafe.Pointer(&actual)),unsafe.Sizeof(actual),uintptr(unsafe.Pointer(&returned)))
	if ok==0{return windowsCallError("QueryInformationJobObject(CPU hard cap)",callErr)}
	if actual!=control{return fmt.Errorf("producer CPU hard cap verification differs: wanted %+v, got %+v",control,actual)}
	ok,_,callErr=procAssignCPUJob.Call(h,uintptr(current))
	if ok==0{return windowsCallError("AssignProcessToJobObject(CPU hard cap)",callErr)}
	// Closing the handle does not remove assigned processes or their limits;
	// the job persists until its last process terminates.
	return nil
}

// InstallConfiguredServiceCPUJob applies an explicit service-local cap.
// Omitted legacy settings preserve the existing behavior. Even an
// explicit 100 establishes a distinct native job/accounting boundary.
func InstallConfiguredServiceCPUJob(percent int)error{
 if percent==0{return nil}
 return InstallProducerCPUJob(percent)
}
