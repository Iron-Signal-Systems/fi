// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package process

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
)

const producerCPUAccountingClass = 1
const producerCPUAllGroups = 0xffff
const producerCPUSampleInterval = 250*time.Millisecond

var procProducerActiveCPUs=kernel32.NewProc("GetActiveProcessorCount")

// JOBOBJECT_BASIC_ACCOUNTING_INFORMATION. Total times include terminated
// descendants, so a completed child cannot make the sample counter regress.
type producerCPUAccounting struct{
	TotalUserTime int64
	TotalKernelTime int64
	ThisPeriodUserTime int64
	ThisPeriodKernelTime int64
	TotalPageFaultCount uint32
	TotalProcesses uint32
	ActiveProcesses uint32
	TotalTerminatedProcesses uint32
}

type producerCPUReading struct{
	ticks uint64
	logicalCPUs int
}

func verifyCurrentProducerJob(percent int)error{
	want,err:=producerCPUControl(percent)
	if err!=nil{return err}
	current,err:=syscall.GetCurrentProcess()
	if err!=nil{return err}
	var inJob int32
	ok,_,callErr:=procIsInCPUJob.Call(uintptr(current),0,uintptr(unsafe.Pointer(&inJob)))
	if ok==0{return windowsCallError("IsProcessInJob(producer)",callErr)}
	if inJob==0{return errors.New("FI producer has no inherited native CPU job")}
	var got jobCPUControl
	var n uint32
	// A NULL job handle queries the calling process's associated job.
	ok,_,callErr=procQueryCPUJob.Call(0,jobCPUInformationClass,uintptr(unsafe.Pointer(&got)),unsafe.Sizeof(got),uintptr(unsafe.Pointer(&n)))
	if ok==0{return windowsCallError("QueryInformationJobObject(inherited CPU control)",callErr)}
	if got!=want{return fmt.Errorf("FI producer inherited CPU job differs: got %+v want %+v",got,want)}
	return nil
}

func readProducerCPU()(producerCPUReading,error){
	var v producerCPUAccounting
	var n uint32
	ok,_,callErr:=procQueryCPUJob.Call(0,producerCPUAccountingClass,uintptr(unsafe.Pointer(&v)),unsafe.Sizeof(v),uintptr(unsafe.Pointer(&n)))
	if ok==0{return producerCPUReading{},windowsCallError("QueryInformationJobObject(producer accounting)",callErr)}
	if v.TotalUserTime<0||v.TotalKernelTime<0||v.ActiveProcesses==0{
		return producerCPUReading{},errors.New("FI producer job accounting is invalid")
	}
	cpus,_,callErr:=procProducerActiveCPUs.Call(producerCPUAllGroups)
	if cpus==0||cpus>65535{return producerCPUReading{},windowsCallError("GetActiveProcessorCount(all groups)",callErr)}
	return producerCPUReading{uint64(v.TotalUserTime)+uint64(v.TotalKernelTime),int(cpus)},nil
}

// ProducerCPUSampler samples the whole producer job, not just the calling
// service or worker child. Calls made per record use a cached measurement;
// only the first caller after the interval queries the kernel. A missing,
// failed, regressed or changed-CPU-count sample is never free headroom.
type ProducerCPUSampler struct{
	mu sync.Mutex
	read func()(producerCPUReading,error)
	now func()time.Time
	interval time.Duration
	lastAttempt time.Time
	previousAt time.Time
	previous producerCPUReading
	percent float64
	valid bool
}

func NewProducerCPUSampler(percent int)(*ProducerCPUSampler,error){
	if err:=verifyCurrentProducerJob(percent);err!=nil{return nil,err}
	s:=&ProducerCPUSampler{read:readProducerCPU,now:time.Now,interval:producerCPUSampleInterval}
	// Seed the accounting baseline now. It takes a second native sample
	// before growth can be authorized; the minimum worker lane can start.
	s.Sample()
	return s,nil
}

func(s *ProducerCPUSampler)Sample()(float64,bool){
	if s==nil{return 0,false}
	s.mu.Lock()
	defer s.mu.Unlock()
	now:=s.now()
	if !s.lastAttempt.IsZero()&&now.Before(s.lastAttempt){
		s.previousAt=time.Time{}
		s.lastAttempt=time.Time{}
		s.percent,s.valid=0,false
	}
	if !s.lastAttempt.IsZero()&&now.Sub(s.lastAttempt)<s.interval{return s.percent,s.valid}
	s.lastAttempt=now
	v,err:=s.read()
	s.percent,s.valid=0,false
	if err!=nil||v.logicalCPUs<1{
		s.previousAt=time.Time{}
		return 0,false
	}
	if !s.previousAt.IsZero()&&s.previous.logicalCPUs==v.logicalCPUs{
		if pct,err:=adaptivework.CPUPercent(s.previous.ticks,v.ticks,now.Sub(s.previousAt),v.logicalCPUs);err==nil{
			s.percent,s.valid=pct,true
		}
	}
	s.previous,s.previousAt=v,now
	return s.percent,s.valid
}
