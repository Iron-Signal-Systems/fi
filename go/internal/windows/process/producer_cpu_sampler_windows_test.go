// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package process

import (
	"errors"
	"testing"
	"time"
	"unsafe"
)

func TestProducerJobAccountingLayout(t *testing.T){
	if unsafe.Sizeof(producerCPUAccounting{})!=48{t.Fatal("incorrect native job accounting layout")}
}

func TestProducerCPUSamplerCachesAndFailsClosed(t *testing.T){
	now:=time.Unix(10,0)
	reading:=producerCPUReading{100,4}
	var fail bool
	calls:=0
	s:=&ProducerCPUSampler{interval:250*time.Millisecond,now:func()time.Time{return now},
		read:func()(producerCPUReading,error){
			calls++
			if fail{return producerCPUReading{},errors.New("native accounting failure")}
			return reading,nil
		}}
	if _,valid:=s.Sample();valid{t.Fatal("single sample authorized growth")}
	for i:=0;i<500;i++{s.Sample()}
	if calls!=1{t.Fatal("per-record native queries")}
	now=now.Add(time.Second)
	reading.ticks+=20000000
	if pct,valid:=s.Sample();!valid||pct!=50{t.Fatalf("CPU %v valid=%v",pct,valid)}
	now=now.Add(time.Second)
	fail=true
	if _,valid:=s.Sample();valid{t.Fatal("cached headroom survived native failure")}
	now=now.Add(time.Second)
	fail=false
	if _,valid:=s.Sample();valid{t.Fatal("first recovered sample authorized growth")}
	now=now.Add(time.Second)
	reading.ticks+=10000000
	if pct,valid:=s.Sample();!valid||pct!=25{t.Fatalf("recovered CPU %v valid=%v",pct,valid)}
	now=now.Add(time.Second)
	reading.ticks=1
	if _,valid:=s.Sample();valid{t.Fatal("regressed counter accepted")}
	now=now.Add(time.Second)
	reading.logicalCPUs=8
	if _,valid:=s.Sample();valid{t.Fatal("changed CPU topology accepted")}
}
