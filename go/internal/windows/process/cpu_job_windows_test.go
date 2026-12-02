// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package process

import (
	"testing"
	"unsafe"
)

func TestProducerCPUControl(t *testing.T) {
	if unsafe.Sizeof(jobCPUControl{})!=8 {t.Fatal("unexpected native CPU control size")}
	for _, p:=range []int{1,50,100} {
		v,err:=producerCPUControl(p)
		if err!=nil||v.Flags!=5||v.Rate!=uint32(p)*100 {t.Fatalf("cap %d: %+v %v",p,v,err)}
	}
	for _,p:=range []int{-1,0,101} {if _,err:=producerCPUControl(p);err==nil{t.Fatalf("accepted cap %d",p)}}
}
