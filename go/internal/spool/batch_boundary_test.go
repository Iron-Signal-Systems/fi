// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"testing"
	"time"
)

func TestBatchBoundaryIndependentLimits(t *testing.T) {
	b := BatchBoundary{MaxRecords:250000,TargetBytes:128<<20,MaxAge:5*time.Minute}
	for _,tc := range []struct{count int; bytes int64; age time.Duration; want BatchClosure}{
		{0,0,10*time.Minute,BatchRemainOpen},
		{1024,1<<20,30*time.Second,BatchRemainOpen},
		{249999,(128<<20)-1,5*time.Minute-time.Nanosecond,BatchRemainOpen},
		{250000,1<<20,time.Second,BatchRecordLimit},
		{10,128<<20,time.Second,BatchByteLimit},
		{10,1024,5*time.Minute,BatchAgeLimit},
	}{
		if got:=b.AfterAppend(tc.count,tc.bytes,tc.age);got!=tc.want{t.Fatalf("%+v: got %s",tc,got)}
	}
	if got:=b.BeforeAppend(1,128<<20-1,1);got!=BatchRemainOpen{t.Fatal(got)}
	if got:=b.BeforeAppend(1,128<<20-1,2);got!=BatchByteLimit{t.Fatal(got)}
	if got:=b.BeforeAppend(0,0,129<<20);got!=BatchRemainOpen{t.Fatal("empty batch closed")}
	b.MaxAge=0
	if got:=b.AfterAppend(1,1,24*time.Hour);got!=BatchRemainOpen{t.Fatal("replay partition changed with clock")}
}
