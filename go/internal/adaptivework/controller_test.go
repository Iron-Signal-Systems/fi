// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package adaptivework

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestSettingsAndCPUAccounting(t *testing.T) {
	if err := DefaultSettings().Validate(); err != nil { t.Fatal(err) }
	for _, s := range []Settings{
		{0,16,50,time.Second}, {1,17,50,time.Second},
		{8,4,50,time.Second}, {1,16,0,time.Second},
		{1,16,101,time.Second}, {1,16,50,0},
	} {
		if _,err:=New(s); err==nil { t.Fatalf("accepted %+v",s) }
	}
	p,err:=CPUPercent(100,100+20000000,time.Second,4)
	if err!=nil || p!=50 { t.Fatalf("CPU=%v error=%v",p,err) }
	for _, sample:=range []struct{a,b uint64; d time.Duration; n int}{
		{2,1,time.Second,4},{0,1,0,4},{0,1,time.Second,0},
	} {
		if _,err:=CPUPercent(sample.a,sample.b,sample.d,sample.n);err==nil { t.Fatal("invalid sample accepted") }
	}
}

func TestAdaptiveAdmissionAndIdleRetirement(t *testing.T) {
	c,err:=New(DefaultSettings())
	if err!=nil { t.Fatal(err) }
	now:=time.Unix(100,0)
	for i:=0;i<16;i++ {
		if !c.TryStart(now,10,true) { t.Fatalf("admission %d denied",i) }
	}
	if c.TryStart(now,10,true) { t.Fatal("exceeded maximum") }
	s:=c.Stats()
	if s.WorkersCurrent!=16||s.WorkersPeak!=16||s.Busy!=16||s.ScaleUps!=15 { t.Fatalf("%+v",s) }
	if s=c.Reconcile(now.Add(time.Minute),99,true);s.WorkersCurrent!=16||s.Busy!=16 { t.Fatalf("busy work retired: %+v",s) }
	for i:=0;i<15;i++ { if err:=c.Finish(2,false);err!=nil { t.Fatal(err) } }
	now=now.Add(time.Minute)
	c.Reconcile(now,5,true)
	s=c.Reconcile(now.Add(DefaultIdleCooldown),5,true)
	if s.WorkersCurrent!=15||s.Busy!=1||s.Records!=30||s.Completed!=15||s.ScaleDowns!=1 { t.Fatalf("%+v",s) }
	if c.TryStart(now.Add(DefaultIdleCooldown),50,true) { t.Fatal("admitted at CPU ceiling") }
	if err:=c.Finish(0,true);err!=nil { t.Fatal(err) }
	if err:=c.Finish(1,false);err==nil { t.Fatal("unmatched completion accepted") }
	if c.Stats().Failed!=1 { t.Fatal("failure not counted") }
}

func TestMissingCPUAndProducerIndependence(t *testing.T) {
	a,_:=New(DefaultSettings())
	b,_:=New(DefaultSettings())
	now:=time.Unix(100,0)
	if !a.TryStart(now,math.NaN(),true)||a.TryStart(now,0,false) { t.Fatal("invalid sample grew pool") }
	if !b.TryStart(now,0,true)||!b.TryStart(now,0,true) { t.Fatal("independent pool blocked") }
	if a.Stats().WorkersCurrent!=1||b.Stats().WorkersCurrent!=2 { t.Fatal("shared producer state") }
}

func TestConcurrentAdmissionBound(t *testing.T) {
	c,_:=New(DefaultSettings())
	var wg sync.WaitGroup
	now:=time.Unix(100,0)
	for i:=0;i<100;i++ {
		wg.Add(1)
		go func(){defer wg.Done();c.TryStart(now,1,true)}()
	}
	wg.Wait()
	if s:=c.Stats();s.Busy!=16||s.WorkersCurrent!=16||s.ScaleUps!=15 { t.Fatalf("%+v",s) }
}
