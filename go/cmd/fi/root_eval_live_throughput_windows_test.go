// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBaselineLiveThroughputSeparatesObservationPreparationAndCommit(t *testing.T){
	now:=time.Now()
	m:=&baselineLiveThroughput{started:now,workers:2,root:"C:\\",runID:"test"}
	m.attempts.Store(125)
	m.observed.Store(120)
	m.errors.Store(5)
	m.prepared.Store(100)
	m.committed.Store(0)
	v:=m.sample(now.Add(5*time.Second),baselineLiveSample{SampledUTC:now},true,false)
	if v.ObservationsPerMinute!=1440||v.RecordsPreparedPerMinute!=1200||v.RecordsCommitted!=0||v.ObservationErrors!=5{t.Fatalf("%+v",v)}
	m.observed.Add(50);m.prepared.Add(40);m.committed.Store(140)
	n:=m.sample(now.Add(10*time.Second),v,true,false)
	if n.ObservationsPerMinute!=600||n.RecordsPreparedPerMinute!=480||n.RecordsCommitted!=140{t.Fatalf("%+v",n)}
}

func TestBaselineLiveThroughputReplaceableDiagnostic(t *testing.T){
	dir:=t.TempDir()
	m:=newBaselineLiveThroughput(dir,"C:\\","test",2)
	m.observed.Add(12)
	m.prepared.Add(11)
	m.Close(true)
	path:=filepath.Join(dir,"live-throughput.json")
	raw,err:=os.ReadFile(path)
	if err!=nil{t.Fatal(err)}
	var v baselineLiveSample
	if err:=json.Unmarshal(raw,&v);err!=nil{t.Fatal(err)}
	if v.Running||!v.Completed||v.ObservationsReturned!=12||v.RecordsPrepared!=11{t.Fatalf("%+v",v)}
	v.RecordsPrepared=20
	if err:=writeBaselineLiveSample(path,v);err!=nil{t.Fatal(err)}
	raw,err=os.ReadFile(path)
	if err!=nil{t.Fatal(err)}
	if err:=json.Unmarshal(raw,&v);err!=nil||v.RecordsPrepared!=20{t.Fatalf("%+v %v",v,err)}
}
