// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import(
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWholeTaskPreflightNeverClosesOrSplitsBatch(t *testing.T){
	w,err:=NewWriter(filepath.Join(t.TempDir(),"spool"),3,CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
	if err!=nil{t.Fatal(err)}
	defer w.Abandon()
	first:=w.PrepareTask()
	for i:=0;i<2;i++{if err:=first.Append("Fixture","scope",i);err!=nil{t.Fatal(err)}}
	if err:=w.AppendTask(first);err!=nil{t.Fatal(err)}
	p,ok,err:=w.SyncOpenPrefix();if err!=nil||!ok||p.Records!=2{t.Fatal("first task not durable",err)}
	second:=w.PrepareTask()
	for i:=2;i<4;i++{if err:=second.Append("Fixture","scope",i);err!=nil{t.Fatal(err)}}
	if err:=w.AppendTask(second);!errors.Is(err,ErrTaskBatchBoundary){t.Fatalf("split task: %v",err)}
	got,ok,err:=w.SyncOpenPrefix();if err!=nil||!ok||got!=p||len(w.FinalizedBatches())!=0{t.Fatal("preflight changed prior batch",err)}
	if err:=w.Flush();err!=nil{t.Fatal(err)}
	if err:=w.AppendTask(second);err!=nil{t.Fatal(err)}
	if len(w.FinalizedBatches())!=1{t.Fatal("automatic task finalization")}
	if err:=w.Close();err!=nil{t.Fatal(err)}
	b:=w.FinalizedBatches()
	if len(b)!=2||b[0].Manifest.RecordCount!=2||b[1].Manifest.RecordCount!=2{t.Fatalf("wrong partition: %+v",b)}
}

func TestTaskBatchLimitAndAgeAreExplicit(t *testing.T){
	w,err:=NewWriter(filepath.Join(t.TempDir(),"spool"),2,CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
	if err!=nil{t.Fatal(err)}
	defer w.Abandon()
	p:=w.PrepareTask()
	if err:=p.Append("Fixture","scope",1);err!=nil{t.Fatal(err)}
	if err:=w.AppendTask(p);err!=nil{t.Fatal(err)}
	created,err:=time.Parse(time.RFC3339Nano,w.createdAt);if err!=nil{t.Fatal(err)}
	if got,err:=w.TaskBatchClosure(created.Add(5*time.Minute),5*time.Minute);err!=nil||got!=BatchAgeLimit{t.Fatalf("age %s %v",got,err)}
	p=w.PrepareTask()
	if err:=p.Append("Fixture","scope",2);err!=nil{t.Fatal(err)}
	if err:=w.AppendTask(p);err!=nil{t.Fatal(err)}
	if got,err:=w.TaskBatchClosure(created,5*time.Minute);err!=nil||got!=BatchRecordLimit{t.Fatalf("count %s %v",got,err)}
	if len(w.FinalizedBatches())!=0{t.Fatal("threshold closed before checkpoint")}
}

func TestTaskOversizeRejectedBeforeAnyWrite(t *testing.T){
	w,err:=NewWriter(filepath.Join(t.TempDir(),"spool"),1,CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
	if err!=nil{t.Fatal(err)}
	p:=w.PrepareTask()
	if err:=p.Append("Fixture","scope",1);err!=nil{t.Fatal(err)}
	if err:=p.Append("Fixture","scope",2);err!=nil{t.Fatal(err)}
	if err:=w.AppendTask(p);!errors.Is(err,ErrTaskExceedsBatch){t.Fatalf("oversize: %v",err)}
	if w.file!=nil||len(w.FinalizedBatches())!=0{t.Fatal("oversize mutated writer")}
}
