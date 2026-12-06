// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestMeasuredOpenBatchResumeChargesOnlyNewGrowth(t *testing.T){
	var charged uint64
	var reservations []uint64
	deny:=false
	denial:=errors.New("capacity denied")
	l:=explicitLaneFixture(t,BatchCapacityAuthority{
		Reserve:func(n uint64)(func(uint64)error,error){
			reservations=append(reservations,n)
			if deny{return nil,denial}
			return func(growth uint64)error{if growth>n{t.Fatal("growth exceeded reserve")};charged+=growth;return nil},nil
		},
		Poison:func()error{t.Fatal("unexpected poison");return nil},
	})
	id:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
	w,err:=l.NewWriter(id);if err!=nil{t.Fatal(err)}
	if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
	p,ok,err:=w.SyncOpenPrefix();if err!=nil||!ok{t.Fatal(err)}
	if err:=w.Append("Fixture","scope",map[string]int{"i":2});err!=nil{t.Fatal(err)}
	path:=w.openPath
	if err:=w.Abandon();err!=nil{t.Fatal(err)}
	previous:=charged
	if previous<=uint64(p.Bytes){t.Fatal("suffix not charged")}
	deny=true
	if _,err:=l.ResumeMeasuredOpenPrefix(p,id);!errors.Is(err,denial){t.Fatalf("denial: %v",err)}
	if info,err:=os.Stat(path);err!=nil||uint64(info.Size())!=previous{t.Fatal("denial changed file")}
	deny=false
	r,err:=l.ResumeMeasuredOpenPrefix(p,id);if err!=nil{t.Fatal(err)}
	if n,err:=VerifyOpenPrefix(r.workDir,p);err!=nil||n!=0{t.Fatalf("prefix recovery: %d %v",n,err)}
	if r.batchID!=p.BatchID||r.count!=1{t.Fatal("writer identity/count not restored")}
	peak,_:=batchPeakBytes(uint64(r.targetBatchBytes))
	if reservations[len(reservations)-1]!=peak-uint64(p.Bytes){t.Fatal("incorrect additional reservation")}
	if err:=r.Append("Fixture","scope",map[string]int{"i":3});err!=nil{t.Fatal(err)}
	next,ok,err:=r.SyncOpenPrefix();if err!=nil||!ok||next.Records!=2||next.BatchID!=p.BatchID{t.Fatalf("resumed prefix: %+v %v",next,err)}
	if err:=r.Close();err!=nil{t.Fatal(err)}
	b:=r.FinalizedBatches()
	if len(b)!=1||b[0].Manifest.DataSHA256!=next.SHA256||b[0].Manifest.RecordCount!=2{t.Fatal("resumed finalization differs")}
	var footprint uint64
	for _,name:=range []string{b[0].DataPath,b[0].ManifestPath}{
		info,err:=os.Stat(name);if err!=nil{t.Fatal(err)};footprint+=uint64(info.Size())
	}
	if charged!=max(previous,footprint){t.Fatalf("double charge or credit: %d prior %d actual %d",charged,previous,footprint)}
	raw,err:=os.ReadFile(b[0].DataPath);if err!=nil{t.Fatal(err)}
	if strings.Contains(string(raw),`"i":2`)||!strings.Contains(string(raw),`"i":3`){t.Fatal("uncommitted suffix was not replaced")}
}

func TestMeasuredOpenBatchResumeRejectsAlteredEvidence(t *testing.T){
	reserves:=0
	l:=explicitLaneFixture(t,BatchCapacityAuthority{
		Reserve:func(uint64)(func(uint64)error,error){reserves++;return func(uint64)error{return nil},nil},
		Poison:func()error{t.Fatal("unexpected poison");return nil},
	})
	id:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
	w,err:=l.NewWriter(id);if err!=nil{t.Fatal(err)}
	if err:=w.Append("Fixture","scope",1);err!=nil{t.Fatal(err)}
	p,ok,err:=w.SyncOpenPrefix();if err!=nil||!ok{t.Fatal(err)}
	path:=w.openPath
	if err:=w.Abandon();err!=nil{t.Fatal(err)}
	raw,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
	raw[0]^=1
	if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
	if _,err:=l.ResumeMeasuredOpenPrefix(p,id);!errors.Is(err,ErrBatchHashMismatch){t.Fatalf("altered prefix: %v",err)}
	if reserves!=1{t.Fatal("invalid evidence reserved capacity")}
}
