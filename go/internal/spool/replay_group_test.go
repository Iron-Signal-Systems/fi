// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func replayFixture() ReplayGroup {
	return ReplayGroup{
		Key:strings.Repeat("a",64), WrittenAt:"2026-12-02T00:00:00.000000000Z",
		Collector:CollectorIdentity{ExecutablePath:"test-fi",ExecutableSHA256:strings.Repeat("b",64)},
		Limits:ReplayLimits{MaxBatchRecords:2,MaxRecordBytes:4096,TargetBatchBytes:4096},
		Records:[]ReplayRecord{
			{"WindowsSecurityCoverage","scope",json.RawMessage(`{"coverage":"fixture"}`)},
			{"WindowsSecurityEvent","scope",json.RawMessage(`{"id":1}`)},
			{"WindowsSecurityEvent","scope",json.RawMessage(`{"id":2}`)},
		},
	}
}

func TestReplayGroupDeterministicBatchAndPartialRecovery(t *testing.T){
	dir:=filepath.Join(t.TempDir(),"spool")
	if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
	g:=replayFixture()
	batches,err:=planReplayGroup(g)
	if err!=nil||len(batches)!=2{t.Fatalf("plan %v %v",len(batches),err)}
	// Simulate a crash after the first published data promotion, before
	// its manifest or processing checkpoint is committed.
	first:=batches[0]
	if err:=os.WriteFile(filepath.Join(dir,first.manifest.DataFile),first.data,0600);err!=nil{t.Fatal(err)}
	a,err:=publishReplayGroup(context.Background(),dir,g)
	if err!=nil{t.Fatal(err)}
	b,err:=publishReplayGroup(context.Background(),dir,g)
	if err!=nil||!reflect.DeepEqual(a,b){t.Fatalf("replay differs: %v",err)}
	entries,err:=os.ReadDir(dir)
	if err!=nil||len(entries)!=4{t.Fatalf("duplicate publication: %v %v",len(entries),err)}
	for _,m:=range a{
		v,err:=VerifyManifest(filepath.Join(dir,"batch-"+m.BatchID+".manifest.json"))
		if err!=nil||!v.Verified||v.Manifest.RecordCount!=m.RecordCount{t.Fatalf("verify %v",err)}
	}
	g.Records[1].Payload=json.RawMessage(`{"id":9}`)
	if _,err:=publishReplayGroup(context.Background(),dir,g);err==nil{t.Fatal("conflicting raw identity accepted")}
}

func TestReplayGroupBoundsAndCancellation(t *testing.T){
	g:=replayFixture()
	g.Limits.TargetBatchBytes=1
	b,err:=planReplayGroup(g)
	if err!=nil||len(b)!=3{t.Fatalf("single-record batch policy: %v",err)}
	g.Limits.MaxRecordBytes=1
	if _,err:=planReplayGroup(g);err==nil{t.Fatal("oversized record accepted")}
	g=replayFixture()
	g.Key="../bad"
	if _,err:=planReplayGroup(g);err==nil{t.Fatal("unsafe source key accepted")}
	ctx,cancel:=context.WithCancel(context.Background());cancel()
	if _,err:=publishReplayGroup(ctx,t.TempDir(),replayFixture());err==nil{t.Fatal("cancelled group accepted")}
}
