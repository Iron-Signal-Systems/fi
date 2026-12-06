// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
	"context"
	"encoding/json"
	"errors"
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

func TestReplayCapacityDenialAndRetry(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"spool")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 g:=replayFixture()
 denied:=errors.New("fixture capacity exhausted")
 deny:=true
 calls,settled:=0,0
 var growth uint64
 a:=&BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){
   calls++
   if deny{return nil,denied}
   return func(actual uint64)error{settled++;growth+=actual;if actual>n{t.Fatal("growth exceeds reservation")};return nil},nil
  },
  Poison:func()error{t.Fatal("unexpected poison");return nil},
 }
 if _,err:=publishReplayGroupAccounted(context.Background(),dir,g,a);!errors.Is(err,denied){t.Fatalf("denial: %v",err)}
 entries,err:=os.ReadDir(dir)
 if err!=nil||len(entries)!=0||settled!=0{t.Fatalf("denied publication wrote evidence: %v %v",entries,err)}
 deny=false
 batches,err:=planReplayGroup(g)
 if err!=nil{t.Fatal(err)}
 // Existing data was charged by the authority before recovery.
 first:=batches[0]
 if err:=os.WriteFile(filepath.Join(dir,first.manifest.DataFile),first.data,0600);err!=nil{t.Fatal(err)}
 one,err:=publishReplayGroupAccounted(context.Background(),dir,g,a)
 if err!=nil{t.Fatal(err)}
 var want uint64
 for _,b:=range batches{
  raw,err:=json.Marshal(b.manifest)
  if err!=nil{t.Fatal(err)}
  want+=uint64(len(raw)+len(b.data))
 }
 want-=uint64(len(first.data))
 if growth!=want||settled!=len(batches){t.Fatalf("growth=%d want=%d settled=%d",growth,want,settled)}
 // A fully published retry must succeed even with no free capacity.
 deny=true
 two,err:=publishReplayGroupAccounted(context.Background(),dir,g,a)
 if err!=nil||!reflect.DeepEqual(one,two)||growth!=want||settled!=len(batches)||calls!=1+len(batches){t.Fatalf("retry recharged or changed membership: %d %d %v",growth,settled,err)}
}

func TestReplayCapacityPoisonsUncertainFailure(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"spool")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 g:=replayFixture()
 batches,err:=planReplayGroup(g)
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,batches[0].manifest.DataFile),[]byte("conflict"),0600);err!=nil{t.Fatal(err)}
 poisoned:=false
 a:=&BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{t.Fatal("uncertain reservation settled");return nil},nil},
  Poison:func()error{poisoned=true;return ErrBatchCapacityAuthority},
 }
 if _,err:=publishReplayGroupAccounted(context.Background(),dir,g,a);!errors.Is(err,ErrBatchCapacityAuthority)||!poisoned{t.Fatalf("failure did not poison: %v",err)}
}

func TestReplayReservationTracksActualSequentialPeak(t *testing.T){
 g:=replayFixture()
 g.Limits.MaxBatchRecords=1
 batches,err:=planReplayGroup(g);if err!=nil||len(batches)!=3{t.Fatal(err)}
 var want,retained,sum uint64
 for _,b:=range batches{
  raw,err:=json.Marshal(b.manifest);if err!=nil{t.Fatal(err)}
  n:=uint64(len(raw)+len(b.data))
  if p:=retained+2*n+2;p>want{want=p}
  retained+=n
  sum+=2*n+2
 }
 if want>=sum{t.Fatal("fixture must have nonconcurrent private copies")}
 dir:=filepath.Join(t.TempDir(),"spool")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 peak,err:=replayOutstandingPeak(dir,g)
 if err!=nil||peak!=want{t.Fatalf("peak=%d want=%d err=%v",peak,want,err)}
 var used uint64
 capacity:=&BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){
   if n>peak-used{t.Fatalf("reservation %d exceeds remaining %d",n,peak-used)}
   return func(actual uint64)error{used+=actual;return nil},nil
  },
  Poison:func()error{t.Fatal("exact group bound poisoned");return nil},
 }
 if _,err:=publishReplayGroupAccounted(context.Background(),dir,g,capacity);err!=nil{t.Fatal(err)}
 if used!=retained{t.Fatalf("retained=%d want=%d",used,retained)}
 if peak,err:=replayOutstandingPeak(dir,g);err!=nil||peak!=0{t.Fatal("completed group still needs storage",peak,err)}
 bound,err:=ReplayGroupReservationBound(g)
 if err!=nil||bound!=retained+uint64(maxCheckpointReleaseBytes){t.Fatal("release bound",bound,err)}
}

func TestReplayRecoveryReservesOnlyMissingFootprint(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"spool")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 g:=replayFixture()
 g.Records=g.Records[:1]
 batches,err:=planReplayGroup(g);if err!=nil||len(batches)!=1{t.Fatal(err)}
 b:=batches[0]
 raw,err:=json.Marshal(b.manifest);if err!=nil{t.Fatal(err)}
 work,err:=CollectorWorkDir(dir);if err!=nil{t.Fatal(err)}
 work=filepath.Join(work,"replay")
 if err:=os.MkdirAll(work,0700);err!=nil{t.Fatal(err)}
 manifest:="batch-"+b.manifest.BatchID+".manifest.json"
 for path,data:=range map[string][]byte{
  filepath.Join(work,b.manifest.DataFile):b.data,
  filepath.Join(work,manifest):raw,
  filepath.Join(dir,b.manifest.DataFile):b.data,
  filepath.Join(dir,manifest+".fi-publish-open"):raw[:len(raw)/2],
 }{if err:=os.WriteFile(path,data,0600);err!=nil{t.Fatal(err)}}
 peak,err:=replayOutstandingPeak(dir,g)
 want:=uint64(len(raw)-len(raw)/2+2)
 if err!=nil||peak!=want{t.Fatalf("peak=%d want=%d err=%v",peak,want,err)}
 calls:=0
 a:=&BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){
   calls++
   if n!=want{t.Fatalf("precharged bytes reserved again: %d",n)}
   return func(actual uint64)error{if actual!=0{t.Fatalf("recovery grew retained bytes: %d",actual)};return nil},nil
  },
  Poison:func()error{t.Fatal("valid interrupted replay poisoned");return nil},
 }
 if _,err:=publishReplayGroupAccounted(context.Background(),dir,g,a);err!=nil||calls!=1{t.Fatal(calls,err)}
 if peak,err:=replayOutstandingPeak(dir,g);err!=nil||peak!=0{t.Fatal(peak,err)}
 // Both final and provisional copies are not a legitimate crash state.
 if err:=os.WriteFile(filepath.Join(dir,manifest+".fi-publish-open"),raw,0600);err!=nil{t.Fatal(err)}
 if _,err:=replayOutstandingPeak(dir,g);!errors.Is(err,ErrBatchCapacityAuthority){t.Fatal("conflicting publication copies accepted",err)}
}


func TestReplayGroupSupportsLargerTransportMembership(t *testing.T){
 g:=replayFixture()
 g.Limits.MaxBatchRecords=250000
 g.Limits.TargetBatchBytes=128<<20
 g.Records=make([]ReplayRecord,10000)
 for i:=range g.Records{g.Records[i]=ReplayRecord{Kind:"Fixture",ScopeID:"scope",Payload:json.RawMessage(`{"id":1}`)}}
 members,err:=ReplayGroupMembership(g)
 if err!=nil||len(members)!=1||members[0].RecordCount!=10000{t.Fatalf("large group: %v %v",members,err)}
 g.Limits.MaxBatchRecords=1
 if _,err:=ReplayGroupMembership(g);!errors.Is(err,ErrReplayGroupTooLarge){t.Fatalf("excessive release membership: %v",err)}
}
