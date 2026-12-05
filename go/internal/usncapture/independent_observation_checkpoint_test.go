// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
	"context"
	"os"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestIndependentObservationCheckpointNoWorkRecovery(t *testing.T) {
	intervals:=groupedSourceFixture(t)
	first:=intervals[0].Segment.Batch
	anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
	dir:=filepath.Join(t.TempDir(),"source")
	if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
	store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
	for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
	segments,_,err:=store.NextPublicationGroup();if err!=nil{t.Fatal(err)}
	if err:=store.BeginPublicationGroup(segments);err!=nil{t.Fatal(err)}
	proof,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,false));if err!=nil{t.Fatal(err)}
	if err:=store.CommitPublicationGroup(proof);err!=nil{t.Fatal(err)}
	state:=filepath.Join(t.TempDir(),"private")
	l,err:=OpenIndependentObservationCheckpoint(state,dir,anchor);if err!=nil{t.Fatal(err)}
	if _,err:=OpenIndependentObservationCheckpoint(dir,dir,anchor);err==nil{t.Fatal("source reused as private state")}
	group,err:=l.Next();if err!=nil||len(group)!=len(segments){t.Fatalf("next: %v",err)}
	var observations []ObservationInterval
	for _,seg:=range group{
		p,err:=VerifyNoWorkObservationProof(seg,nil,ObservationPolicy{Version:ObservationPolicyVersion,MaxObjectsPerSegment:1024});if err!=nil{t.Fatal(err)}
		observations=append(observations,ObservationInterval{Segment:seg,NoWork:p})
	}
	if _,err:=VerifyIndependentObservationGroup(context.Background(),[]ObservationInterval{{Segment:group[0]}},nil);err==nil{t.Fatal("missing no-work proof accepted")}
	p,err:=VerifyIndependentObservationGroup(context.Background(),observations,nil);if err!=nil{t.Fatal(err)}
	if err:=l.Commit(p);err==nil{t.Fatal("commit without intent")}
	if err:=l.Begin(group);err!=nil{t.Fatal(err)}
	if _,err:=l.Next();!errors.Is(err,ErrAmbiguousObservation){t.Fatalf("intent replay: %v",err)}
	if err:=l.Commit(p);err!=nil{t.Fatal(err)}
	if l.Cursor().NextUSN!=store.ProcessingCursor().NextUSN{t.Fatal("private cursor not committed")}
	if err:=atomicWrite(filepath.Join(state,observationCursorName),mustJSON(anchor));err!=nil{t.Fatal(err)}
	l,err=OpenIndependentObservationCheckpoint(state,dir,anchor);if err!=nil{t.Fatal(err)}
	if err:=l.RecoverAndRelease(func([]spool.ReleasedBatch)error{t.Fatal("no-work released a batch");return nil});err!=nil{t.Fatal(err)}
	if l.Cursor().NextUSN!=store.ProcessingCursor().NextUSN{t.Fatal("private receipt recovery failed")}
}

func TestIndependentObservationPackedPublicationAndReleaseRecovery(t *testing.T) {
	intervals:=groupedSourceFixture(t)
	first:=intervals[0].Segment.Batch
	anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
	dir:=filepath.Join(t.TempDir(),"source")
	if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
	store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
	for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
	segments,_,err:=store.NextPublicationGroup();if err!=nil{t.Fatal(err)}
	if err:=store.BeginPublicationGroup(segments);err!=nil{t.Fatal(err)}
	p,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,false));if err!=nil{t.Fatal(err)}
	if err:=store.CommitPublicationGroup(p);err!=nil{t.Fatal(err)}
	state:=filepath.Join(t.TempDir(),"private")
	l,err:=OpenIndependentObservationCheckpoint(state,dir,anchor);if err!=nil{t.Fatal(err)}
	group,err:=l.Next();if err!=nil||len(group)!=2{t.Fatalf("next: %v",err)}
	if err:=l.Begin(group);err!=nil{t.Fatal(err)}
	writer,err:=spool.NewWriter(filepath.Join(t.TempDir(),"spool"),spool.DefaultBatchSize,spool.CollectorIdentity{ExecutablePath:"FIGoverned-test",ExecutableSHA256:strings.Repeat("a",64)})
	if err!=nil{t.Fatal(err)}
	var observations []ObservationInterval
	for _,seg:=range group{
		b:=seg.Batch
		outcome:=PublishedNTFSObservation{ScopeID:"root",Payload:map[string]string{
			"capture_scope_id":b.ScopeID,"governed_scope_id":"root","journal_id":b.JournalID,"start_usn":b.StartUSN,"next_usn":b.NextUSN,"source_batch_sha256":seg.SHA256,
		}}
		observations=append(observations,ObservationInterval{Segment:seg,Outcomes:[]PublishedNTFSObservation{outcome}})
		if err:=writer.Append("USNSelectiveObservation",outcome.ScopeID,outcome.Payload);err!=nil{t.Fatal(err)}
	}
	if err:=writer.Close();err!=nil{t.Fatal(err)}
	batches:=writer.FinalizedBatches()
	if len(batches)!=1{t.Fatalf("two intervals did not pack into one batch: %d",len(batches))}
	if _,err:=VerifyIndependentObservationGroup(context.Background(),observations[:1],batches);err==nil{t.Fatal("extra outcome accepted")}
	proof,err:=VerifyIndependentObservationGroup(context.Background(),observations,batches);if err!=nil{t.Fatal(err)}
	failed:=errors.New("fixture release interruption")
	calls:=0
	err=l.CommitAndRelease(proof,func(m []spool.ReleasedBatch)error{
		calls++
		if l.Cursor()!=store.ProcessingCursor(){t.Fatal("released before private cursor commit")}
		if len(m)!=1||m[0].RecordCount!=2{t.Fatal("exact packed release missing")}
		return failed
	})
	if calls!=1||!errors.Is(err,ErrReleasePending)||!errors.Is(err,failed){t.Fatalf("release interruption lost: %v",err)}
 if _,err:=l.Next();!errors.Is(err,ErrReleasePending){t.Fatalf("pending release permitted new observation group: %v",err)}
 if err:=l.RetryPendingRelease(func(m []spool.ReleasedBatch)error{
  if !reflect.DeepEqual(m,proof.members){t.Fatal("live retry differs from committed membership")}
  calls++
  return failed
 });!errors.Is(err,failed){t.Fatalf("live denial lost: %v",err)}
 if _,err:=l.Next();!errors.Is(err,ErrReleasePending){t.Fatalf("failed retry permitted new work: %v",err)}
 if err:=l.RetryPendingRelease(func(m []spool.ReleasedBatch)error{
  if !reflect.DeepEqual(m,proof.members){t.Fatal("live retry differs from committed membership")}
  calls++
  return nil
 });err!=nil{t.Fatal(err)}
 if err:=l.RetryPendingRelease(func([]spool.ReleasedBatch)error{t.Fatal("settled live release retried");return nil});err!=nil{t.Fatal(err)}
 if next,err:=l.Next();err!=nil||len(next)!=0{t.Fatalf("successful release did not reopen admission: %v",err)}
	l,err=OpenIndependentObservationCheckpoint(state,dir,anchor);if err!=nil{t.Fatal(err)}
	if err:=l.RecoverAndRelease(func(m []spool.ReleasedBatch)error{
		if !reflect.DeepEqual(m,proof.members){t.Fatal("recovered release differs")}
		calls++
		return nil
	});err!=nil{t.Fatal(err)}
	if calls!=4{t.Fatal("release recovery did not run")}
}

func TestAccountedIndependentObservationCheckpointDenialAndRecovery(t *testing.T){
 ctx:=context.Background()
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 source:=filepath.Join(t.TempDir(),"source")
 if err:=Initialize(source,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(source,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
 segments,_,err:=store.NextPublicationGroup()
 if err!=nil{t.Fatal(err)}
 if err:=store.BeginPublicationGroup(segments);err!=nil{t.Fatal(err)}
 p,err:=VerifyVolumePublicationGroup(ctx,intervals,writeGroupFixture(t,intervals,false))
 if err!=nil{t.Fatal(err)}
 if err:=store.CommitPublicationGroup(p);err!=nil{t.Fatal(err)}
 state:=t.TempDir()
 denied:=errors.New("capacity denied")
 deny:=true
 var charged uint64
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,denied}
  return func(actual uint64)error{if actual>n{t.Fatal("settlement exceeds reservation")};charged+=actual;return nil},nil
 },Poison:func()error{t.Fatal("ordinary denial poisoned");return nil}}
 if _,err:=OpenAccountedIndependentObservationCheckpoint(state,source,anchor,a,false);err==nil{t.Fatal("missing checkpoint silently initialized")}
 if _,err:=OpenAccountedIndependentObservationCheckpoint(state,source,anchor,a,true);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(filepath.Join(state,observationCursorName));!errors.Is(err,os.ErrNotExist){t.Fatal("denied initialization mutated cursor")}
 deny=false
 l,err:=OpenAccountedIndependentObservationCheckpoint(state,source,anchor,a,true)
 if err!=nil{t.Fatal(err)}
 group,err:=l.Next()
 if err!=nil||len(group)==0{t.Fatal("group",err)}
 var observations []ObservationInterval
 for _,seg:=range group{
  proof,err:=VerifyNoWorkObservationProof(seg,nil,ObservationPolicy{Version:ObservationPolicyVersion,MaxObjectsPerSegment:1024})
  if err!=nil{t.Fatal(err)}
  observations=append(observations,ObservationInterval{Segment:seg,NoWork:proof})
 }
 proof,err:=VerifyIndependentObservationGroup(ctx,observations,nil)
 if err!=nil{t.Fatal(err)}
 deny=true
 if err:=l.Begin(group);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(l.intentPath(anchor.NextUSN));!errors.Is(err,os.ErrNotExist){t.Fatal("denied intent created")}
 deny=false
 if err:=l.Begin(group);err!=nil{t.Fatal(err)}
 deny=true
 if err:=l.Commit(proof);!errors.Is(err,denied){t.Fatal(err)}
 if l.Cursor()!=anchor{t.Fatal("denied receipt advanced cursor")}
 deny=false
 if err:=l.Commit(proof);err!=nil{t.Fatal(err)}
 if l.Cursor()!=store.ProcessingCursor(){t.Fatal("private cursor not advanced")}
 before:=charged
 restarted,err:=OpenAccountedIndependentObservationCheckpoint(state,source,anchor,a,false)
 if err!=nil{t.Fatal(err)}
 if err:=restarted.RecoverAndRelease(func([]spool.ReleasedBatch)error{t.Fatal("no-work release");return nil});err!=nil{t.Fatal(err)}
 if restarted.Cursor()!=l.Cursor()||charged!=before{t.Fatal("recovery changed durable state")}
 entries,err:=os.ReadDir(state)
 if err!=nil{t.Fatal(err)}
 var measured uint64
 for _,entry:=range entries{info,err:=entry.Info();if err!=nil{t.Fatal(err)};measured+=uint64(info.Size())}
 if charged<measured{t.Fatalf("under-accounted state: %d < %d",charged,measured)}
}


func TestObservationCheckpointReservationTracksMembership(t *testing.T){
 intervals:=groupedSourceFixture(t)
 var group []Segment
 for _,x:=range intervals{group=append(group,x.Segment)}
 first:=group[0].Batch
 cursor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 zero,err:=observationCheckpointReservationBound(cursor,group,0)
 if err!=nil||zero==0||zero>=64<<10{t.Fatalf("no-work metadata reservation: %d %v",zero,err)}
 one,err:=observationCheckpointReservationBound(cursor,group,1)
 if err!=nil||one<=zero||one-zero>512{t.Fatalf("one member reservation: %d %v",one,err)}
 many,err:=observationCheckpointReservationBound(cursor,group,spool.MaxCheckpointReleaseMembers)
 if err!=nil||many<=one||many>=uint64(maxGroupCheckpointBytes){t.Fatalf("maximum membership reservation: %d %v",many,err)}
}
