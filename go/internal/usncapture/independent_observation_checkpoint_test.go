// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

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
	if calls!=1||!errors.Is(err,ErrReleasePending){t.Fatalf("release interruption lost: %v",err)}
	l,err=OpenIndependentObservationCheckpoint(state,dir,anchor);if err!=nil{t.Fatal(err)}
	if err:=l.RecoverAndRelease(func(m []spool.ReleasedBatch)error{
		if !reflect.DeepEqual(m,proof.members){t.Fatal("recovered release differs")}
		calls++
		return nil
	});err!=nil{t.Fatal(err)}
	if calls!=2{t.Fatal("release recovery did not run")}
}
