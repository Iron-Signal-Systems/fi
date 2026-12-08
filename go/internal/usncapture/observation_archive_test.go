// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestObservationArchivePreservesCommittedInputWithoutObservationCheckpoint(t *testing.T){
 ctx:=context.Background()
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 dir:=filepath.Join(t.TempDir(),"source")
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
 history,err:=OpenDirectoryHistoryIndex(dir,anchor);if err!=nil{t.Fatal(err)}
 for _,item:=range intervals{if err:=store.Append(item.Segment.Batch);err!=nil{t.Fatal(err)}}
 group,_,err:=store.NextPublicationGroup();if err!=nil{t.Fatal(err)}
 for _,seg:=range group{if err:=history.AddSegment(seg);err!=nil{t.Fatal(err)}}
 if _,_,ok,err:=PrepareObservationArchive(ctx,dir,anchor);err!=nil||ok{t.Fatalf("uncommitted source admitted: %t %v",ok,err)}
 if err:=store.BeginPublicationGroup(group);err!=nil{t.Fatal(err)}
 p,err:=VerifyVolumePublicationGroup(ctx,intervals,writeGroupFixture(t,intervals,false));if err!=nil{t.Fatal(err)}
 if err:=store.CommitPublicationGroup(p);err!=nil{t.Fatal(err)}
 // No observation checkpoint exists: archival eligibility is source-owned.
 raw,w,ok,err:=PrepareObservationArchive(ctx,dir,anchor)
 if err!=nil||!ok||w.After!=store.ProcessingCursor(){t.Fatalf("archive: %t %v",ok,err)}
 key,err:=ObservationArchiveKey(anchor)
 if err!=nil||!validCaptureSHA256(key){t.Fatal("archive key",err)}
 again,againWitness,ok,err:=PrepareObservationArchive(ctx,dir,anchor)
 if err!=nil||!ok||againWitness!=w||!reflect.DeepEqual(raw,again){t.Fatal("archive retry changed",err)}
 other:=anchor;other.NextUSN=w.After.NextUSN
 otherKey,err:=ObservationArchiveKey(other)
 if err!=nil||otherKey==key{t.Fatal("different interval key collision",err)}
 got,err:=DecodeObservationArchive(ctx,raw,w,anchor)
 if err!=nil||!reflect.DeepEqual(group,got.Segments)||len(got.history)!=len(group){t.Fatalf("decode: %v",err)}
 verified,err:=VerifyObservationArchiveAgainstSource(ctx,dir,anchor,raw)
 if err!=nil||verified!=w{t.Fatal("independent original verification",err)}
 // The raw transfer candidate needs only the original processed
 // receipt, a verified archive and exact source sender custody.
 // No governed observer exists yet.
 sourceProof:=func(_ context.Context,lane RetentionEvidenceLane,m []spool.ReleasedBatch)(RetentionCustodyWitness,error){
  if lane!=RetentionSourceLane||!reflect.DeepEqual(m,p.ReleaseMembers()){t.Fatal("unexpected source custody request")}
  return RetentionCustodyWitness{Complete:true,ProofSHA256:strings.Repeat("a",64)},nil
 }
 transfer,ok,err:=PrepareRawArchiveTransfer(ctx,dir,anchor,raw,sourceProof)
 if err!=nil||!ok||transfer.Archive!=w||transfer.RawBytes==0||len(transfer.Files)!=2*len(group)||!validCaptureSHA256(transfer.SHA256){t.Fatal("raw transfer candidate",ok,err)}
 retry,ok,err:=PrepareRawArchiveTransfer(ctx,dir,anchor,raw,sourceProof)
 if err!=nil||!ok||!reflect.DeepEqual(retry,transfer){t.Fatal("raw transfer retry differs",err)}
 if _,ok,err:=PrepareRawArchiveTransfer(ctx,dir,anchor,raw,func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(RetentionCustodyWitness,error){return RetentionCustodyWitness{},nil});ok||err!=nil{t.Fatal("missing sender custody accepted",err)}
 tampered:=append([]byte(nil),raw...);tampered[len(tampered)/2]^=1
 if _,ok,err:=PrepareRawArchiveTransfer(ctx,dir,anchor,tampered,sourceProof);ok||err==nil{t.Fatal("changed archive authorized transfer")}
 for _,file:=range transfer.Files{if _,err:=os.Stat(filepath.Join(dir,file.Name));err!=nil{t.Fatal("proof removed source file",err)}}

 // Even a valid gzip archive with equivalent JSON records must retain
 // the exact original envelope and directory history bytes.
 historyName:=historyPath(dir,group[0])
 originalHistory,err:=os.ReadFile(historyName);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(historyName,append(append([]byte(nil),originalHistory...), ' '),0600);err!=nil{t.Fatal(err)}
 if _,err:=VerifyObservationArchiveAgainstSource(ctx,dir,anchor,raw);err==nil{t.Fatal("changed original history accepted")}
 if err:=os.WriteFile(historyName,originalHistory,0600);err!=nil{t.Fatal(err)}
 // Open a separate read-only history index before original files are
 // retired. The archive path must also work with an empty index.
 observer:=&DirectoryHistoryIndex{anchor:anchor,readOnly:true,seen:make(map[string]string),readWitnesses:make(map[string]string),transitions:make(map[records.NTFSObjectIdentity][]indexedDirectoryTransition)}
 // Simulate exact original working objects already retired after a future
 // authority-owned transfer. No source path is required for archive replay.
 for _,seg:=range group{
  if err:=os.Remove(filepath.Join(dir,seg.Name));err!=nil{t.Fatal(err)}
  if err:=os.Remove(historyPath(dir,seg));err!=nil{t.Fatal(err)}
 }
 replay,err:=DecodeObservationArchive(ctx,raw,w,anchor)
 if err!=nil||!reflect.DeepEqual(got,replay){t.Fatalf("archive replay changed: %v",err)}
 selected:=&ObservationInputReader{Read:func(before Cursor)(ObservationInput,error){
  if before!=anchor{return ObservationInput{},ErrConflict}
  return NewArchivedObservationInput(replay),nil
 }}
 checkpoint,err:=OpenIndependentObservationCheckpoint(filepath.Join(t.TempDir(),"observer"),dir,anchor)
 if err!=nil{t.Fatal(err)}
 if err:=checkpoint.BindCommittedGroupReader(selected.Next);err!=nil{t.Fatal(err)}
 next,err:=checkpoint.Next()
 if err!=nil||!reflect.DeepEqual(next,group){t.Fatal("checkpoint archive read",err)}
 for _,seg:=range next{
  if err:=selected.AcceptHistory(observer,seg);err!=nil{t.Fatal("archive history",err)}
  if err:=selected.AcceptHistory(observer,seg);err!=nil{t.Fatal("idempotent archive history",err)}
 }
 if err:=checkpoint.Begin(next);err!=nil{t.Fatal("archive source checkpoint intent",err)}
 protected:=strings.Repeat("c",64)
 noSender:=func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(RetentionCustodyWitness,error){t.Fatal("unobserved or no-work group requested sender custody");return RetentionCustodyWitness{},nil}
 if _,ok,err:=PrepareObservationArchiveRetirement(ctx,dir,checkpoint.state,anchor,nil,w,protected,raw,noSender);err!=nil||ok{t.Fatal("unobserved archive eligible",ok,err)}
 var observations []ObservationInterval
 for _,seg:=range next{
  proof,err:=VerifyNoWorkObservationProof(seg,nil,ObservationPolicy{Version:ObservationPolicyVersion,MaxObjectsPerSegment:1024})
  if err!=nil{t.Fatal(err)}
  observations=append(observations,ObservationInterval{Segment:seg,NoWork:proof})
 }
 observed,err:=VerifyIndependentObservationGroup(ctx,observations,nil)
 if err!=nil{t.Fatal(err)}
 if err:=checkpoint.Commit(observed);err!=nil{t.Fatal(err)}
 retired,ok,err:=PrepareObservationArchiveRetirement(ctx,dir,checkpoint.state,anchor,nil,w,protected,raw,noSender)
 if err!=nil||!ok||retired.History.After!=w.After||retired.ObservationMembers!=0{t.Fatal("completed archive retirement proof",ok,err)}
 compact,err:=OpenObservationHistoryAtCursor(ctx,dir,anchor,w.After,&retired.History,&ObservationInputReader{Read:func(Cursor)(ObservationInput,error){t.Fatal("retired archive read during restart");return ObservationInput{},ErrGap}})
 if err!=nil||compact.floorSHA256!=retired.History.SHA256{t.Fatal("compact restart",err)}
 altered:=retired;altered.ProtectedReceiptSHA256=strings.Repeat("d",64)
 if err:=ValidateObservationArchiveRetirement(altered,anchor);err==nil{t.Fatal("changed protected witness admitted")}

 if _,err:=selected.Next(other);!errors.Is(err,ErrConflict){t.Fatal("foreign cursor accepted",err)}
 if err:=selected.AcceptHistory(observer,next[0]);err==nil{t.Fatal("stale history after failed selection accepted")}

 if !reflect.DeepEqual(observer.transitions,history.transitions){t.Fatal("archive history differs from original")}
 restarted,err:=OpenObservationHistoryAtCursor(ctx,dir,anchor,w.After,nil,selected)
 if err!=nil||!reflect.DeepEqual(restarted.transitions,history.transitions){t.Fatal("cold archive replay differs",err)}
 calls:=0
 behind:=&ObservationInputReader{Read:func(Cursor)(ObservationInput,error){calls++;return ObservationInput{},ErrGap}}
 if _,err:=OpenObservationHistoryAtCursor(ctx,dir,anchor,anchor,nil,behind);err!=nil||calls!=0{t.Fatal("startup read unobserved backlog",err)}
 if _,err:=OpenObservationHistoryAtCursor(ctx,dir,anchor,w.After,nil,behind);!errors.Is(err,ErrGap){t.Fatal("missing committed group not rejected",err)}
 badGroup:=replay;badGroup.history=append([]directorySegmentHistory(nil),replay.history...)
 badGroup.history[0].SourceBatchSHA256=retentionHash([]byte("changed"))
 if err:=observer.AcceptArchivedSegment(badGroup,replay.Segments[0]);err==nil{t.Fatal("changed archive history accepted")}
 bad:=append([]byte(nil),raw...);bad[len(bad)/2]^=1
 if _,err:=DecodeObservationArchive(ctx,bad,w,anchor);err==nil{t.Fatal("altered archive accepted")}
 foreign:=anchor;foreign.NextUSN=w.After.NextUSN
 if _,err:=DecodeObservationArchive(ctx,raw,w,foreign);err==nil{t.Fatal("wrong cursor accepted")}
 trailing:=append(append([]byte(nil),raw...),1)
 tw:=w;tw.Bytes=uint64(len(trailing));tw.SHA256=retentionHash(trailing)
 if _,err:=DecodeObservationArchive(ctx,trailing,tw,anchor);err==nil{t.Fatal("trailing compressed data accepted")}
}
