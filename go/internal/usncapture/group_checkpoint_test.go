// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestGroupCheckpointCommitsAllIntervalsAndRecoversRelease(t *testing.T){
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 dir:=filepath.Join(t.TempDir(),"capture")
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
 selected,recovering,err:=store.NextPublicationGroup()
 if err!=nil||recovering||len(selected)!=2{t.Fatalf("group selection: %v",err)}
 if err:=store.BeginPublicationGroup(selected);err!=nil{t.Fatal(err)}
 resumed,recovering,err:=store.NextPublicationGroup()
 if err!=nil||!recovering||!reflect.DeepEqual(groupIDs(resumed),groupIDs(selected)){t.Fatalf("group intent recovery: %v",err)}
 if _,_,err:=store.Next();err==nil{t.Fatal("legacy single interval bypassed group intent")}
 proof,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,false))
 if err!=nil{t.Fatal(err)}
 if err:=store.CommitPublicationGroup(proof);err!=nil{t.Fatal(err)}
 if store.ProcessingCursor().NextUSN!=intervals[1].Segment.Batch.NextUSN{t.Fatal("group cursor not fully committed")}
 // Model interruption after durable receipt but before cursor replacement.
 if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(anchor));err!=nil{t.Fatal(err)}
 recovered,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 if recovered.ProcessingCursor().NextUSN!=intervals[1].Segment.Batch.NextUSN{t.Fatal("group receipt did not recover whole transition")}
 calls:=0
 if err:=recovered.ReplayCommittedCheckpointReleases(func(m []spool.ReleasedBatch)error{
  calls++
  if !reflect.DeepEqual(m,proof.ReleaseMembers()){t.Fatal("group release membership changed")}
  return nil
 });err!=nil{t.Fatal(err)}
 if calls!=1{t.Fatal("group receipt not released once")}
}

func TestPublicationWindowReadsOnlyNewDurableSuffix(t *testing.T){
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 dir:=filepath.Join(t.TempDir(),"capture")
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 w:=new(PublicationWindow)
 if err:=store.Append(first);err!=nil{t.Fatal(err)}
 one,recovery,full,err:=w.Poll(store)
 if err!=nil||recovery||full||len(one)!=1{t.Fatalf("first poll: %v",err)}
 empty,_,_,err:=w.Poll(store)
 if err!=nil||len(empty)!=0{t.Fatalf("repeated poll duplicated original: %v",err)}
 if err:=store.Append(intervals[1].Segment.Batch);err!=nil{t.Fatal(err)}
 two,recovery,full,err:=w.Poll(store)
 if err!=nil||recovery||full||len(two)!=1{t.Fatalf("suffix poll: %v",err)}
 if store.ProcessingCursor()!=anchor{t.Fatal("window advanced durable cursor before proof")}
 selected:=append(one,two...)
 if err:=store.BeginPublicationGroup(selected);err!=nil{t.Fatal(err)}
 resumed,recovery,full,err:=new(PublicationWindow).Poll(store)
 if err!=nil||!recovery||!full||!reflect.DeepEqual(groupIDs(resumed),groupIDs(selected)){t.Fatalf("intent must recover immediately: %v",err)}
}

func TestAccountedUSNGroupAndRecoveryReserveBeforeMetadata(t *testing.T){
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 dir:=filepath.Join(t.TempDir(),"capture")
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
 for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
 denied:=errors.New("capacity denied")
 deny:=true
 calls:=0
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  calls++
  if deny{return nil,denied}
  return func(growth uint64)error{if growth>n{t.Fatal("reservation exceeded")};return nil},nil
 },Poison:func()error{t.Fatal("ordinary denial poisoned");return nil}}
 store,err=OpenAccounted(dir,DefaultMaxPendingBytes,a);if err!=nil{t.Fatal(err)}
 selected,_,err:=store.NextPublicationGroup();if err!=nil{t.Fatal(err)}
 if err:=store.BeginPublicationGroup(selected);!errors.Is(err,denied){t.Fatalf("intent denial: %v",err)}
 if _,err:=os.Stat(groupIntentPath(dir,anchor.NextUSN));!errors.Is(err,os.ErrNotExist){t.Fatal("denied intent created")}
 deny=false
 if err:=store.BeginPublicationGroup(selected);err!=nil{t.Fatal(err)}
 proof,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,false));if err!=nil{t.Fatal(err)}
 deny=true
 if err:=store.CommitPublicationGroup(proof);!errors.Is(err,denied){t.Fatalf("receipt denial: %v",err)}
 if store.ProcessingCursor()!=anchor{t.Fatal("denied receipt advanced cursor")}
 if _,err:=os.Stat(groupReceiptPath(dir,anchor.NextUSN));!errors.Is(err,os.ErrNotExist){t.Fatal("denied group created receipt")}
 deny=false
 before:=calls
 if err:=store.CommitPublicationGroup(proof);err!=nil{t.Fatal(err)}
 if calls-before!=1{t.Fatalf("receipt and cursor required %d outer reservations",calls-before)}
 if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(anchor));err!=nil{t.Fatal(err)}
 deny=true
 if _,err:=OpenAccounted(dir,DefaultMaxPendingBytes,a);!errors.Is(err,denied){t.Fatalf("recovery denial: %v",err)}
 disk,err:=readCursor(filepath.Join(dir,processedName))
 if err!=nil||disk!=anchor{t.Fatal("denied recovery mutated cursor")}
 deny=false
 reopened,err:=OpenAccounted(dir,DefaultMaxPendingBytes,a);if err!=nil{t.Fatal(err)}
 if reopened.ProcessingCursor()!=store.ProcessingCursor()||calls!=6{t.Fatalf("recovery mismatch or duplicate reservation: %d",calls)}
}


func TestLiveGroupWitnessRejectsChangedEnvelopeAndPreservesCursor(t *testing.T){
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 dir:=filepath.Join(t.TempDir(),"capture")
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
 selected,_,err:=store.NextPublicationGroup()
 if err!=nil{t.Fatal(err)}
 if err:=store.BeginPublicationGroup(selected);err!=nil{t.Fatal(err)}
 if store.liveGroupWitness==nil||len(store.liveGroupWitness.files)!=2{t.Fatal("missing live intent witness")}
 proof,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,false))
 if err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,selected[0].Name)
 raw,err:=os.ReadFile(path)
 if err!=nil{t.Fatal(err)}
 // Same decoded JSON and retained digest, but altered envelope bytes.
 // This must not silently fall back to semantic validation.
 changed:=append(append([]byte(nil),raw...),' ')
 if err:=os.WriteFile(path,changed,0600);err!=nil{t.Fatal(err)}
 if err:=store.CommitPublicationGroup(proof);!errors.Is(err,ErrCorrupt){t.Fatalf("changed envelope accepted: %v",err)}
 if store.ProcessingCursor()!=anchor{t.Fatal("changed envelope advanced cursor")}
 if _,err:=os.Stat(groupReceiptPath(dir,anchor.NextUSN));!errors.Is(err,os.ErrNotExist){t.Fatal("changed envelope created receipt")}
 if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
 if err:=store.CommitPublicationGroup(proof);err!=nil{t.Fatal(err)}
 if store.liveGroupWitness!=nil{t.Fatal("committed witness retained")}
}

func TestGroupCommitAfterRestartRetainsFullSourceVerification(t *testing.T){
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 dir:=filepath.Join(t.TempDir(),"capture")
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
 for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
 selected,_,err:=store.NextPublicationGroup();if err!=nil{t.Fatal(err)}
 if err:=store.BeginPublicationGroup(selected);err!=nil{t.Fatal(err)}
 reopened,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
 if reopened.liveGroupWitness!=nil{t.Fatal("live witness unexpectedly persisted")}
 proof,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,false));if err!=nil{t.Fatal(err)}
 if err:=reopened.CommitPublicationGroup(proof);err!=nil{t.Fatal(err)}
 if reopened.ProcessingCursor().NextUSN!=intervals[1].Segment.Batch.NextUSN{t.Fatal("restart did not commit group")}
}


func TestRetirementSourceCaughtUpDoesNotConfusePendingCustodyWithIdle(t *testing.T){
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 dir:=filepath.Join(t.TempDir(),first.ScopeID)
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 if idle,err:=RetirementSourceCaughtUp(dir,anchor);err!=nil||!idle{t.Fatalf("initial idle: %v %v",idle,err)}
 store,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
 // Captured but unprocessed data cannot yet be retired.
 if idle,err:=RetirementSourceCaughtUp(dir,anchor);err!=nil||!idle{t.Fatalf("capture-only: %v %v",idle,err)}
 selected,_,err:=store.NextPublicationGroup()
 if err!=nil{t.Fatal(err)}
 if err:=store.BeginPublicationGroup(selected);err!=nil{t.Fatal(err)}
 proof,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,false))
 if err!=nil{t.Fatal(err)}
 if err:=store.CommitPublicationGroup(proof);err!=nil{t.Fatal(err)}
 if idle,err:=RetirementSourceCaughtUp(dir,anchor);err!=nil||idle{t.Fatalf("processed data awaiting retirement: %v %v",idle,err)}
 current:=store.ProcessingCursor()
 if idle,err:=RetirementSourceCaughtUp(dir,current);err!=nil||!idle{t.Fatalf("caught up: %v %v",idle,err)}
 wrong:=current;wrong.JournalID="999"
 if _,err:=RetirementSourceCaughtUp(dir,wrong);!errors.Is(err,ErrConflict){t.Fatalf("changed journal accepted: %v",err)}
 if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(anchor));err!=nil{t.Fatal(err)}
 if _,err:=RetirementSourceCaughtUp(dir,current);!errors.Is(err,ErrConflict){t.Fatalf("regressed cursor accepted: %v",err)}
}
