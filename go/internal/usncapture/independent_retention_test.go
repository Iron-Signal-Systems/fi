// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "strconv"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestIndependentRetentionRequiresBothCheckpointsAndCustody(t *testing.T){
 ctx:=context.Background()
 intervals:=groupedSourceFixture(t)
 first:=intervals[0].Segment.Batch
 anchor:=Cursor{Version:SchemaVersion,ScopeID:first.ScopeID,JournalID:first.JournalID,VolumeIdentity:first.VolumeIdentity,NextUSN:first.StartUSN}
 dir:=filepath.Join(t.TempDir(),"source")
 if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=Open(dir,DefaultMaxPendingBytes);if err!=nil{t.Fatal(err)}
 for _,x:=range intervals{if err:=store.Append(x.Segment.Batch);err!=nil{t.Fatal(err)}}
 segments,_,err:=store.NextPublicationGroup();if err!=nil{t.Fatal(err)}
 if err:=store.BeginPublicationGroup(segments);err!=nil{t.Fatal(err)}
 p,err:=VerifyVolumePublicationGroup(ctx,intervals,writeGroupFixture(t,intervals,false));if err!=nil{t.Fatal(err)}
 if err:=store.CommitPublicationGroup(p);err!=nil{t.Fatal(err)}
 state:=filepath.Join(t.TempDir(),"private")
 l,err:=OpenIndependentObservationCheckpoint(state,dir,anchor);if err!=nil{t.Fatal(err)}
 never:=func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(bool,error){t.Fatal("custody requested before both checkpoints");return false,nil}
 if _,ok,err:=CheckIndependentRetentionGroup(ctx,dir,state,anchor,never);err!=nil||ok{t.Fatalf("early candidate: %t %v",ok,err)}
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
 obs,err:=VerifyIndependentObservationGroup(ctx,observations,writer.FinalizedBatches());if err!=nil{t.Fatal(err)}
 if err:=l.Commit(obs);err!=nil{t.Fatal(err)}
 allowObservation:=false
 calls:=0
 coverage:=func(_ context.Context,lane RetentionEvidenceLane,m []spool.ReleasedBatch)(bool,error){
  calls++
  switch lane{
  case RetentionSourceLane:
   if !reflect.DeepEqual(m,p.ReleaseMembers()){t.Fatal("source membership changed")}
   return true,nil
  case RetentionObservationLane:
   if !reflect.DeepEqual(m,obs.members){t.Fatal("observation membership changed")}
   return allowObservation,nil
  default:t.Fatal("unknown custody lane");return false,nil
  }
 }
 if _,ok,err:=CheckIndependentRetentionGroup(ctx,dir,state,anchor,coverage);err!=nil||ok{t.Fatalf("missing governed custody authorized: %t %v",ok,err)}
 allowObservation=true
 got,ok,err:=CheckIndependentRetentionGroup(ctx,dir,state,anchor,coverage)
 if err!=nil||!ok||got.After!=l.Cursor()||got.Before!=anchor||got.SegmentCount!=2||got.RawBytes==0||calls!=4{t.Fatalf("candidate: %+v %t %v",got,ok,err)}
 // Bind exact custody witnesses rather than trusting a bare boolean.
 proofFor:=func(_ context.Context,lane RetentionEvidenceLane,m []spool.ReleasedBatch)(RetentionCustodyWitness,error){
  if len(m)==0{t.Fatal("empty witness request")}
  if lane==RetentionSourceLane{return RetentionCustodyWitness{true,strings.Repeat("a",64)},nil}
  return RetentionCustodyWitness{true,strings.Repeat("b",64)},nil
 }
 proof,complete,err:=VerifyIndependentRetentionCustody(ctx,dir,state,anchor,proofFor)
 if err!=nil||!complete||proof.Group!=got||len(proof.SHA256)!=64||proof.SourceCustodySHA256!=strings.Repeat("a",64)||proof.ObservationCustodySHA256!=strings.Repeat("b",64){t.Fatalf("exact proof: %+v %t %v",proof,complete,err)}
 again,complete,err:=VerifyIndependentRetentionCustody(ctx,dir,state,anchor,proofFor)
 if err!=nil||!complete||again!=proof{t.Fatal("proof changed on replay",err)}
 changed,complete,err:=VerifyIndependentRetentionCustody(ctx,dir,state,anchor,func(ctx context.Context,lane RetentionEvidenceLane,m []spool.ReleasedBatch)(RetentionCustodyWitness,error){
  w,err:=proofFor(ctx,lane,m);if lane==RetentionObservationLane{w.ProofSHA256=strings.Repeat("c",64)};return w,err
 })
 if err!=nil||!complete||changed.SHA256==proof.SHA256{t.Fatal("changed sender proof not bound",err)}
 for _,invalid:=range []RetentionCustodyWitness{{true,""},{false,strings.Repeat("a",64)}}{
  if _,ok,err:=VerifyIndependentRetentionCustody(ctx,dir,state,anchor,func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(RetentionCustodyWitness,error){return invalid,nil});ok||err==nil{t.Fatal("invalid authority result accepted")}
 }
 if p,ok,err:=VerifyIndependentRetentionCustody(ctx,dir,state,anchor,func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(RetentionCustodyWitness,error){return RetentionCustodyWitness{},nil});ok||err!=nil||p!=(IndependentRetentionProof{}){t.Fatal("partial proof authorized",err)}
 for _,seg:=range group{if _,err:=os.Stat(filepath.Join(dir,seg.Name));err!=nil{t.Fatal("candidate check deleted raw evidence")}}
 if _,ok,err:=CheckIndependentRetentionGroup(ctx,dir,state,got.After,never);err!=nil||ok{t.Fatalf("empty interval: %t %v",ok,err)}
 // Exact receipt corruption must never be treated as incomplete custody.
 bad:=errors.New("unexpected custody query")
 reject:=func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(bool,error){return false,bad}
 if _,_,err:=CheckIndependentRetentionGroup(ctx,dir,state,anchor,reject);!errors.Is(err,bad){t.Fatalf("authority failure lost: %v",err)}
 // A normal reclaim establishes a new retention floor without advancing
 // either source cursor or requiring a receiver ACK.
 priorBytes:=store.PendingBytes()
 var reserved,settled,credited uint64
 if err:=store.SetCapacityAuthority(capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){reserved=n;return func(n uint64)error{settled+=n;return nil},nil},
  Poison:func()error{t.Fatal("unexpected poison");return nil},
  Credit:func(n uint64)error{credited+=n;return nil},
 });err!=nil{t.Fatal(err)}
 reclaimed,advanced,err:=store.ReclaimIndependentGroup(ctx,state,anchor,coverage)
 if err!=nil||!advanced||reclaimed!=got.RawBytes||store.PendingBytes()!=priorBytes-reclaimed{t.Fatalf("reclaim: %d %t %v",reclaimed,advanced,err)}
 for _,seg:=range group{if _,err:=os.Stat(filepath.Join(dir,seg.Name));!os.IsNotExist(err){t.Fatal("retired raw evidence retained")}}
 floorInfo,err:=os.Stat(filepath.Join(dir,retentionFloorName));if err!=nil{t.Fatal(err)}
 if reserved!=uint64(floorInfo.Size())||settled!=reserved||credited!=reclaimed{t.Fatalf("retention accounting: %d %d %d",reserved,settled,credited)}
 // Non-native volumes must round-trip the optional classifier snapshot
 // as absent, not JSON null (which is a nonempty RawMessage on decode).
 var persisted retentionFloor
 if err:=readGroupJSON(filepath.Join(dir,retentionFloorName),&persisted);err!=nil{t.Fatal(err)}
 if len(persisted.NativeState)!=0{t.Fatal("ordinary source acquired native classifier snapshot")}
 reopened,err:=Open(dir,DefaultMaxPendingBytes)
 if err!=nil{t.Fatalf("reopen retired ordinary source: %v",err)}
 if reopened.CaptureCursor()!=got.After||reopened.ProcessingCursor()!=got.After||reopened.PendingBytes()!=0{t.Fatal("retention restart changed source cursor")}
 if err:=reopened.ReplayCommittedCheckpointReleases(func(m []spool.ReleasedBatch)error{
  if !reflect.DeepEqual(m,p.ReleaseMembers()){t.Fatal("retired release membership changed")}
  return nil
 });err!=nil{t.Fatal(err)}
 if _,advanced,err:=reopened.ReclaimIndependentGroup(ctx,state,anchor,never);err!=nil||advanced{t.Fatalf("reclaim replay: %t %v",advanced,err)}
 // A committed floor must not excuse missing source data ABOVE that
 // boundary, even if the processing cursor has already moved past it.
 next:=got.After
 start,err:=strconv.ParseUint(next.NextUSN,10,64);if err!=nil{t.Fatal(err)}
 b:=group[len(group)-1].Batch
 b.StartUSN=next.NextUSN
 b.NextUSN=strconv.FormatUint(start+64,10)
 b.Records=nil
 if err:=reopened.Append(b);err!=nil{t.Fatal(err)}
 captured:=reopened.CaptureCursor()
 if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(captured));err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(dir,segmentNameMust(next.NextUSN)));err!=nil{t.Fatal(err)}
 if _,err:=Open(dir,DefaultMaxPendingBytes);!errors.Is(err,ErrGap){t.Fatalf("missing retained source accepted: %v",err)}
}
