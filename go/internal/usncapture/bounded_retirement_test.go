// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestBoundedRetirementBindsNativeHistoryAndSenderCustody(t *testing.T){
 ctx:=context.Background()
 seed:=boundedSeedFixture(t,false)
 source:=filepath.Join(t.TempDir(),seed.Source.ScopeID)
 if err:=InitializeBoundedSource(source,seed,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 s,err:=Open(source,DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 b:=exampleBatch(seed.Source,100,200)
 b.Records=[]records.USNChangeObservation{nativeChange("110","256","16",scopeTestIdentity("20"),scopeTestIdentity("1"))}
 raw,err:=json.Marshal(b);if err!=nil{t.Fatal(err)}
 e:=records.USNCustodyExclusionReceipt{Version:records.USNCustodyExclusionVersion,ObservedAt:b.ObservedAt,CaptureScopeID:b.ScopeID,JournalID:b.JournalID,VolumeIdentity:b.VolumeIdentity,StartUSN:b.StartUSN,NextUSN:b.NextUSN,OriginalReadSHA256:retentionHash(raw),RetainedBatchSHA256:retentionHash(raw),ExcludedRecordsSHA256:retentionHash(nil),OriginalRecordCount:len(b.Records),RetainedRecordCount:len(b.Records),Policy:records.USNCustodyExclusionNone}
 if err:=s.AppendNativeAttested(b,e,seed.InitialState,retentionHash(seed.InitialState));err!=nil{t.Fatal(err)}
 segs,_,err:=s.NextPublicationGroup()
 if err!=nil||len(segs)!=1{t.Fatal("source group",err)}
 h,err:=OpenDirectoryHistoryIndex(source,seed.Source);if err!=nil{t.Fatal(err)}
 if err:=h.AddSegment(segs[0]);err!=nil{t.Fatal(err)}
 if err:=s.BeginPublicationGroup(segs);err!=nil{t.Fatal(err)}
 w,err:=spool.NewWriter(filepath.Join(t.TempDir(),"spool"),spool.DefaultBatchSize,spool.CollectorIdentity{ExecutablePath:"test",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 header,err:=OriginalVolumeHeader(segs[0]);if err!=nil{t.Fatal(err)}
 if err:=w.Append("USNVolumeHeader",header.CaptureScopeID,header);err!=nil{t.Fatal(err)}
 for i,event:=range b.Records{if err:=w.Append("USNVolumeChange",header.CaptureScopeID,OriginalVolumeChangeAt(header,i,event));err!=nil{t.Fatal(err)}}
 if err:=w.Append("USNCustodyExclusion",header.CaptureScopeID,e);err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 publication,err:=VerifyVolumePublicationGroup(ctx,[]PublicationInterval{{Segment:segs[0]}},w.FinalizedBatches());if err!=nil{t.Fatal(err)}
 if err:=s.CommitPublicationGroup(publication);err!=nil{t.Fatal(err)}
 verify:=func(_ context.Context,lane RetentionEvidenceLane,m []spool.ReleasedBatch)(RetentionCustodyWitness,error){
  if lane!=RetentionSourceLane||len(m)!=len(publication.ReleaseMembers()){t.Fatal("wrong custody members")}
  return RetentionCustodyWitness{true,strings.Repeat("b",64)},nil
 }
 archive,_,available,err:=PrepareObservationArchive(ctx,source,seed.Source)
 if err!=nil||!available{t.Fatal("prepare source archive",err)}
 transfer,available,err:=PrepareRawArchiveTransfer(ctx,source,seed.Source,archive,verify)
 if err!=nil||!available{t.Fatal("prepare raw transfer",err)}
 protectedReceipt:=strings.Repeat("d",64)
 transferFloor,err:=PrepareRawArchiveFloor(ctx,source,nil,transfer,protectedReceipt)
 if err!=nil||transferFloor.After()!=s.ProcessingCursor()||transferFloor.ProtectedReceiptSHA256!=protectedReceipt||transferFloor.Floor.ObservationReceiptSHA256!=""{t.Fatal("raw archive floor",err)}
 transferPath:=filepath.Join(t.TempDir(),"raw-transfer-floor.json")
 encodedTransfer,err:=transferFloor.Encoded()
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(transferPath,encodedTransfer,0600);err!=nil{t.Fatal(err)}
 if got,err:=ReadRawArchiveFloor(source,transferPath,true);err!=nil||got.SHA256!=transferFloor.SHA256{t.Fatal("raw transfer readback",err)}
 if _,err:=ReadBoundedRetirementRecord(source,transferPath);err==nil{t.Fatal("raw transfer masqueraded as full retirement")}
 if _,err:=PrepareRawArchiveFloor(ctx,source,&transferFloor,transfer,protectedReceipt);err==nil{t.Fatal("unfinished transfer deletion skipped")}
 r,ok,err:=PrepareBoundedRetirement(ctx,source,"",nil,verify)
 if err!=nil||!ok||len(r.Files())!=2||len(r.History.Edges)!=1||r.After()!=s.ProcessingCursor(){t.Fatalf("retirement plan: %t %v",ok,err)}
 // Preparing never removes working files.
 remaining,err:=RemainingBoundedRetirementFiles(source,r)
 if err!=nil||len(remaining)!=2{t.Fatal("raw/history missing",err)}
 if _,_,err:=PrepareBoundedRetirement(ctx,source,"",&r,verify);err==nil{t.Fatal("prior deletion bypassed")}
 path:=filepath.Join(t.TempDir(),"authority-floor.json")
 encoded,err:=r.Encoded();if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path,encoded,0600);err!=nil{t.Fatal(err)}
 got,err:=ReadBoundedRetirementRecord(source,path)
 if err!=nil||got.SHA256!=r.SHA256{t.Fatal("authority record readback",err)}
 bad:=r
 bad.Custody.SourceCustodySHA256=strings.Repeat("c",64)
 if _,err:=bad.Encoded();err==nil{t.Fatal("modified custody accepted")}
 for _,f:=range r.Files(){if err:=os.Remove(filepath.Join(source,f.Name));err!=nil{t.Fatal(err)}}
 if remaining,err:=RemainingBoundedRetirementFiles(source,r);err!=nil||len(remaining)!=0{t.Fatal("retirement replay",err)}
 if remaining,err:=RemainingRawArchiveFiles(source,transferFloor);err!=nil||len(remaining)!=0{t.Fatal("raw transfer deletion replay",err)}
 if _,err:=ReadRawArchiveFloor(source,transferPath,true);err!=nil{t.Fatal("raw transfer requires deleted original",err)}
 rawCapacity:=capturecapacity.Authority{Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 rawReopened,err:=OpenBoundedAccountedAtRawArchive(source,seed,DefaultMaxPendingBytes,rawCapacity,&transferFloor)
 if err!=nil||rawReopened.PendingBytes()!=0||rawReopened.CaptureCursor()!=s.CaptureCursor()||rawReopened.ProcessingCursor()!=s.ProcessingCursor(){t.Fatal("source archive restart",err)}
 if err:=rawReopened.AdoptCompletedRawArchiveCleanup(transferFloor);err!=nil||rawReopened.PendingBytes()!=0{t.Fatal("duplicate archive cleanup credit",err)}
 if _,err:=OpenBoundedSourceHistoryAtRawArchive(source,seed,rawCapacity,&transferFloor);err!=nil{t.Fatal("source archive history restart",err)}
 if err:=rawReopened.ReplayCommittedCheckpointReleases(func([]spool.ReleasedBatch)error{t.Fatal("archived source release republished");return nil});err!=nil{t.Fatal(err)}
 if r.ReclaimedRawPrefixBytes!=r.Custody.Group.RawBytes||r.ReclaimedRawPrefixBytes!=s.PendingBytes(){t.Fatal("raw byte commitment differs")}
 if err:=s.AdoptCompletedWorkingCleanup(r);err!=nil||s.PendingBytes()!=0{t.Fatal("live cleanup occupancy",err)}
 if err:=s.AdoptCompletedWorkingCleanup(r);err!=nil||s.PendingBytes()!=0{t.Fatal("duplicate live cleanup",err)}
 modified:=r;modified.ReclaimedRawPrefixBytes++
 if err:=s.AdoptCompletedWorkingCleanup(modified);err==nil{t.Fatal("modified cumulative bytes accepted")}
 if _,err:=ReadBoundedRetirementRecord(source,path);err!=nil{t.Fatal("authority witness depends on deleted raw",err)}
 if _,ok,err:=PrepareBoundedRetirement(ctx,source,"",&r,verify);err!=nil||ok{t.Fatal("duplicate retirement",err)}
 a:=capturecapacity.Authority{Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 reopened,err:=OpenBoundedAccountedAtRetirement(source,seed,DefaultMaxPendingBytes,a,&got)
 if err!=nil||reopened.CaptureCursor()!=r.After()||reopened.ProcessingCursor()!=r.After()||reopened.PendingBytes()!=0{t.Fatal("retired source restart",err)}
 if err:=reopened.ReplayCommittedCheckpointReleases(func([]spool.ReleasedBatch)error{t.Fatal("retired release republished");return nil});err!=nil{t.Fatal(err)}
 for _,readOnly:=range []bool{true,false}{
  h,err:=OpenBoundedDirectoryHistoryAtRetirement(source,seed,a,readOnly,&got)
  if err!=nil||h.readOnly!=readOnly||len(h.transitions)!=1{t.Fatal("retired directory history restart",err)}
 }
 if _,err:=OpenBoundedAccounted(source,seed,DefaultMaxPendingBytes,a);err==nil{t.Fatal("raw absence without authority floor accepted")}
 // Exercise the combined recovery traversal with a surviving native
 // interval, then with an artificial gap in its committed suffix.
 next:=exampleBatch(reopened.CaptureCursor(),200,300)
 raw,err=json.Marshal(next);if err!=nil{t.Fatal(err)}
 nextReceipt:=records.USNCustodyExclusionReceipt{Version:records.USNCustodyExclusionVersion,ObservedAt:next.ObservedAt,CaptureScopeID:next.ScopeID,JournalID:next.JournalID,VolumeIdentity:next.VolumeIdentity,StartUSN:next.StartUSN,NextUSN:next.NextUSN,OriginalReadSHA256:retentionHash(raw),RetainedBatchSHA256:retentionHash(raw),ExcludedRecordsSHA256:retentionHash(nil),OriginalRecordCount:len(next.Records),RetainedRecordCount:len(next.Records),Policy:records.USNCustodyExclusionNone}
 if err:=reopened.AppendNativeAttested(next,nextReceipt,seed.InitialState,retentionHash(seed.InitialState));err!=nil{t.Fatal(err)}
 again,err:=OpenBoundedAccountedAtRetirement(source,seed,DefaultMaxPendingBytes,a,&got)
 if err!=nil||again.CaptureCursor().NextUSN!="300"||again.ProcessingCursor()!=r.After(){t.Fatal("surviving suffix recovery",err)}
 if err:=os.Remove(filepath.Join(source,segmentNameMust("200")));err!=nil{t.Fatal(err)}
 if _,err:=OpenBoundedAccountedAtRetirement(source,seed,DefaultMaxPendingBytes,a,&got);err==nil{t.Fatal("missing surviving suffix accepted")}
}
