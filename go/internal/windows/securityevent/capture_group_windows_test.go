// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package securityevent

import (
 "context"
 "fmt"
 "os"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestFrozenSecurityGroupConservesRawBoundariesAndRelease(t *testing.T){
 store,path:=captureProcessingFixture(t)
 for i:=2;i<=20;i++{
  b:=securitycapture.Batch{BookmarkXML:fmt.Sprintf("<BookmarkList><Bookmark Channel=\"Security\" RecordId=\"%d\" IsCurrent=\"true\"/></BookmarkList>",i),
   Events:[]securitycapture.Event{{RawXML:fmt.Sprintf("<Event><System><Channel>Security</Channel><EventRecordID>%d</EventRecordID></System></Event>",i),CapturedUTC:time.Now().UTC()}}}
  if err:=store.Append(b);err!=nil{t.Fatal(err)}
 }
 calls:=0
 p,err:=openCaptureProcessor(store,path,true,func([]spool.ReleasedBatch)error{calls++;return nil},true)
 if err!=nil{t.Fatal(err)}
 policy:=records.WindowsSecurityAuditPolicyObservation{SubcategoryGUID:"fixture",AuditingInformation:"0"}
 v:=capturedGroupStage{Version:capturedGroupVersion,Before:p.Cursor(),After:p.Cursor(),
  ScopeID:"security",WrittenAt:"2026-12-02T00:00:00.000000000Z",
  Collector:spool.CollectorIdentity{ExecutablePath:"fi-test",ExecutableSHA256:strings.Repeat("a",64)},
  Limits:spool.ReplayLimits{MaxBatchRecords:100,MaxRecordBytes:4096,TargetBatchBytes:32768},
  Coverage:records.WindowsSecurityCoverageObservation{ObservedAt:"2026-12-02T00:00:00.000000000Z",CollectionMethod:CollectionMethod,
   FileSystemPolicy:policy,HandleManipulationPolicy:policy,DetailedFileSharePolicy:policy,AuditPolicyChangePolicy:policy,
   Status:records.WindowsSecurityCoveragePartial}}
 for i:=0;i<20;i++{
  seg,next,ok,err:=store.ReadNext(v.After)
  if err!=nil||!ok{t.Fatalf("source %v %v",ok,err)}
  v.Segments=append(v.Segments,PreparedSecuritySegment{Sequence:seg.Sequence,RawSHA256:seg.SHA256,BookmarkXML:seg.Batch.BookmarkXML,SourceMatchingEvents:1,IgnoredEvents:1})
  v.After=next
 }
 fitted,err:=fitSecurityProcessingGroup(v,func()[]securitycapture.Cursor{
  var ends []securitycapture.Cursor
  cursor:=v.Before
  for range v.Segments{
   _,next,ok,err:=store.ReadNext(cursor)
   if err!=nil||!ok{t.Fatalf("fixture boundary: %v %v",ok,err)}
   ends=append(ends,next);cursor=next
  }
  return ends
 }(),200<<20)
 if err!=nil||fitted.After!=v.After||len(fitted.Segments)!=len(v.Segments){t.Fatalf("ordinary group did not fit: %v",err)}
 if ok,err:=securityGroupFits(v,1);err!=nil||ok{t.Fatalf("undersized budget accepted: %v %v",ok,err)}
 var ends []securitycapture.Cursor
 cursor:=v.Before
 for range v.Segments{_,next,ok,err:=store.ReadNext(cursor);if err!=nil||!ok{t.Fatal(err)};ends=append(ends,next);cursor=next}
 var sizes []int
 small,_,_,err:=admitSecurityCandidate(context.Background(),v,ends,true,func(_ context.Context,c capturedGroupStage,_ spool.ReplayGroup,fresh bool)([]spool.ReleasedBatch,error){
  if !fresh{t.Fatal("fresh candidate changed mode")}
  sizes=append(sizes,len(c.Segments))
  if len(c.Segments)>5{return nil,ficustody.ErrWorkingCapacity}
  return nil,nil
 })
 if err!=nil||len(sizes)!=3||sizes[0]!=20||sizes[1]!=10||sizes[2]!=5||small.After!=ends[4]||len(v.Segments)!=20{t.Fatal("candidate was not reduced exactly",sizes,err)}
 callsFrozen:=0
 _,_,_,err=admitSecurityCandidate(context.Background(),v,nil,false,func(_ context.Context,c capturedGroupStage,_ spool.ReplayGroup,_ bool)([]spool.ReleasedBatch,error){callsFrozen++;return nil,ficustody.ErrWorkingCapacity})
 if err!=ficustody.ErrWorkingCapacity||callsFrozen!=1{t.Fatal("frozen group was repartitioned",err)}
 g,selected,err:=v.replay()
 if err!=nil||selected!=0||len(g.Records)!=1{t.Fatalf("group coverage count: %v %v",selected,err)}
 members,err:=spool.ReplayGroupMembership(g)
 if err!=nil{t.Fatal(err)}
 if err:=writeCaptureProcessingBounded(p.groupStagePath(),v,capturedStageLimit);err!=nil{t.Fatal(err)}
 tx:=captureProcessingTransaction{Version:captureProcessingVersion,Before:p.current,
  After:captureProcessingCheckpoint{captureProcessingVersion,p.current.AnchorSHA256,v.After},Members:members,GroupSegments:20}
 bad:=tx;bad.GroupSegments=19
 if err:=p.validateTransaction(bad);err==nil{t.Fatal("truncated source group accepted")}
 bad=tx;bad.Members=append([]spool.ReleasedBatch(nil),members...);bad.Members[0].DataSHA256=strings.Repeat("b",64)
 if err:=p.verifyFrozenGroupRelease(bad);err==nil{t.Fatal("tampered membership accepted")}
 if err:=writeCaptureProcessing(p.pending(),tx);err!=nil{t.Fatal(err)}
 if files,err:=CompletedProcessingArtifacts(path,store.InitialCursor());err!=nil||len(files)!=0{t.Fatalf("uncommitted group eligible: %v %v",files,err)}
 if err:=p.recover();err!=nil{t.Fatal(err)}
 if calls!=1||p.Cursor()!=v.After{t.Fatal("group release did not commit exact cursor")}
 receipt,err:=p.ReadRetentionReceipt(v.After.Sequence)
 if err!=nil||receipt.Before!=v.Before||receipt.After!=v.After||len(receipt.Segments)!=20||len(receipt.Members)!=len(members){
  t.Fatalf("missing exact retention receipt: %+v %v",receipt,err)
 }
 for _,seg:=range receipt.Segments{if seg.SelectedEvents!=0||seg.IgnoredEvents!=1{t.Fatal("selection counts lost")}}
 // A completed group is eligible only with the exact receipt and pending
 // membership. Simulate authority retirement interrupted after pending.
 if err:=writeCaptureProcessing(p.pending(),tx);err!=nil{t.Fatal(err)}
 files,err:=CompletedProcessingArtifacts(path,store.InitialCursor())
 if err!=nil||len(files)!=2||!strings.HasSuffix(files[0].Name,".pending")||!strings.HasSuffix(files[1].Name,".group")||files[0].Bytes==0||files[1].Bytes==0{t.Fatalf("completed artifacts: %+v %v",files,err)}
 bad=tx;bad.Selected=1
 if err:=writeCaptureProcessing(p.pending(),bad);err!=nil{t.Fatal(err)}
 if _,err:=CompletedProcessingArtifacts(path,store.InitialCursor());err==nil{t.Fatal("tampered pending eligible")}
 if err:=writeCaptureProcessing(p.pending(),tx);err!=nil{t.Fatal(err)}
 if err:=os.Remove(p.pending());err!=nil{t.Fatal(err)}
 files,err=CompletedProcessingArtifacts(path,store.InitialCursor())
 if err!=nil||len(files)!=1||!strings.HasSuffix(files[0].Name,".group"){t.Fatalf("interrupted cleanup: %+v %v",files,err)}
 // The bounded producer must not reissue the completed release while
 // the authority is waiting to retire the pending transaction.
 if err:=writeCaptureProcessing(p.pending(),tx);err!=nil{t.Fatal(err)}
 p.capacity=&capturecapacity.Authority{Reserve:func(uint64)(func(uint64)error,error){t.Fatal("completed receipt reserved again");return nil,nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 beforeCalls:=calls
 if err:=p.recover();err!=nil{t.Fatal(err)}
 if calls!=beforeCalls{t.Fatal("completed release issued again")}
 if _,err:=os.Stat(p.pending());err!=nil{t.Fatal("producer removed authority-owned pending")}
 p.capacity=nil
 if err:=p.recover();err!=nil{t.Fatal(err)}
 replay,err:=p.ReadRetentionReceipt(v.After.Sequence)
 if err!=nil||replay.SHA256!=receipt.SHA256{t.Fatal("retention receipt replay changed")}
 if err:=p.clearCompletedGroup();err!=nil{t.Fatal(err)}
 if _,err:=os.Stat(p.groupStagePath());!os.IsNotExist(err){t.Fatal("completed group not retired")}
 reopened,err:=openCaptureProcessor(store,path,false,func([]spool.ReleasedBatch)error{return nil},true)
 if err!=nil{t.Fatal(err)}
 if _,err:=reopened.ReadRetentionReceipt(v.After.Sequence);err!=nil{t.Fatal(err)}
 // A newer pending transaction may block its own raw interval only.
 // The older group remains eligible for sender-custody verification.
 if err:=store.Append(securitycapture.Batch{BookmarkXML:"<BookmarkList><Bookmark Channel=\"Security\" RecordId=\"21\" IsCurrent=\"true\"/></BookmarkList>",Events:[]securitycapture.Event{{RawXML:"<Event><System><Channel>Security</Channel><EventRecordID>21</EventRecordID></System></Event>",CapturedUTC:time.Now().UTC()}}});err!=nil{t.Fatal(err)}
 later:=captureProcessingTransaction{Version:captureProcessingVersion,Before:reopened.current,After:captureProcessingCheckpoint{captureProcessingVersion,reopened.current.AnchorSHA256,store.Cursor()},Members:members,GroupSegments:1}
 if err:=writeCaptureProcessing(reopened.pending(),later);err!=nil{t.Fatal(err)}
 got,ok,err:=NextWorkingCleanupReceipt(path,store.InitialCursor(),store.InitialCursor())
 if err!=nil||!ok||got.SHA256!=receipt.SHA256{t.Fatalf("older receipt blocked by later pending: %v %v",ok,err)}
 if err:=writeCaptureProcessing(path,later.After);err!=nil{t.Fatal(err)}
 got,ok,err=NextWorkingCleanupReceipt(path,store.InitialCursor(),store.InitialCursor())
 if err!=nil||!ok||got.SHA256!=receipt.SHA256{t.Fatalf("older receipt blocked after later checkpoint: %v %v",ok,err)}
 if _,ok,err:=NextWorkingCleanupReceipt(path,store.InitialCursor(),later.Before.Cursor);err!=nil||ok{t.Fatalf("pending interval eligible: %v %v",ok,err)}
 later.Before.Cursor.SHA256=strings.Repeat("b",64)
 if err:=writeCaptureProcessing(reopened.pending(),later);err!=nil{t.Fatal(err)}
 if _,_,err:=NextWorkingCleanupReceipt(path,store.InitialCursor(),store.InitialCursor());err==nil{t.Fatal("incorrect pending boundary accepted")}
 if err:=os.Remove(reopened.pending());err!=nil{t.Fatal(err)}
 if err:=writeCaptureProcessing(path,reopened.current);err!=nil{t.Fatal(err)}
 receipt.Segments[0].IgnoredEvents=0
 if err:=writeCaptureProcessing(reopened.retentionPath(v.After.Sequence),receipt);err!=nil{t.Fatal(err)}
 if _,err:=reopened.ReadRetentionReceipt(v.After.Sequence);err==nil{t.Fatal("changed retention receipt accepted")}
}
