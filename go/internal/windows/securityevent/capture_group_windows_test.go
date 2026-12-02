// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package securityevent

import(
 "fmt"
 "os"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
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
 if err:=p.recover();err!=nil{t.Fatal(err)}
 if calls!=1||p.Cursor()!=v.After{t.Fatal("group release did not commit exact cursor")}
 if err:=p.clearCompletedGroup();err!=nil{t.Fatal(err)}
 if _,err:=os.Stat(p.groupStagePath());!os.IsNotExist(err){t.Fatal("completed group not retired")}
}
