// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package telemetrybackend

import(
 "encoding/json"
 "reflect"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func telemetryPreparationFixture()(WindowsTelemetryCursor,WindowsTelemetryWindow,spool.CollectorIdentity,spool.ReplayLimits){
 now:=time.Date(2026,12,9,9,0,0,0,time.UTC)
 return WindowsTelemetryCursor{"epoch-a",5},WindowsTelemetryWindow{
  Epoch:"epoch-a",Oldest:10,Through:30,Complete:false,ObservedAt:now,
  Events:[]WindowsTelemetryEvent{{"FIStorageAuthority",12,now.Add(-time.Second),json.RawMessage(`{"used_bytes":9007199254740993}`)},{"FIStorageAuthority",20,now,json.RawMessage(`{"valid":false}`)}},
 },spool.CollectorIdentity{ExecutablePath:"fi-fixture",ExecutableSHA256:strings.Repeat("a",64)},spool.ReplayLimits{MaxBatchRecords:2,MaxRecordBytes:8192,TargetBatchBytes:16384}
}
func TestWindowsTelemetryPreparationDeterminismAndCoverage(t *testing.T){
 before,w,collector,limits:=telemetryPreparationFixture()
 p,err:=PrepareWindowsTelemetry("host.example","FIStorageAuthority",before,w,collector,limits)
 if err!=nil{t.Fatal(err)}
 if p.After.After!=20||len(p.Entries)!=3||p.Entries[0].Stream!="events"||p.Entries[0].Data["continuous"]!=false{t.Fatal("missing coverage boundary",p)}
 if !strings.Contains(string(p.Group.Records[1].Payload),"9007199254740993"){t.Fatal("integer precision lost")}
 a,err:=spool.ReplayGroupMembership(p.Group);if err!=nil{t.Fatal(err)}
 again,err:=PrepareWindowsTelemetry("host.example","FIStorageAuthority",before,w,collector,limits)
 if err!=nil||!reflect.DeepEqual(again,p){t.Fatal("retry changed preparation",err)}
 b,err:=spool.ReplayGroupMembership(again.Group);if err!=nil||!reflect.DeepEqual(a,b){t.Fatal("retry changed membership",err)}
 w.Complete=true
 p,err=PrepareWindowsTelemetry("host.example","FIStorageAuthority",before,w,collector,limits)
 if err!=nil||p.After.After!=30{t.Fatal("exhausted fixed window not checkpointable",err)}
 w.Events=nil
 p,err=PrepareWindowsTelemetry("host.example","FIStorageAuthority",WindowsTelemetryCursor{"epoch-a",20},w,collector,limits)
 if err!=nil||p.After.After!=30||len(p.Entries)!=0||len(p.Group.Records)!=0{t.Fatal("empty complete query invented evidence",err)}
}
func TestWindowsTelemetryRejectsInvalidContinuity(t *testing.T){
 before,w,collector,limits:=telemetryPreparationFixture()
 for _,change:=range []func(*WindowsTelemetryWindow){
  func(w *WindowsTelemetryWindow){w.Events[1].RecordID=w.Events[0].RecordID},
  func(w *WindowsTelemetryWindow){w.Events[0].Service="FISender"},
  func(w *WindowsTelemetryWindow){w.Events[0].Data=json.RawMessage(`{} {}`)},
  func(w *WindowsTelemetryWindow){w.Events[0].RecordID=w.Through+1},
 }{
  copyW:=w;copyW.Events=append([]WindowsTelemetryEvent(nil),w.Events...);change(&copyW)
  if _,err:=PrepareWindowsTelemetry("host.example","FIStorageAuthority",before,copyW,collector,limits);err==nil{t.Fatal("invalid window admitted")}
 }
 if _,err:=PrepareWindowsTelemetry("host.example","FIStorageAuthority",WindowsTelemetryCursor{"epoch-a",31},w,collector,limits);err==nil{t.Fatal("channel regression admitted without new epoch")}
 w.Epoch="epoch-b"
 p,err:=PrepareWindowsTelemetry("host.example","FIStorageAuthority",WindowsTelemetryCursor{"epoch-a",100},w,collector,limits)
 if err!=nil||p.After.Epoch!="epoch-b"||p.Entries[0].Data["reason"]!="channel_epoch_changed"{t.Fatal("reset not explicit",err)}
}
