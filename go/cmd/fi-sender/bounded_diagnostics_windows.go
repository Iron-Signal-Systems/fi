// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "fmt"
 "os"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
)

type senderDiagnosticKey struct{lane,stage string}
type senderRetryDiagnostic struct{
 First,Last,Emitted time.Time
 Count,Reported uint64
 Reason string
}
type senderRuntimeDiagnostics struct{
 pending map[senderDiagnosticKey]senderRetryDiagnostic
 completions map[string]uint64
 lastSample map[string]time.Time
}
func newSenderRuntimeDiagnostics()*senderRuntimeDiagnostics{
 return &senderRuntimeDiagnostics{pending:map[senderDiagnosticKey]senderRetryDiagnostic{},completions:map[string]uint64{},lastSample:map[string]time.Time{}}
}
func(d *senderRuntimeDiagnostics)emit(key senderDiagnosticKey,r senderRetryDiagnostic,phase string){
 reason:=fmt.Sprintf("FI bounded sender %s %s phase=%s count=%d first=%s last=%s: %s",key.lane,key.stage,phase,r.Count,r.First.UTC().Format(time.RFC3339Nano),r.Last.UTC().Format(time.RFC3339Nano),r.Reason)
 _=servicediag.ReportRuntimeFailure("FISender",reason)
 _,_=fmt.Fprintln(os.Stderr,reason)
}
func(d *senderRuntimeDiagnostics)report(lane,stage string,err error){
 now:=time.Now()
 key:=senderDiagnosticKey{lane,stage}
 reason:=fmt.Sprint(err)
 switch stage{case "delivery","recovery delivery","rollover backpressure":
  r:=d.pending[key]
  if r.Count==0{r.First=now}
  r.Last=now;r.Count++;r.Reason=reason
  if r.Reported==0||now.Sub(r.Emitted)>=30*time.Second{
   d.emit(key,r,"retry")
   r.Emitted=now;r.Reported=r.Count
  }
  d.pending[key]=r
 default:
  d.emit(key,senderRetryDiagnostic{First:now,Last:now,Count:1,Reason:reason},"terminal")
 }
}
func(d *senderRuntimeDiagnostics)progress(lane,stage string){
 now:=time.Now()
 for k,r:=range d.pending{
  if k.lane!=lane{continue}
  if stage=="rollover"&&k.stage!="rollover backpressure"{continue}
  if stage=="reclaimed"&&k.stage=="rollover backpressure"{continue}
  _=servicediag.ReportRecovery("FISender",fmt.Sprintf("FI sender %s %s recovered attempts=%d first=%s last=%s",k.lane,k.stage,r.Count,r.First.UTC().Format(time.RFC3339Nano),r.Last.UTC().Format(time.RFC3339Nano)))
  delete(d.pending,k)
 }
 if stage!="reclaimed"{return}
 d.completions[lane]++
 if now.Sub(d.lastSample[lane])<30*time.Second{return}
 d.lastSample[lane]=now
 _=servicediag.ReportOperationalSample("FISender",struct{Version,Lane string;At time.Time;ReclaimedGenerations uint64}{"fi-local-sender-health/1",lane,now.UTC(),d.completions[lane]})
}
// Called only after the scheduler has joined all callback owners.
func(d *senderRuntimeDiagnostics)flush(){
 for k,r:=range d.pending{
  if r.Count!=r.Reported{d.emit(k,r,"shutdown-summary")}
 }
 for lane,n:=range d.completions{
  _=servicediag.ReportOperationalSample("FISender",struct{Version,Lane string;At time.Time;ReclaimedGenerations uint64}{"fi-local-sender-health/1",lane,time.Now().UTC(),n})
 }
}
