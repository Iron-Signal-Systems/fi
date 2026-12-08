// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package servicediag

import("strings";"testing";"time")
func TestBoundedServiceDiagnosticIdentityAndWindow(t *testing.T){
 now:=time.Date(2026,12,4,10,0,0,0,time.UTC)
 raw:=`<Event><System><Provider Name="FICollector"/><EventID>7101</EventID><TimeCreated SystemTime="2026-12-04T10:00:00Z"/></System><EventData><Data>FI bounded service failure: native admission denied</Data></EventData></Event>`
 if got,ok:=decodeFailure(raw,"FICollector",now.Add(-time.Second),now);!ok||got!="native admission denied"{t.Fatalf("missing failure %q %t",got,ok)}
 if _,ok:=decodeFailure(raw,"FISender",now.Add(-time.Second),now);ok{t.Fatal("foreign service accepted")}
 if _,ok:=decodeFailure(raw,"FICollector",now.Add(time.Second),now);ok{t.Fatal("stale failure accepted")}
 if len(message(strings.Repeat("a",maxMessage*2)))>maxMessage+len(prefix){t.Fatal("unbounded diagnostic")}
}

func TestDedicatedGovernedObservationDiagnosticSupported(t *testing.T) {
 if !Supported("FIGovernedObservationEngine"){t.Fatal("dedicated governed observation diagnostics rejected")}
 if Supported("FIGovernedObservationEngineOther"){t.Fatal("foreign event source accepted")}
 now:=time.Date(2026,12,4,10,0,0,0,time.UTC)
 raw:=`<Event><System><Provider Name="FIGovernedObservationEngine"/><EventID>7101</EventID><TimeCreated SystemTime="2026-12-04T10:00:00Z"/></System><EventData><Data>FI bounded service failure: observation failure</Data></EventData></Event>`
 if got,ok:=decodeFailure(raw,"FIGovernedObservationEngine",now.Add(-time.Second),now);!ok||got!="observation failure"{t.Fatalf("missing observation diagnostic %q %t",got,ok)}
}


func TestOperationalEventBoundedIdentityAndExactRecordOrder(t *testing.T){
 now:=time.Date(2026,12,8,10,0,0,0,time.UTC)
 raw:=`<Event><System><Provider Name="FIStorageAuthority"/><EventID>7104</EventID><EventRecordID>91</EventRecordID><TimeCreated SystemTime="2026-12-08T10:00:00Z"/></System><EventData><Data>{"valid":true}</Data></EventData></Event>`
 e,err:=decodeOperationalEvent(raw,"FIStorageAuthority",90,now)
 if err!=nil||e.RecordID!=91||string(e.Data)!=`{"valid":true}`||!e.ObservedAt.Equal(now){t.Fatal("valid native sample denied",e,err)}
 for _,bad:=range []string{
  strings.Replace(raw,"7104","7101",1),
  strings.Replace(raw,"FIStorageAuthority","FICollector",1),
  strings.Replace(raw,">91<",">90<",1),
  strings.Replace(raw,`{"valid":true}`,`null`,1),
  strings.Replace(raw,`{"valid":true}`,`{"bad":}`,1),
 }{
  if _,err:=decodeOperationalEvent(bad,"FIStorageAuthority",90,now);err==nil{t.Fatal("invalid event admitted",bad)}
 }
}
