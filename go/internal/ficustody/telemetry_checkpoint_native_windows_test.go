// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import("testing";"golang.org/x/sys/windows")

func TestTelemetryStageAuthorityGrantIsNarrowAndNotInherited(t *testing.T){
 s:=independentACLFixture()
 acl,err:=telemetryCheckpointACL(s);if err!=nil{t.Fatal(err)}
 if !acl.Protected||acl.OwnerSID!=s.Sender{t.Fatal("stage owner differs")}
 count:=0
 for _,ace:=range acl.Entries{
  if ace.Flags!=0||ace.Mask&uint32(windows.WRITE_DAC|windows.WRITE_OWNER)!=0{t.Fatal("broadened file permission",ace)}
  if ace.SID==StorageAuthorityServiceSID{
   count++
   if ace.Mask!=uint32(windows.DELETE){t.Fatal("authority granted more than deletion",ace)}
  }
 }
 if count!=1{t.Fatal("missing narrow authority ACE")}
 parent,err:=IndependentParentACL(s,"",ACLSenderState);if err!=nil{t.Fatal(err)}
 for _,ace:=range parent.Entries{if ace.SID==StorageAuthorityServiceSID{t.Fatal("authority granted unrelated sender state mutation")}}
 for _,name:=range []string{"telemetry-fisender.state.stage","telemetry-fistorageauthority.state.stage","telemetry-figovernedobservationengine.state.stage"}{if !validTelemetryCheckpointStage(name){t.Fatal("exact stage rejected",name)}}
 for _,name:=range []string{"telemetry-fisender.state","telemetry-fisender.state.stage:ads","../telemetry-fisender.state.stage","telemetry-other.state.stage","sender.json.stage"}{if validTelemetryCheckpointStage(name){t.Fatal("foreign stage admitted",name)}}
}
