// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
 "context"
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func TestConfiguredSelfReadPreservesSuspiciousAndUnresolvedActivity(t *testing.T){
 c:=config.Config{Storage:config.StorageSettings{InstallRoot:`C:\Program Files\FI`,IndependentWriters:config.IndependentWriterSettings{
 Server:"S-1-5-21-111-222-333-1001",Governed:"S-1-5-21-111-222-333-1002",USN:"S-1-5-21-111-222-333-1003",Sender:"S-1-5-21-111-222-333-1004",Security:"S-1-5-21-111-222-333-1005",
 }}}
 ctx:=WithConfiguredSelfReads(context.Background(),c)
 base:=records.WindowsSecurityEventObservation{EventID:"4663",AuditResult:records.WindowsSecurityAuditSuccess,ObjectType:"File",ObjectName:`G:\FI-Test\file.txt`,SubjectUserSID:c.Storage.IndependentWriters.Governed,ProcessName:`C:\Program Files\FI\fi-governed-root-collector.exe`,AccessMask:"0x120089"}
 if !configuredSelfRead(ctx,base){t.Fatal("routine governed read was not excluded")}
 for _,tc:=range []struct{name string;mutate func(*records.WindowsSecurityEventObservation)}{
  {"foreign SID",func(v *records.WindowsSecurityEventObservation){v.SubjectUserSID="S-1-5-21-111-222-333-2000"}},
  {"foreign image",func(v *records.WindowsSecurityEventObservation){v.ProcessName=`C:\Temp\fi-governed-root-collector.exe`}},
  {"wrong role",func(v *records.WindowsSecurityEventObservation){v.SubjectUserSID=c.Storage.IndependentWriters.Sender}},
  {"write",func(v *records.WindowsSecurityEventObservation){v.AccessMask="0x2"}},
  {"delete",func(v *records.WindowsSecurityEventObservation){v.AccessMask="0x10000"}},
  {"DACL",func(v *records.WindowsSecurityEventObservation){v.AccessMask="0x40000"}},
  {"SACL",func(v *records.WindowsSecurityEventObservation){v.AccessMask="0x1000000"}},
  {"failure",func(v *records.WindowsSecurityEventObservation){v.AuditResult=records.WindowsSecurityAuditFailure}},
  {"unresolved delete",func(v *records.WindowsSecurityEventObservation){v.EventID="4660"}},
  {"policy change",func(v *records.WindowsSecurityEventObservation){v.EventID="4719"}},
  {"unknown rights",func(v *records.WindowsSecurityEventObservation){v.AccessMask="unknown"}},
 }{
  t.Run(tc.name,func(t *testing.T){v:=base;tc.mutate(&v);if configuredSelfRead(ctx,v){t.Fatal("unexpected evidence suppression")}})
 }
 if configuredSelfRead(context.Background(),base){t.Fatal("missing config authorized exclusion")}
}
