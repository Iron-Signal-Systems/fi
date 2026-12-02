// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usnbroker

import (
 "testing"
 "golang.org/x/sys/windows"
)

func TestIndependentBrokerRolesDoNotShareRawAuthority(t *testing.T){
 makeSID:=func(s string)*windows.SID{v,e:=windows.StringToSid(s);if e!=nil{t.Fatal(e)};return v}
 server:=makeSID("S-1-5-21-1-2-3-1001")
 governed:=makeSID("S-1-5-21-1-2-3-1002")
 source:=makeSID("S-1-5-21-1-2-3-1003")
 for _,tc:=range []struct{op uint16;want []*windows.SID}{
  {operationQuery,[]*windows.SID{source}},
  {operationRead,[]*windows.SID{source}},
  {operationAuditPolicy,[]*windows.SID{server}},
  {operationServerBaselineSACL,[]*windows.SID{server}},
  {operationSACL,[]*windows.SID{governed,server}},
  {operationContainment,[]*windows.SID{governed,source}},
  {65535,nil},
 }{
  got:=brokerOperationSIDs(tc.op,server,governed,source,true)
  if len(got)!=len(tc.want){t.Fatalf("operation %d: wrong role count",tc.op)}
  for i,w:=range tc.want{if got[i]!=w{t.Fatalf("operation %d: wrong role",tc.op)}}
 }
}


func TestDedicatedSecurityBrokerAuthority(t *testing.T){
 makeSID:=func(s string)*windows.SID{v,e:=windows.StringToSid(s);if e!=nil{t.Fatal(e)};return v}
 server:=makeSID("S-1-5-21-1-2-3-1001")
 governed:=makeSID("S-1-5-21-1-2-3-1002")
 source:=makeSID("S-1-5-21-1-2-3-1003")
 security:=makeSID("S-1-5-21-1-2-3-1004")
 for _,tc:=range []struct{op uint16;want bool}{
  {operationQuery,false},{operationRead,false},
  {operationAuditPolicy,true},{operationSACL,true},
  {operationContainment,true},{operationServerBaselineSACL,false},{65535,false},
 }{
  got:=brokerOperationSIDs(tc.op,server,governed,source,true,security)
  has:=false
  for _,sid:=range got{if sid==security{has=true}}
  if has!=tc.want{t.Fatalf("operation %d: incorrect Security grant",tc.op)}
 }
 got:=brokerOperationSIDs(operationAuditPolicy,server,governed,source,true,security)
 if len(got)!=1||got[0]!=security{t.Fatal("old collector retains Security policy authority")}
}
