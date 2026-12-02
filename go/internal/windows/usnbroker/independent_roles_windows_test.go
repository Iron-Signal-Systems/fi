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
