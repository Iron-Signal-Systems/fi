// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usnbroker

import (
 "testing"
 "strings"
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


func TestFourProducerBrokerNativePipeDescriptor(t *testing.T){
 makeSID:=func(s string)*windows.SID{t.Helper();v,e:=windows.StringToSid(s);if e!=nil{t.Fatal(e)};return v}
 server:=makeSID("S-1-5-80-1-2-3-4-5")
 helper:=makeSID("S-1-5-80-6-7-8-9-10")
 governed:=makeSID("S-1-5-80-11-12-13-14-15")
 source:=makeSID("S-1-5-80-16-17-18-19-20")
 security:=makeSID("S-1-5-80-21-22-23-24-25")
 extra:=makeSID("S-1-5-80-26-27-28-29-30")
 for _,tc:=range []struct{name string;roles []*windows.SID;wantSecurity bool}{
  {"legacy",[]*windows.SID{nil,nil,nil},false},
  {"three",[]*windows.SID{governed,source,nil},false},
  {"four",[]*windows.SID{governed,source,security},true},
 }{
  t.Run(tc.name,func(t *testing.T){
   attr,err:=pipeSecurityAttributesForRoles(server,helper,tc.roles...)
   if err!=nil{t.Fatal(err)}
   descriptor:=attr.SecurityDescriptor.String()
   for _,sid:=range append([]*windows.SID{server,helper},tc.roles...){
    if sid!=nil&&!strings.Contains(descriptor,sid.String()){t.Fatalf("missing service SID %s",sid)}
   }
   if strings.Contains(descriptor,security.String())!=tc.wantSecurity{t.Fatal("Security pipe authority mismatch")}
   if strings.Contains(descriptor,extra.String()){t.Fatal("unreviewed role admitted")}
  })
 }
 if _,err:=pipeSecurityAttributesForRoles(server,helper,governed,source,security,extra);err==nil{t.Fatal("unreviewed fourth client admitted")}
 if _,err:=pipeSecurityAttributesForRoles(server,helper,governed,source,source);err==nil{t.Fatal("duplicate client admitted")}
 if _,err:=pipeSecurityAttributesForRoles(server,helper,governed,source,helper);err==nil{t.Fatal("shared helper role admitted")}
}

func TestConfiguredAuditWitnessOnlyBoundedUSNEngine(t *testing.T){
 makeSID:=func(s string)*windows.SID{v,e:=windows.StringToSid(s);if e!=nil{t.Fatal(e)};return v}
 server,governed,source,security:=makeSID("S-1-5-21-1-2-3-1001"),makeSID("S-1-5-21-1-2-3-1002"),makeSID("S-1-5-21-1-2-3-1003"),makeSID("S-1-5-21-1-2-3-1004")
 for _,separate:=range []bool{false,true}{
  if got:=brokerOperationSIDs(operationConfiguredAuditWitness,server,governed,source,separate);len(got)!=0{t.Fatal("legacy role received configured audit authority")}
 }
 got:=brokerOperationSIDs(operationConfiguredAuditWitness,server,governed,source,true,security)
 if len(got)!=1||got[0]!=source{t.Fatal("configured audit witness authority not exclusive")}
}
