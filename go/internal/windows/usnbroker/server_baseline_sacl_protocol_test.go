// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usnbroker

import (
 "bytes"
 "encoding/binary"
 "testing"
)

func TestFIv1ServerBaselineSACLRoundTripRequiresRunAndSource(t *testing.T){
 want:=request{Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,
  BaselineScopeID:"volume-abc123",BaselineRunID:"20261130T134133.987297700Z-464fb733",
  FileReferenceNumber:123456,SequenceNumber:19}
 var b bytes.Buffer
 if err:=writeRequest(&b,want);err!=nil{t.Fatal(err)}
 got,err:=readRequest(&b)
 if err!=nil||got!=want{t.Fatalf("round trip %+v expected %+v, err=%v",got,want,err)}
}
func TestFIv1BaselineBrokerCannotReinterpretGovernedSACLOrUSN(t *testing.T){
 for _,op:=range []uint16{operationQuery,operationRead,operationSACL,operationContainment,operationAuditPolicy}{
  var b bytes.Buffer
  err:=writeRequest(&b,request{Operation:op,GovernedRoot:`G:\FI-Test`,
   BaselineScopeID:"volume-any",BaselineRunID:"run-any"})
  if err==nil{t.Fatalf("existing operation %d accepted forged baseline scope",op)}
 }
}
func TestFIv1BaselineBrokerRejectsMissingOrUnsafeRunIdentities(t *testing.T){
 values:=[]request{
  {Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,BaselineScopeID:"",BaselineRunID:"run"},
  {Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,BaselineScopeID:"volume-a",BaselineRunID:""},
  {Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,BaselineScopeID:"volume-a",BaselineRunID:"../escape"},
  {Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,BaselineScopeID:"volume-a",BaselineRunID:"run\\escape"},
  {Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,BaselineScopeID:"volume-a",BaselineRunID:"run\x00x"},
  {Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,BaselineScopeID:"volume-a",BaselineRunID:"run",FileReferenceNumber:1<<48},
  {Operation:operationServerBaselineSACL,GovernedRoot:"G:\x00C:\\",BaselineScopeID:"volume-a",BaselineRunID:"run"},
 }
 for i,v:=range values{
  var b bytes.Buffer
  if err:=writeRequest(&b,v);err==nil{t.Fatalf("unsafe baseline authority %d accepted: %+v",i,v)}
 }
}
func TestFIv1BaselineBrokerRejectsTamperedReservedFields(t *testing.T){
 var b bytes.Buffer
 req:=request{Operation:operationServerBaselineSACL,GovernedRoot:`G:\`,
  BaselineScopeID:"volume-test",BaselineRunID:"run-1",FileReferenceNumber:33}
 if err:=writeRequest(&b,req);err!=nil{t.Fatal(err)}
 original:=b.Bytes()
 for _,bad:=range []func([]byte){
  func(p []byte){binary.LittleEndian.PutUint32(p[20:24],0x10000)},
  func(p []byte){binary.LittleEndian.PutUint64(p[12:20],1<<48)},
 }{
  changed:=append([]byte(nil),original...)
  bad(changed)
  if _,err:=readRequest(bytes.NewReader(changed));err==nil{t.Fatal("accepted tampered privileged SACL request")}
 }
}
