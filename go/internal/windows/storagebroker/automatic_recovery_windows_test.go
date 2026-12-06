// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestAutomaticRecoveryAttemptsOncePerServiceAndStopsOnRepeat(t *testing.T){
 var s automaticRecoverySupervisor
 var calls,phases []string
 selectRole:=func(root string)(string,error){
  if root=="security"{return "FISecurityEngine",nil}
  return "FIUSNEngine",nil
 }
 recover:=func(ctx context.Context,root string)error{
  if _,ok:=ctx.Deadline();!ok{t.Fatal("unbounded automatic attempt")}
  calls=append(calls,root)
  return nil
 }
 report:=func(phase,root string,err error){phases=append(phases,phase)}
 for _,root:=range []string{"usn-a","security","usn-b","other"}{
  s.step(context.Background(),[]recoveryFaultEntry{{root,ficustody.RecoveryRoot}},selectRole,recover,report)
 }
 if !s.blocked||!reflect.DeepEqual(calls,[]string{"usn-a","security"})||!reflect.DeepEqual(phases,[]string{"started","completed","started","completed","operator-required"}){t.Fatal(calls,phases,s.blocked)}
}

func TestAutomaticRecoveryDoesNotRestartForUnsupportedFault(t *testing.T){
 for _,faults:=range [][]recoveryFaultEntry{
  {{"a",ficustody.RecoveryVolume}},
  {{"a",ficustody.RecoveryRoot},{"b",ficustody.RecoveryRoot}},
  {{"metadata",ficustody.RecoveryRoot}},
 }{
  var s automaticRecoverySupervisor
  reports:=0
  s.step(context.Background(),faults,func(string)(string,error){return "",ficustody.ErrAccountingAccess},func(context.Context,string)error{t.Fatal("unsupported recovery invoked");return nil},func(phase,root string,err error){if phase!="operator-required"||err==nil{t.Fatal(phase,err)};reports++})
  if !s.blocked||reports!=1{t.Fatal("unsupported fault not latched")}
 }
}

func TestAutomaticRecoveryFailureLatchesAndCancellationPreventsStart(t *testing.T){
 var s automaticRecoverySupervisor
 calls:=0
 selectRole:=func(string)(string,error){return "FICollector",nil}
 recover:=func(context.Context,string)error{calls++;return errors.New("fixture failure")}
 report:=func(string,string,error){}
 faults:=[]recoveryFaultEntry{{"a",ficustody.RecoveryRoot}}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 s.step(ctx,faults,selectRole,recover,report)
 if calls!=0||s.blocked{t.Fatal("canceled attempt started")}
 s.step(context.Background(),nil,selectRole,recover,report)
 s.step(context.Background(),faults,selectRole,recover,report)
 s.step(context.Background(),faults,selectRole,recover,report)
 if calls!=1||!s.blocked{t.Fatal("failed recovery retried",calls)}
}
