// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "testing"
 "time"

 "golang.org/x/sys/windows/svc"
)

func independentUSNStatus(t *testing.T,statuses <-chan svc.Status,want svc.State){
 t.Helper()
 select{
 case s:=<-statuses:if s.State!=want{t.Fatalf("SCM state %v, want %v",s.State,want)}
 case <-time.After(3*time.Second):t.Fatal("SCM state timeout")
 }
}
func TestIndependentUSNEngineCanStopDuringNativeStartup(t *testing.T){
 statuses:=make(chan svc.Status,16);requests:=make(chan svc.ChangeRequest,2)
 entered:=make(chan struct{});joined:=make(chan struct{});done:=make(chan uint32,1)
 s:=fiIndependentUSNService{
  run:func(ctx context.Context,ready func())error{close(entered);<-ctx.Done();close(joined);return ctx.Err()},
  appendRecord:func(serviceRuntimeRecord)error{return nil},
 }
 go func(){_,code:=s.Execute(nil,requests,statuses);done<-code}()
 independentUSNStatus(t,statuses,svc.StartPending)
 select{case <-entered:case <-time.After(3*time.Second):t.Fatal("source not entered")}
 requests<-svc.ChangeRequest{Cmd:svc.Stop}
 independentUSNStatus(t,statuses,svc.StopPending)
 select{case code:=<-done:if code!=0{t.Fatal("clean stop failed")};case <-time.After(3*time.Second):t.Fatal("stop blocked")}
 select{case <-joined:default:t.Fatal("SCM stop did not join original source workers")}
}
func TestIndependentUSNEngineReadinessAndFailure(t *testing.T){
 statuses:=make(chan svc.Status,16);requests:=make(chan svc.ChangeRequest,2)
 allowFailure:=make(chan struct{});done:=make(chan uint32,1);diagnostics:=make(chan serviceRuntimeRecord,1)
 s:=fiIndependentUSNService{
  run:func(ctx context.Context,ready func())error{ready();<-allowFailure;return errors.New("fixture native source failed")},
  appendRecord:func(r serviceRuntimeRecord)error{diagnostics<-r;return nil},
 }
 go func(){_,code:=s.Execute(nil,requests,statuses);done<-code}()
 independentUSNStatus(t,statuses,svc.StartPending)
 independentUSNStatus(t,statuses,svc.Running)
 close(allowFailure)
 independentUSNStatus(t,statuses,svc.StopPending)
 select{case code:=<-done:if code==0{t.Fatal("failed source reported success")};case <-time.After(3*time.Second):t.Fatal("source failure blocked")}
 select{case r:=<-diagnostics:if r.RecordKind!="IndependentUSNEngineFailed"{t.Fatal("missing source-specific diagnosis")};default:t.Fatal("source failure not persisted")}
}
