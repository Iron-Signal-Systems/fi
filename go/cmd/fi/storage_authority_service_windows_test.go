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

func nextStorageStatus(t *testing.T,ch <-chan svc.Status,want svc.State){
 t.Helper()
 select{
 case s:=<-ch:if s.State!=want{t.Fatalf("status %v want %v",s.State,want)}
 case <-time.After(5*time.Second):t.Fatal("storage authority service status timeout")
 }
}
func TestStorageAuthorityLifecycleWaitsForReady(t *testing.T){
 entered:=make(chan struct{})
 release:=make(chan struct{})
 s:=&fiStorageAuthorityService{run:func(ctx context.Context,ready func())error{
  close(entered)
  select{case <-ctx.Done():return ctx.Err();case <-release:}
  ready()
  <-ctx.Done();return nil
 }}
 req:=make(chan svc.ChangeRequest,1)
 statuses:=make(chan svc.Status,8)
 result:=make(chan uint32,1)
 go func(){_,code:=s.Execute(nil,req,statuses);result<-code}()
 nextStorageStatus(t,statuses,svc.StartPending)
 <-entered
 select{case v:=<-statuses:t.Fatalf("premature ready: %+v",v);default:}
 close(release)
 nextStorageStatus(t,statuses,svc.Running)
 req<-svc.ChangeRequest{Cmd:svc.Stop}
 nextStorageStatus(t,statuses,svc.StopPending)
 select{case code:=<-result:if code!=0{t.Fatal(code)};case <-time.After(5*time.Second):t.Fatal("stop timeout")}
}
func TestStorageAuthorityStartupFailureNeverRuns(t *testing.T){
 s:=&fiStorageAuthorityService{run:func(context.Context,func())error{return errors.New("inventory failed")}}
 statuses:=make(chan svc.Status,8)
 _,code:=s.Execute(nil,make(chan svc.ChangeRequest),statuses)
 if code==0{t.Fatal("startup failure reported success")}
 nextStorageStatus(t,statuses,svc.StartPending)
 nextStorageStatus(t,statuses,svc.StopPending)
 select{case v:=<-statuses:t.Fatalf("unexpected status %+v",v);default:}
}
