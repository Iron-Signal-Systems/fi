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
func TestBoundedSenderLifecycleWaitsForSharedAdmission(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 req:=make(chan svc.ChangeRequest,1)
 status:=make(chan svc.Status,8)
 entered,release:=make(chan struct{}),make(chan struct{})
 done:=make(chan error,1)
 go func(){done<-executeBoundedSenderLifecycle(ctx,cancel,req,status,func(ctx context.Context,ready func())error{
  close(entered)
  select{case <-ctx.Done():return nil;case <-release:}
  ready()
  <-ctx.Done()
  return nil
 })}()
 select{case <-entered:case <-time.After(5*time.Second):t.Fatal("runtime not entered")}
 req<-svc.ChangeRequest{Cmd:svc.Interrogate}
 if s:=receiveSenderServiceStatus(t,status);s.State!=svc.StartPending{t.Fatalf("premature readiness: %+v",s)}
 close(release)
 if s:=receiveSenderServiceStatus(t,status);s.State!=svc.Running{t.Fatalf("readiness: %+v",s)}
 req<-svc.ChangeRequest{Cmd:svc.Stop}
 if s:=receiveSenderServiceStatus(t,status);s.State!=svc.StopPending{t.Fatalf("stop: %+v",s)}
 select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-time.After(5*time.Second):t.Fatal("stop did not join runtime")}
}
func TestBoundedSenderLifecycleFailureNeverReportsRunning(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 statuses:=make(chan svc.Status,8)
 want:=errors.New("authority denied")
 err:=executeBoundedSenderLifecycle(ctx,cancel,make(chan svc.ChangeRequest),statuses,func(context.Context,func())error{return want})
 if !errors.Is(err,want){t.Fatal(err)}
 if s:=receiveSenderServiceStatus(t,statuses);s.State!=svc.StopPending{t.Fatalf("failure: %+v",s)}
 select{case s:=<-statuses:t.Fatalf("unexpected status %+v",s);default:}
}
