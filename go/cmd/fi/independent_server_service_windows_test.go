// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "testing"
 "time"
)

func TestIndependentServerLaneFailureDoesNotCancelPeer(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 failure:=errors.New("baseline interrupted")
 reported:=make(chan serviceRuntimeRecord,1)
 peer:=make(chan string,2)
 ready:=make(chan struct{})
 done:=make(chan error,1)
 wait:=func(name string)func(context.Context)error{return func(ctx context.Context)error{
  peer<-name
  <-ctx.Done()
  return nil
 }}
 go func(){done<-superviseIndependentServerLanes(ctx,[]independentServerLane{
  {"baseline",func(context.Context)error{return failure}},
  {"supporting",wait("supporting")},
  {"security",wait("security")},
 },func(r serviceRuntimeRecord)error{reported<-r;return nil},func(){close(ready)})}()
 timeout:=time.After(5*time.Second)
 for i:=0;i<2;i++{select{case <-peer:case <-timeout:t.Fatal("peer did not start")}}
 select{case <-ready:case <-timeout:t.Fatal("server readiness blocked")}
 select{case <-reported:case <-timeout:t.Fatal("failure not retained")}
 select{case err:=<-done:t.Fatalf("failed peer stopped service: %v",err);default:}
 cancel()
 select{case err:=<-done:if !errors.Is(err,failure){t.Fatal("failure lost")};case <-time.After(5*time.Second):t.Fatal("shutdown did not join peers")}
}
