// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "context"
 "errors"
 "strings"
 "testing"
 "time"
)
func TestDownstreamSourceFailureDoesNotStopRawCapture(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 exits:=make(chan serviceUSNSourceWorkerExit,2)
 records:=make(chan serviceRuntimeRecord,2)
 done:=make(chan error,1)
 go func(){
  done<-superviseUSNSourceLanes(ctx,2,exits,func(r serviceRuntimeRecord)error{
   records<-r
   return nil
  })
 }()
 exits<-serviceUSNSourceWorkerExit{
  Name:"USNScopedProcessing",ScopeID:"volume1",Err:errors.New("processing failure")}
 select{
 case record:=<-records:
  if record.RecordKind!="USNSourceLaneStopped"||
   !strings.Contains(record.Error,"USNScopedProcessing"){
   t.Fatalf("downstream lane failure was not recorded: %+v",record)
  }
 case <-time.After(time.Second):t.Fatal("no downstream failure record")
 }
 select{
 case err:=<-done:t.Fatalf("downstream stopped raw capture: %v",err)
 case <-time.After(25*time.Millisecond):
 }
 cancel()
 exits<-serviceUSNSourceWorkerExit{Name:"USNRawCapture",ScopeID:"volume1"}
 select{
 case err:=<-done:if err!=nil{t.Fatal(err)}
 case <-time.After(time.Second):t.Fatal("source supervisor did not honor shutdown")
 }
}
func TestEverySourceLaneStoppedFailsClosed(t *testing.T){
 exits:=make(chan serviceUSNSourceWorkerExit,2)
 exits<-serviceUSNSourceWorkerExit{Name:"USNRawCapture",ScopeID:"volume1",Err:errors.New("journal continuity gap")}
 exits<-serviceUSNSourceWorkerExit{Name:"IndependentNTFSObservation",ScopeID:"volume1",Err:errors.New("observation unavailable")}
 n:=0
 err:=superviseUSNSourceLanes(context.Background(),2,exits,
  func(serviceRuntimeRecord)error{n++;return nil})
 if err==nil||n!=2{t.Fatalf("source failure was hidden: %v events=%d",err,n)}
}

func TestFIv1StoppedRawVolumeRemainsReportedWhileOtherSourceRuns(t *testing.T) {
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    exits:=make(chan serviceUSNSourceWorkerExit,2)
    records:=make(chan serviceRuntimeRecord,16)
    done:=make(chan error,1)
    go func(){
        done<-superviseUSNSourceLanesWithHeartbeat(
            ctx,2,exits,func(r serviceRuntimeRecord)error{
                records<-r
                return nil
            },5*time.Millisecond)
    }()
    exits<-serviceUSNSourceWorkerExit{
        Name:"USNRawCapture",ScopeID:"volume-C",Err:errors.New("irrecoverable native journal gap"),
    }
    sawStop,sawHeartbeat:=false,false
    deadline:=time.After(time.Second)
    for !sawStop||!sawHeartbeat {
        select {
        case rec:=<-records:
            if rec.ScopeID!="volume-C"||rec.Outcome!=serviceOutcomeFailed{
                t.Fatalf("permanently failed C: source reported healthy: %+v",rec)
            }
            if rec.RecordKind=="USNSourceLaneStopped"{sawStop=true}
            if rec.RecordKind=="USNSourceLaneUnhealthy"{
                sawHeartbeat=true
                if !strings.Contains(rec.Error,"no source cursor reset"){
                    t.Fatalf("unhealthy heartbeat implied invented recovery: %+v",rec)
                }
            }
        case err:=<-done:
            t.Fatalf("G: work stopped because C: failed: %v",err)
        case <-deadline:
            t.Fatal("fatal C: source was not periodically reported while G: stayed active")
        }
    }
    cancel()
    exits<-serviceUSNSourceWorkerExit{Name:"USNScopedProcessing",ScopeID:"volume-G"}
    select {
    case err:=<-done:
        if err!=nil{t.Fatal(err)}
    case <-time.After(time.Second):
        t.Fatal("volume supervisor did not drain on shutdown")
    }
}

func TestStoppedProcessingAndCleanupRemainIndependentlyReported(t *testing.T) {
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 exits:=make(chan serviceUSNSourceWorkerExit,3)
 records:=make(chan serviceRuntimeRecord,16)
 done:=make(chan error,1)
 go func(){
  done<-superviseUSNSourceLanesWithHeartbeat(ctx,3,exits,func(r serviceRuntimeRecord)error{
   select{case records<-r:case <-ctx.Done():}
   return nil
  },5*time.Millisecond)
 }()
 exits<-serviceUSNSourceWorkerExit{Name:"USNScopedProcessing",ScopeID:"volume-G",Err:errors.New("processing stopped")}
 exits<-serviceUSNSourceWorkerExit{Name:"USNWorkingCleanup",ScopeID:"volume-G",Err:errors.New("cleanup stopped")}
 deadline:=time.After(time.Second)
 seen:=map[string]bool{}
 for len(seen)<2{
  select{
  case r:=<-records:
   if r.RecordKind!="USNSourceLaneUnhealthy"{continue}
   if r.ScopeID!="volume-G"||r.Outcome!=serviceOutcomeFailed{t.Fatalf("bad lane health: %+v",r)}
   for _,name:=range []string{"USNScopedProcessing","USNWorkingCleanup"}{
    if strings.Contains(r.Error,"lane="+name+" still stopped"){seen[name]=true}
   }
  case err:=<-done:t.Fatalf("raw capture stopped with peers: %v",err)
  case <-deadline:t.Fatal("missing independent failure heartbeats")
  }
 }
 cancel()
 exits<-serviceUSNSourceWorkerExit{Name:"USNRawCapture",ScopeID:"volume-G"}
 select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-time.After(time.Second):t.Fatal("supervisor failed to drain")}
}
