// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestIndependentSenderProducerFailureDoesNotStopPeers(t *testing.T){
 l,err:=ficustody.NewIndependentWindowsLayout(`C:\FI\custody`)
 if err!=nil{t.Fatal(err)}
 qs,err:=independentProducerQueues(senderConfig{SourceID:"test-source"},l)
 if err!=nil{t.Fatal(err)}
 for _,q:=range qs{if q.cfg.SourceID!="test-source"{t.Fatal("transport source identity changed")}}
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 entered:=make(chan string,3)
 progressed:=make(chan string,2)
 release:=make(chan struct{})
 reports:=make(chan ficustody.ProducerID,3)
 done:=make(chan error,1)
 blocked:=errors.New("fixture corrupt spool")
 go func(){done<-superviseIndependentProducerQueues(ctx,qs,
  func(ctx context.Context,cfg senderConfig)error{
   entered<-cfg.SpoolDir
   if cfg.SpoolDir==qs[0].cfg.SpoolDir{return blocked}
   select{case <-release:case <-ctx.Done():return ctx.Err()}
   progressed<-cfg.SpoolDir
   <-ctx.Done()
   return nil
  },func(id ficustody.ProducerID,e error)error{
   reports<-id
   return nil
  })}()
 for i:=0;i<3;i++{select{case <-entered:case <-time.After(5*time.Second):t.Fatal("sender lane did not start independently")}}
 select{case id:=<-reports:if id!=qs[0].id{t.Fatal("wrong failed lane")};case <-time.After(5*time.Second):t.Fatal("missing isolated lane failure")}
 close(release)
 for i:=0;i<2;i++{select{case <-progressed:case <-time.After(5*time.Second):t.Fatal("healthy lane blocked")}}
 select{case <-done:t.Fatal("sender stopped healthy lanes");default:}
 cancel()
 select{case err:=<-done:if !errors.Is(err,blocked){t.Fatalf("lost failed lane: %v",err)};case <-time.After(5*time.Second):t.Fatal("sender did not join lanes")}
}
