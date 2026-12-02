// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import(
 "context"
 "errors"
 "testing"
 "time"
)

func TestSecurityProcessingFailurePreservesCapture(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 captureEntered:=make(chan struct{})
 failProcessing:=make(chan struct{})
 recorded:=make(chan serviceRuntimeRecord,2)
 ready:=make(chan struct{})
 done:=make(chan error,1)
 failure:=errors.New("fixture spool unavailable")
 go func(){done<-superviseSecurityLanes(ctx,
  func(ctx context.Context,admitted func())error{
   close(captureEntered)
   admitted()
   <-ctx.Done()
   return ctx.Err()
  },
  func(ctx context.Context)error{
   select{case <-failProcessing:return failure;case <-ctx.Done():return ctx.Err()}
  },func(r serviceRuntimeRecord)error{recorded<-r;return nil},func(){close(ready)})}()
 select{case <-captureEntered:case <-time.After(3*time.Second):t.Fatal("capture not started")}
 select{case <-ready:case <-time.After(3*time.Second):t.Fatal("native readiness not signaled")}
 close(failProcessing)
 select{case r:=<-recorded:if r.RecordKind!="IndependentSecurityProcessingFailed"{t.Fatal(r.RecordKind)}
 case <-time.After(3*time.Second):t.Fatal("missing failure evidence")}
 select{case <-done:t.Fatal("capture stopped behind processing failure");default:}
 cancel()
 select{case err:=<-done:if !errors.Is(err,failure){t.Fatal(err)}
 case <-time.After(3*time.Second):t.Fatal("Security lanes did not join")}
}

func TestSecurityReadinessRequiresNativeCaptureAdmission(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 release:=make(chan struct{})
 ready:=make(chan struct{})
 recorded:=make(chan serviceRuntimeRecord,2)
 done:=make(chan error,1)
 failure:=errors.New("native capture failed")
 go func(){done<-superviseSecurityLanes(ctx,
  func(ctx context.Context,_ func())error{
   select{case <-release:return failure;case <-ctx.Done():return ctx.Err()}
  },
  func(context.Context)error{return errors.New("processing failed first")},
  func(r serviceRuntimeRecord)error{recorded<-r;return nil},func(){close(ready)})}()
 select{case <-recorded:case <-time.After(3*time.Second):t.Fatal("missing processing failure")}
 select{case <-ready:t.Fatal("processing manufactured native readiness");default:}
 close(release)
 select{case err:=<-done:if !errors.Is(err,failure){t.Fatal(err)}
 case <-time.After(3*time.Second):t.Fatal("capture failure left startup hanging")}
 select{case <-ready:t.Fatal("failed native capture advertised readiness");default:}
}
