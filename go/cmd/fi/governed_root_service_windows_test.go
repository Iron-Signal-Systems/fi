// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "sync/atomic"
    "testing"
    "time"

    "golang.org/x/sys/windows/svc"
)

func TestGovernedCollectorSupervisorRetriesOnlyFailedInitialPass(t *testing.T){
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    var calls,failures atomic.Int32
    success:=make(chan struct{})
    done:=make(chan error,1)
    go func(){
        done<-runGovernedRootSupervisor(ctx,time.Millisecond,func(context.Context)error{
            if calls.Add(1)==1{return errors.New("fixture transient error")}
            close(success)
            return nil
        },func(record serviceRuntimeRecord)error{
            if record.RecordKind!="GovernedCollectorPassFailed"||record.Outcome!=serviceOutcomePartial{
                return errors.New("unexpected diagnostic")
            }
            failures.Add(1)
            return nil
        })
    }()
    select{case <-success:case <-time.After(5*time.Second):t.Fatal("failed pass was not retried")}
    cancel()
    select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-time.After(5*time.Second):t.Fatal("supervisor did not stop")}
    if calls.Load()!=2||failures.Load()!=1{t.Fatalf("calls=%d failures=%d",calls.Load(),failures.Load())}
}

func TestGovernedCollectorSCMStopCancelsAndJoinsScan(t *testing.T){
    entered:=make(chan struct{})
    exited:=make(chan struct{})
    changes:=make(chan svc.ChangeRequest,1)
    statuses:=make(chan svc.Status,16)
    result:=make(chan uint32,1)
    service:=fiGovernedRootCollectorService{stateDir:t.TempDir(),
        runPass:func(ctx context.Context)error{
            close(entered)
            <-ctx.Done()
            close(exited)
            return ctx.Err()
        },
        appendRecord:func(serviceRuntimeRecord)error{return nil},
    }
    go func(){_,code:=service.Execute(nil,changes,statuses);result<-code}()
    select{case <-entered:case <-time.After(5*time.Second):t.Fatal("scan did not start")}
    if first:=<-statuses;first.State!=svc.StartPending{t.Fatalf("first status=%v",first)}
    if running:=<-statuses;running.State!=svc.Running{t.Fatalf("running status=%v",running)}
    changes<-svc.ChangeRequest{Cmd:svc.Stop}
    select{
    case code:=<-result:if code!=0{t.Fatalf("SCM stop failed: %d",code)}
    case <-time.After(5*time.Second):t.Fatal("SCM stop did not cancel active scan")
    }
    select{case <-exited:default:t.Fatal("service exited before governed work joined")}
    if stopped:=<-statuses;stopped.State!=svc.StopPending{t.Fatalf("stop state=%v",stopped)}
}

func TestGovernedCollectorSupervisorDoesNotIgnoreTelemetryFailure(t *testing.T){
    expected:=errors.New("fixture journal failure")
    err:=runGovernedRootSupervisor(context.Background(),time.Millisecond,
        func(context.Context)error{return errors.New("fixture scan failure")},
        func(serviceRuntimeRecord)error{return expected})
    if !errors.Is(err,expected){t.Fatalf("lost durable diagnostic failure: %v",err)}
}

func TestGovernedBaselineRoutingNeverFallsBackWhenRegisteredOrUnproven(t *testing.T){
    for _,tc:=range []struct{name string;registered bool;err error;wantLegacy bool;wantOutcome string}{
        {"legacy only",false,nil,true,""},
        {"dedicated owner",true,nil,false,"DelegatedToIndependentService"},
        {"SCM unknown",false,errors.New("fixture access denied"),false,serviceOutcomePartial},
    }{
        t.Run(tc.name,func(t *testing.T){
            called:=false
            outcome:=""
            routeGovernedBaselineScheduler(context.Background(),
                func()(bool,error){return tc.registered,tc.err},
                func(){called=true},
                func(r serviceRuntimeRecord)error{outcome=r.Outcome;return nil})
            if called!=tc.wantLegacy||outcome!=tc.wantOutcome{
                t.Fatalf("legacy=%v outcome=%q; expected %v %q",called,outcome,tc.wantLegacy,tc.wantOutcome)
            }
        })
    }
}
