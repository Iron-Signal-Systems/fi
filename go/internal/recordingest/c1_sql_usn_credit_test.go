//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "testing"
    "time"
)

func c1USNCreditFixture(ctx context.Context,acks ...chan error)*privateC1FiveSQL{
    w:=&privateC1FiveSQL{ctx:ctx}
    w.lanes[privateP6USN]=&privateC1SQLLane{family:privateP6USN,outstanding:acks}
    return w
}

func TestC1USNCreditReclaimsLaterCommitWithoutWaitingForHead(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    head:=make(chan error,1)
    later:=make(chan error,1)
    later<-nil
    close(later)
    w:=c1USNCreditFixture(ctx,head,later)
    if err:=w.waitAnyUSNFamily(ctx);err!=nil{t.Fatal(err)}
    lane:=w.lanes[privateP6USN]
    if len(lane.outstanding)!=1||lane.outstanding[0]!=head{
        t.Fatal("later commit did not release exactly its own reader credit")
    }
    // The still-unresolved job must remain part of the final drain.
    bad:=errors.New("oldest transaction failed")
    head<-bad
    close(head)
    if err:=w.WaitFamily(ctx,privateP6USN);!errors.Is(err,bad){
        t.Fatalf("final drain lost earlier SQL failure: %v",err)
    }
}

func TestC1USNCreditWaitsForAnyCompletion(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    head,later:=make(chan error,1),make(chan error,1)
    w:=c1USNCreditFixture(ctx,head,later)
    finished:=make(chan error,1)
    go func(){finished<-w.waitAnyUSNFamily(ctx)}()
    select{
    case err:=<-finished:t.Fatalf("credit released without commit: %v",err)
    case <-time.After(10*time.Millisecond):
    }
    later<-nil
    close(later)
    select{
    case err:=<-finished:if err!=nil{t.Fatal(err)}
    case <-ctx.Done():t.Fatal("later commit could not wake reader")
    }
    if len(w.lanes[privateP6USN].outstanding)!=1||w.lanes[privateP6USN].outstanding[0]!=head{
        t.Fatal("unresolved transaction lost")
    }
}

func TestC1USNCreditFailureAndCancellation(t *testing.T){
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    head,later:=make(chan error,1),make(chan error,1)
    failure:=errors.New("later commit failed")
    later<-failure
    close(later)
    w:=c1USNCreditFixture(ctx,head,later)
    if err:=w.waitAnyUSNFamily(ctx);!errors.Is(err,failure)||!errors.Is(w.failed,failure){
        t.Fatalf("failed transaction not propagated: %v",err)
    }
    missing:=make(chan error)
    close(missing)
    w=c1USNCreditFixture(ctx,head,missing)
    if err:=w.waitAnyUSNFamily(ctx);err==nil{t.Fatal("closed missing ACK accepted")}
    w=c1USNCreditFixture(ctx,head)
    cancel()
    if err:=w.waitAnyUSNFamily(ctx);!errors.Is(err,context.Canceled){
        t.Fatalf("cancellation not propagated: %v",err)
    }
    if len(w.lanes[privateP6USN].outstanding)!=1{t.Fatal("cancellation lost outstanding job")}
}
