//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "sync"
    "testing"
    "time"
)

func TestC1RollingReadyRefillsWithoutWaitingForSlowGeneration(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    var mu sync.Mutex
    completed:=make(map[c1RollingReadyKey]bool)
    started:=make(chan string,8)
    releaseSlow:=make(chan struct{})
    items:=[][]c1ReadyWork{
        {{source:"a",marker:"a1",identity:c1ReadyReceiptIdentity{generationID:"1"}}},
        {{source:"b",marker:"b1",identity:c1ReadyReceiptIdentity{generationID:"1"}},
         {source:"b",marker:"b2",identity:c1ReadyReceiptIdentity{generationID:"2"}},
         {source:"b",marker:"b3",identity:c1ReadyReceiptIdentity{generationID:"3"}}},
    }
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        mu.Lock();defer mu.Unlock()
        queues:=make([][]c1ReadyWork,len(items))
        for i,q:=range items{for _,item:=range q{
            key:=c1RollingReadyKey{item.source,item.marker}
            if _,ok:=active[key];!ok&&!completed[key]{queues[i]=append(queues[i],item)}
        }}
        return queues,nil
    }
    run:=func(ctx context.Context,item c1ReadyWork)error{
        started<-item.marker
        if item.marker=="a1"{
            select{case <-releaseSlow:case <-ctx.Done():return ctx.Err()}
        }
        mu.Lock();completed[c1RollingReadyKey{item.source,item.marker}]=true;mu.Unlock()
        return nil
    }
    done:=make(chan error,1)
    go func(){done<-c1RunRollingReady(ctx,2,10*time.Millisecond,scan,run)}()
    defer func(){cancel();select{case <-done:case <-time.After(time.Second):t.Error("rolling scheduler did not drain")}}()
    seen:=make(map[string]bool)
    for len(seen)<4{
        select{
        case marker:=<-started:
            if seen[marker]{t.Fatalf("duplicate admission: %s",marker)}
            seen[marker]=true
        case <-ctx.Done():t.Fatal("free slot not replenished while slow generation remained active")
        }
    }
    close(releaseSlow)
}

func TestC1RollingReadyWaitsForEarlierActiveTicket(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    prior:=&c1ReadyTicket{done:make(chan struct{})}
    current:=&c1ReadyTicket{done:make(chan struct{}),prerequisites:[]*c1ReadyTicket{prior}}
    done:=make(chan error,1)
    go func(){done<-current.waitPrior(ctx)}()
    select{case <-done:t.Fatal("stateful dependency bypassed");case <-time.After(10*time.Millisecond):}
    prior.err=errors.New("earlier generation failed")
    close(prior.done)
    select{
    case err:=<-done:if !errors.Is(err,prior.err){t.Fatalf("earlier failure lost: %v",err)}
    case <-ctx.Done():t.Fatal("earlier completion did not release waiter")
    }
}

func TestC1RollingReadyDeferredDoesNotSpin(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    item:=c1ReadyWork{source:"a",marker:"one",identity:c1ReadyReceiptIdentity{generationID:"1"}}
    attempts:=make(chan time.Time,4)
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        if _,ok:=active[c1RollingReadyKey{"a","one"}];ok{return [][]c1ReadyWork{nil},nil}
        return [][]c1ReadyWork{{item}},nil
    }
    run:=func(ctx context.Context,item c1ReadyWork)error{
        select{case attempts<-time.Now():case <-ctx.Done():return ctx.Err()}
        return errC1V1DependencyDeferred
    }
    const poll=30*time.Millisecond
    done:=make(chan error,1)
    go func(){done<-c1RunRollingReady(ctx,1,poll,scan,run)}()
    defer func(){cancel();select{case <-done:case <-time.After(time.Second):t.Error("deferred scheduler did not drain")}}()
    var first,second time.Time
    select{case first=<-attempts:case <-ctx.Done():t.Fatal("initial attempt absent")}
    select{case second=<-attempts:case <-ctx.Done():t.Fatal("retry absent")}
    if second.Sub(first)<poll{t.Fatalf("deferred retry spun: %s",second.Sub(first))}
}

func TestC1RollingReadyExpandedCapacity(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
    defer cancel()
    items:=make([]c1ReadyWork,C1MaxReadyGenerations)
    for i:=range items{
        marker:=string(rune('a'+i))
        items[i]=c1ReadyWork{source:marker,marker:marker,identity:c1ReadyReceiptIdentity{generationID:"1"}}
    }
    started:=make(chan string,C1MaxReadyGenerations)
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        queue:=make([]c1ReadyWork,0,len(items))
        for _,item:=range items{
            if _,ok:=active[c1RollingReadyKey{item.source,item.marker}];!ok{queue=append(queue,item)}
        }
        return [][]c1ReadyWork{queue},nil
    }
    run:=func(ctx context.Context,item c1ReadyWork)error{
        started<-item.marker
        <-ctx.Done()
        return ctx.Err()
    }
    done:=make(chan error,1)
    go func(){done<-c1RunRollingReady(ctx,C1MaxReadyGenerations,10*time.Millisecond,scan,run)}()
    defer func(){cancel();select{case <-done:case <-time.After(time.Second):t.Error("expanded scheduler did not drain")}}()
    seen:=make(map[string]bool)
    for len(seen)<C1MaxReadyGenerations{
        select{
        case marker:=<-started:
            if seen[marker]{t.Fatal("duplicate active generation")}
            seen[marker]=true
        case <-ctx.Done():t.Fatal("expanded capacity was not admitted")
        }
    }
}

// The old clear-all-on-Accepted behavior allowed unrelated small
// generations to repeatedly pull historical orphans into admission.
func TestC1RollingDeferredBackoffBound(t *testing.T){
    now:=time.Unix(1000,0)
    var retry c1RollingDeferred
    for _,want:=range []time.Duration{5*time.Second,10*time.Second,20*time.Second,40*time.Second,60*time.Second,60*time.Second}{
        retry=c1RollingNextDeferred(retry,now,5*time.Second)
        if retry.delay!=want||!retry.until.Equal(now.Add(want)){t.Fatalf("retry=%+v want=%s",retry,want)}
        now=retry.until
    }
}
func TestC1RollingReadyUnrelatedAcceptanceDoesNotResetDeferred(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
    defer cancel()
    missing:=c1ReadyWork{source:"a",marker:"missing",identity:c1ReadyReceiptIdentity{generationID:"1"}}
    other:=c1ReadyWork{source:"a",marker:"other",identity:c1ReadyReceiptIdentity{generationID:"2"}}
    var mu sync.Mutex
    completed:=false
    attempts:=make(chan time.Time,4)
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        mu.Lock();defer mu.Unlock()
        var q []c1ReadyWork
        if _,ok:=active[c1RollingReadyKey{"a","missing"}];!ok{q=append(q,missing)}
        if _,ok:=active[c1RollingReadyKey{"a","other"}];!ok&&!completed{q=append(q,other)}
        return [][]c1ReadyWork{q},nil
    }
    run:=func(ctx context.Context,item c1ReadyWork)error{
        if item.marker=="missing"{
            select{case attempts<-time.Now():case <-ctx.Done():return ctx.Err()}
            return errC1V1DependencyDeferred
        }
        mu.Lock();completed=true;mu.Unlock()
        return nil
    }
    const poll=80*time.Millisecond
    done:=make(chan error,1)
    go func(){done<-c1RunRollingReady(ctx,1,poll,scan,run)}()
    defer func(){cancel();select{case <-done:case <-time.After(time.Second):t.Error("scheduler failed to drain")}}()
    var first,second,third time.Time
    select{case first=<-attempts:case <-ctx.Done():t.Fatal("first missing admission absent")}
    select{case second=<-attempts:case <-ctx.Done():t.Fatal("second missing admission absent")}
    select{case third=<-attempts:case <-ctx.Done():t.Fatal("third missing admission absent")}
    if second.Sub(first)<poll||third.Sub(second)<2*poll{t.Fatalf("unrelated acceptance or scan reset retry: %s %s",second.Sub(first),third.Sub(second))}
}
