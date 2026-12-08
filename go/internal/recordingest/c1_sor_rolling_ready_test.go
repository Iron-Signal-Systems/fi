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
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    var mu sync.Mutex
    item:=c1ReadyWork{source:"a",marker:"blocked",identity:c1ReadyReceiptIdentity{generationID:"1"}}
    other:=c1ReadyWork{source:"b",marker:"unrelated",identity:c1ReadyReceiptIdentity{generationID:"1"}}
    same:=c1ReadyWork{source:"a",marker:"evidence",identity:c1ReadyReceiptIdentity{generationID:"2"}}
    old:=c1ReadyWork{source:"a",marker:"already-accepted",identity:c1ReadyReceiptIdentity{generationID:"3"}}
    items:=[]c1ReadyWork{item}
    retired:=map[string]bool{}
    attempts:=make(chan string,32)
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        mu.Lock();defer mu.Unlock()
        var q []c1ReadyWork
        for _,i:=range items{
            if _,ok:=active[c1RollingReadyKey{i.source,i.marker}];!ok&&!retired[i.marker]{q=append(q,i)}
        }
        return [][]c1ReadyWork{q},nil
    }
    run:=func(ctx context.Context,i c1ReadyWork)error{
        attempts<-i.marker
        if i.marker=="blocked"{return errC1V1DependencyDeferred}
        if i.marker!="already-accepted"{i.ticket.records=1}
        mu.Lock();retired[i.marker]=true;mu.Unlock()
        return nil
    }
    add:=func(i c1ReadyWork){mu.Lock();items=append(items,i);mu.Unlock()}
    const poll=10*time.Millisecond
    done:=make(chan error,1)
    go func(){done<-c1RunRollingReady(ctx,1,poll,scan,run)}()
    defer func(){cancel();select{case <-done:case <-time.After(time.Second):t.Error("deferred scheduler did not drain")}}()
    expect:=func(want string){
        t.Helper()
        select{case got:=<-attempts:if got!=want{t.Fatalf("attempt %s want %s",got,want)}
        case <-ctx.Done():t.Fatalf("missing %s",want)}
    }
    quiet:=func(){
        t.Helper()
        select{case got:=<-attempts:t.Fatalf("unexpected retry: %s",got);case <-time.After(8*poll):}
    }
    expect("blocked")
    quiet()
    add(other)
    expect("unrelated")
    quiet()
    add(old)
    expect("already-accepted")
    quiet()
    add(same)
    expect("evidence")
    expect("blocked")
    quiet()
}

// A dependency may be accepted while the blocked worker is evaluating its
// earlier snapshot. Park at dispatch epoch, not at result-processing epoch.
func TestC1RollingReadyDeferredConcurrentAcceptance(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    blocked:=c1ReadyWork{source:"a",marker:"blocked",identity:c1ReadyReceiptIdentity{generationID:"1"}}
    evidence:=c1ReadyWork{source:"a",marker:"evidence",identity:c1ReadyReceiptIdentity{generationID:"2"}}
    var mu sync.Mutex
    retired:=false
    attempts:=make(chan string,8)
    release:=make(chan struct{})
    n:=0
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        mu.Lock();defer mu.Unlock()
        q:=[]c1ReadyWork{}
        for _,i:=range []c1ReadyWork{blocked,evidence}{
            if i.marker=="evidence"&&retired{continue}
            if _,ok:=active[c1RollingReadyKey{i.source,i.marker}];!ok{q=append(q,i)}
        }
        return [][]c1ReadyWork{q},nil
    }
    run:=func(ctx context.Context,i c1ReadyWork)error{
        if i.marker=="evidence"{
            i.ticket.records=1
            mu.Lock();retired=true;mu.Unlock()
            attempts<-"evidence"
            return nil
        }
        mu.Lock();n++;first:=n==1;mu.Unlock()
        attempts<-"blocked"
        if first{select{case <-release:case <-ctx.Done():return ctx.Err()}}
        return errC1V1DependencyDeferred
    }
    done:=make(chan error,1)
    go func(){done<-c1RunRollingReady(ctx,2,10*time.Millisecond,scan,run)}()
    defer func(){cancel();select{case <-done:case <-time.After(time.Second):t.Error("scheduler did not drain")}}()
    seen:=map[string]bool{}
    for len(seen)<2{select{case s:=<-attempts:seen[s]=true;case <-ctx.Done():t.Fatal("missing initial attempts")}}
    close(release)
    select{case got:=<-attempts:if got!="blocked"{t.Fatalf("unexpected attempt %s",got)};case <-ctx.Done():t.Fatal("concurrent acceptance lost")}
    select{case got:=<-attempts:t.Fatalf("unexpected repeated attempt %s",got);case <-time.After(100*time.Millisecond):}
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


// A=1 and B=1: the next generation must begin A while the first
// generation is still waiting for independent B. Neither original can
// retire before its own B proof. Total retained work remains bounded.
func TestC1RollingReadyADrainRefillsWhileBBlocked(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    items:=[]c1ReadyWork{
        {source:"a",marker:"one",identity:c1ReadyReceiptIdentity{generationID:"1"}},
        {source:"a",marker:"two",identity:c1ReadyReceiptIdentity{generationID:"2"}},
        {source:"a",marker:"three",identity:c1ReadyReceiptIdentity{generationID:"3"}},
    }
    var mu sync.Mutex
    retired:=make(map[string]bool)
    aStarted:=make(chan string,3)
    bStarted:=make(chan string,3)
    releaseFirst:=make(chan struct{})
    releaseSecond:=make(chan struct{})
    scan:=func(active map[c1RollingReadyKey]c1ReadyWork)([][]c1ReadyWork,error){
        mu.Lock();defer mu.Unlock()
        var q []c1ReadyWork
        for _,item:=range items{
            if _,ok:=active[c1RollingReadyKey{item.source,item.marker}];!ok&&!retired[item.marker]{q=append(q,item)}
        }
        return [][]c1ReadyWork{q},nil
    }
    run:=func(ctx context.Context,item c1ReadyWork)error{
        aStarted<-item.marker
        ticket:=ctx.Value(c1ReadyTicketContextKey{}).(*c1ReadyTicket)
        end,err:=ticket.beginBTail(ctx)
        if err!=nil{return err}
        defer end()
        bStarted<-item.marker
        if item.marker=="one"{
            select{case <-releaseFirst:case <-ctx.Done():return ctx.Err()}
        }else if item.marker=="two"{
            select{case <-releaseSecond:case <-ctx.Done():return ctx.Err()}
        }
        mu.Lock();retired[item.marker]=true;mu.Unlock()
        return nil
    }
    done:=make(chan error,1)
    go func(){done<-c1RunRollingReady(ctx,1,10*time.Millisecond,scan,run)}()
    defer func(){cancel();select{case <-done:case <-time.After(time.Second):t.Error("scheduler failed to drain")}}()
    expect:=func(ch <-chan string,want string){
        t.Helper()
        select{case got:=<-ch:if got!=want{t.Fatalf("got %s want %s",got,want)}
        case <-ctx.Done():t.Fatalf("missing %s",want)}
    }
    expect(aStarted,"one")
    expect(bStarted,"one")
    expect(aStarted,"two")
    select{case got:=<-aStarted:t.Fatalf("retained envelope exceeded: %s",got);case <-time.After(30*time.Millisecond):}
    select{case got:=<-bStarted:t.Fatalf("B capacity exceeded: %s",got);default:}
    mu.Lock();n:=len(retired);mu.Unlock()
    if n!=0{t.Fatal("retirement preceded B completion")}
    close(releaseFirst)
    expect(bStarted,"two")
    expect(aStarted,"three")
    close(releaseSecond)
    expect(bStarted,"three")
}
