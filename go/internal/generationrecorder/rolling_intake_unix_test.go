// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "context"
    "errors"
    "sync/atomic"
    "testing"
    "time"
)
func TestRollingIntakeIndependentBytesAndGrowth(t *testing.T){
    cfg:=RollingIntakeLimits{MinWorkers:1,MaxWorkers:3,MaxInFlightBytes:100,GrowthInterval:time.Millisecond,IdleRetirement:time.Millisecond}
    g,err:=newRollingIntakeGate(cfg)
    if err!=nil{t.Fatal(err)}
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    a,err:=g.acquire(ctx,40)
    if err!=nil{t.Fatal(err)}
    defer a()
    b,err:=g.acquire(ctx,40)
    if err!=nil{t.Fatal(err)}
    defer b()
    if s:=g.snapshot();s.Active!=2||s.Limit!=2||s.InFlightBytes!=80{t.Fatalf("growth: %+v",s)}
    blocked,stop:=context.WithTimeout(ctx,10*time.Millisecond)
    defer stop()
    if release,err:=g.acquire(blocked,30);!errors.Is(err,context.DeadlineExceeded){if release!=nil{release()};t.Fatalf("byte limit bypassed: %v",err)}
    if s:=g.snapshot();s.Limit!=2||s.Waiting!=0{t.Fatalf("grew without byte capacity or leaked wait: %+v",s)}
    if release,err:=g.acquire(ctx,101);err==nil{release();t.Fatal("oversized admission")}
    a();b()
    // Deterministic idle retirement test; no sleeping worker is needed.
    g.mu.Lock();g.lastIdle=time.Now().Add(-time.Second);g.mu.Unlock()
    if s:=g.snapshot();s.Active!=0||s.Limit!=1||s.InFlightBytes!=0||s.PeakActive!=2||s.PeakBytes!=80{t.Fatalf("idle accounting: %+v",s)}
}
func TestRollingIntakeGrowthPolicyAndWorkerCeiling(t *testing.T){
    var allow atomic.Bool
    cfg:=RollingIntakeLimits{MinWorkers:1,MaxWorkers:2,MaxInFlightBytes:100,GrowthInterval:time.Millisecond,IdleRetirement:time.Minute,AllowGrowth:allow.Load}
    g,err:=newRollingIntakeGate(cfg)
    if err!=nil{t.Fatal(err)}
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    a,err:=g.acquire(ctx,10)
    if err!=nil{t.Fatal(err)}
    defer a()
    blocked,stop:=context.WithTimeout(ctx,10*time.Millisecond)
    defer stop()
    if release,err:=g.acquire(blocked,10);!errors.Is(err,context.DeadlineExceeded){if release!=nil{release()};t.Fatalf("resource policy bypassed: %v",err)}
    allow.Store(true)
    b,err:=g.acquire(ctx,10)
    if err!=nil{t.Fatal(err)}
    defer b()
    limit,stopLimit:=context.WithTimeout(ctx,10*time.Millisecond)
    defer stopLimit()
    if release,err:=g.acquire(limit,10);!errors.Is(err,context.DeadlineExceeded){if release!=nil{release()};t.Fatalf("worker ceiling bypassed: %v",err)}
    if s:=g.snapshot();s.Active!=2||s.Limit!=2||s.Waiting!=0{t.Fatalf("worker accounting: %+v",s)}
}
