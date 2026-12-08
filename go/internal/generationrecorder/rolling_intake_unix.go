// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "context"
    "errors"
    "sync"
    "time"
)

// RollingIntakeLimits independently bounds active batch execution and
// original logical bytes in flight. Logical bytes are not an RSS estimate
// or a disk quota. Session count, decoder scratch, READY disk capacity and
// connection deadlines require their own listener-level limits.
type RollingIntakeLimits struct{
    MinWorkers int
    MaxWorkers int
    MaxInFlightBytes uint64
    GrowthInterval time.Duration
    IdleRetirement time.Duration
    // Optional nonblocking CPU/resource policy. False suppresses growth,
    // not the configured minimum. Called only on demand, outside the lock.
    AllowGrowth func()bool
}
func DefaultRollingIntakeLimits()RollingIntakeLimits{
    return RollingIntakeLimits{MinWorkers:1,MaxWorkers:4,MaxInFlightBytes:1<<30,GrowthInterval:250*time.Millisecond,IdleRetirement:30*time.Second}
}
type RollingIntakeStats struct{
    Active,Limit,Waiting,PeakActive int
    InFlightBytes,PeakBytes uint64
}
type rollingIntakeGate struct{
    mu sync.Mutex
    cfg RollingIntakeLimits
    stats RollingIntakeStats
    changed chan struct{}
    lastGrowth,lastIdle time.Time
}
func newRollingIntakeGate(cfg RollingIntakeLimits)(*rollingIntakeGate,error){
    if cfg.MinWorkers<1||cfg.MaxWorkers<cfg.MinWorkers||cfg.MaxWorkers>128||cfg.MaxInFlightBytes==0||cfg.GrowthInterval<=0||cfg.IdleRetirement<=0{
        return nil,errors.New("rolling intake: invalid worker or byte limits")
    }
    return &rollingIntakeGate{cfg:cfg,stats:RollingIntakeStats{Limit:cfg.MinWorkers},changed:make(chan struct{})},nil
}
func(g *rollingIntakeGate)signal(){
    close(g.changed)
    g.changed=make(chan struct{})
}
func(g *rollingIntakeGate)retireIdle(now time.Time){
    // No idle timer/goroutine: decay unused permits lazily before new work.
    // There are no parked background workers to consume CPU.
    if g.stats.Active==0&&g.stats.Waiting==0&&!g.lastIdle.IsZero()&&now.Sub(g.lastIdle)>=g.cfg.IdleRetirement{
        g.stats.Limit=g.cfg.MinWorkers
        g.lastGrowth=time.Time{}
    }
}
func(g *rollingIntakeGate)snapshot()RollingIntakeStats{
    g.mu.Lock()
    defer g.mu.Unlock()
    g.retireIdle(time.Now())
    return g.stats
}
func(c *RollingBatchCoordinator)IntakeStats()RollingIntakeStats{
    if c==nil||c.intake==nil{return RollingIntakeStats{}}
    return c.intake.snapshot()
}
func(g *rollingIntakeGate)acquire(ctx context.Context,n uint64)(func(),error){
    if g==nil||ctx==nil||n==0{return nil,errors.New("rolling intake: invalid admission")}
    // A hard independent limit; oversized batches must be partitioned by
    // sender/configuration, not bypass the configured resource envelope.
    if n>g.cfg.MaxInFlightBytes{return nil,errors.New("rolling intake: batch exceeds independent byte limit")}
    waiting:=false
    defer func(){
        if waiting{
            g.mu.Lock()
            g.stats.Waiting--
            if g.stats.Active==0&&g.stats.Waiting==0{g.lastIdle=time.Now()}
            g.signal()
            g.mu.Unlock()
        }
    }()
    for{
        if err:=ctx.Err();err!=nil{return nil,err}
        g.mu.Lock()
        now:=time.Now()
        g.retireIdle(now)
        fits:=n<=g.cfg.MaxInFlightBytes-g.stats.InFlightBytes
        if fits&&g.stats.Active<g.stats.Limit{
            if waiting{g.stats.Waiting--;waiting=false}
            g.stats.Active++
            g.stats.InFlightBytes+=n
            if g.stats.Active>g.stats.PeakActive{g.stats.PeakActive=g.stats.Active}
            if g.stats.InFlightBytes>g.stats.PeakBytes{g.stats.PeakBytes=g.stats.InFlightBytes}
            g.lastIdle=time.Time{}
            g.mu.Unlock()
            var once sync.Once
            return func(){once.Do(func(){
                g.mu.Lock()
                g.stats.Active--
                g.stats.InFlightBytes-=n
                if g.stats.Active==0&&g.stats.Waiting==0{g.lastIdle=time.Now()}
                g.signal()
                g.mu.Unlock()
            })},nil
        }
        if !waiting{g.stats.Waiting++;waiting=true}
        canGrow:=fits&&g.stats.Active>=g.stats.Limit&&g.stats.Limit<g.cfg.MaxWorkers
        if canGrow&&(g.lastGrowth.IsZero()||now.Sub(g.lastGrowth)>=g.cfg.GrowthInterval){
            // Reserve the policy sampling interval before dropping lock.
            g.lastGrowth=now
            g.mu.Unlock()
            allowed:=g.cfg.AllowGrowth==nil||g.cfg.AllowGrowth()
            g.mu.Lock()
            if allowed&&ctx.Err()==nil&&g.stats.Active>=g.stats.Limit&&g.stats.Limit<g.cfg.MaxWorkers&&n<=g.cfg.MaxInFlightBytes-g.stats.InFlightBytes{
                g.stats.Limit++
                g.signal()
                g.mu.Unlock()
                continue
            }
            // Reevaluate after the policy call: work may have completed.
            g.mu.Unlock()
            continue
        }
        changed:=g.changed
        var retry time.Duration
        if canGrow{retry=g.cfg.GrowthInterval-now.Sub(g.lastGrowth);if retry<=0{retry=time.Nanosecond}}
        g.mu.Unlock()
        if retry==0{
            select{case <-ctx.Done():return nil,ctx.Err();case <-changed:}
        }else{
            timer:=time.NewTimer(retry)
            select{case <-ctx.Done():timer.Stop();return nil,ctx.Err();case <-changed:timer.Stop();case <-timer.C:}
        }
    }
}
