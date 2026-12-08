// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package transportreceiver

import (
    "sync"
    "time"
)
type rollingCPUTicks struct{busy,idle uint64}
type rollingCPUStats struct{
    valid bool
    utilization int
    holds,unavailable uint64
}
type rollingCPUPolicy struct{
    mu sync.Mutex
    target int
    read func()(rollingCPUTicks,error)
    previous rollingCPUTicks
    sampled time.Time
    baseline bool
    stats rollingCPUStats
}
const rollingCPUSampleInterval=500*time.Millisecond
func newRollingCPUPolicy(target int,read func()(rollingCPUTicks,error))*rollingCPUPolicy{
    p:=&rollingCPUPolicy{target:target,read:read}
    p.sample(time.Now())
    return p
}
func(p *rollingCPUPolicy)sample(now time.Time){
    current,err:=p.read()
    p.sampled=now
    p.stats.valid=false
    if err!=nil{p.baseline=false;p.stats.unavailable++;return}
    if p.baseline&&current.busy>=p.previous.busy&&current.idle>=p.previous.idle{
        busy,idle:=current.busy-p.previous.busy,current.idle-p.previous.idle
        total:=float64(busy)+float64(idle)
        if total>0{
            p.stats.utilization=int(100*float64(busy)/total)
            p.stats.valid=true
        }
    }
    p.previous=current
    p.baseline=true
}
// No idle sampling loop. If host CPU cannot be measured, retain configured
// minimum and deny additional growth until a valid sample returns. Work
// already admitted continues; CPU is a growth threshold, not a hard quota.
func(p *rollingCPUPolicy)allow(now time.Time)bool{
    p.mu.Lock()
    defer p.mu.Unlock()
    if now.Sub(p.sampled)>=rollingCPUSampleInterval{p.sample(now)}
    if !p.stats.valid||p.stats.utilization>=p.target{p.stats.holds++;return false}
    return true
}
func(p *rollingCPUPolicy)snapshot()rollingCPUStats{
    p.mu.Lock();defer p.mu.Unlock()
    return p.stats
}
