//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import (
    "context"
    "fmt"
    "strconv"
    "sync"
    "time"
)

// Counts host-wide busy and idle CPU ticks, including PostgreSQL and other
// jails. This is a growth threshold, not a hard CPU quota. Ready work
// always drains on existing workers; no job or transaction is interrupted.
type c1HostCPUTicks struct{busy,idle uint64}
type c1SQLCPUGrowth struct{
    mu sync.Mutex
    target int
    read func()(c1HostCPUTicks,error)
    previous c1HostCPUTicks
    sampled,lastGrowth time.Time
    valid,haveBaseline bool
    utilization int
    holds,unavailable int64
}
const c1SQLCPUSampleInterval=500*time.Millisecond
const c1SQLCPUGrowthInterval=250*time.Millisecond

func c1SQLCPUTarget(raw string)(int,error){
    if raw==""{return 85,nil}
    n,err:=strconv.Atoi(raw)
    if err!=nil||n<1||n>100{return 0,fmt.Errorf("FI C1 SQL CPU target must be 1..100 percent, got %q",raw)}
    return n,nil
}
func newC1SQLCPUGrowth(target int,read func()(c1HostCPUTicks,error))*c1SQLCPUGrowth{
    c:=&c1SQLCPUGrowth{target:target,read:read}
    c.sample(time.Now())
    return c
}
func(c *c1SQLCPUGrowth)sample(now time.Time){
    current,err:=c.read()
    c.sampled=now
    if err!=nil{
        c.valid=false;c.haveBaseline=false;c.unavailable++
        return
    }
    if c.haveBaseline&&current.busy>=c.previous.busy&&current.idle>=c.previous.idle{
        busy,idle:=current.busy-c.previous.busy,current.idle-c.previous.idle
        if busy+idle>0{
            c.utilization=int(100*float64(busy)/float64(busy+idle))
            c.valid=true
        }else{c.valid=false}
    }else{c.valid=false}
    c.previous=current;c.haveBaseline=true
}
// Called only when actual ready work exceeds the live worker population.
// Rate-limit growth even when the current CPU sample is low to avoid
// opening 32 connections against a single stale idle reading.
func(c *c1SQLCPUGrowth)allow(now time.Time)bool{
    c.mu.Lock()
    defer c.mu.Unlock()
    if now.Sub(c.sampled)>=c1SQLCPUSampleInterval{c.sample(now)}
    if c.valid&&c.utilization>=c.target{c.holds++;return false}
    // Missing host CPU authority must not stop ingest. Degrade to bounded
    // demand-based growth, explicitly expose invalid measurement in stats.
    if !c.lastGrowth.IsZero()&&now.Sub(c.lastGrowth)<c1SQLCPUGrowthInterval{return false}
    c.lastGrowth=now
    return true
}
func(c *c1SQLCPUGrowth)snapshot()map[string]int64{
    c.mu.Lock();defer c.mu.Unlock()
    valid:=int64(0);if c.valid{valid=1}
    return map[string]int64{
        "sql_cpu_target_percent":int64(c.target),
        "sql_cpu_sample_valid":valid,
        "sql_cpu_utilization_percent":int64(c.utilization),
        "sql_cpu_growth_holds":c.holds,
        "sql_cpu_samples_unavailable":c.unavailable,
    }
}

// Recheck already reserved ready demand even when no new submitter can
// reach the growth call. The owner joins this loop before closing jobs.
func c1RunSQLGrowthTicker(ctx context.Context,interval time.Duration,grow func(context.Context)){
    ticker:=time.NewTicker(interval)
    defer ticker.Stop()
    for{
        select{
        case <-ctx.Done():return
        case <-ticker.C:
            if ctx.Err()!=nil{return}
            grow(ctx)
        }
    }
}
