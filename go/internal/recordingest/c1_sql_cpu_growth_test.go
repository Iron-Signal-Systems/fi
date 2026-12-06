//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import (
    "context"
    "errors"
    "testing"
    "time"
)

func TestC1SQLCPUGrowthThreshold(t *testing.T){
    now:=time.Unix(100,0)
    ticks:=c1HostCPUTicks{busy:100,idle:100}
    fail:=false
    c:=&c1SQLCPUGrowth{target:85,read:func()(c1HostCPUTicks,error){
        if fail{return c1HostCPUTicks{},errors.New("unavailable")}
        return ticks,nil
    }}
    c.sample(now)
    if !c.allow(now)||c.allow(now.Add(time.Millisecond)){t.Fatal("growth not paced")}
    ticks.busy+=85;ticks.idle+=15
    now=now.Add(time.Second)
    if c.allow(now){t.Fatal("growth above target")}
    if c.snapshot()["sql_cpu_utilization_percent"]!=85{t.Fatal("incorrect utilization")}
    ticks.busy+=30;ticks.idle+=70
    now=now.Add(time.Second)
    if !c.allow(now){t.Fatal("growth did not resume below target")}
    fail=true
    now=now.Add(time.Second)
    if !c.allow(now)||c.snapshot()["sql_cpu_sample_valid"]!=0||c.snapshot()["sql_cpu_samples_unavailable"]!=1{
        t.Fatal("missing measurement not reported or ingest blocked")
    }
}
func TestC1SQLCPUTargetValidation(t *testing.T){
    if n,err:=c1SQLCPUTarget("");err!=nil||n!=85{t.Fatal("default target")}
    for _,v:=range []string{"0","101","-5","garbage"}{if _,err:=c1SQLCPUTarget(v);err==nil{t.Fatalf("invalid target %q",v)}}
}

func TestC1SQLGrowthRechecksWithoutNewSubmissions(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    calls:=make(chan struct{},8)
    done:=make(chan struct{})
    go func(){
        defer close(done)
        c1RunSQLGrowthTicker(ctx,5*time.Millisecond,func(c context.Context){
            select{case calls<-struct{}{}:case <-c.Done():}
        })
    }()
    for i:=0;i<3;i++{
        select{case <-calls:case <-ctx.Done():t.Fatal("growth stopped without a new submission")}
    }
    cancel()
    select{case <-done:case <-time.After(time.Second):t.Fatal("growth loop did not stop")}
}
