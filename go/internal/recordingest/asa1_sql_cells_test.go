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

func TestASA1SQLCellsIndependentCapacityAndFairness(t *testing.T){
    c:=newASA1SQLHoldingCells(2)
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    if c.capacity()!=2*int(privateP6FamilyCount){t.Fatal("unexpected cell capacity")}
    put:=func(f privateP6Family){
        t.Helper()
        if err:=c.put(ctx,ctx,privateC1SQLJob{family:f});err!=nil{t.Fatal(err)}
    }
    put(privateP6Security);put(privateP6Security)
    blocked,stop:=context.WithTimeout(ctx,10*time.Millisecond)
    defer stop()
    if err:=c.put(blocked,ctx,privateC1SQLJob{family:privateP6Security});!errors.Is(err,context.DeadlineExceeded){t.Fatalf("full cell: %v",err)}
    // Full Security cell did not occupy File, USN, Coverage or Other slots.
    put(privateP6File);put(privateP6Coverage);put(privateP6USN);put(privateP6Other)
    next:=0
    for i:=0;i<int(privateP6FamilyCount);i++{
        j,ok,idle:=c.next(nil,&next)
        if !ok||idle||j.family!=privateP6Family(i){t.Fatalf("fair cell order: %d/%d",j.family,i)}
    }
    j,ok,idle:=c.next(nil,&next)
    if !ok||idle||j.family!=privateP6Security||c.len()!=0{t.Fatal("remaining cell job lost")}
    timer:=make(chan time.Time,1);timer<-time.Now()
    if _,ok,idle=c.next(timer,&next);!ok||!idle{t.Fatal("idle retirement event lost")}
    c.close()
    if _,ok,_=c.next(nil,&next);ok{t.Fatal("closed cells did not stop worker")}
    if err:=c.put(ctx,ctx,privateC1SQLJob{family:privateP6File});err==nil{t.Fatal("closed cells admitted job")}
}
func TestASA1SQLCellsWakeAndLegacyQueue(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    c:=newASA1SQLHoldingCells(1)
    defer c.close()
    got:=make(chan privateC1SQLJob,1)
    go func(){next:=0;j,ok,idle:=c.next(nil,&next);if ok&&!idle{got<-j}}()
    if err:=c.put(ctx,ctx,privateC1SQLJob{family:privateP6USN});err!=nil{t.Fatal(err)}
    select{case j:=<-got:if j.family!=privateP6USN{t.Fatal("wrong job")};case <-ctx.Done():t.Fatal("worker did not wake")}
    legacy:=&privateC1FiveSQL{ctx:ctx,jobs:make(chan privateC1SQLJob,1)}
    if err:=legacy.enqueueReadySQLJob(ctx,privateC1SQLJob{family:privateP6File});err!=nil{t.Fatal(err)}
    next:=0
    j,ok,idle:=legacy.nextSQLJob(nil,&next)
    if !ok||idle||j.family!=privateP6File{t.Fatal("legacy dispatch changed")}
}
