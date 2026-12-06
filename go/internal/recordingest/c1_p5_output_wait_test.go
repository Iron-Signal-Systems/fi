//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "testing"
    "time"
)

func TestC1P5OutputWaitOnlyMeasuresBlockedDelivery(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
    defer cancel()
    output:=make(chan privateParallelLine,1)
    line:=privateParallelLine{ordinal:17}
    if got:=c1P5DeliverPrepared(ctx,output,line);got!=0{
        t.Fatalf("unblocked send reported wait: %s",got)
    }
    if got:=<-output;got.ordinal!=17{t.Fatal("prepared ordinal changed")}
    output<-privateParallelLine{ordinal:16}
    done:=make(chan time.Duration,1)
    go func(){done<-c1P5DeliverPrepared(ctx,output,line)}()
    select{
    case <-done:t.Fatal("delivery returned with full channel")
    case <-time.After(10*time.Millisecond):
    }
    if got:=<-output;got.ordinal!=16{t.Fatal("original output overwritten")}
    select{
    case wait:=<-done:if wait<=0{t.Fatal("blocked delivery did not report wait")}
    case <-ctx.Done():t.Fatal("blocked delivery failed to resume")
    }
    if got:=<-output;got.ordinal!=17{t.Fatal("blocked delivery changed ordinal")}
    output<-line
    cancel()
    if got:=c1P5DeliverPrepared(ctx,output,line);got!=0{t.Fatal("canceled send reported successful wait")}
    if len(output)!=1{t.Fatal("canceled send changed output")}
}
