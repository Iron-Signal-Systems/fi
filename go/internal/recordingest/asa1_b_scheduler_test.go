//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "context"
    "errors"
    "sync/atomic"
    "testing"
    "time"
)
func TestASA1IndependentBAdaptiveDrain(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
    cfg:=asa1BConfig{MinWorkers:1,MaxWorkers:2,QueueDepth:3,CPUTarget:85}
    input:=make(chan asa1ACompletion,3)
    for i:=int64(1);i<=3;i++{input<-asa1ACompletion{SQLBatchID:i}}
    close(input)
    release:=make(chan struct{})
    started:=make(chan int64,3)
    var workers,closed,calls atomic.Int32
    var allow atomic.Bool
    done:=make(chan error,1)
    seen:=map[int64]bool{}
    go func(){done<-asa1ScheduleB(ctx,cfg,input,func(time.Time)bool{return allow.Load()},func()(asa1BWorker,func()){
        workers.Add(1)
        return func(c context.Context,a asa1ACompletion)(asa1BVerified,error){
            calls.Add(1);started<-a.SQLBatchID
            select{case <-release:return asa1BVerified{completion:a},nil;case <-c.Done():return asa1BVerified{},c.Err()}
        },func(){closed.Add(1)}
    },func(v asa1BVerified)error{
        if seen[v.completion.SQLBatchID]{return errors.New("duplicate proof")}
        seen[v.completion.SQLBatchID]=true;return nil
    })}()
    select{case <-started:case <-ctx.Done():t.Fatal(ctx.Err())}
    select{case <-started:t.Fatal("growth despite CPU hold");case <-time.After(350*time.Millisecond):}
    allow.Store(true)
    select{case <-started:case <-ctx.Done():t.Fatal("B did not grow on demand")}
    close(release)
    select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-ctx.Done():t.Fatal(ctx.Err())}
    if workers.Load()!=2||closed.Load()!=2||calls.Load()!=3||len(seen)!=3{t.Fatal("B did not verify exactly once or join workers")}
}
func TestASA1IndependentBFailureDoesNotPublish(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
    cfg:=asa1BConfig{MinWorkers:1,MaxWorkers:1,QueueDepth:1,CPUTarget:85}
    input:=make(chan asa1ACompletion,1);input<-asa1ACompletion{SQLBatchID:1};close(input)
    sentinel:=errors.New("B trust failed")
    var calls,closed,published atomic.Int32
    err:=asa1ScheduleB(ctx,cfg,input,func(time.Time)bool{return true},func()(asa1BWorker,func()){
        return func(context.Context,asa1ACompletion)(asa1BVerified,error){calls.Add(1);return asa1BVerified{},sentinel},func(){closed.Add(1)}
    },func(asa1BVerified)error{published.Add(1);return nil})
    if !errors.Is(err,sentinel)||calls.Load()!=1||closed.Load()!=1||published.Load()!=0{t.Fatal("failed B proof retried or published",err)}
}
