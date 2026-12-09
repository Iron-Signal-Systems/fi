//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "context"
    "errors"
    "fmt"
    "sync"
    "sync/atomic"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/jackc/pgx/v5"
)

type asa1BConfig struct{
    DSN string
    Trust asa1BTrustConfig
    MinWorkers,MaxWorkers,QueueDepth,CPUTarget int
}
type asa1BWorker func(context.Context,asa1ACompletion)(asa1BVerified,error)
type asa1BWorkerFactory func()(asa1BWorker,func())
type asa1BOutcome struct{
    value asa1BVerified
    err error
}

// Each worker owns one lazily opened read-only SQL connection. A
// successful snapshot is followed by another independent transaction,
// not a new connection or an extra original-data read.
func newASA1BWorker(c asa1BConfig)(asa1BWorker,func()){
    var conn *pgx.Conn
    closeConn:=func(){if conn!=nil{_ =conn.Close(context.Background());conn=nil}}
    readback:=func(ctx context.Context,id int64,e asa1SourceEvidence)error{
        if conn==nil{
            var err error
            conn,_,err=openC1SoRLocalSQL(ctx,c.DSN,"")
            if err!=nil{return err}
            if _,err=conn.Exec(ctx,"SET default_transaction_read_only=on");err!=nil{closeConn();return err}
        }
        err:=verifyASA1SourceOnBConnection(ctx,conn,id,e)
        if err!=nil{closeConn()}
        return err
    }
    return func(ctx context.Context,a asa1ACompletion)(asa1BVerified,error){
        return verifyASA1BWithReadback(ctx,c.Trust,a,readback)
    },closeConn
}

func validateASA1BConfig(c asa1BConfig)error{
    if c.MinWorkers<1||c.MaxWorkers<c.MinWorkers||c.MaxWorkers>C1MaxReadyGenerations||
        c.QueueDepth<1||c.QueueDepth>65536||c.CPUTarget<1||c.CPUTarget>100{
        return errors.New("ASA-1 B: invalid worker, queue or CPU bounds")
    }
    return nil
}

// The queue contains only fixed-size commitments and bounded manifest
// metadata, never signed payloads or A SQL rows. There is no replay or
// implicit retry. A single owner dispatches and delivers verified
// results; workers never publish acceptance or reclaim custody.
func asa1ScheduleB(ctx context.Context,c asa1BConfig,input <-chan asa1ACompletion,
    allowGrowth func(time.Time)bool,factory asa1BWorkerFactory,onVerified func(asa1BVerified)error)error{
    if err:=validateASA1BConfig(c);err!=nil{return err}
    if ctx==nil||input==nil||allowGrowth==nil||factory==nil||onVerified==nil{return errors.New("ASA-1 B: incomplete scheduler")}
    child,cancel:=context.WithCancel(ctx)
    defer cancel()
    jobs:=make(chan asa1ACompletion)
    outcomes:=make(chan asa1BOutcome,c.MaxWorkers)
    var workers sync.WaitGroup
    var live int
    var busy atomic.Int64
    start:=func(){
        live++
        workers.Add(1)
        go func(){
            defer workers.Done()
            verify,closeWorker:=factory()
            if closeWorker!=nil{defer closeWorker()}
            for{
                select{
                case <-child.Done():return
                case a,ok:=<-jobs:
                    if !ok{return}
                    if child.Err()!=nil{return}
                    busy.Add(1)
                    var r asa1BOutcome
                    if verify==nil{r.err=errors.New("ASA-1 B: missing worker")}else{r.value,r.err=verify(child,a)}
                    busy.Add(-1)
                    select{case outcomes<-r:case <-child.Done():return}
                    if r.err!=nil{return}
                }
            }
        }()
    }
    defer func(){cancel();close(jobs);workers.Wait()}()
    for live<c.MinWorkers{start()}
    ticker:=time.NewTicker(c1SQLCPUGrowthInterval)
    defer ticker.Stop()
    pending:=make([]asa1ACompletion,0,c.QueueDepth)
    inFlight:=0
    admitted,verified:=int64(0),int64(0)
    defer func(){fmt.Printf("FI ASA1 B STOP workers=%d admitted=%d verified=%d pending=%d inflight=%d\n",live,admitted,verified,len(pending),inFlight)}()
    // The A scheduler exclusively owns READY names through handoff.
    // Track exact outstanding batch IDs to reject duplicate concurrent
    // handoffs. Completed IDs remain owned by A until READY retirement.
    active:=make(map[int64]bool)
    for{
        if err:=child.Err();err!=nil{return err}
        if input==nil&&len(pending)==0&&inFlight==0{return nil}
        var accept <-chan asa1ACompletion
        if len(pending)<c.QueueDepth{accept=input}
        var dispatch chan asa1ACompletion
        var next asa1ACompletion
        if len(pending)>0&&inFlight<live{dispatch=jobs;next=pending[0]}
        select{
        case <-child.Done():return child.Err()
        case a,ok:=<-accept:
            if !ok{input=nil;continue}
            if a.SQLBatchID<1||active[a.SQLBatchID]{return errors.New("ASA-1 B: invalid or duplicate outstanding batch")}
            active[a.SQLBatchID]=true
            pending=append(pending,a);admitted++
        case dispatch<-next:
            pending[0]=asa1ACompletion{}
            pending=pending[1:]
            inFlight++
        case r:=<-outcomes:
            inFlight--
            if r.err!=nil{return r.err}
            id:=r.value.completion.SQLBatchID
            if !active[id]{return errors.New("ASA-1 B: unowned completion")}
            if err:=onVerified(r.value);err!=nil{return err}
            delete(active,id);verified++
        case now:=<-ticker.C:
            // Growth is demand-driven and rate/CPU bounded. No active
            // snapshot is interrupted and the minimum always drains.
            if len(pending)>0&&inFlight>=live&&busy.Load()>=int64(live)&&live<c.MaxWorkers&&allowGrowth(now){start()}
        }
    }
}

// Combined candidate orchestration. The supplied durable acceptance
// notification remains external until the publisher is implemented.
// onVerified is not acceptance by itself and this wrapper never sends
// an evidence epoch. Both A and B are joined on error or shutdown.
func runASA1ContinuousAB(ctx context.Context,a asa1AConfig,b asa1BConfig,q *generationrecorder.RollingReadyQueue,
    activeLimit,parkLimit int,poll time.Duration,evidence <-chan string,onRecovered func(context.Context,asa1Acceptance)error,onVerified func(context.Context,asa1BVerified)error)error{
    if ctx==nil||b.DSN==""||b.Trust.CustodyRoot!=a.CustodyRoot||q==nil||evidence==nil||onRecovered==nil||onVerified==nil{
        return errors.New("ASA-1 AB: incomplete or mismatched configuration")
    }
    if err:=validateASA1BConfig(b);err!=nil{return err}
    child,cancel:=context.WithCancel(ctx);defer cancel()
    input:=make(chan asa1ACompletion,b.QueueDepth)
    aDone:=make(chan error,1)
    go func(){
        defer close(input)
        aDone<-runASA1ContinuousA(child,a,q,activeLimit,parkLimit,poll,evidence,onRecovered,func(result asa1ACompletion)error{
            select{case input<-result:return nil;case <-child.Done():return child.Err()}
        })
        cancel()
    }()
    growth:=newC1SQLCPUGrowth(b.CPUTarget,c1ReadHostCPUTicks)
    err:=asa1ScheduleB(child,b,input,growth.allow,func()(asa1BWorker,func()){return newASA1BWorker(b)},func(v asa1BVerified)error{return onVerified(child,v)})
    cancel()
    aErr:=<-aDone
    if err!=nil&&!errors.Is(err,context.Canceled){return err}
    if aErr!=nil{return aErr}
    return err
}
