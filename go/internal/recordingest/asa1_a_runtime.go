//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "context"
    "errors"
    "fmt"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/jackc/pgx/v5"
)

// A completion is not Accepted. It is a batch-local handoff for a
// future independent B verifier. Original READY and custody stay intact.
type asa1ACompletion struct{
    Ready generationrecorder.RollingReadyEntry
    SQLBatchID int64
    Records,Bytes int64
    Families [privateP6FamilyCount]int64
    SourceEvidence asa1SourceEvidence // source component only, not B PASS
}

type asa1AConfig struct{
    DSN,CustodyRoot string
    Semantic generationrecorder.Config
    MaxSQLWorkers int
}

type asa1AWork struct{
    ctx context.Context
    cancel context.CancelFunc
    cfg asa1AConfig
    sql *privateC1FiveSQL
    buffers *privateP6Buffers
    result asa1ACompletion
    demands map[c1V1Interval][]c1V1Demand
    triggers int
    sourceProof *asa1SourceAccumulator
    complete bool
}

var errASA1ExistingBatch=errors.New("ASA-1: existing SQL batch requires explicit durable reconciliation")

// Create one exact registered A owner under the process singleton.
// The supplied READY identity must match the actual original handoff.
// No automatic restart/replay of a registered batch: partial commits
// remain unaccepted and custody is retained.
func startASA1BatchA(ctx context.Context,c asa1AConfig,q *generationrecorder.RollingReadyQueue,name string,want generationrecorder.RollingReadyEntry)(*asa1AWork,error){
    if ctx==nil||q==nil||c.DSN==""||c.CustodyRoot==""{return nil,errors.New("ASA-1: incomplete A input")}
    shared,_:=ctx.Value(c1SharedSQLContextKey{}).(*privateC1FiveSQL)
    prep,_:=ctx.Value(c1SharedPrepContextKey{}).(*privateP5Pool)
    owner,_:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner)
    if shared==nil||shared.asa1Cells==nil||prep==nil||owner==nil||owner.session==nil{
        return nil,errors.New("ASA-1: native process singleton and shared pools required")
    }
    child,cancel:=context.WithCancel(ctx)
    w:=&asa1AWork{ctx:child,cancel:cancel,cfg:c,demands:make(map[c1V1Interval][]c1V1Demand)}
    ok:=false
    defer func(){if !ok{w.close()}}()
    begin:=func(in generationrecorder.RollingPreparedInput)error{
        if in.Ready!=want{return errors.New("ASA-1: READY identity changed at admission")}
        var err error
        w.sourceProof,err=newASA1SourceAccumulator(in)
        if err!=nil{return err}
        // Serialize only registration and singleton health, not typed
        // preparation or family transactions.
        owner.mu.Lock()
        defer owner.mu.Unlock()
        if owner.failed!=nil{return owner.failed}
        if err:=owner.session.pendingLockHealthy(child);err!=nil{return err}
        conn,release,err:=leaseC1ControlSQL(child,c.DSN,false)
        if err!=nil{return err}
        reusable:=false
        defer func(){release(reusable)}()
        tx,err:=conn.BeginTx(child,pgx.TxOptions{IsoLevel:pgx.ReadCommitted})
        if err!=nil{return err}
        defer tx.Rollback(context.Background())
        reg,err:=registerASA1BatchTx(child,tx,in)
        if err!=nil{return err}
        if reg.Existing{return errASA1ExistingBatch}
        if err=tx.Commit(child);err!=nil{
            owner.failed=fmt.Errorf("ASA-1: batch registration COMMIT uncertain: %w",err)
            return owner.failed
        }
        reusable=true
        w.result.SQLBatchID=reg.SQLBatchID
        w.result.Ready=in.Ready
        w.sql,err=newASA1BatchSQLPool(child,c.DSN,in.Ready.Receipt.Original.SourceID,reg.SQLBatchID,c.MaxSQLWorkers)
        if err!=nil{return err}
        w.buffers,err=newPrivateP6Buffers(1,w.sql)
        if err!=nil{return err}
        // Selective records retain their exact source ordinal but are
        // held until their independently admitted raw dependencies exist.
        w.buffers.deferV1Selective=true
        return nil
    }
    deliver:=func(r rollingPreparedRecord)error{
        // Form the source commitment before the A writer can observe this row.
        if err:=w.sourceProof.add(r);err!=nil{return err}
        switch r.source.Record.RecordKind{
        case "USNReadBoundary","USNObjectObservation","USNContinuityGap":
            return errors.New("ASA-1: legacy stateful USN requires native capture adaptation")
        case "USNSelectiveObservation":
            d,err:=asa1SelectiveDemand(r)
            if err!=nil{return err}
            n:=len(r.source.privateC1ValidatedUSNSelective.value.TriggerUSNs)
            if n>c1V1MaxTriggers-w.triggers{return errors.New("ASA-1: selective trigger holding bound exceeded")}
            w.triggers+=n
            w.demands[d.interval]=append(w.demands[d.interval],d)
        }
        row,err:=r.bindSQLIdentity(0,w.result.SQLBatchID)
        if err!=nil{return err}
        return w.buffers.Add(child,row)
    }
    prepared,err:=prepareRollingBatch(child,prep,q,name,c.CustodyRoot,c.Semantic,begin,deliver)
    if err!=nil{return nil,err}
    w.result.Records,w.result.Bytes,w.result.Families=prepared.Records,prepared.Bytes,prepared.Families
    // Seal only after ConsumeOriginal confirmed the complete signed data SHA.
    w.result.SourceEvidence,err=w.sourceProof.finish()
    if err!=nil{return nil,err}
    w.sourceProof=nil
    // Complete all independent transactions before any local dependency
    // read. WaitAll is intentionally NOT called with selective rows held.
    if err=w.buffers.flushIndependentInput(child);err!=nil{return nil,err}
    if err=w.sql.WaitSource(child);err!=nil{return nil,err}
    for f:=privateP6Family(0);f<privateP6FamilyCount;f++{
        if err=w.sql.WaitFamily(child,f);err!=nil{return nil,err}
    }
    ok=true
    return w,nil
}

// Resume performs only dependency proof and the still-held selective tail.
// No original read, P5 decode, parent registration or parent COPY repeats.
// Missing evidence is a safe park; other errors poison the owning pass.
func(w *asa1AWork)resume()error{
    if w==nil||w.sql==nil||w.buffers==nil||w.complete{return errors.New("ASA-1: invalid A resume")}
    if err:=w.ctx.Err();err!=nil{return err}
    if len(w.demands)>0{
        conn,release,err:=leaseC1ControlSQL(w.ctx,w.cfg.DSN,false)
        if err!=nil{return err}
        reusable:=false
        defer func(){release(reusable)}()
        tx,err:=conn.BeginTx(w.ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
        if err!=nil{return err}
        defer tx.Rollback(context.Background())
        deferred:=false
        for _,d:=range w.demands{
            err=asa1CheckSelectiveInterval(w.ctx,tx,w.result.Ready.Receipt.Original.SourceID,w.result.SQLBatchID,d)
            if errors.Is(err,errC1V1DependencyDeferred){deferred=true;continue}
            if err!=nil{return err}
        }
        if err=tx.Commit(w.ctx);err!=nil{return err}
        reusable=true
        // Release the control session before awaiting SQL work.
        release(true)
        if deferred{return errC1V1DependencyDeferred}
    }
    if err:=w.buffers.Finish(w.ctx);err!=nil{return err}
    parents,typed,families:=w.sql.Stats()
    if parents!=w.result.Records||typed!=w.result.Records||families!=w.result.Families{
        return errors.New("ASA-1: A committed totals differ from exact prepared input")
    }
    // Separate source-row SQL proof now runs at the A-to-B boundary.
    // This is not the full B verdict and cannot publish acceptance.
    if err:=verifyASA1SourceOnLocalSQL(w.ctx,w.cfg.DSN,w.result.SQLBatchID,w.result.SourceEvidence);err!=nil{return err}
    w.complete=true
    w.demands=nil
    return nil
}
func(w *asa1AWork)close(){
    if w==nil{return}
    // Cancellation before joining prevents new SQL admissions on failure
    // or shutdown. Already acknowledged commits remain authoritative.
    w.cancel()
    if w.sql!=nil{w.sql.Close();w.sql=nil}
    w.buffers=nil
    w.demands=nil
}
