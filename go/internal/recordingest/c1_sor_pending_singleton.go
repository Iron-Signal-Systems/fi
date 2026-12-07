//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Fail-closed, PostgreSQL session-owned singleton for C1 pending generation
// processing. The session holds no data transactions and no writable custody.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "sync"
)

const c1PendingSessionLockKey int64=0x4631433153455353

func (s *C1SoRService)acquirePendingSessionLock(ctx context.Context)error{
    if s==nil||ctx==nil{return errors.New("C1 pending: missing SoR singleton context")}
    if s.pendingSession!=nil||s.readyOwner!=nil{return errors.New("C1 pending: singleton already acquired")}
    if owner,ok:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner);ok&&s.DirectCanonical{
        if owner==nil||owner.session.DSN!=s.DSN{return errors.New("C1 READY: shared ownership identity changed")}
        owner.mu.Lock()
        defer owner.mu.Unlock()
        if owner.failed!=nil{return owner.failed}
        if err:=owner.session.pendingLockHealthy(ctx);err!=nil{return err}
        s.readyOwner=owner
        return nil
    }
    conn,_,err:=openC1SoRLocalSQL(ctx,s.DSN,"")
    if err!=nil{return err}
    var acquired bool
    err=conn.QueryRow(ctx,"SELECT pg_try_advisory_lock($1::bigint)",
        c1PendingSessionLockKey).Scan(&acquired)
    if err!=nil||!acquired{
        _=conn.Close(context.Background())
        if err!=nil{return err}
        return errors.New("C1 pending: another fi-sor process owns the active generation")
    }
    // A PostgreSQL disconnect destroys the ownership lock: every subsequent
    // SQL handoff then fails rather than silently acknowledging a new owner.
    s.pendingSession=conn
    return nil
}

func (s *C1SoRService)pendingLockHealthy(ctx context.Context)error{
    if s==nil||ctx==nil{return errors.New("C1 pending: SQL generation ownership absent")}
    if owner:=s.readyOwner;owner!=nil{
        owner.mu.Lock()
        defer owner.mu.Unlock()
        return owner.session.pendingLockHealthy(ctx)
    }
    if s.pendingSession==nil{return errors.New("C1 pending: SQL generation ownership absent")}
    var n int64
    err:=s.pendingSession.QueryRow(ctx,`SELECT count(*) FROM pg_locks
      WHERE pid=pg_backend_pid() AND locktype='advisory' AND granted
      AND objsubid=1 AND classid=$1::oid AND objid=$2::oid`,
      int64(uint64(c1PendingSessionLockKey)>>32),
      int64(uint64(c1PendingSessionLockKey)&0xffffffff)).Scan(&n)
    if err!=nil||n<=0{
        return fmt.Errorf("C1 pending: SQL session ownership lost or unverifiable: %v",err)
    }
    return nil
}

// The owner connection is a long-lived fi-sor-local SQL session. The
// normal SQL worker and dedicated publisher use separate connections.


type c1ReadyOwnerContextKey struct{}
type c1ReadyGenerationKey struct{source,generation string}

// Only the process holding the ORIGINAL advisory lock can admit concurrent
// generations. The registry is intentionally volatile: after a crash, any
// unaccepted canonical ledger is unowned and blocks all new admission.
// The publication gate covers only the existing locked journal transaction,
// not preparation, independent B, or unrelated generation lifetimes.
type c1ReadyOwner struct{
    session *C1SoRService
    mu sync.Mutex
    active map[c1ReadyGenerationKey]string
    initialLedgerReconciled bool // only set after first clean ledger transaction commits under singleton
    failed error
    maxGenerations int // A admission limit
    rollingInFlightMax int // separate A+B retained envelope; zero for finite runs
    peakActive int
    deferredPlans map[c1ReadyGenerationKey]*c1V1Plan
}

func(o *c1ReadyOwner)retire(key c1ReadyGenerationKey,accepted bool){
    o.mu.Lock()
    defer o.mu.Unlock()
    if !accepted{
        if o.failed==nil{o.failed=fmt.Errorf("C1 READY: generation %s/%s remains unaccepted; reconciliation required",key.source,key.generation)}
        return
    }
    delete(o.active,key)
}

// The immutable receipt and exact active generation roster are the only
// application-side proof ownership boundary. This mutex is held only for
// the map lookup; never across B, typed SQL, or journal publication.
func(o *c1ReadyOwner)validateGeneration(key c1ReadyGenerationKey,receipt string)error{
    if o==nil||key.source==""||key.generation==""||!canonicalDigest(receipt){
        return errors.New("C1 READY: incomplete generation proof ownership")
    }
    o.mu.Lock()
    defer o.mu.Unlock()
    if o.failed!=nil{return o.failed}
    if actual,ok:=o.active[key];!ok||actual!=receipt{
        return errors.New("C1 READY: generation proof does not match active original receipt")
    }
    return nil
}
