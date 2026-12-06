//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "strings"
    "testing"

    "github.com/jackc/pgx/v5"
)

type c1LedgerReconcileTestTx struct{
    pgx.Tx
    queries int
    result error
}
type c1LedgerReconcileTestRow struct{err error}
func(r c1LedgerReconcileTestRow)Scan(dest ...any)error{
    if r.err!=nil{return r.err}
    *dest[0].(*string)="source-a"
    *dest[1].(*string)="unaccepted-generation"
    return nil
}
func(t *c1LedgerReconcileTestTx)QueryRow(_ context.Context,sql string,_ ...any)pgx.Row{
    t.queries++
    if !strings.Contains(sql,"NOT EXISTS")||!strings.Contains(sql,"j.transfer_sha256=g.transfer_sha256")||
       !strings.Contains(sql,"j.records_committed=g.record_count")||!strings.Contains(sql,"LIMIT 1"){
        return c1LedgerReconcileTestRow{errors.New("incomplete initial ledger query")}
    }
    return c1LedgerReconcileTestRow{t.result}
}
func TestC1InitialLedgerReconciliationOncePerOwner(t *testing.T){
    ctx:=context.Background()
    tx:=&c1LedgerReconcileTestTx{result:pgx.ErrNoRows}
    owner:=&c1ReadyOwner{active:make(map[c1ReadyGenerationKey]string)}
    if err:=c1VerifyInitialCanonicalLedger(ctx,tx,owner);err!=nil{t.Fatal(err)}
    if owner.initialLedgerReconciled||tx.queries!=1{t.Fatal("scan alone marked uncommitted reconciliation")}
    // StageOriginalCanonicalLedger sets the flag only after SQL COMMIT.
    owner.initialLedgerReconciled=true
    owner.active[c1ReadyGenerationKey{source:"a",generation:"active"}]="receipt"
    for i:=0;i<100;i++{
        if err:=c1VerifyInitialCanonicalLedger(ctx,tx,owner);err!=nil{t.Fatal(err)}
    }
    if tx.queries!=1{t.Fatalf("historical scan repeated: %d",tx.queries)}
    fresh:=&c1ReadyOwner{}
    if err:=c1VerifyInitialCanonicalLedger(ctx,tx,fresh);err!=nil||tx.queries!=2{
        t.Fatal("new owner inherited old reconciliation")
    }
    for i:=0;i<2;i++{if err:=c1VerifyInitialCanonicalLedger(ctx,tx,nil);err!=nil{t.Fatal(err)}}
    if tx.queries!=4{t.Fatal("standalone reconciliation bypassed")}
}
func TestC1InitialLedgerReconciliationRejectsDirtyOrFailedOwner(t *testing.T){
    ctx:=context.Background()
    tx:=&c1LedgerReconcileTestTx{}
    owner:=&c1ReadyOwner{}
    if err:=c1VerifyInitialCanonicalLedger(ctx,tx,owner);err==nil||!strings.Contains(err.Error(),"unaccepted-generation"){
        t.Fatalf("unfinished generation not rejected: %v",err)
    }
    if owner.initialLedgerReconciled{t.Fatal("dirty state marked reconciled")}
    tx.result=errors.New("database unavailable")
    if err:=c1VerifyInitialCanonicalLedger(ctx,tx,owner);!errors.Is(err,tx.result){t.Fatal("database failure ignored")}
    owner.initialLedgerReconciled=true
    owner.failed=errors.New("uncertain prior commit")
    if err:=c1VerifyInitialCanonicalLedger(ctx,tx,owner);!errors.Is(err,owner.failed){t.Fatal("failed owner bypassed")}
    owner=&c1ReadyOwner{active:map[c1ReadyGenerationKey]string{{source:"a",generation:"g"}:"receipt"}}
    if err:=c1VerifyInitialCanonicalLedger(ctx,tx,owner);err==nil{t.Fatal("unreconciled active roster allowed")}
}
