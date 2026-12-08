//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import(
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "os"
    "strings"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
    "github.com/jackc/pgx/v5"
)

// Only run in explicitly authorized disposable CI database named fi.
// No live fixture, no reset or DROP of an existing schema.
func TestASA1BatchRegistrationPostgres18(t *testing.T){
    dsn:=os.Getenv("FI_ASA1_DISPOSABLE_PG_DSN")
    if dsn==""{t.Skip("requires isolated PostgreSQL18 fixture")}
    if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("FI_ASA1_DISPOSABLE_PG")!="1"{t.Fatal("disposable CI guard required")}
    ctx,cancel:=context.WithTimeout(context.Background(),time.Minute)
    defer cancel()
    conn,err:=pgx.Connect(ctx,dsn)
    if err!=nil{t.Fatal(err)}
    defer conn.Close(context.Background())
    var db,version string
    var empty bool
    if err=conn.QueryRow(ctx,`SELECT current_database(),current_setting('server_version_num'),to_regnamespace('fi') IS NULL`).Scan(&db,&version,&empty);err!=nil{t.Fatal(err)}
    if db!="fi"||!strings.HasPrefix(version,"18")||!empty{t.Fatal("requires empty isolated fi database on PostgreSQL18")}
    exec:=func(q string){t.Helper();if _,err:=conn.Exec(ctx,q);err!=nil{t.Fatal(err)}}
    exec("CREATE ROLE fi_owner; CREATE ROLE fi_ingest")
    exec(sorPostgreSQLDatabaseMigration0001Asset)
    exec(asa1BatchOriginCandidate)
    // Rollback without native evidence is reversible.
    exec(asa1BatchOriginRollback)
    exec(asa1BatchOriginCandidate)
    e:=transportgeneration.BatchInventoryEntry{BatchID:"fixture",DataBytes:100,DataSHA256:strings.Repeat("1",64),ManifestBytes:200,ManifestSHA256:strings.Repeat("2",64)}
    signed:=transportgeneration.SignedBatchInventory{Inventory:transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:"test.invalid",EnvelopeID:"test",Batches:[]transportgeneration.BatchInventoryEntry{e}}}
    raw,_:=json.Marshal(signed);ph:=sha256.Sum256(raw)
    r:=generationrecorder.RollingRecordedReceipt{Version:generationrecorder.RollingRecordedVersion,Original:transportgeneration.RollingOriginalReceipt{Version:"fi-rolling-original/1",SourceID:"test.invalid",Entry:e,ProofSHA256:hex.EncodeToString(ph[:])},Records:10,DataBytes:100}
    receipt:=func(r generationrecorder.RollingRecordedReceipt)generationrecorder.RollingReadyEntry{raw,_:=json.Marshal(r);h:=sha256.Sum256(append(raw,'\n'));return generationrecorder.RollingReadyEntry{Receipt:r,ReceiptSHA256:hex.EncodeToString(h[:])}}
    m:=spool.Manifest{Version:spool.ManifestVersion,BatchID:e.BatchID,TargetBatchSize:10,RecordCount:10,DataBytes:100,DataSHA256:e.DataSHA256,DataFile:"batch-fixture.jsonl",Collector:spool.CollectorIdentity{ExecutablePath:"fixture.exe",ExecutableSHA256:strings.Repeat("3",64)},CreatedAt:"2026-12-08T12:00:00.123456Z",CompletedAt:"2026-12-08T12:00:01.123456Z"}
    input:=generationrecorder.RollingPreparedInput{Ready:receipt(r),Manifest:m,SignedInventory:signed}
    run:=func(in generationrecorder.RollingPreparedInput,commit bool)(asa1BatchRegistration,error){
        t.Helper()
        tx,err:=conn.Begin(ctx);if err!=nil{t.Fatal(err)}
        defer tx.Rollback(context.Background())
        result,err:=registerASA1BatchTx(ctx,tx,in)
        if err==nil&&commit{err=tx.Commit(ctx)}
        return result,err
    }
    first,err:=run(input,true)
    if err!=nil||first.SQLBatchID<1||first.Existing{t.Fatalf("fresh: %+v %v",first,err)}
    retry,err:=run(input,true)
    if err!=nil||retry.SQLBatchID!=first.SQLBatchID||!retry.Existing{t.Fatalf("exact retry: %+v %v",retry,err)}
    conflict:=input;conflict.Manifest.Collector.ExecutablePath="different.exe"
    if _,err=run(conflict,false);err==nil{t.Fatal("conflicting manifest admitted")}
    bad:=input;bad.Ready.ReceiptSHA256=strings.Repeat("4",64)
    if _,err=run(bad,false);err==nil{t.Fatal("wrong receipt digest admitted")}
    var n int
    if err=conn.QueryRow(ctx,"SELECT count(*) FROM fi.source_batch WHERE rolling_source_id='test.invalid'").Scan(&n);err!=nil||n!=1{t.Fatalf("parent count %d: %v",n,err)}
    if _,err=conn.Exec(ctx,asa1BatchOriginRollback);err==nil{t.Fatal("rollback with existing native evidence allowed")}
}
