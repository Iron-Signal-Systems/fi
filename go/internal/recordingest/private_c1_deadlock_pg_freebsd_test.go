//go:build freebsd && fi_c1_sor_dev && fi_c1_schema_pg_integration
//
// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Genuine concurrent PostgreSQL 18 NTFS INSERT/ON CONFLICT deadlock.
// Runs only on the disposable FreeBSD CI cluster. Never on C220.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "os"
    "sync"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

func TestC1RollbackConfirmedNativeNTFSIdentityDeadlock(t *testing.T){
    if os.Getenv("GITHUB_ACTIONS")!="true"||
       os.Getenv("FI_C1_SCHEMA_CI_ALLOW_DISPOSABLE")!="1"||
       os.Getenv("FI_C1_SCHEMA_CI_ADMIN_DSN")==""{
        t.Fatal("real NTFS deadlock fixture limited to disposable FreeBSD PostgreSQL 18 CI")
    }
    ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
    defer cancel()
    dsn:=os.Getenv("FI_C1_SCHEMA_CI_ADMIN_DSN")
    admin,err:=pgx.Connect(ctx,dsn)
    if err!=nil{t.Fatal(err)}
    defer admin.Close(context.Background())

    // Unique disposable volume, separate from signed FI generations.
    guid:=fmt.Sprintf("fi-c1-deadlock-ci-%d",time.Now().UnixNano())
    var volume int64
    err=admin.QueryRow(ctx,`INSERT INTO fi.ntfs_volume
        (source_id,identity_method_version,volume_guid,volume_serial)
        VALUES('fi-c1-deadlock-fixture','windows-file-id-info-ntfs/0.1',$1,1)
        RETURNING ntfs_volume_id`,guid).Scan(&volume)
    if err!=nil{t.Fatal(err)}

    // Both workers create different first NTFS identities, then attempt
    // the other's still-uncommitted identity. PostgreSQL must report 40P01
    // for one worker. Its FULL transaction rolls back before the retry.
    first:=records.NTFSObjectIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",
        FileReferenceNumber:"9123456001",SequenceNumber:"1"}
    second:=records.NTFSObjectIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",
        FileReferenceNumber:"9123456002",SequenceNumber:"1"}
    ready:=make(chan struct{},2)
    release:=make(chan struct{})
    type outcome struct{attempts int;err error}
    results:=make([]outcome,2)
    var wg sync.WaitGroup
    for i:=0;i<2;i++{
        i:=i
        wg.Add(1)
        go func(){
            defer wg.Done()
            conn,e:=pgx.Connect(ctx,dsn)
            if e!=nil{results[i].err=e;return}
            defer conn.Close(context.Background())
            a,b:=first,second
            if i==1{a,b=b,a}
            results[i].err=privateC1RetryDeadlockedFamily(ctx,privateP6Other,func()(result error){
                results[i].attempts++
                tx,e:=conn.Begin(ctx)
                if e!=nil{return e}
                commitAttempted:=false
                defer func(){
                    if !commitAttempted {
                        result=privateC1ClassifyRolledBackFamilySQL(tx,result)
                    }
                }()
                if _,result=ensureNTFSObject(ctx,tx,volume,a);result!=nil{return result}
                if results[i].attempts==1{
                    select{case ready<-struct{}{}:case <-ctx.Done():return ctx.Err()}
                    select{case <-release:case <-ctx.Done():return ctx.Err()}
                }
                if _,result=ensureNTFSObject(ctx,tx,volume,b);result!=nil{return result}
                commitAttempted=true
                return tx.Commit(ctx)
            })
        }()
    }
    for i:=0;i<2;i++{
        select{
        case <-ready:
        case <-ctx.Done():
            close(release);wg.Wait()
            t.Fatalf("two concurrent conflicting NTFS identity transactions did not synchronize: %v",ctx.Err())
        }
    }
    close(release)
    wg.Wait()
    if err:=ctx.Err();err!=nil{t.Fatalf("native deadlock test timed out: %v",err)}
    var retried bool
    for i,result:=range results{
        if result.err!=nil{t.Fatalf("worker %d failed: attempts=%d err=%v",i,result.attempts,result.err)}
        if result.attempts<1||result.attempts>privateC1DeadlockMaxAttempts{
            t.Fatalf("worker %d invalid retry count %d",i,result.attempts)
        }
        retried = retried || result.attempts>1
    }
    if !retried{t.Fatal("fixture did not trigger a real PostgreSQL deadlock/retry")}

    var count int64
    err=admin.QueryRow(ctx,`SELECT count(*) FROM fi.ntfs_object
        WHERE ntfs_volume_id=$1 AND file_reference_number IN (9123456001,9123456002)`,volume).Scan(&count)
    if err!=nil{t.Fatal(err)}
    if count!=2{t.Fatalf("deadlock recovery must commit exactly two distinct NTFS identities, got %d",count)}
    if _,err=admin.Exec(ctx,`DELETE FROM fi.ntfs_object WHERE ntfs_volume_id=$1`,volume);err!=nil{t.Fatal(err)}
    if _,err=admin.Exec(ctx,`DELETE FROM fi.ntfs_volume WHERE ntfs_volume_id=$1`,volume);err!=nil{t.Fatal(err)}
    if errors.Is(results[0].err,context.Canceled)||errors.Is(results[1].err,context.Canceled){
        t.Fatal("cancellation is not a successful deadlock recovery")
    }
    t.Logf("PASS: real PostgreSQL NTFS identity cross-transaction 40P01; both workers committed; attempts=%d,%d; no duplicate identity rows",results[0].attempts,results[1].attempts)
}


// Exercise the actual shared File/Other SQL insert boundary with independently
// connected PostgreSQL workers and reverse incoming traversal order. The
// application sorts each request set; INSERT must preserve that same order.
func TestC1SortedNTFSIdentityBatchNativeContention(t *testing.T) {
    if os.Getenv("GITHUB_ACTIONS")!="true"||
       os.Getenv("FI_C1_SCHEMA_CI_ALLOW_DISPOSABLE")!="1"||
       os.Getenv("FI_C1_SCHEMA_CI_ADMIN_DSN")==""{
        t.Fatal("native sorted prefetch contention test requires disposable FreeBSD PostgreSQL CI")
    }
    ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
    defer cancel()
    dsn:=os.Getenv("FI_C1_SCHEMA_CI_ADMIN_DSN")
    admin,err:=pgx.Connect(ctx,dsn)
    if err!=nil{t.Fatal(err)}
    defer admin.Close(context.Background())

    guid:=fmt.Sprintf("fi-c1-sorted-batch-ci-%d",time.Now().UnixNano())
    var volume int64
    if err=admin.QueryRow(ctx,`INSERT INTO fi.ntfs_volume
        (source_id,identity_method_version,volume_guid,volume_serial)
        VALUES('fi-c1-sorted-batch-fixture','windows-file-id-info-ntfs/0.1',$1,1)
        RETURNING ntfs_volume_id`,guid).Scan(&volume);err!=nil{t.Fatal(err)}

    const rounds=8
    const keysPerRound=5
    for round:=0;round<rounds;round++{
        start:=make(chan struct{})
        type outcome struct{err error}
        results:=make([]outcome,2)
        var wg sync.WaitGroup
        for worker:=0;worker<2;worker++{
            worker:=worker
            wg.Add(1)
            go func(){
                defer wg.Done()
                conn,e:=pgx.Connect(ctx,dsn)
                if e!=nil{results[worker].err=e;return}
                defer conn.Close(context.Background())
                tx,e:=conn.Begin(ctx)
                if e!=nil{results[worker].err=e;return}
                defer tx.Rollback(context.Background())
                requests:=make([]*ntfsIdentityPrefetchRequest,0,keysPerRound)
                for i:=0;i<keysPerRound;i++{
                    sourceOrder:=i
                    if worker==1{sourceOrder=keysPerRound-1-i}
                    frn:=fmt.Sprintf("%d",9000000000+round*100+sourceOrder)
                    requests=append(requests,&ntfsIdentityPrefetchRequest{
                        key:ntfsIdentityPrefetchKey{volumeID:volume,frn:frn,sequence:"1"},
                        method:"windows-file-id-info-ntfs/0.1",
                    })
                }
                sortNTFSIdentityPrefetchRequests(requests)
                select{
                case <-start:
                case <-ctx.Done():results[worker].err=ctx.Err();return
                }
                if results[worker].err=prefetchNTFSObjectBatch(ctx,tx,newNTFSObjectCache(),requests);results[worker].err!=nil{return}
                results[worker].err=tx.Commit(ctx)
            }()
        }
        close(start)
        wg.Wait()
        for worker,result:=range results{
            if result.err!=nil{t.Fatalf("round %d worker %d sorted concurrent insert failed: %v",round,worker,result.err)}
        }
    }

    var actual int64
    if err=admin.QueryRow(ctx,`SELECT count(*) FROM fi.ntfs_object
        WHERE ntfs_volume_id=$1`,volume).Scan(&actual);err!=nil{t.Fatal(err)}
    if actual!=rounds*keysPerRound{
        t.Fatalf("expected %d unique ordered NTFS identities; got %d",rounds*keysPerRound,actual)
    }
    if _,err=admin.Exec(ctx,`DELETE FROM fi.ntfs_object WHERE ntfs_volume_id=$1`,volume);err!=nil{t.Fatal(err)}
    if _,err=admin.Exec(ctx,`DELETE FROM fi.ntfs_volume WHERE ntfs_volume_id=$1`,volume);err!=nil{t.Fatal(err)}
    t.Logf("PASS: eight native PostgreSQL rounds of opposing File/Other identity traversal; sorted SQL insert and unique identity count intact")
}
