//go:build freebsd && fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Real signed-custody -> committed source + incomplete baseline typed -> ONLY
// missing typed repair -> strict original B-ready coverage, without Accepted.
// Disposable FreeBSD PostgreSQL 18 CI database only; never C220.
package recordingest

import (
    "bytes"
    "context"
    "encoding/base64"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/c1handoff"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

func TestC1DirectInterruptedServerBaselineTypedRepairPostgres18(t *testing.T){
    // Finish the USN fixture through real B and ordinary Accepted before
    // running the existing baseline fixture, preserving the single
    // unfinished generation invariant of the recovery API.
    if !t.Run("V1USN",func(t *testing.T){proveC1InterruptedTypedRepair(t,true)}){return}
    t.Run("ServerBaseline",func(t *testing.T){proveC1InterruptedTypedRepair(t,false)})
}
func proveC1InterruptedTypedRepair(t *testing.T,usn bool){
    if os.Getenv("GITHUB_ACTIONS")!="true"||
       os.Getenv("FI_C1_SCHEMA_CI_ALLOW_DISPOSABLE")!="1"||
       os.Getenv("FI_C1_SCHEMA_CI_ADMIN_DSN")==""{
        t.Fatal("typed repair integration limited to disposable FreeBSD PostgreSQL18 CI")
    }
    ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second)
    defer cancel()
    admin,err:=pgx.Connect(ctx,os.Getenv("FI_C1_SCHEMA_CI_ADMIN_DSN"))
    if err!=nil{t.Fatal(err)}
    defer admin.Close(context.Background())
    // This native test runs after the historical Pending fixtures restored
    // their original SQL role. Reproduce the direct-mode rename for this
    // isolated test, preserving the role OID and existing grants.
    if _,err=admin.Exec(ctx,"ALTER ROLE fi_ingest RENAME TO fi_c1_writer");err!=nil{
        t.Fatalf("disposable direct repair role transition: %v",err)
    }
    defer func(){
        if _,e:=admin.Exec(context.Background(),"ALTER ROLE fi_c1_writer RENAME TO fi_ingest");e!=nil{t.Errorf("disposable repair role restoration: %v",e)}
    }()
    // Exactly match production's separated local socket roles and their
    // insert-only/Accepted-only authority; do not allow journal INSERT from
    // the family worker.
    grants:=[]string{
        `GRANT USAGE ON SCHEMA fi TO fi_c1_writer,fi_c1_publisher`,
        `GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA fi TO fi_c1_writer`,
        `GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA fi TO fi_c1_writer`,
        `REVOKE UPDATE,DELETE,TRUNCATE,MAINTAIN ON ALL TABLES IN SCHEMA fi FROM fi_c1_writer`,
        `REVOKE INSERT ON fi.ingest_journal FROM fi_c1_writer`,
        `REVOKE INSERT ON ALL TABLES IN SCHEMA fi FROM fi_c1_publisher`,
        `GRANT SELECT,MAINTAIN ON ALL TABLES IN SCHEMA fi TO fi_c1_publisher`,
        `GRANT INSERT ON fi.ingest_journal TO fi_c1_publisher`,
    }
    for _,q:=range grants{if _,err=admin.Exec(ctx,q);err!=nil{t.Fatalf("role preflight %q: %v",q,err)}}
    defer func(){
        if _,e:=admin.Exec(context.Background(),"REVOKE INSERT ON ALL TABLES IN SCHEMA fi FROM fi_c1_writer");e!=nil{t.Error(e)}
        if _,e:=admin.Exec(context.Background(),"GRANT SELECT,INSERT,MAINTAIN ON ALL TABLES IN SCHEMA fi TO fi_c1_publisher");e!=nil{t.Error(e)}
    }()
    var socketDirs string
    if err=admin.QueryRow(ctx,"SHOW unix_socket_directories").Scan(&socketDirs);err!=nil{t.Fatal(err)}
    socket:=""
    for _,candidate:=range strings.Split(socketDirs,","){
        candidate=strings.TrimSpace(candidate)
        if !filepath.IsAbs(candidate){continue}
        if _,e:=os.Stat(filepath.Join(candidate,".s.PGSQL.5432"));e==nil{socket=candidate;break}
    }
    if socket==""{t.Fatalf("native local PG socket absent: %s",socketDirs)}
    workerDSN:=fmt.Sprintf("host=%s port=5432 dbname=fi user=fi_c1_writer password=isolated-only-test sslmode=disable",socket)
    publisherDSN:=fmt.Sprintf("host=%s port=5432 dbname=fi user=fi_c1_publisher password=isolated-only-test sslmode=disable",socket)
    if err=c1PreflightDirectCanonicalSQL(ctx,workerDSN);err!=nil{t.Fatalf("production direct repair SQL preflight: %v",err)}
    worker,err:=pgx.Connect(ctx,workerDSN)
    if err!=nil{t.Fatal(err)}
    defer worker.Close(context.Background())

    root:=t.TempDir()
    source:="c1-server-baseline-repair.iss.local"
    if usn{source="c1-v1-usn-repair.iss.local"}
    for _,dir:=range []string{"custody","recorded","ready",filepath.Join("recorded","sources",source)}{
        if err=os.MkdirAll(filepath.Join(root,dir),0700);err!=nil{t.Fatal(err)}
    }
    scope:="volume-"+strings.Repeat("a",32)
    now:=time.Now().UTC().Format(time.RFC3339Nano)
    originalRecords:=make([]spool.Record,0,3)
    if usn{
        fixture:=testUSNScopedCapturePayload()
        observed:=testUSNSelectiveSourceOutcome()
        original:=records.USNReadBatch{
            ObservedAt:fixture.CapturedAt,CollectionMethod:fixture.CollectionMethod,
            ScopeID:fixture.CaptureScopeID,VolumeIdentity:fixture.VolumeIdentity,
            JournalID:fixture.JournalID,StartUSN:fixture.StartUSN,NextUSN:fixture.NextUSN,
            Records:[]records.USNChangeObservation{fixture.Included[0].Source},
        }
        raw,e:=json.Marshal(original);if e!=nil{t.Fatal(e)}
        sum:=sha256.Sum256(raw)
        observed.SourceBatchSHA256=hex.EncodeToString(sum[:])
        header:=usnVolumeHeaderPayload{
            Version:usnOriginalVolumeVersion,ObservedAt:original.ObservedAt,
            CollectionMethod:original.CollectionMethod,CaptureScopeID:original.ScopeID,
            JournalID:original.JournalID,VolumeIdentity:original.VolumeIdentity,
            StartUSN:original.StartUSN,NextUSN:original.NextUSN,
            SourceBatchSHA256:observed.SourceBatchSHA256,SourceRecordCount:1,
        }
        change:=usnVolumeChangePayload{
            Version:header.Version,CaptureScopeID:header.CaptureScopeID,
            JournalID:header.JournalID,StartUSN:header.StartUSN,NextUSN:header.NextUSN,
            SourceBatchSHA256:header.SourceBatchSHA256,SourceRecordCount:1,
            RecordOrdinal:0,Change:original.Records[0],
        }
        add:=func(kind,scope string,p any){
            payload,e:=json.Marshal(p);if e!=nil{t.Fatal(e)}
            originalRecords=append(originalRecords,spool.Record{
                Version:spool.RecordVersion,RecordKind:kind,ScopeID:scope,WrittenAt:now,Payload:payload,
            })
        }
        // Deliberately put the selective child before its original event.
        // Recovery must retain signed order but project missing parents first.
        add("USNVolumeHeader",header.CaptureScopeID,header)
        add("USNSelectiveObservation",observed.GovernedScopeID,observed)
        add("USNVolumeChange",header.CaptureScopeID,change)
    }else{for i:=0;i<3;i++{
        path:=fmt.Sprintf("C:\\Missing\\baseline-%d.bin",i)
        // The signed Windows error path is UTF16LE; ASCII fixture paths
        // use the identical base64url framing without requiring Windows.
        utf16:=make([]byte,0,len(path)*2)
        for j:=0;j<len(path);j++{utf16=append(utf16,path[j],0)}
        payload,e:=json.Marshal(serverBaselineCollectionErrorPayload{
            Version:serverBaselineErrorVersion,
            RunID:"ci-incomplete-server-baseline",
            SourceVolumeScopeID:scope,Root:"C:\\",ObservedAt:now,
            Error:ntfsCollectionErrorPayload{
                PathDisplay:path,
                PathUTF16LEBase64URL:base64.RawURLEncoding.EncodeToString(utf16),
                Error:"CI controlled access-denied baseline observation",
            },
        })
        if e!=nil{t.Fatal(e)}
        originalRecords=append(originalRecords,spool.Record{
            Version:spool.RecordVersion,RecordKind:"ServerBaselineCollectionError",
            ScopeID:scope,WrittenAt:now,Payload:payload,
        })
    }
    }
    signed:=m1WriteSignedGenerationRecords(t,root,source,originalRecords)
    custody:=c1NativeBCustodyConfig{
        CustodyRoot:filepath.Join(root,"custody"),RecordedRoot:filepath.Join(root,"recorded"),
        SourceNamespaces:true,MaxCanonicalBytes:64<<20,MaxEncodedBytes:64<<20,
        MaxManifestBytes:1<<20,
    }
    trust:=func(requested string)(generationTrustBundle,error){
        if requested!=source{return generationTrustBundle{},errors.New("foreign CI source")}
        return signed.Trust,nil
    }
    original,err:=c1StreamOriginalSignedManifestPlanWithTrust(ctx,source,signed.GenerationID,custody,trust)
    if err!=nil{t.Fatal(err)}
    if len(original.Batches)!=1||original.Receipt.RecordCount!=3{t.Fatal("invalid signed baseline generation")}
    batch:=original.Batches[0]
    start:=c1handoff.Frame{
        Kind:c1handoff.Start,Sequence:1,SourceID:source,
        GenerationID:signed.GenerationID,ReceiptSHA256:original.ReceiptSHA256,
        ExpectedRecords:3,BatchIDs:[]string{batch.BatchID},
    }
    if err=start.Validate();err!=nil{t.Fatal(err)}
    cacheRoot:=filepath.Join(root,"receiver-cache")
    if err=os.Mkdir(cacheRoot,0700);err!=nil{t.Fatal(err)}
    provisional,err:=backlogVerifiedCacheBegin(cacheRoot,original.ReceiptSHA256)
    if err!=nil{t.Fatal(err)}
    frozen,err:=os.ReadFile(filepath.Join(root,source,"frozen",batch.DataArtifactName))
    if err!=nil{t.Fatal(err)}
    if err=writeBacklogStageFile(backlogCacheBatchData(provisional,0),frozen);err!=nil{t.Fatal(err)}
    if err=writeBacklogStageFile(backlogCacheBatchManifest(provisional,0),batch.ManifestRawBytes);err!=nil{t.Fatal(err)}
    if err=backlogVerifiedCacheCommit(cacheRoot,provisional,
        original.ReceiptSHA256,original.Receipt.TransferSHA256,
        original.Receipt.BatchCount,original.Receipt.RecordCount,
        original.Receipt.DataBytes);err!=nil{t.Fatal(err)}
    custody.ReceiverVerifiedCacheRoot=cacheRoot
    config:=C1SoRLocalConfig{
        SourceID:source,WorkerDSN:workerDSN,PublisherDSN:publisherDSN,
        SQLWorkersMax:2,Custody:custody,
    }
    cached,err:=LoadC1SoRReceiverVerifiedCache(ctx,config,signed.GenerationID)
    if err!=nil{t.Fatal(err)}
    defer cached.Close()
    ledger,err:=worker.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.ReadCommitted})
    if err!=nil{t.Fatal(err)}
    ids,err:=c1StageOriginalCanonicalLedgerTx(ctx,ledger,cached)
    if err!=nil{_ =ledger.Rollback(context.Background());t.Fatal(err)}
    if len(ids)!=1{t.Fatal("missing original signed batch SQL identity")}
    if err=ledger.Commit(ctx);err!=nil{t.Fatal(err)}

    // Commit all three authentic SourceParent records but only the FIRST
    // original typed root. This is the exact interrupted family state seen
    // at C220, scaled down without fabricating SQL/source identities.
    tx,err:=worker.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.ReadCommitted})
    if err!=nil{t.Fatal(err)}
    lines:=bytes.Split(bytes.TrimSuffix(frozen,[]byte{'\n'}),[]byte{'\n'})
    if len(lines)!=3{t.Fatalf("signed source line count %d",len(lines))}
    for i,line:=range lines{
        line=append(append([]byte(nil),line...),byte('\n'))
        prepared,e:=PrepareSourceRecord(line)
        if e!=nil{t.Fatal(e)}
        var sourceRecordID int64
        e=tx.QueryRow(ctx,`INSERT INTO fi.source_record
            (source_batch_id,record_ordinal,version,record_kind,scope_id,written_at,
             record_bytes,record_sha256,ingest_version)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
            RETURNING source_record_id`,
            ids[0],int64(i+1),prepared.Record.Version,prepared.Record.RecordKind,
            prepared.Record.ScopeID,prepared.WrittenAtUTC,prepared.RecordBytes,
            prepared.RecordDigest[:],IngestVersion).Scan(&sourceRecordID)
        if e!=nil{_ =tx.Rollback(context.Background());t.Fatal(e)}
        if i==0{
            if e=ProjectSourceRecord(ctx,tx,source,sourceRecordID,prepared);e!=nil{
                _ =tx.Rollback(context.Background());t.Fatal(e)
            }
        }
    }
    if err=tx.Commit(ctx);err!=nil{t.Fatal(err)}
    if _,err=AuditC1DirectCommittedRecovery(ctx,config,cached);err==nil{
        t.Fatal("strict read-only recovery audit accepted incomplete typed SQL")
    }
    repair:=RepairC1DirectCommittedServerBaseline
    if usn{repair=RepairC1DirectCommittedUSN}
    // A normal live owner must exclude even this explicitly approved repair.
    lockOwner:=&C1SoRService{DSN:workerDSN}
    if err=lockOwner.acquirePendingSessionLock(ctx);err!=nil{t.Fatal(err)}
    _,blocked:=repair(ctx,config,cached)
    if e:=lockOwner.pendingSession.Close(ctx);e!=nil{t.Fatal(e)}
    if blocked==nil{t.Fatal("typed repair overlapped normal READY ownership")}
    repaired,err:=repair(ctx,config,cached)
    if err!=nil{t.Fatalf("signed generation baseline repair failed: %v",err)}
    if repaired.PreviouslyMissing!=2||repaired.TypedInserted!=2||repaired.AcceptedEvents!=0{
        t.Fatalf("incorrect typed repair %+v",repaired)
    }
    proved,err:=AuditC1DirectCommittedRecovery(ctx,config,cached)
    if err!=nil||proved.CommittedRecords!=3||proved.AcceptedEvents!=0{
        t.Fatalf("strict signed coverage still incomplete: %+v %v",proved,err)
    }
    second,err:=repair(ctx,config,cached)
    if err!=nil||second.PreviouslyMissing!=0||second.TypedInserted!=0{
        t.Fatalf("idempotent audited rerun modified typed SQL: %+v %v",second,err)
    }
    var sourceCount,typedCount,acceptedCount int64
    typedSQL:="SELECT source_record_id FROM fi.server_baseline_collection_error"
    if usn{typedSQL="SELECT source_record_id FROM fi.usn_volume_header UNION ALL SELECT source_record_id FROM fi.usn_volume_change UNION ALL SELECT source_record_id FROM fi.usn_selective_observation"}
    err=admin.QueryRow(ctx,`SELECT
      (SELECT count(*) FROM fi.source_record sr JOIN fi.source_batch sb USING(source_batch_id)
       JOIN fi.recorded_generation g USING(recorded_generation_id)
       WHERE g.source_id=$1 AND g.generation_id=$2),
      (SELECT count(*) FROM (`+typedSQL+`) x
       JOIN fi.source_record sr USING(source_record_id)
       JOIN fi.source_batch sb USING(source_batch_id)
       JOIN fi.recorded_generation g USING(recorded_generation_id)
       WHERE g.source_id=$1 AND g.generation_id=$2),
      (SELECT count(*) FROM fi.ingest_journal j WHERE j.source_id=$1 AND j.generation_id=$2
       AND j.outcome='Accepted')`,source,signed.GenerationID).Scan(&sourceCount,&typedCount,&acceptedCount)
    if err!=nil{t.Fatal(err)}
    if sourceCount!=3||typedCount!=3||acceptedCount!=0{
        t.Fatalf("repair changed source or Accepted instead of ONLY typed roots source=%d typed=%d accepted=%d",sourceCount,typedCount,acceptedCount)
    }
    t.Log("PASS: original sender-signed receiver custody, three durable source rows, two missing typed rows, typed-only repair, strict coverage proof, idempotent rerun, zero Accepted")
    if usn{
        plan,_,e:=c1DirectCommittedRecoveryPlan(ctx,config,cached)
        if e!=nil{t.Fatal(e)}
        proof:=c1TestNativeBReadyProtocol(t,ctx,admin,plan,custody,signed.Trust)
        drain:=c1handoff.Frame{
            Kind:c1handoff.Drain,Sequence:2,SourceID:source,
            GenerationID:signed.GenerationID,ReceiptSHA256:original.ReceiptSHA256,
        }
        if e=c1DirectWriteAccepted(ctx,publisherDSN,drain,3,1,proof,plan);e!=nil{t.Fatal(e)}
        status,e:=c1ReadCanonicalAcceptanceAfterB(ctx,workerDSN,source,signed.GenerationID,original.ReceiptSHA256)
        if e!=nil||status!=c1handoff.FinalAccepted{t.Fatalf("USN recovery final Accepted readback: %v %v",status,e)}
        t.Log("PASS: v1 repaired USN generation independently verified by real B process and ordinary journal-only publisher")
    }
}
