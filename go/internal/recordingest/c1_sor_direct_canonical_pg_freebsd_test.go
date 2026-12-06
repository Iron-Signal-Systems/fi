//go:build freebsd && fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Real signed receiver fixture, genuine FreeBSD PostgreSQL18, EXACT canonical
// SourceParent/family P6 COPY, real independent B child OS process and ONE
// journal-only Accepted. Runs only after all existing Pending integration
// tests, in disposable CI with its own cluster and no live C220 access.
package recordingest

import (
    "context"
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/c1handoff"
    "github.com/jackc/pgx/v5"
)

func c1TestDirectCanonicalSignedPostgres18(t *testing.T,ctx context.Context,
    admin,worker,publisher *pgx.Conn){
    t.Helper()
    if os.Getenv("GITHUB_ACTIONS")!="true"||
       os.Getenv("FI_C1_SCHEMA_CI_ALLOW_DISPOSABLE")!="1"||
       admin==nil||worker==nil||publisher==nil{
        t.Fatal("C1 direct: disposable native FreeBSD PostgreSQL18 only")
    }
    var sid string
    if err:=admin.QueryRow(ctx,`SELECT current_database()||'|'||
        current_setting('data_directory')||'|'||
        (SELECT system_identifier FROM pg_control_system())::text`).Scan(&sid);err!=nil{
        t.Fatal(err)
    }
    if admin==worker||admin==publisher||worker==publisher{
        t.Fatal("C1 direct: distinct SQL administrator, worker and journal roles required")
    }
    // After previous Pending tests, perform the same narrow role cutover
    // planned for real C220. No shared canonical UPDATE, no worker journal.
    // The disposable PG18 pending installer uses the historical
    // schema-creation identity. Mimic the DEV-only cutover by renaming
    // that existing role (OID and grants are preserved).
    if _,err:=admin.Exec(ctx,"ALTER ROLE fi_ingest RENAME TO fi_c1_writer");err!=nil{
        t.Fatalf("C1 direct SQL role transition: %v",err)
    }
    defer func(){
        if _,e:=admin.Exec(context.Background(),
            "ALTER ROLE fi_c1_writer RENAME TO fi_ingest");e!=nil{
            t.Errorf("C1 direct SQL role restoration: %v",e)
        }
    }()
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
    for _,sql:=range grants{
        if _,err:=admin.Exec(ctx,sql);err!=nil{
            t.Fatalf("C1 direct disposable role cutover %q: %v",sql,err)
        }
    }
    // The native acceptance workflow runs independent power-loss Pending
    // tests afterward on the SAME disposable VM PostgreSQL server.
    // Revert only these test-local grants before that unrelated fixture;
    // production's separate operator-governed role cutover is unchanged.
    defer func(){
        if _,e:=admin.Exec(context.Background(),
            "REVOKE INSERT ON ALL TABLES IN SCHEMA fi FROM fi_c1_writer");e!=nil{
            t.Errorf("C1 direct CI role cleanup worker: %v",e)
        }
        if _,e:=admin.Exec(context.Background(),
            "GRANT SELECT,INSERT,MAINTAIN ON ALL TABLES IN SCHEMA fi TO fi_c1_publisher");e!=nil{
            t.Errorf("C1 direct CI role cleanup publisher: %v",e)
        }
    }()
    // The fixture's administrative SQL sessions may use a local TCP URI,
    // but the actual direct C1 service and B child MUST open a local Unix
    // socket. Resolve it from the disposable PG18 server itself.
    var socketRoots string
    if err:=admin.QueryRow(ctx,"SHOW unix_socket_directories").Scan(&socketRoots);err!=nil{
        t.Fatal(err)
    }
    socketDir:=""
    for _,candidate:=range strings.Split(socketRoots,","){
        candidate=strings.TrimSpace(candidate)
        if !filepath.IsAbs(candidate){continue}
        if _,err:=os.Stat(filepath.Join(candidate,".s.PGSQL.5432"));err==nil{
            socketDir=candidate;break
        }
    }
    if socketDir==""{t.Fatalf("C1 direct: disposable PG18 local Unix socket missing from %q",socketRoots)}
    workerDSN:=fmt.Sprintf("host=%s port=5432 dbname=fi user=fi_c1_writer password=isolated-only-test sslmode=disable",socketDir)
    publisherDSN:=fmt.Sprintf("host=%s port=5432 dbname=fi user=fi_c1_publisher password=isolated-only-test sslmode=disable",socketDir)
    if err:=c1PreflightDirectCanonicalSQL(ctx,workerDSN);err!=nil{
        t.Fatalf("C1 direct role preflight on real disposable canonical SQL: %v",err)
    }
    c1TestControlSQLReuse(t,ctx,workerDSN,publisherDSN)
    root:=t.TempDir()
    source:="c1-direct-signed-fixture.iss.local"
    for _,name:=range []string{
        "custody","recorded","ready",
        filepath.Join("recorded","sources",source),
    } {
        if err:=os.MkdirAll(filepath.Join(root,name),0700);err!=nil{t.Fatal(err)}
    }
    signed:=m1WriteSignedGeneration(t,root,source)
    custody:=c1NativeBCustodyConfig{
        CustodyRoot:filepath.Join(root,"custody"),
        RecordedRoot:filepath.Join(root,"recorded"),SourceNamespaces:true,
        MaxCanonicalBytes:64<<20,MaxEncodedBytes:64<<20,
        MaxManifestBytes:1<<20,
    }
    trust:=func(requested string)(generationTrustBundle,error){
        if requested!=source{return generationTrustBundle{},fmt.Errorf("C1 direct: foreign signed source %s",requested)}
        return signed.Trust,nil
    }
    original,err:=c1StreamOriginalSignedManifestPlanWithTrust(
        ctx,source,signed.GenerationID,custody,trust)
    if err!=nil{t.Fatalf("C1 direct original signed receipt: %v",err)}
    if len(original.Batches)!=1||original.Receipt.RecordCount!=1{
        t.Fatal("C1 direct: malformed signed one-batch fixture")
    }
    batch:=original.Batches[0]
    start:=c1handoff.Frame{
        Kind:c1handoff.Start,Sequence:1,SourceID:source,
        GenerationID:signed.GenerationID,ReceiptSHA256:original.ReceiptSHA256,
        ExpectedRecords:1,BatchIDs:[]string{batch.BatchID},
    }
    if err=start.Validate();err!=nil{t.Fatal(err)}
    // Real C1 canonical bootstrap reads the receiver-authenticated batch
    // cache, not a second upfront FIGT re-extraction. Construct that same
    // exact receipt-bound read-only input using the genuine signed fixture.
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
    cached,err:=c1DirectCanonicalReceiverPlan(ctx,start,custody)
    if err!=nil{t.Fatalf("C1 direct original receiver cache bootstrap: %v",err)}
    if cached.ReceiptSHA256!=original.ReceiptSHA256||
        len(cached.Batches)!=len(original.Batches){
        t.Fatal("C1 direct: cache bootstrap changed original signed receipt")
    }

    var historical int64
    if err=admin.QueryRow(ctx,`SELECT count(*) FROM fi.ingest_journal WHERE outcome='Accepted'`).
        Scan(&historical);err!=nil{t.Fatal(err)}
    // The production bootstrap uses the same original insertRecordedGeneration
    // and bounded source_batch COPY. All direct typed workers reuse P6.
    ledger,err:=worker.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.ReadCommitted})
    if err!=nil{t.Fatal(err)}
    ids,err:=c1StageOriginalCanonicalLedgerTx(ctx,ledger,cached)
    if err!=nil{_ =ledger.Rollback(context.Background());t.Fatalf("C1 signed canonical ledger: %v",err)}
    if len(ids)!=1||ids[0]<=0{t.Fatal("C1 signed ledger returned invalid source batch identity")}
    if err=ledger.Commit(ctx);err!=nil{t.Fatal(err)}
    raw,err:=os.ReadFile(filepath.Join(root,source,"frozen",batch.DataArtifactName))
    if err!=nil{t.Fatal(err)}
    prepared,err:=PrepareSourceRecord(raw)
    if err!=nil{t.Fatal(err)}
    family,err:=privateP6KindFamily(prepared.Record.RecordKind)
    if err!=nil{t.Fatal(err)}
    record:=privateP6Record{
        signedBatchIndex:0,sourceBatchID:ids[0],ordinal:1,prepared:prepared,
    }
    // The old established test connection retains its SQL role OID, but
    // newly opened workers must authenticate with the renamed LOGIN name.
    workerConfig:=worker.Config().Copy()
    workerConfig.User="fi_c1_writer"
    opener:=func(ctx context.Context,_,_ string)(*pgx.Conn,int64,error){
        conn,err:=pgx.ConnectConfig(ctx,workerConfig.Copy())
        if err!=nil{return nil,0,err}
        var pid int64
        if err=conn.QueryRow(ctx,"SELECT pg_backend_pid()::bigint").Scan(&pid);err!=nil{
            _=conn.Close(context.Background());return nil,0,err
        }
        return conn,pid,nil
    }
    pool,err:=newC1SQLWithOpener(ctx,"","",source,2,false,opener,false,"fi")
    if err!=nil{t.Fatalf("C1 direct original P6 SQL pool: %v",err)}
    if err=pool.Source(ctx,[]privateP6Record{record});err!=nil{
        pool.Close();t.Fatalf("C1 direct ordered SourceParent: %v",err)
    }
    if err=pool.WaitSource(ctx);err!=nil{
        pool.Close();t.Fatalf("C1 direct SourceParent COMMIT: %v",err)
    }
    if err=pool.Family(ctx,family,[]privateP6Record{record});err!=nil{
        pool.Close();t.Fatalf("C1 direct typed family: %v",err)
    }
    if err=pool.WaitFamily(ctx,family);err!=nil{
        pool.Close();t.Fatalf("C1 direct typed-family COMMIT: %v",err)
    }
    if err=pool.WaitAll(ctx);err!=nil{
        pool.Close();t.Fatalf("C1 direct original P6 SQL drain: %v",err)
    }
    pool.Close()
    var persisted,accepted int64
    if err=admin.QueryRow(ctx,`SELECT
        (SELECT count(*) FROM fi.source_record r JOIN fi.source_batch b USING(source_batch_id)
         JOIN fi.recorded_generation g USING(recorded_generation_id)
         WHERE g.source_id=$1 AND g.generation_id=$2),
        (SELECT count(*) FROM fi.ingest_journal WHERE source_id=$1 AND generation_id=$2 AND outcome='Accepted')`,
        source,signed.GenerationID).Scan(&persisted,&accepted);err!=nil{t.Fatal(err)}
    if persisted!=1||accepted!=0{
        t.Fatalf("C1 direct: committed canonical record unavailable before B or accepted early: source=%d accepted=%d",persisted,accepted)
    }
    transfer:=original.Receipt.TransferSHA256
    descriptors:=[]BacklogCheckpointDescriptor{
        {SourceID:source,GenerationID:signed.GenerationID,
            ReceiptSHA256:original.ReceiptSHA256,TransferSHA256:transfer,
            EndBatch:0,EndRecord:0},
        {SourceID:source,GenerationID:signed.GenerationID,
            ReceiptSHA256:original.ReceiptSHA256,TransferSHA256:transfer,
            StartBatch:0,EndBatch:1,StartRecord:0,EndRecord:1,
            DataBytes:uint64(batch.Manifest.DataBytes)},
    }
    plan:=c1NativeBPlan{
        Start:start,SQLIDs:ids,Batches:original.Batches,
        Descriptors:descriptors,Transfer:transfer,SQLSchema:"fi",
    }
    // Simulate the real 22B fail-closed state: canonical source/family SQL
    // was already committed, but independent B failed before Accepted.
    // An exact read-only recovery must reconstruct the identical signed
    // plan from the receiver-authenticated cache and committed SQL; it
    // must not INSERT another source row.
    recoveryConfig:=C1SoRLocalConfig{
        SourceID:source,WorkerDSN:workerDSN,PublisherDSN:publisherDSN,
        SQLWorkersMax:2,Custody:custody,
    }
    recovered,audit,err:=c1DirectCommittedRecoveryPlan(ctx,recoveryConfig,cached)
    if err!=nil{t.Fatalf("C1 direct committed recovery read-only audit: %v",err)}
    if audit.SignedRecords!=1||audit.CommittedRecords!=1||
       audit.SignedBatches!=1||audit.ReportingGroups!=1||audit.AcceptedEvents!=0||
       recovered.Start.SourceID!=plan.Start.SourceID ||
       recovered.Start.GenerationID!=plan.Start.GenerationID ||
       recovered.Start.ReceiptSHA256!=plan.Start.ReceiptSHA256 ||
       recovered.Start.ExpectedRecords!=plan.Start.ExpectedRecords ||
       len(recovered.Start.BatchIDs)!=1 ||
       recovered.Start.BatchIDs[0]!=plan.Start.BatchIDs[0] ||
       len(recovered.SQLIDs)!=1 ||
       recovered.SQLIDs[0]!=plan.SQLIDs[0] ||
       recovered.Transfer!=plan.Transfer||
       len(recovered.Descriptors)!=len(plan.Descriptors){
        t.Fatal("C1 direct committed recovery did not reconstruct original exact signed B plan")
    }
    // Reuse the independently reconstructed recovery plan for the very
    // same real separate OS process B and locked journal-only publisher.
    plan=recovered
    // The original signed row is independently replay-verified in an
    // entirely separate FreeBSD test OS process against real canonical SQL.
    // The parent exercises actual READY -> B PASS -> FINAL PASS IPC.
    proof:=c1TestNativeBReadyProtocol(t,ctx,admin,plan,custody,signed.Trust)
    drain:=c1handoff.Frame{
        Kind:c1handoff.Drain,Sequence:2,SourceID:source,
        GenerationID:signed.GenerationID,ReceiptSHA256:original.ReceiptSHA256,
    }
    if err=drain.Validate();err!=nil{t.Fatal(err)}
    if err=c1DirectWriteAccepted(ctx,publisherDSN,drain,1,1,
        strings.Repeat("0",64),plan);err==nil{
        t.Fatal("C1 direct: fabricated B digest accepted without locked signed row proof")
    }
    // Exercise the normal READY publisher while a different transaction
    // holds the same table lock mode as an in-flight SourceParent INSERT.
    // No unrelated data writes should be blocked by journal publication.
    func(){
        other,err:=admin.Begin(ctx)
        if err!=nil{t.Fatal(err)}
        defer other.Rollback(context.Background())
        if _,err=other.Exec(ctx,"LOCK TABLE fi.source_record IN ROW EXCLUSIVE MODE");err!=nil{t.Fatal(err)}
        owner:=&c1ReadyOwner{}
        fence:=owner.sourceFence(source)
        fence.Lock()
        defer fence.Unlock()
        bounded,cancel:=context.WithTimeout(ctx,5*time.Second)
        defer cancel()
        if err=c1DirectWriteAcceptedWithScope(bounded,publisherDSN,drain,1,1,proof,plan,true);err!=nil{
            t.Fatalf("C1 direct: journal-only publication blocked by unrelated SQL write: %v",err)
        }
    }()
    if err=c1DirectWriteAccepted(ctx,publisherDSN,drain,1,1,proof,plan);err==nil{
        t.Fatal("C1 direct: duplicate Accepted journal was written")
    }
    state,err:=c1ReadCanonicalAcceptanceAfterB(ctx,workerDSN,
        source,signed.GenerationID,original.ReceiptSHA256)
    if err!=nil||state!=c1handoff.FinalAccepted{
        t.Fatalf("C1 direct fresh canonical Accepted readback: %d %v",state,err)
    }
    var canonicalRows,acceptedRows,after int64
    if err=admin.QueryRow(ctx,`SELECT
        (SELECT count(*) FROM fi.source_record r JOIN fi.source_batch b USING(source_batch_id)
         JOIN fi.recorded_generation g USING(recorded_generation_id)
         WHERE g.source_id=$1 AND g.generation_id=$2),
        (SELECT count(*) FROM fi.ingest_journal j
         WHERE j.source_id=$1 AND j.generation_id=$2 AND j.outcome='Accepted'),
        (SELECT count(*) FROM fi.ingest_journal WHERE outcome='Accepted')`,
        source,signed.GenerationID).Scan(&canonicalRows,&acceptedRows,&after);err!=nil{t.Fatal(err)}
    if canonicalRows!=1||acceptedRows!=1||after!=historical+1{
        t.Fatalf("C1 direct canonical changed history or duplicated source rows: source=%d accepted=%d historical=%d after=%d",canonicalRows,acceptedRows,historical,after)
    }
    if _,_,err=c1DirectCommittedRecoveryPlan(ctx,recoveryConfig,cached);err==nil{
        t.Fatal("C1 direct committed recovery accepted duplicate generation")
    }
    t.Logf("PASS: original receiver-signed custody -> original direct canonical P6 SourceParent/family -> distinct process B -> ONE Accepted journal without 49-table republish; preserved prior %d Accepted; fixture system=%s",historical,sid)
}

func c1TestControlSQLReuse(t *testing.T,ctx context.Context,workerDSN,publisherDSN string){
    t.Helper()
    pools:=newC1ControlSQLPools(1,workerDSN)
    defer pools.close()
    ctx=context.WithValue(ctx,c1ControlSQLContextKey{},pools)
    if err:=c1PreflightDirectCanonicalSQL(ctx,workerDSN);err!=nil{t.Fatal(err)}
    if err:=c1PreflightLocalPublisher(ctx,publisherDSN);err!=nil{t.Fatal(err)}
    if err:=c1PreflightDirectCanonicalSQL(ctx,workerDSN);err!=nil{t.Fatal(err)}
    if err:=c1PreflightLocalPublisher(ctx,publisherDSN);err!=nil{t.Fatal(err)}
    if pools.worker.opened!=1||pools.publisher.opened!=1||pools.worker.reused!=1||pools.publisher.reused!=1{
        t.Fatal("control roles did not reuse distinct authenticated sessions")
    }
    conn,release,err:=leaseC1ControlSQL(ctx,workerDSN,false)
    if err!=nil{t.Fatal(err)}
    pid:=conn.PgConn().PID()
    release(false)
    release(true) // failure cannot be undone by a duplicate release
    conn,release,err=leaseC1ControlSQL(ctx,workerDSN,false)
    if err!=nil{t.Fatal(err)}
    defer release(false)
    if conn.PgConn().PID()==pid||pools.worker.discarded!=1{t.Fatal("discarded session reused")}
    if _,_,err:=leaseC1ControlSQL(ctx,publisherDSN,false);err==nil{t.Fatal("publisher DSN entered worker pool")}
    tx,err:=conn.Begin(ctx)
    if err!=nil{t.Fatal(err)}
    // Even a success flag cannot recycle a connection with an active tx.
    release(true)
    if !conn.IsClosed(){t.Fatal("active transaction returned to pool")}
    _=tx.Rollback(context.Background())
}
