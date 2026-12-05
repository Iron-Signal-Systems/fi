//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Operator-only C1 v1 recovery. Original sender custody, recorded receipts,
// and the already-COMMITTED canonical source/typed rows are never rewritten.
// A new Accepted event is possible ONLY after a freshly completed separate
// B process independently re-verifies each existing SQL group and the
// final whole-generation proof, then the ordinary locked journal publisher
// rechecks the exact signed ledger. This is not automatic READY replay.
package recordingest

import (
    "context"
    "encoding/hex"
    "errors"
    "fmt"

    "github.com/Iron-Signal-Systems/fi/go/internal/c1handoff"
    "github.com/jackc/pgx/v5"
)

type C1DirectCommittedRecoveryAudit struct {
    SourceID string
    GenerationID string
    SignedBatches int
    SignedRecords int64
    CommittedRecords int64
    ReportingGroups int
    AcceptedEvents int64
}

func c1DirectCommittedRecoveryPlan(ctx context.Context,c C1SoRLocalConfig,
    g *PreparedGeneration)(c1NativeBPlan,C1DirectCommittedRecoveryAudit,error){
    return c1DirectCommittedRecoverySourcePlan(ctx,c,g,true)
}

// An explicitly approved typed-only repair may audit the ORIGINAL committed
// source ledger while the typed families are still incomplete. This cannot
// produce Accepted: only the strict wrapper above permits B/publication.
func c1DirectCommittedRecoverySourcePlan(ctx context.Context,c C1SoRLocalConfig,
    g *PreparedGeneration,requireAllTyped bool)(c1NativeBPlan,C1DirectCommittedRecoveryAudit,error){
    var empty c1NativeBPlan
    var audit C1DirectCommittedRecoveryAudit
    if ctx==nil||g==nil||c.Custody.BenchmarkClone||
       c.Custody.VerifiedCacheRoot!=""||c.Custody.ReceiverVerifiedCacheRoot==""||
       c.AllowReplay{
        return empty,audit,errors.New("C1 recovery: only exact original receiver-authenticated direct canonical custody is permitted")
    }
    if err:=PreflightC1SoRLocal(ctx,c);err!=nil{return empty,audit,err}
    start,_,_,err:=c1SoRLocalPlan(g,c.SourceID)
    if err!=nil{return empty,audit,err}
    if start.StartBatchIndex!=0{
        return empty,audit,errors.New("C1 recovery: signed generation must begin at batch zero")
    }
    groups,err:=c1SoRGroupPlan(g.Batches,0)
    if err!=nil{return empty,audit,err}
    conn,_,err:=openC1SoRLocalSQL(ctx,c.WorkerDSN,"")
    if err!=nil{return empty,audit,err}
    defer conn.Close(context.Background())
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
    if err!=nil{return empty,audit,err}
    defer tx.Rollback(context.Background())

    var id,recordCount,batchCount,otherUnaccepted,pending,accepted int64
    var transfer,receipt []byte
    err=tx.QueryRow(ctx,`SELECT recorded_generation_id,record_count,batch_count,
        transfer_sha256,receipt_sha256 FROM fi.recorded_generation
        WHERE source_id=$1 AND generation_id=$2`,
        start.SourceID,start.GenerationID).
        Scan(&id,&recordCount,&batchCount,&transfer,&receipt)
    if err!=nil{return empty,audit,fmt.Errorf("C1 recovery: exact committed canonical generation missing: %w",err)}
    if id<=0||recordCount!=start.ExpectedRecords||
       batchCount!=int64(len(g.Batches))||
       hex.EncodeToString(transfer)!=g.Receipt.TransferSHA256||
       hex.EncodeToString(receipt)!=start.ReceiptSHA256{
        return empty,audit,errors.New("C1 recovery: signed canonical generation identity, counts or digest conflict")
    }
    err=tx.QueryRow(ctx,`SELECT
      (SELECT count(*) FROM fi.recorded_generation x WHERE NOT EXISTS (
       SELECT 1 FROM fi.ingest_journal j WHERE j.source_id=x.source_id
        AND j.generation_id=x.generation_id AND j.outcome='Accepted'
        AND j.transfer_sha256=x.transfer_sha256
        AND j.records_committed=x.record_count)),
      (SELECT count(*) FROM fi_c1_pending.generation_control),
      (SELECT count(*) FROM fi.ingest_journal WHERE source_id=$1
       AND generation_id=$2 AND outcome='Accepted')`,
       start.SourceID,start.GenerationID).
       Scan(&otherUnaccepted,&pending,&accepted)
    if err!=nil{return empty,audit,err}
    if otherUnaccepted!=1||pending!=0||accepted!=0{
        return empty,audit,fmt.Errorf("C1 recovery: sole unaccepted canonical generation required; unaccepted=%d pending=%d accepted=%d",otherUnaccepted,pending,accepted)
    }
    type sqlBatch struct {
        id int64
        count int64
        bytes int64
        manifest,data []byte
    }
    byName:=make(map[string]sqlBatch,len(g.Batches))
    rows,err:=tx.Query(ctx,`SELECT source_batch_id,batch_id,record_count,data_bytes,
        manifest_sha256,data_sha256 FROM fi.source_batch
        WHERE recorded_generation_id=$1`,id)
    if err!=nil{return empty,audit,err}
    for rows.Next(){
        var b sqlBatch
        var name string
        if err=rows.Scan(&b.id,&name,&b.count,&b.bytes,&b.manifest,&b.data);err!=nil{break}
        if b.id<=0||name==""{
            err=errors.New("C1 recovery: invalid canonical batch SQL identity");break
        }
        if _,exists:=byName[name];exists{
            err=errors.New("C1 recovery: duplicate canonical batch");break
        }
        byName[name]=b
    }
    if err==nil{err=rows.Err()}
    rows.Close()
    if err!=nil{return empty,audit,err}
    if len(byName)!=len(g.Batches){
        return empty,audit,errors.New("C1 recovery: canonical signed batch roster incomplete or has extras")
    }
    ids:=make([]int64,len(g.Batches))
    for i,b:=range g.Batches{
        sql,ok:=byName[b.BatchID]
        if !ok||sql.count!=int64(b.Manifest.RecordCount)||
           sql.bytes!=b.Manifest.DataBytes||
           hex.EncodeToString(sql.manifest)!=b.ManifestSHA256||
           hex.EncodeToString(sql.data)!=b.Manifest.DataSHA256{
            return empty,audit,fmt.Errorf("C1 recovery: original signed batch %d differs from committed SQL",i)
        }
        ids[i]=sql.id
    }
    var committed,bytes int64
    err=tx.QueryRow(ctx,`SELECT count(*),coalesce(sum(sr.record_bytes),0)::bigint
        FROM fi.source_record sr JOIN fi.source_batch sb
        ON sb.source_batch_id=sr.source_batch_id
        WHERE sb.recorded_generation_id=$1`,id).Scan(&committed,&bytes)
    if err!=nil{return empty,audit,err}
    var expectedBytes int64
    for _,b:=range g.Batches{expectedBytes+=b.Manifest.DataBytes}
    if committed!=start.ExpectedRecords||bytes!=expectedBytes{
        return empty,audit,fmt.Errorf("C1 recovery: committed source totals do not match signed receipt records=%d expected=%d bytes=%d expected_bytes=%d",
            committed,start.ExpectedRecords,bytes,expectedBytes)
    }
    if requireAllTyped {
        if err=verifyGenerationProjectionCoverage(ctx,tx,id);err!=nil{
            return empty,audit,fmt.Errorf("C1 recovery: signed typed-root coverage: %w",err)
        }
        if err=verifyBacklogUSNCapturesComplete(ctx,tx,id);err!=nil{
            return empty,audit,fmt.Errorf("C1 recovery: signed USN dependency coverage: %w",err)
        }
        if err=verifyC1V1AcceptedOrigins(ctx,tx,id);err!=nil{return empty,audit,err}
    }
    ds:=make([]BacklogCheckpointDescriptor,1,len(groups)+1)
    ds[0]=BacklogCheckpointDescriptor{
        SourceID:start.SourceID,GenerationID:start.GenerationID,
        ReceiptSHA256:start.ReceiptSHA256,TransferSHA256:g.Receipt.TransferSHA256,
        EndBatch:0,EndRecord:0,
    }
    var end uint64
    for _,group:=range groups{
        from:=end
        end+=uint64(group.count)
        ds=append(ds,BacklogCheckpointDescriptor{
            SourceID:start.SourceID,GenerationID:start.GenerationID,
            ReceiptSHA256:start.ReceiptSHA256,TransferSHA256:g.Receipt.TransferSHA256,
            StartBatch:group.firstBatch,EndBatch:group.endBatch,
            StartRecord:from,EndRecord:end,DataBytes:uint64(group.bytes),
        })
    }
    plan:=c1NativeBPlan{
        Start:start,SQLIDs:ids,Batches:g.Batches,Descriptors:ds,
        Transfer:g.Receipt.TransferSHA256,SQLSchema:"fi",
    }
    if err=c1ValidateNativeBPlan(plan);err!=nil{return empty,audit,err}
    if err=tx.Commit(ctx);err!=nil{return empty,audit,err}
    audit=C1DirectCommittedRecoveryAudit{
        SourceID:start.SourceID,GenerationID:start.GenerationID,
        SignedBatches:len(g.Batches),SignedRecords:start.ExpectedRecords,
        CommittedRecords:committed,ReportingGroups:len(groups),
        AcceptedEvents:accepted,
    }
    return plan,audit,nil
}

// Read-only, exact-generation preflight. This is a necessary check, never
// evidence of independent B completion or authorization to publish Accepted.
func AuditC1DirectCommittedRecovery(ctx context.Context,c C1SoRLocalConfig,
    g *PreparedGeneration)(C1DirectCommittedRecoveryAudit,error){
    _,audit,err:=c1DirectCommittedRecoveryPlan(ctx,c,g)
    return audit,err
}

// The caller MUST separately prove normal C1 services are stopped, require
// explicit operator approval tied to this exact generation, and restrict this
// command to one source/generation. This function never consumes READY.
func ReverifyC1DirectCommittedRecovery(ctx context.Context,c C1SoRLocalConfig,
    g *PreparedGeneration)(C1DirectCommittedRecoveryAudit,error){
    var audit C1DirectCommittedRecoveryAudit
    owner:=&C1SoRService{DSN:c.WorkerDSN}
    if err:=owner.acquirePendingSessionLock(ctx);err!=nil{return audit,err}
    defer owner.pendingSession.Close(context.Background())
    plan,audit,err:=c1DirectCommittedRecoveryPlan(ctx,c,g)
    if err!=nil{return audit,err}
    // These are NOT synthetic Accepted records. Each READY notification
    // corresponds to committed source and typed SQL rows independently
    // counted and root-verified above; the B child performs its own proofs.
    ready:=make(chan int,audit.ReportingGroups)
    for wi:=1;wi<=audit.ReportingGroups;wi++{ready<-wi}
    close(ready)
    b,err:=startC1SoRNativeB(ctx,c.WorkerDSN,plan,ready,c.Custody)
    if err!=nil{return audit,err}
    defer b.Stop()
    if err=b.Finish(ctx);err!=nil{return audit,fmt.Errorf("C1 recovery: independent B verifier: %w",err)}
    proof,err:=b.Commitment()
    if err!=nil{return audit,err}
    // The original production USN dependency proof and locked single-row
    // publisher gate are reused verbatim; no INSERT into source or family
    // tables, and no direct SQL Accepted bypass.
    if err=c1VerifyDirectCanonicalUSN(ctx,c.WorkerDSN,audit.SourceID,audit.GenerationID);err!=nil{
        return audit,err
    }
    drain:=c1handoff.Frame{
        Kind:c1handoff.Drain,Sequence:uint64(audit.ReportingGroups+2),
        SourceID:audit.SourceID,GenerationID:audit.GenerationID,
        ReceiptSHA256:plan.Start.ReceiptSHA256,
    }
    if err=drain.Validate();err!=nil{return audit,err}
    if err=owner.pendingLockHealthy(ctx);err!=nil{return audit,err}
    if err=c1DirectWriteAccepted(ctx,c.PublisherDSN,drain,
        audit.SignedRecords,audit.SignedBatches,proof,plan);err!=nil{
        return audit,fmt.Errorf("C1 recovery: journal-only locked publication: %w",err)
    }
    status,err:=c1PostPublicationReadback(ctx,c.WorkerDSN,
        audit.SourceID,audit.GenerationID,plan.Start.ReceiptSHA256)
    if err!=nil||status!=c1handoff.FinalAccepted{
        return audit,fmt.Errorf("C1 recovery: Accepted journal readback uncertain status=%v error=%w",status,err)
    }
    return audit,nil
}
