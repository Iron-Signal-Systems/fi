//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// ONE C1 writer for normal READY consumption and a large signed backlog:
// receiver custody -> original P5/P6 -> committed fi SQL -> independent B ->
// ONE Accepted journal event. No Pending-to-canonical remapper, no second
// source/typed relation INSERT. No alternate C1 Preparation or SQL engine.
package recordingest

import (
    "context"
    "crypto/rand"
    "encoding/hex"
    "errors"
    "fmt"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/c1handoff"
    "github.com/jackc/pgx/v5"
)

// Fail closed if the dedicated C1 worker has not been intentionally granted
// insert-only access to canonical fi. No GRANT or schema mutation here.
func c1PreflightDirectCanonicalSQL(ctx context.Context,dsn string)error{
    return c1PreflightCanonicalWorker(ctx,dsn,false)
}
func c1PreflightCanonicalWorker(ctx context.Context,dsn string,rolling bool)error{
    conn,release,err:=leaseC1ControlSQL(ctx,dsn,false)
    if err!=nil{return err}
    reusable:=false
    defer func(){release(reusable)}()
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
    if err!=nil{return err}
    defer tx.Rollback(context.Background())
    normalized,err:=c1NormalizedUSNLayout(ctx,tx)
    if err!=nil{return err}
    if normalized{if err:=c1NormalizedUSNWorkerPermissions(ctx,tx);err!=nil{return err}}
    var role string
    var tables,denied,seqDenied int64
    var journalWrite,schemaCreate bool
    err=tx.QueryRow(ctx,`SELECT current_user,
       count(*) FILTER (WHERE c.relkind IN ('r','p') AND NOT c.relispartition)::bigint,
       count(*) FILTER (WHERE c.relkind IN ('r','p') AND NOT c.relispartition
           AND c.relname NOT IN ('ingest_journal','usn_volume_change_rollback','usn_scoped_change_rollback')
           AND (NOT $1::boolean OR c.relname<>'asa1_batch_acceptance')
           AND NOT (has_table_privilege(current_user,c.oid,'SELECT') AND
                    has_table_privilege(current_user,c.oid,'INSERT')
                    AND NOT has_table_privilege(current_user,c.oid,'UPDATE')
                    AND NOT has_table_privilege(current_user,c.oid,'DELETE')
                    AND NOT has_table_privilege(current_user,c.oid,'TRUNCATE')))::bigint,
       count(*) FILTER (WHERE c.relkind='S' AND
          NOT (has_sequence_privilege(current_user,c.oid,'USAGE')
              AND has_sequence_privilege(current_user,c.oid,'SELECT')))::bigint
       FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='fi'`,rolling).Scan(&role,&tables,&denied,&seqDenied)
    if err!=nil{return err}
    err=tx.QueryRow(ctx,`SELECT has_table_privilege(current_user,'fi.ingest_journal','INSERT'),
      has_schema_privilege(current_user,'fi','CREATE')`).Scan(&journalWrite,&schemaCreate)
    if err!=nil{return err}
    expectedTables:=int64(len(c1CanonicalPhysicalTables(normalized)))
    if rolling{expectedTables++}
    if role!="fi_c1_writer"||tables!=expectedTables||denied!=0||seqDenied!=0||journalWrite||schemaCreate {
        return fmt.Errorf("C1 direct: canonical insert-only worker permissions missing/unsafe role=%s tables=%d denied=%d sequences_denied=%d journal_insert=%t schema_create=%t",
            role,tables,denied,seqDenied,journalWrite,schemaCreate)
    }
    // Refuse admission on the old scoped-capture foreign key BEFORE
    // any canonical source ledger or typed rows can be committed.
    var binding bool
    err=tx.QueryRow(ctx,`
SELECT EXISTS (
 SELECT 1 FROM pg_constraint c
 JOIN pg_attribute child ON child.attrelid=c.conrelid AND child.attname='original_capture_source_record_id'
 JOIN pg_attribute parent ON parent.attrelid=c.confrelid AND parent.attname='source_record_id'
 WHERE c.contype='f' AND c.convalidated
 AND c.conrelid='fi.usn_selective_observation'::regclass
 AND c.confrelid='fi.usn_volume_header'::regclass
 AND c.conkey=ARRAY[child.attnum] AND c.confkey=ARRAY[parent.attnum]
) AND NOT EXISTS(
 SELECT 1 FROM pg_constraint c WHERE c.contype='f'
 AND c.conrelid='fi.usn_selective_observation'::regclass
 AND c.confrelid='fi.usn_scoped_capture'::regclass
)
`).Scan(&binding)
    if err!=nil{return err}
    if !binding{return errors.New("FI v1 C1 direct: selective volume binding migration 0015 required before admission")}
    err=tx.Commit(ctx)
    reusable=err==nil
    return err
}

func(s *C1SoRService)bootstrapDirectCanonical(ctx context.Context,
    start c1handoff.Frame)([]int64,error){
    s.mu.Lock()
    defer s.mu.Unlock()
    if s.session!=nil||s.pool!=nil||s.failed!=nil{
        return nil,errors.New("C1 direct: session already active or failed")
    }
    if start.StartBatchIndex!=0||s.AllowC1Replay{
        return nil,errors.New("C1 direct: incomplete replay requires reconciliation; no blind duplicate SQL")
    }
    if err:=c1PreflightDirectCanonicalSQL(ctx,s.DSN);err!=nil{
        s.failed=err;return nil,err
    }
    if err:=c1PreflightLocalPublisher(ctx,s.PublisherDSN);err!=nil{
        s.failed=err;return nil,err
    }
    if err:=s.acquirePendingSessionLock(ctx);err!=nil{
        s.failed=err;return nil,err
    }
    ids,err:=s.stageOriginalCanonicalLedger(ctx,start)
    if err!=nil{s.failed=err;return nil,fmt.Errorf("C1 direct: original signed canonical ledger: %w",err)}
    staged:=s.stagedReceiverPlan
    s.stagedReceiverPlan=nil
    counts,err:=c1CommittedRosterCounts(start,ids,staged)
    if err!=nil{s.failed=err;return nil,err}
    pool,err:=newC1SoRSQLPool(ctx,s.DSN,start.SourceID,start.GenerationID,s.MaxSQLWorkers,true)
    if err!=nil{s.failed=err;return nil,err}
    handler,err:=newC1SoRCommitHandler(pool,start.SourceID,start.GenerationID,
        start.ReceiptSHA256,ids,counts,start.ExpectedRecords)
    if err!=nil{pool.Close();s.failed=err;return nil,err}
    if s.SharedRAMDir!=""{
        ram,e:=c1handoff.NewRAMStore(s.SharedRAMDir)
        if e!=nil{pool.Close();s.failed=e;return nil,e}
        handler.sharedRAM=ram
    }
    tracker,verifier,err:=startC1SoRParallelBFromRoster(ctx,s.DSN,start,ids,pool,s.NativeBCustody,staged)
    if err!=nil{pool.Close();s.failed=err;return nil,err}
    s.pool=pool
    s.session=handler
    s.commitReady=tracker
    s.verifier=verifier
    fmt.Printf("FI C1 DIRECT CANONICAL START source=%s generation=%s signed_batches=%d signed_records=%d target=fi same_p5_p6=true no_remap=true\n",
        start.SourceID,start.GenerationID,len(ids),start.ExpectedRecords)
    return append([]int64(nil),ids...),nil
}

// The direct canonical ledger MUST use the receiver-authenticated manifest
// roster, not a second complete signed transport extraction. This method
// neither accesses PostgreSQL nor treats the cache as final authentication:
// the independent B process validates original signed FIGT before Accepted.
func c1DirectCanonicalReceiverPlan(ctx context.Context,start c1handoff.Frame,
    custody c1NativeBCustodyConfig)(*PreparedGeneration,error){
    if ctx==nil||start.Kind!=c1handoff.Start||
        custody.BenchmarkClone||custody.VerifiedCacheRoot!=""||
        custody.ReceiverVerifiedCacheRoot==""{
        return nil,errors.New("C1 direct: original receiver-authenticated cache required for canonical bootstrap")
    }
    if err:=start.Validate();err!=nil{return nil,err}
    plan,err:=LoadC1SoRReceiverVerifiedCache(ctx,
        C1SoRLocalConfig{SourceID:start.SourceID,Custody:custody},
        start.GenerationID)
    if err!=nil{return nil,fmt.Errorf("C1 direct: receiver-authenticated source manifest: %w",err)}
    if plan.Receipt.Descriptor.SourceID!=start.SourceID||
        plan.Receipt.Descriptor.GenerationID!=start.GenerationID||
        plan.ReceiptSHA256!=start.ReceiptSHA256||
        int64(plan.Receipt.RecordCount)!=start.ExpectedRecords||
        len(plan.Batches)!=len(start.BatchIDs){
        return nil,errors.New("C1 direct: receiver verified cache changed original signed START")
    }
    for i,b:=range plan.Batches{
        if b.BatchID!=start.BatchIDs[i]{
            return nil,fmt.Errorf("C1 direct: cached signed batch order mismatch at %d",i)
        }
    }
    return plan,nil
}

func(s *C1SoRService)stageOriginalCanonicalLedger(ctx context.Context,
    start c1handoff.Frame)([]int64,error){
    if err:=start.Validate();err!=nil{return nil,err}
    // Original receiver custody is the only metadata authority.
    if s.NativeBCustody.VerifiedCacheRoot!=""{
        return nil,errors.New("C1 direct: original signed custody mandatory; benchmark cache prohibited")
    }
    // The receiver has already authenticated every batch and durably
    // published its receipt-bound cache. Read this exact bounded manifest
    // plan instead of decompressing the complete FIGT again BEFORE SQL.
    // Independent B reopens and cryptographically validates original signed
    // custody in parallel with the P5/P6 SQL stream; Accepted remains
    // impossible unless that separate original-custody proof passes.
    original:=s.localReceiverPlan
    s.localReceiverPlan=nil // single use; no cross-generation plan state
    var err error
    if original==nil{
        original,err=c1DirectCanonicalReceiverPlan(ctx,start,s.NativeBCustody)
        if err!=nil{return nil,err}
    }
    if original.Receipt.Descriptor.SourceID!=start.SourceID||
        original.Receipt.Descriptor.GenerationID!=start.GenerationID||
        original.ReceiptSHA256!=start.ReceiptSHA256||
        int64(original.Receipt.RecordCount)!=start.ExpectedRecords||
        len(original.Batches)!=len(start.BatchIDs){
        return nil,errors.New("C1 direct: immutable signed original differs from START")
    }
    for i,b:=range original.Batches{
        if b.BatchID!=start.BatchIDs[i]{
            return nil,fmt.Errorf("C1 direct: signed batch roster mismatch at %d",i)
        }
    }
    owner:=s.readyOwner
    key:=c1ReadyGenerationKey{source:start.SourceID,generation:start.GenerationID}
    if owner!=nil{
        // Serialize only registration of the exact generation ledger.
        owner.mu.Lock()
        defer owner.mu.Unlock()
        if owner.failed!=nil{return nil,owner.failed}
        if err:=owner.session.pendingLockHealthy(ctx);err!=nil{return nil,err}
        admissionMax:=owner.maxGenerations
        if owner.rollingInFlightMax>0{admissionMax=owner.rollingInFlightMax}
        if _,exists:=owner.active[key];exists||len(owner.active)>=admissionMax{
            return nil,errors.New("C1 READY: duplicate generation or admission capacity exceeded")
        }
    }
    conn,release,err:=leaseC1ControlSQL(ctx,s.DSN,false)
    if err!=nil{return nil,err}
    reusable:=false
    defer func(){release(reusable)}()
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.ReadCommitted})
    if err!=nil{return nil,err}
    defer tx.Rollback(context.Background())

    var prior,pending int64
    err=tx.QueryRow(ctx,`SELECT
       (SELECT count(*) FROM fi.recorded_generation WHERE source_id=$1 AND generation_id=$2),
       (SELECT count(*) FROM fi_c1_pending.generation_control)`,
        start.SourceID,start.GenerationID).Scan(&prior,&pending)
    if err!=nil{return nil,err}
    if prior!=0||pending!=0{
        return nil,fmt.Errorf("C1 direct: conflicting generation requires operator reconciliation prior=%d pending=%d",prior,pending)
    }
    // The singleton excludes other C1 writers. Reconcile historical SQL
    // once before the first new ledger under this ownership lifetime.
    // All later ledger mutations are tracked by the bounded active roster;
    // uncertain commits and unaccepted retirement poison that owner.
    // Standalone operation continues to reconcile on every invocation.
    if err:=c1VerifyInitialCanonicalLedger(ctx,tx,owner);err!=nil{
        if owner!=nil{owner.failed=err}
        return nil,err
    }
    ids,err:=c1StageOriginalCanonicalLedgerTx(ctx,tx,original)
    if err!=nil{return nil,err}
    if err=tx.Commit(ctx);err!=nil{
        err=fmt.Errorf("C1 direct: signed ledger commit uncertain, do not replay: %w",err)
        if owner!=nil{owner.failed=err}
        return nil,err
    }
    reusable=true
    // The signed ledger transaction committed the exact roster in order.
    // Retain it for A counts and B's parent plan, not another SQL round trip.
    s.stagedReceiverPlan=original
    if owner!=nil{
        if !owner.initialLedgerReconciled{
            owner.initialLedgerReconciled=true
            fmt.Printf("FI C1 READY HISTORICAL LEDGER RECONCILED singleton_lifetime=true active_before=%d\n",len(owner.active))
        }
        owner.active[key]=start.ReceiptSHA256
        if len(owner.active)>owner.peakActive{owner.peakActive=len(owner.active)}
        if ticket,ok:=ctx.Value(c1ReadyTicketContextKey{}).(*c1ReadyTicket);ok&&ticket!=nil{
            ticket.activeAtAdmission=len(owner.active)
        }
        s.readyKey=key
        s.readyRegistered=true
    }
    return ids,nil
}

func(s *C1SoRService)finalProofDirectCanonical(ctx context.Context,
    f c1handoff.Frame)(c1handoff.FinalStatus,error){
    s.mu.Lock()
    if s.failed!=nil{err:=s.failed;s.mu.Unlock();return c1handoff.FinalNone,err}
    if !s.independentlyVerified||s.publishing||s.session==nil||!s.session.drained||
        s.pool==nil||s.verifier==nil||f.Kind!=c1handoff.Drain||
        f.SourceID!=s.session.sourceID||f.GenerationID!=s.session.generationID||
        f.ReceiptSHA256!=s.session.receipt{
        s.mu.Unlock()
        return c1handoff.FinalNone,errors.New("C1 direct: no matching committed SQL and independent B proof")
    }
    if err:=s.pendingLockHealthy(ctx);err!=nil{
        s.failed=err;s.mu.Unlock();return c1handoff.FinalNone,err
    }
    proof,err:=s.verifier.Commitment()
    if err!=nil||!canonicalDigest(proof){
        s.failed=errors.New("C1 direct: missing independent original signed B proof")
        s.mu.Unlock();return c1handoff.FinalNone,s.failed
    }
    s.publishing=true
    expected,batches,publisher,worker:=s.session.expectedRecords,len(s.session.sourceBatches),s.PublisherDSN,s.DSN
    plan:=s.verifier.plan
    ownedDrain:=s.readyOwner!=nil
    if ownedDrain{
        key:=c1ReadyGenerationKey{source:f.SourceID,generation:f.GenerationID}
        if !s.readyRegistered||s.readyKey!=key{
            s.failed=errors.New("C1 direct: independent proof lacks exact generation ownership")
        }else{
            s.failed=s.readyOwner.validateGeneration(key,f.ReceiptSHA256)
        }
        if s.failed!=nil{
            s.publishing=false
            s.mu.Unlock()
            return c1handoff.FinalNone,s.failed
        }
    }
    s.mu.Unlock()

    // A owns disjoint generation ledgers and cannot UPDATE/DELETE committed
    // evidence. After its complete drain B proves the exact generation in
    // one fresh snapshot, including prior Accepted origins and symmetric
    // duplicate/overlap checks against referenced historical identities.
    // If two drained generations conflict, the later snapshot must see the
    // earlier one's fully committed evidence: both cannot pass. There is
    // no need to stop unrelated source writes. Explicit recovery keeps its
    // conservative historical publication path.
    verifyStarted:=time.Now()
    if !ownedDrain{err=c1VerifyDirectCanonicalUSN(ctx,worker,f.SourceID,f.GenerationID)}
    fmt.Printf("FI C1 PUBLISHER USN TIMING source=%s generation=%s elapsed_seconds=%.3f independent_b_only=%t\n",f.SourceID,f.GenerationID,time.Since(verifyStarted).Seconds(),ownedDrain)
    journalStarted:=time.Now()
    if err==nil{
        if ownedDrain{
            err=c1DirectWriteAcceptedWithScope(ctx,publisher,f,expected,batches,proof,plan,true)
        }else{
            err=c1DirectWriteAccepted(ctx,publisher,f,expected,batches,proof,plan)
        }
    }
    fmt.Printf("FI C1 PUBLISHER JOURNAL TIMING source=%s generation=%s elapsed_seconds=%.3f\n",f.SourceID,f.GenerationID,time.Since(journalStarted).Seconds())
    var status c1handoff.FinalStatus
    if err==nil {status,err=c1PostPublicationReadback(ctx,worker,f.SourceID,f.GenerationID,f.ReceiptSHA256)}
    s.mu.Lock()
    s.publishing=false
    if err!=nil{s.failed=err}
    if err==nil&&status==c1handoff.FinalAccepted{s.readyAccepted=true}
    s.mu.Unlock()
    if err!=nil{return c1handoff.FinalNone,fmt.Errorf("C1 direct: Accepted journal/readback: %w",err)}
    if status!=c1handoff.FinalAccepted{
        return c1handoff.FinalNone,errors.New("C1 direct: accepted journal not independently readable")
    }
    fmt.Printf("FI C1 DIRECT CANONICAL ACCEPTED source=%s generation=%s records=%d independent_B=true no_second_copy=true\n",
        f.SourceID,f.GenerationID,expected)
    return status,nil
}

// c1VerifyDirectCanonicalUSN is a final fail-closed USN completeness
// barrier for the live receiver -> single fi-sor C1 path. It checks the
// committed canonical SQL with the least-privileged worker before the
// separate, independently authorized publisher writes Accepted.
func c1VerifyDirectCanonicalUSN(
    ctx context.Context,dsn,sourceID,generationID string,
) error {
    if ctx==nil||dsn==""||sourceID==""||generationID==""{
        return errors.New("C1 direct USN proof: signed source identity and local SQL required")
    }
    conn,_,err:=openC1SoRLocalSQL(ctx,dsn,"")
    if err!=nil{return fmt.Errorf("C1 direct USN proof: open confined SQL: %w",err)}
    defer conn.Close(context.Background())
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{
        IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly,
    })
    if err!=nil{return err}
    defer tx.Rollback(context.Background())
    if err=c1VerifyDirectCanonicalUSNInSnapshot(ctx,tx,sourceID,generationID);err!=nil{
        return err
    }
    return tx.Commit(ctx)
}

// The same read-only verifier runs against the REAL canonical SQL snapshot.
// Tests exercise missing/altered USN children here; no source change or
// unverified NTFS outcome can be accepted via the publisher.
func c1VerifyDirectCanonicalUSNInSnapshot(
    ctx context.Context,tx pgx.Tx,sourceID,generationID string,
) error {
    if ctx==nil||tx==nil||sourceID==""||generationID==""{
        return errors.New("C1 direct USN proof: exact signed SQL identity required")
    }
    var id int64
    if err:=tx.QueryRow(ctx,`
SELECT recorded_generation_id FROM fi.recorded_generation
WHERE source_id=$1 AND generation_id=$2
`,sourceID,generationID).Scan(&id);err!=nil{
        return fmt.Errorf("C1 direct USN proof: original signed SQL generation missing: %w",err)
    }
    if err:=verifyC1CanonicalUSNCaptures(ctx,tx,id);err!=nil{
        return fmt.Errorf("C1 direct USN proof: refuse Accepted on incomplete source or selective NTFS evidence: %w",err)
    }
    return nil
}

// The publisher writes ONLY a compact journal row. All approved canonical tables
// were already populated by C1's original SQL workers and proved by B.
// Hold canonical SHARE locks to prevent in-flight writes while finalizing.
func c1DirectWriteAccepted(ctx context.Context,dsn string,
    f c1handoff.Frame,expected int64,batches int,independentB string,
    plan c1NativeBPlan)error{
    return c1DirectWriteAcceptedWithScope(ctx,dsn,f,expected,batches,independentB,plan,false)
}

// generationDrained is internal: only FinalProof after complete A drain,
// independent B, exact READY ownership and singleton verification may use
// journal-only publication. Explicit recovery retains full-table locks.
func c1DirectWriteAcceptedWithScope(ctx context.Context,dsn string,
    f c1handoff.Frame,expected int64,batches int,independentB string,
    plan c1NativeBPlan,generationDrained bool)error{
    if ctx==nil||f.Kind!=c1handoff.Drain||expected<=0||batches<=0||
        !canonicalDigest(independentB)||!canonicalDigest(f.ReceiptSHA256)||
        plan.SQLSchema!="fi"||plan.Start.Kind!=c1handoff.Start||
        plan.Start.SourceID!=f.SourceID||
        plan.Start.GenerationID!=f.GenerationID||
        plan.Start.ReceiptSHA256!=f.ReceiptSHA256||
        plan.Start.ExpectedRecords!=expected||len(plan.Batches)!=batches||
        len(plan.SQLIDs)!=batches {
        return errors.New("C1 direct: exact independent B plan, receipt, SQL counts and commitment required")
    }
    expectedProof,err:=c1NativeBExpectedCommitReadyGroupProof(plan)
    if err!=nil{return err}
    if expectedProof!=independentB{
        return errors.New("C1 direct: B's independent committed-group proof differs from signed batch plan")
    }
    conn,release,err:=leaseC1ControlSQL(ctx,dsn,true)
    if err!=nil{return err}
    reusable:=false
    defer func(){release(reusable)}()
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.ReadCommitted})
    if err!=nil{return err}
    defer tx.Rollback(context.Background())
    // Preserve the exact canonical relation allowlist. The normal drained
    // generation path locks only the journal against competing acceptance INSERTs.
    // Explicit recovery still locks every canonical root table.
    normalized,err:=c1NormalizedUSNLayout(ctx,tx)
    if err!=nil{return err}
    rows,err:=tx.Query(ctx,`SELECT c.relname FROM pg_class c JOIN pg_namespace n
      ON n.oid=c.relnamespace
      WHERE n.nspname='fi' AND c.relkind IN ('r','p') AND NOT c.relispartition
      ORDER BY c.relname`)
    if err!=nil{return err}
    allowed:=c1CanonicalPhysicalTables(normalized)
    names:=make([]string,0,len(allowed))
    seen:=make(map[string]bool,len(allowed))
    for rows.Next(){
        var name string
        if err=rows.Scan(&name);err!=nil{break}
        if !allowed[name] || seen[name] {
            err=fmt.Errorf("C1 direct: unapproved or repeated canonical relation %q",name)
            break
        }
        seen[name]=true
        names=append(names,pgx.Identifier{"fi",name}.Sanitize())
    }
    if err==nil{err=rows.Err()}
    rows.Close()
    if err!=nil{return err}
    if len(names)!=len(allowed){
        return errors.New("C1 direct: canonical relation set changed")
    }
    if generationDrained{
        if _,err=tx.Exec(ctx,"LOCK TABLE fi.ingest_journal IN SHARE ROW EXCLUSIVE MODE");err!=nil{return err}
    }else{
        if _,err=tx.Exec(ctx,"LOCK TABLE "+strings.Join(names,",")+" IN SHARE MODE");err!=nil{return err}
    }

    var id,count,batchCount,accepted int64
    var receipt,transfer []byte
    err=tx.QueryRow(ctx,`SELECT recorded_generation_id,record_count,batch_count,
       receipt_sha256,transfer_sha256 FROM fi.recorded_generation
       WHERE source_id=$1 AND generation_id=$2`,f.SourceID,f.GenerationID).
       Scan(&id,&count,&batchCount,&receipt,&transfer)
    if err!=nil{return fmt.Errorf("C1 direct: canonical signed ledger: %w",err)}
    if id<=0||count!=expected||batchCount!=int64(batches)||
        hex.EncodeToString(receipt)!=f.ReceiptSHA256||
        hex.EncodeToString(transfer)!=plan.Transfer {
        return errors.New("C1 direct: signed canonical identity changed after B proof")
    }
    // The single exact ledger traversal proves both coverage and count.
    // No separate COUNT(*) or source-row rehash is necessary.
    index:=make(map[int64]int,len(plan.SQLIDs))
    for i,signedID:=range plan.SQLIDs{
        if signedID<=0{return errors.New("C1 direct: nonpositive signed SQL batch ID")}
        if _,duplicate:=index[signedID];duplicate{
            return errors.New("C1 direct: duplicate signed SQL batch IDs")
        }
        index[signedID]=i
    }
    ledgerRows,e:=tx.Query(ctx,`SELECT source_batch_id,batch_id,record_count,
        data_bytes,manifest_sha256,data_sha256 FROM fi.source_batch
        WHERE recorded_generation_id=$1`,id)
    if e!=nil{return e}
    matched:=0
    for ledgerRows.Next(){
        var batchID,rowCount,dataBytes int64
        var name string
        var manifestSHA,dataSHA []byte
        if e=ledgerRows.Scan(&batchID,&name,&rowCount,&dataBytes,&manifestSHA,&dataSHA);e!=nil{break}
        i,ok:=index[batchID]
        if !ok{e=errors.New("C1 direct: unknown locked canonical batch identity");break}
        signed:=plan.Batches[i]
        if name!=signed.BatchID||rowCount!=int64(signed.Manifest.RecordCount)||
            dataBytes!=signed.Manifest.DataBytes||
            hex.EncodeToString(manifestSHA)!=signed.ManifestSHA256||
            hex.EncodeToString(dataSHA)!=signed.Manifest.DataSHA256{
            e=errors.New("C1 direct: locked canonical batch differs from original signed B plan")
            break
        }
        matched++
    }
    if e==nil{e=ledgerRows.Err()}
    ledgerRows.Close()
    if e!=nil{return e}
    if matched!=len(index){
        return errors.New("C1 direct: locked canonical batch ledger coverage incomplete")
    }
    err=tx.QueryRow(ctx,`SELECT count(*) FROM fi.ingest_journal
       WHERE source_id=$1 AND generation_id=$2 AND outcome='Accepted'`,
        f.SourceID,f.GenerationID).Scan(&accepted)
    if err!=nil{return err}
    if accepted!=0{return errors.New("C1 direct: duplicate canonical Accepted journal rejected")}
    // B's completed proof has already been checked against the exact
    // signed plan; the persisted ledger above matches that same plan.

    var attempt [16]byte
    if _,err=rand.Read(attempt[:]);err!=nil{return err}
    attemptID:="fi-c1-"+hex.EncodeToString(attempt[:])
    result,err:=tx.Exec(ctx,`INSERT INTO fi.ingest_journal(
       attempt_id,event_sequence,source_id,generation_id,
       transfer_sha256,outcome,stage,records_seen,records_committed,
       ingest_version,detail)
       VALUES($1,1,$2,$3,$4,'Accepted','AuthoritativeRecord',$5,$5,$6,$7)`,
       attemptID,f.SourceID,f.GenerationID,transfer,expected,IngestVersion,
       "independent original signed C1 verifier B passed; direct canonical single SQL write path")
    if err!=nil{return err}
    if result.RowsAffected()!=1{return errors.New("C1 direct: Accepted event not written exactly once")}
    if err=tx.Commit(ctx);err!=nil{
        return fmt.Errorf("C1 direct: Accepted COMMIT uncertain; reconcile read-only before any retry: %w",err)
    }
    reusable=true
    return nil
}

// The caller holds the original singleton and, for shared READY, owner.mu.
// A new process never inherits this result. Do not adopt an unfinished
// ledger, even if its source/generation matches the incoming READY marker.
// Administrative maintenance that changes canonical evidence requires
// stopping C1; the application role is strictly insert-only.
func c1VerifyInitialCanonicalLedger(ctx context.Context,tx pgx.Tx,owner *c1ReadyOwner)error{
    if ctx==nil||tx==nil{return errors.New("C1 direct: ledger reconciliation requires a transaction")}
    if owner!=nil{
        if owner.failed!=nil{return owner.failed}
        if owner.initialLedgerReconciled{return nil}
        if len(owner.active)!=0{return errors.New("C1 READY: active ledger before initial reconciliation")}
    }
    var source,generation string
    err:=tx.QueryRow(ctx,`
SELECT g.source_id,g.generation_id
FROM fi.recorded_generation g
WHERE NOT EXISTS (
    SELECT 1 FROM fi.ingest_journal j
    WHERE j.source_id=g.source_id
      AND j.generation_id=g.generation_id AND j.outcome='Accepted'
      AND j.transfer_sha256=g.transfer_sha256 AND j.records_committed=g.record_count)
LIMIT 1
`).Scan(&source,&generation)
    if errors.Is(err,pgx.ErrNoRows){return nil}
    if err!=nil{return fmt.Errorf("C1 direct: initial ledger reconciliation: %w",err)}
    return fmt.Errorf("C1 direct: unfinished generation %s/%s requires operator reconciliation",source,generation)
}
