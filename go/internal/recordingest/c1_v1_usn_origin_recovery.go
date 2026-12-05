//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// FI v1: explicit recovery of an exact signed original USN prerequisite.
// Never adopt the interrupted ledger as a live generation or bypass B.
package recordingest

import (
    "context"
    "errors"
    "fmt"

    "github.com/jackc/pgx/v5"
)

type c1V1OriginAuthority struct{
    blocked,target c1ReadyGenerationKey
    blockedReceipt,targetReceipt string
}
func(a *c1V1OriginAuthority)permitsBlocked(k c1ReadyGenerationKey,receipt string)bool{
    return a!=nil&&k==a.blocked&&receipt==a.blockedReceipt
}
func(a *c1V1OriginAuthority)permitsTarget(k c1ReadyGenerationKey,receipt string)bool{
    return a!=nil&&k==a.target&&receipt==a.targetReceipt
}

// RecoverC1DirectUSNOrigin admits a single previously unprocessed receipt
// proven to supply the exact missing original header and/or trigger evidence
// for the sole interrupted canonical generation. It holds the normal
// ownership lock and runs normal A/B/Accepted on the origin only.
// The blocked generation remains unchanged; its repair and B are separate.
func RecoverC1DirectUSNOrigin(ctx context.Context,c C1SoRLocalConfig,
    blocked,origin *PreparedGeneration,expectedReceipt string)(C1SoRLocalResult,error){
    var zero C1SoRLocalResult
    if ctx==nil||blocked==nil||origin==nil||!canonicalDigest(expectedReceipt)||
        origin.ReceiptSHA256!=expectedReceipt||blocked.ReceiptSHA256==origin.ReceiptSHA256||
        blocked.Receipt.Descriptor.SourceID!=c.SourceID||origin.Receipt.Descriptor.SourceID!=c.SourceID||
        blocked.Receipt.Descriptor.GenerationID==origin.Receipt.Descriptor.GenerationID||
        c.AllowReplay||c.Custody.BenchmarkClone||c.Custody.VerifiedCacheRoot!=""||
        c.Custody.ReceiverVerifiedCacheRoot==""{
        return zero,errors.New("FI v1 origin recovery: two distinct exact signed receipts from one registered source required")
    }
    if _,exists:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner);exists{
        return zero,errors.New("FI v1 origin recovery: standalone owner required")
    }
    lock:=&C1SoRService{DSN:c.WorkerDSN}
    if err:=lock.acquirePendingSessionLock(ctx);err!=nil{return zero,err}
    defer lock.pendingSession.Close(context.Background())
    _,audit,err:=c1DirectCommittedRecoverySourcePlan(ctx,c,blocked,false)
    if err!=nil{return zero,fmt.Errorf("FI v1 origin recovery: interrupted source ledger: %w",err)}
    p,err:=c1V1ScanAdmission(ctx,blocked)
    if err!=nil{return zero,err}
    if len(p.demands)==0{return zero,errors.New("FI v1 origin recovery: interrupted receipt has no selective USN demands")}
    // Retain the exact required trigger keys but do not count blocked
    // generation's raw evidence as an independently accepted prerequisite.
    for k,q:=range p.local{
        if q.headers!=0||q.events!=0{
            return zero,errors.New("FI v1 origin recovery: mixed interrupted raw evidence requires separate reconciliation")
        }
        p.local[k]=q
    }
    indexes:=make([]int,len(origin.Batches))
    for i:=range indexes{indexes[i]=i}
    if err=c1V1ScanRawProofs(ctx,origin,p,indexes);err!=nil{return zero,err}

    conn,_,err:=openC1SoRLocalSQL(ctx,c.WorkerDSN,"")
    if err!=nil{return zero,err}
    defer conn.Close(context.Background())
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
    if err!=nil{return zero,err}
    defer tx.Rollback(context.Background())
    var existing,missing int64
    err=tx.QueryRow(ctx,`SELECT
      (SELECT count(*) FROM fi.recorded_generation WHERE source_id=$1 AND generation_id=$2),
      (SELECT count(*) FROM fi.source_record sr
       JOIN fi.source_batch sb USING(source_batch_id)
       JOIN fi.recorded_generation g USING(recorded_generation_id)
       LEFT JOIN fi.usn_selective_observation o USING(source_record_id)
       WHERE g.source_id=$1 AND g.generation_id=$3
       AND sr.record_kind='USNSelectiveObservation' AND o.source_record_id IS NULL)`,
       c.SourceID,origin.Receipt.Descriptor.GenerationID,audit.GenerationID).Scan(&existing,&missing)
    if err!=nil{return zero,err}
    if existing!=0||missing<=0||missing!=int64(len(p.demands)){
        return zero,errors.New("FI v1 origin recovery: origin must be new; all interrupted selective demands must be missing typed roots")
    }
    necessary:=false
    for _,d:=range p.demands{
        accepted,err:=c1V1AcceptedProof(ctx,tx,c.SourceID,d)
        if err!=nil{return zero,err}
        before,_,err:=c1V1Decide(d,accepted,c1V1Proof{})
        if err!=nil{return zero,err}
        after,usesOrigin,err:=c1V1Decide(d,accepted,*p.local[d.interval])
        if err!=nil{return zero,err}
        if !after{return zero,errors.New("FI v1 origin recovery: exact receipt does not resolve every interrupted trigger demand")}
        if !before&&usesOrigin{necessary=true}
    }
    if !necessary{return zero,errors.New("FI v1 origin recovery: no missing dependency supplied by this receipt")}
    if err=tx.Commit(ctx);err!=nil{return zero,err}
    if err=lock.pendingLockHealthy(ctx);err!=nil{return zero,err}
    authority:=&c1V1OriginAuthority{
        blocked:c1ReadyGenerationKey{source:c.SourceID,generation:audit.GenerationID},
        target:c1ReadyGenerationKey{source:c.SourceID,generation:origin.Receipt.Descriptor.GenerationID},
        blockedReceipt:blocked.ReceiptSHA256,targetReceipt:expectedReceipt,
    }
    owner:=&c1ReadyOwner{session:lock,active:make(map[c1ReadyGenerationKey]string),maxGenerations:1,recovery:authority}
    fmt.Printf("FI C1 USN ORIGIN PREFLIGHT PASS blocked=%s origin=%s missing=%d all_trigger_dependencies_proved=true sql_mutation=false\n",audit.GenerationID,authority.target.generation,missing)
    return RunC1SoRLocalGeneration(context.WithValue(ctx,c1ReadyOwnerContextKey{},owner),c,origin)
}
