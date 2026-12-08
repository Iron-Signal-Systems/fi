//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// The C1 native shared SQL pool executes ONLY within the fi-sor jail.
// A local Unix-domain PostgreSQL socket is required. The ingest jail never
// opens these connections and never receives the PostgreSQL passfile.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "time"

    "github.com/jackc/pgx/v5"
)

func c1SoRLocalConnectionConfig(dsn string)(*pgx.ConnConfig,error){
    if dsn==""{return nil,errors.New("C1 fi-sor: PostgreSQL DSN required")}
    config,err:=pgx.ParseConfig(dsn)
    if err!=nil{return nil,err}
    if config.Database!="fi"||config.User!="fi_c1_writer"||config.Port!=5432||
        !filepath.IsAbs(config.Host)||filepath.Clean(config.Host)!=config.Host||
        strings.Contains(config.Host,"..") {
        return nil,errors.New("C1 fi-sor: SQL pool must use fi_c1_writer/fi on a local Unix-domain PostgreSQL socket")
    }
    return config,nil
}
func openC1SoRLocalSQL(ctx context.Context,dsn,_ string)(*pgx.Conn,int64,error){
    if ctx==nil{return nil,0,errors.New("C1 fi-sor: missing connection context")}
    config,err:=c1SoRLocalConnectionConfig(dsn)
    if err!=nil{return nil,0,err}
    conn,err:=pgx.ConnectConfig(ctx,config)
    if err!=nil{return nil,0,err}
    var database,user string
    var inRecovery bool
    var pid int64
    var serverIP,clientIP *string
    err=conn.QueryRow(ctx,`SELECT current_database(),current_user,pg_is_in_recovery(),
        pg_backend_pid()::bigint,inet_server_addr()::text,inet_client_addr()::text`).
        Scan(&database,&user,&inRecovery,&pid,&serverIP,&clientIP)
    if err!=nil||database!="fi"||user!="fi_c1_writer"||inRecovery||pid<=0||
        serverIP!=nil||clientIP!=nil{
        _=conn.Close(context.Background())
        return nil,0,fmt.Errorf("C1 fi-sor: rejected nonlocal, wrong-role, or standby PostgreSQL connection: %v",err)
    }
    return conn,pid,nil
}

// Instantiate C1's SAME ordered SourceParent writer and five shared SQL
// modules on fi-sor rather than in fi-ingest. Caller must first validate
// immutable signed batch metadata and private staging cleanliness.
func newC1SoRSQLPool(ctx context.Context,dsn,sourceID,generationID string,maxWorkers int,directCanonical ...bool)(*privateC1FiveSQL,error){
    if sourceID==""||generationID==""||maxWorkers<1||maxWorkers>32{
        return nil,errors.New("C1 fi-sor: original source and SQL worker limit required")
    }
    if _,err:=c1SoRLocalConnectionConfig(dsn);err!=nil{return nil,err}
    // The fi-sor C1 worker must never write partially committed rows into
    // the canonical fi schema or the discarded fi_recovery_projection stage.
    // The full signed-generation Bootstrap/verification path is still gated
    // until it is moved to this governed pending target.
    schema:=c1GovernedPendingSchema
    if len(directCanonical)>0 && directCanonical[0] {schema="fi"}
    pool,err:=newC1SQLWithOpener(ctx,dsn,"",sourceID,maxWorkers,false,
        openC1SoRLocalSQL,false,schema)
    if err!=nil{return nil,err}
    // Assigned before any authenticated Source/Family dispatch. No SQL
    // worker uses this field before the first queued USN handoff.
    pool.usnGenerationID=generationID
    return pool,nil
}


// READY runners share P5, SQL and signed-byte budgets. Extra generation
// slots add bounded per-generation control and source-parent connections.
const C1MaxReadyGenerations=8

type c1SharedSQLContextKey struct{}
type c1SharedPrepContextKey struct{}

// NewC1SoRSharedSQLContext owns one adaptive executor for the entire READY
// service lifetime. No generation identity, proof, buffers or source-parent
// state lives on this executor. The caller joins every admitted generation
// before calling close. The original local-socket/role checks remain.
func NewC1SoRSharedSQLContext(ctx context.Context,dsn string,maxWorkers,maxGenerations int)(context.Context,func(),error){
    return newC1SoRSharedSQLContext(ctx,dsn,maxWorkers,maxGenerations,false)
}

// ASA-1 selects independent family holding cells with the same process
// lock, SQL role, connection cap, CPU policy and signed-byte budget.
// No live caller until the native batch ownership/USN path is integrated.
func newASA1SharedSQLContext(ctx context.Context,dsn string,maxWorkers,maxBatches int)(context.Context,func(),error){
    return newC1SoRSharedSQLContext(ctx,dsn,maxWorkers,maxBatches,true)
}
func newC1SoRSharedSQLContext(ctx context.Context,dsn string,maxWorkers,maxGenerations int,asa1 bool)(context.Context,func(),error){
    if ctx==nil||maxWorkers<1||maxWorkers>privateC1HardSQLWorkersMax||maxGenerations<1||maxGenerations>C1MaxReadyGenerations{
        return nil,nil,errors.New("C1 fi-sor: invalid process SQL worker budget")
    }
    target,err:=c1SQLCPUTarget(os.Getenv("FI_C1_SQL_CPU_TARGET_PERCENT"))
    if err!=nil{return nil,nil,err}
    budget,err:=c1SQLHoldingCapacity(os.Getenv("FI_C1_SQL_HOLDING_BYTES"))
    if err!=nil{return nil,nil,err}
    slots,err:=c1SQLHoldingSlots(os.Getenv("FI_C1_SQL_HOLDING_JOBS"))
    if err!=nil{return nil,nil,err}
    if ctx.Value(c1SharedSQLContextKey{})!=nil{return nil,nil,errors.New("C1 fi-sor: shared executor already installed")}
    if _,err:=c1SoRLocalConnectionConfig(dsn);err!=nil{return nil,nil,err}
    // Use the same advisory lock as explicit generation/recovery mode;
    // a second fi-sor process cannot own any generation concurrently.
    lockSession:=&C1SoRService{DSN:dsn}
    if err:=lockSession.acquirePendingSessionLock(ctx);err!=nil{return nil,nil,err}
    ownership:=&c1ReadyOwner{session:lockSession,active:make(map[c1ReadyGenerationKey]string),maxGenerations:maxGenerations}
    owner,cancel:=context.WithCancel(ctx)
    executor:=&privateC1FiveSQL{
        ctx:owner,cancel:cancel,dsn:dsn,maxWorkers:maxWorkers,
        openSQL:openC1SoRLocalSQL,
        readyByteBudget:newC1SQLByteBudget(budget),
        committedNTFS:newNTFSCommittedIdentityCache(),
        cpuGrowth:newC1SQLCPUGrowth(target,c1ReadHostCPUTicks),
        pids:make(map[int64]bool),
    }
    if asa1{executor.asa1Cells=newASA1SQLHoldingCells(slots)}else{executor.jobs=make(chan privateC1SQLJob,slots)}
    if err:=executor.startWorker(owner);err!=nil{cancel();lockSession.Close();return nil,nil,err}
    prep,err:=newC1SharedP5RuntimePool(ctx,c1SharedP5WorkerLimit())
    if err!=nil{executor.Close();lockSession.Close();return nil,nil,err}
    fmt.Printf("FI C1 PROCESS SQL EXECUTOR START workers_min=1 workers_max=%d ready_queue_max=%d admitted_signed_bytes_max=%d persistent=true generation_state=false independent_family_cells=%t\n",
        maxWorkers,executor.sqlQueueCapacity(),executor.readyByteBudget.limit,asa1)
    shared:=context.WithValue(ctx,c1SharedSQLContextKey{},executor)
    shared=context.WithValue(shared,c1SharedPrepContextKey{},prep)
    shared=context.WithValue(shared,c1ReadyOwnerContextKey{},ownership)
    control:=newC1ControlSQLPools(maxGenerations,dsn)
    shared=context.WithValue(shared,c1ControlSQLContextKey{},control)
    fmt.Printf("FI C1 READY OWNERSHIP START generations_max=%d process_lock=true generation_proofs_independent=true\n",maxGenerations)
    // A paced growth hold must not strand ready work when all producers
    // are blocked behind the full queue. Reconsider the same shared demand
    // periodically without creating per-generation schedulers.
    growthCtx,stopGrowth:=context.WithCancel(owner)
    growthDone:=make(chan struct{})
    go func(){
        defer close(growthDone)
        c1RunSQLGrowthTicker(growthCtx,c1SQLCPUGrowthInterval,func(c context.Context){
            attempt,end:=context.WithTimeout(c,2*time.Second)
            defer end()
            if err:=executor.growWorkersFor(attempt,0);err!=nil&&c.Err()==nil{
                fmt.Printf("FI C1 SQL ADAPTIVE GROWTH RETRY error=%v\n",err)
            }
        })
    }()
    return shared,func(){
        stopGrowth();<-growthDone
        prep.Close();executor.Close();control.close();lockSession.Close()
    },nil
}

// Per-generation job counts and Security concurrency stay generation-local.
// Worker population and scale counters on a persistent executor describe
// the process lifetime, explicitly marked in the telemetry.
func(w *privateC1FiveSQL)sqlPoolSnapshot()map[string]int64{
    w.mu.Lock()
    result:=map[string]int64{
        "workers_min":1,"workers_max":int64(w.maxWorkers),"workers_peak":int64(w.peakWorkers),
        "workers_current":int64(w.workerCount),"busy":int64(w.busyWorkers),
        "scale_ups":int64(w.scaleUps),"scale_downs":int64(w.scaleDowns),
        "security_sql_peak":int64(w.peakSecuritySQL),"jobs_completed":w.completedJobs,
        "persistent_executor":0,
    }
    w.mu.Unlock()
    if e:=w.sharedExecutor;e!=nil{
        e.mu.Lock()
        result["workers_peak"]=int64(e.peakWorkers)
        result["workers_current"]=int64(e.workerCount)
        result["busy"]=int64(e.busyWorkers)
        result["scale_ups"]=int64(e.scaleUps)
        result["scale_downs"]=int64(e.scaleDowns)
        result["persistent_executor"]=1
        result["sql_ready_jobs_current"]=int64(e.readyDemand)
        result["sql_ready_jobs_peak"]=int64(e.peakReadyDemand)
        e.mu.Unlock()
        if e.cpuGrowth!=nil{for k,v:=range e.cpuGrowth.snapshot(){result[k]=v}}
        if cache:=e.committedNTFS;cache!=nil{
            objects,volumes,roots,hits,evictions:=cache.snapshot()
            result["ntfs_committed_objects"]=objects
            result["ntfs_committed_volumes"]=volumes
            result["ntfs_committed_roots"]=roots
            result["ntfs_committed_hits"]=hits
            result["ntfs_committed_object_evictions"]=evictions
            for k,v:=range cache.lookupCounts(){result[k]=v}
        }
        if b:=e.readyByteBudget;b!=nil{
            used,peak,waits:=b.snapshot()
            result["sql_ready_signed_bytes_limit"]=b.limit
            result["sql_ready_signed_bytes_current"]=used
            result["sql_ready_signed_bytes_peak"]=peak
            result["sql_ready_byte_waits"]=waits
        }
    }
    if owner:=w.readyOwner;owner!=nil{
        owner.mu.Lock()
        result["ready_generations_max"]=int64(owner.maxGenerations)
        result["ready_generations_inflight_max"]=int64(owner.maxGenerations)
        if owner.rollingInFlightMax>0{result["ready_generations_inflight_max"]=int64(owner.rollingInFlightMax)}
        result["ready_generations_peak_process"]=int64(owner.peakActive)
        result["ready_generations_active_at_snapshot"]=int64(len(owner.active))
        owner.mu.Unlock()
        if w.readyTicket!=nil{result["ready_generations_active_at_admission"]=int64(w.readyTicket.activeAtAdmission)}
    }
    return result
}
