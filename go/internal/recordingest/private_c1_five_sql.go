//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// C1 ISOLATED C220 CLONE: P6 native source/relational SQL, one ordered source-parent SQL connection and an adaptive shared pool
// of 1..32 SQL workers. Five P5/P6 families remain independent.
// No new pending_source_record staging, no P7 preparer bridge, no alternate
// relational projectors. Failure renders this disposable SQL clone unusable;
// never resume it or treat partially committed parents as a checkpoint.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "os"
    "reflect"
    "strconv"
    "strings"
    "sync"
    "time"

    "github.com/jackc/pgx/v5"
    "github.com/jackc/pgx/v5/pgconn"
)

// Source-parent handoffs remain bounded to four. Family SQL admission is
// independently bounded to at least four and at most the configured pool max.
const privateC1MaxFamilyHandoffsInFlight = 4
const privateC1DefaultSQLWorkersMax = 5
const privateC1HardSQLWorkersMax = 32
const privateC1SQLWorkerIdleRetire = 30 * time.Second
// The persistent READY executor serves five-minute sender releases. Keep
// previously opened sessions across a normal release interval, then retire
// excess sessions on real inactivity. Standalone/replay pools close with
// their generation and retain the shorter historical idle timeout.
const privateC1PersistentSQLWorkerIdleRetire = 6 * time.Minute
const privateC1SourceGateMaxQueued = 8
// The original shared SQL worker maximum bounds independent USN work.
// Queue capacity remains bounded; only actual relational dependencies fence
// execution. Signed source identity/order is preserved by SourceParent.
const privateC1MaxPendingUSNHandoffs = 64
const privateC1MaxParallelUSNVolumeHandoffs = privateC1HardSQLWorkersMax

// Parent ACKs are broadcast fences: multiple child transactions can depend
// on the same committed source prefix without stealing an acknowledgment.
type privateC1SourceAck struct {
    done chan struct{}
    err error
}
type privateC1SourceJob struct {
    rows []privateP6Record
    ack *privateC1SourceAck
}
type privateC1SQLJob struct {
    owner *privateC1FiveSQL // exact generation owner when using the persistent executor
    reservedBytes int64 // shared executor signed-byte reservation, released on completion
    family privateP6Family
    rows []privateP6Record
    source *privateC1SourceAck
    done chan error
    // The dispatcher's read-only broadcast fences do not steal the
    // signed reader's SQL result from done.
    committed *privateC1SourceAck
    filePrerequisites []*privateC1SourceAck
}
type privateC1SQLLane struct {
    family privateP6Family
    module privateC1FamilyModule
    mu sync.Mutex // SQL metrics and first SQL error; workers are interchangeable
    outstanding []chan error // signed reader only
    fileReceipts []*privateC1SourceAck // File only; tracks same FIFO, signed-reader owned
    latestCommitted *privateC1SourceAck // independent network ACK observes this broadcast fence
    committed int64
    handoffs int64
    err error
    sqlWall time.Duration
    sourceParentWaitWall time.Duration
    identityLookup time.Duration
    projectionWall time.Duration
    commitWall time.Duration
    backpressureWaits int64 // signed reader only
    backpressureWaitWall time.Duration
    securityCopies securityBulkTimingCounters
    ntfsStages map[string]int64 // confirmed SQL transactions only
    baselineCopyRows,baselineCopyCalls int64
    baselineCopyWall time.Duration
}
type privateC1FiveSQL struct {
    // The original private clone keeps its exact socket/PGDATA guard;
    // fi-sor uses a separate fail-closed LOCAL PostgreSQL opener. Both
    // execute this same verified C1 source and five-family SQL engine.
    openSQL func(context.Context,string,string)(*pgx.Conn,int64,error)
    cloneOnly bool
    projectionSchema string // exact authorized destination for all P6 SQL/COPY
    parent *pgx.Conn
    sourceProfile bool // explicit 8GiB-only profiling, never a production setting
    parentBackendPID int64
    parentPreCopyWall time.Duration
    parentCursorNextWall time.Duration
    parentCursorValuesWall time.Duration
    parentCOPYRemainderWall time.Duration
    parentProfiledCopyCalls int64
    parentProfiledValues int64
    commitReady *privateC1CommitReady // immutable attachment before any source/family job
    sourceJobs chan privateC1SourceJob
    sourceOutstanding []*privateC1SourceAck // signed reader only
    sourceLast *privateC1SourceAck
    sourceWG sync.WaitGroup
    sourceBackpressureWaits int64
    sourceBackpressureWall time.Duration
    lanes [privateP6FamilyCount]*privateC1SQLLane
    jobs chan privateC1SQLJob // legacy shared ready queue
    asa1Cells *asa1SQLHoldingCells // optional process-owned independent family holding cells
    sharedExecutor *privateC1FiveSQL // process-owned executor, no generation state
    readyByteBudget *c1SQLByteBudget // process-wide admitted ready + executing signed bytes
    committedNTFS *ntfsCommittedIdentityCache // canonical process-owned committed identity accelerator
    readyOwner *c1ReadyOwner
    readyTicket *c1ReadyTicket
    submittedWG sync.WaitGroup // only this generation's jobs on the shared executor
    sourceGatedJobs chan privateC1SQLJob // bounded generation-owned admission, no SQL connections
    sourceGateWG sync.WaitGroup
    sourceGateSlots chan struct{} // total queued + held jobs, not an extra queue budget
    usnPending chan privateC1SQLJob // bounded, ordered, no dedicated SQL connection
    usnWG sync.WaitGroup
    usnPeakOutstanding int // signed-reader owned
    usnFileWaitWall time.Duration // dispatcher writes, mu protects reads
    usnSQLWaitWall time.Duration // dispatcher writes, mu protects reads
    usnCompleted int64 // dispatcher writes, mu protects reads
    usnVolumeParallelPeak int // dispatcher writes, mu protects reads
    dsn,pgdata string
    maxWorkers int
    mu sync.Mutex
    cpuGrowth *c1SQLCPUGrowth // process owner only; nil for standalone/benchmark executors
    scaleMu sync.Mutex // serialize admission-driven connection growth across reader and dispatcher
    workerCount int
    busyWorkers int
    readyDemand int // shared: reserved, queued and executing SQL jobs
    peakReadyDemand int
    activeSecuritySQL int
    peakSecuritySQL int
    completedJobs int64
    peakWorkers int
    scaleUps int
    scaleDowns int
    pids map[int64]bool // live PostgreSQL connections, including ordered parent
    sourceID string
    // Only the authenticated fi-sor Bootstrap binds this immutable signed
    // generation identity. Every USN SQL handoff creates a fresh bounded
    // capture state and restores prior committed boundaries from Pending SQL.
    // Never share a mutable USN capture map between SQL transactions.
    usnGenerationID string
    asa1BatchID int64 // immutable native source_batch_id before first dispatch
    ctx context.Context
    cancel context.CancelFunc
    wg sync.WaitGroup
    parentRows int64
    parentHandoffs int64
    parentSQLWall time.Duration
    parentBeginWall time.Duration
    parentCopyWall time.Duration
    parentCommitWall time.Duration
    parentReadinessWall time.Duration
    closed bool
    failed error // signed reader only
}

// The C220 test setting mirrors the fi-backend runtime configuration.
func privateC1SQLWorkersMax() (int,error) {
    raw:=os.Getenv("FI_W512_C1_SQL_WORKERS_MAX")
    if raw=="" {return privateC1DefaultSQLWorkersMax,nil}
    n,e:=strconv.Atoi(raw)
    if e!=nil||n<1||n>privateC1HardSQLWorkersMax{
        return 0,fmt.Errorf("FI C1: SQL worker maximum must be between 1 and 32, got %q",raw)
    }
    return n,nil
}
func (w *privateC1FiveSQL) familyLimit() int {
    if w==nil||w.maxWorkers<privateC1MaxFamilyHandoffsInFlight {
        return privateC1MaxFamilyHandoffsInFlight
    }
    return w.maxWorkers
}
// Persistent READY uses a worker-sized outstanding USN envelope, rather
// than 64 handoffs independently per generation. Standalone and clone
// workloads retain their original profile.
func (w *privateC1FiveSQL) familyHandoffLimit(f privateP6Family) int {
    if f==privateP6USN {
        if w!=nil&&w.sharedExecutor!=nil{return w.familyLimit()}
        return privateC1MaxPendingUSNHandoffs
    }
    return w.familyLimit()
}
func privateC1SourceGateQueueLimit(workers int)int{
    if workers<1{return 1}
    if workers>privateC1SourceGateMaxQueued{return privateC1SourceGateMaxQueued}
    return workers
}
func(w *privateC1FiveSQL) workerIdleRetire()time.Duration{
    // Only the process-owned executor has a shared ready byte budget.
    if w.readyByteBudget!=nil{return privateC1PersistentSQLWorkerIdleRetire}
    return privateC1SQLWorkerIdleRetire
}
// Family buffers may defer File commit fencing to the ordered USN dispatcher.
// Other SQL sinks preserve the original synchronous behavior.
func (w *privateC1FiveSQL) AsyncUSNDependencies() bool { return w!=nil&&w.usnPending!=nil }

func privateC1Enabled() bool {
    return os.Getenv("FI_W512_C1_P6_DIRECT")=="1" &&
        os.Getenv("FI_W512_P7_SQL_WRITERS")=="" &&
        os.Getenv("FI_W512_P8_REUSE")=="" &&
        os.Getenv("FI_W512_P9_DIRECT_STREAM")=="" &&
        privateP6Selected()
}

func privateC1CloneConnection(ctx context.Context,dsn,expectedPGDATA string)(*pgx.Conn,int64,error){
    if dsn==""||expectedPGDATA==""||
        !strings.HasPrefix(expectedPGDATA,"/home/jwood/fi-window-bench-w512-family-p3-")||
        !strings.HasSuffix(expectedPGDATA,"/clone-w512-2g/data") ||
        !strings.Contains(dsn,"sslmode=disable")||
        !strings.Contains(dsn,"user=fi_ingest") ||
        !strings.Contains(dsn,"host=/var/tmp/fi-window-chunks-family-p3-") {
        return nil,0,errors.New("FI C1: exact private C220 clone DSN/PGDATA required")
    }
    conn,err:=pgx.Connect(ctx,dsn)
    if err!=nil{return nil,0,err}
    // The C220 runner has already checked the exact private PGDATA using
    // the clone's existing owner login. Do not grant pg_read_all_settings
    // to fi_ingest merely so this session can query data_directory again.
    // This worker only verifies the trusted clone socket, role, recovery
    // state, and distinct PostgreSQL backend identity.
    var user string
    var recovery bool
    var pid int64
    err=conn.QueryRow(ctx,`SELECT current_user,
pg_is_in_recovery(),pg_backend_pid()::bigint`).Scan(&user,&recovery,&pid)
    if err!=nil||user!="fi_ingest"||recovery||pid<=0{
        conn.Close(context.Background())
        return nil,0,fmt.Errorf("FI C1: unexpected clone session role=%q standby=%v pid=%d err=%v",user,recovery,pid,err)
    }
    return conn,pid,nil
}

func newPrivateC1FiveSQL(ctx context.Context,dsn,pgdata,sourceID string)(*privateC1FiveSQL,error){
    if !privateC1Enabled()||ctx==nil||sourceID==""{
        return nil,errors.New("FI C1: private P6 shared SQL worker pool not selected")
    }
    max,e:=privateC1SQLWorkersMax()
    if e!=nil{return nil,e}
    sourceProfile,e:=privateC1SourceProfileMode()
    if e!=nil{return nil,e}
    return newC1SQLWithOpener(ctx,dsn,pgdata,sourceID,max,sourceProfile,
        privateC1CloneConnection,true)
}

// C1's native five-SQL engine runs in fi-sor. The connection opener is
// pinned at process construction; the original benchmark still refuses
// all non-clone addresses. No second relational ingestion algorithm exists.
func newC1SQLWithOpener(ctx context.Context,dsn,pgdata,sourceID string,
    max int,sourceProfile bool,
    open func(context.Context,string,string)(*pgx.Conn,int64,error),
    cloneOnly bool, targetSchema ...string,
)(*privateC1FiveSQL,error){
    if ctx==nil||sourceID==""||open==nil||max<1||max>privateC1HardSQLWorkersMax{
        return nil,errors.New("FI C1: incomplete or unbounded fi-sor SQL pool parameters")
    }
    schema:=privateProjectionSchema
    if len(targetSchema)>0 {
        if len(targetSchema)!=1||(targetSchema[0]!="fi_c1_pending"&&targetSchema[0]!="fi")||cloneOnly {
            return nil,errors.New("FI C1: private clone cannot redirect to governed pending or arbitrary schema")
        }
        schema=targetSchema[0]
    }
    owner,cancel:=context.WithCancel(ctx)
    w:=&privateC1FiveSQL{
        ctx:owner,cancel:cancel,sourceID:sourceID,dsn:dsn,pgdata:pgdata,
        openSQL:open,cloneOnly:cloneOnly,projectionSchema:schema,
        maxWorkers:max,sourceProfile:sourceProfile,sourceJobs:make(chan privateC1SourceJob,2),
        jobs:make(chan privateC1SQLJob,max*2),
        usnPending:make(chan privateC1SQLJob,privateC1MaxPendingUSNHandoffs),
        pids:make(map[int64]bool),
    }
    parent,pid,e:=w.openSQL(ctx,dsn,pgdata)
    if e!=nil{cancel();return nil,e}
    w.parent=parent
    w.parentBackendPID=pid
    if w.sourceProfile {
        // Label only the existing ordered writer. The 1-second read-only
        // PostgreSQL sampler uses this label to retrieve exact PID/waits.
        if _,e=parent.Exec(ctx,"SET application_name = 'fi-c1-sourceparent-8g'");e!=nil{
            cancel()
            _=parent.Close(context.Background())
            return nil,fmt.Errorf("FI C1: label ordered parent backend: %w",e)
        }
        fmt.Printf("FI C1 SOURCE PARENT BACKEND pid=%d application_name=fi-c1-sourceparent-8g single_connection=true clone_only=true\n",pid)
    }
    w.pids[pid]=true
    for i:=range w.lanes{
        w.lanes[i]=&privateC1SQLLane{
            family:privateP6Family(i),module:privateC1SQLModules[i],
        }
    }
    // Native READY owns a persistent executor, while explicit replay and
    // clone callers retain the original self-contained worker lifetime.
    if shared,ok:=ctx.Value(c1SharedSQLContextKey{}).(*privateC1FiveSQL);ok && !cloneOnly && schema=="fi" {
        if shared==nil||shared.dsn!=dsn||shared.maxWorkers!=max||shared.ctx.Err()!=nil{
            cancel()
            _=parent.Close(context.Background())
            return nil,errors.New("FI C1: shared executor identity or worker budget changed")
        }
        w.sharedExecutor=shared
        w.jobs=shared.jobs
        w.asa1Cells=shared.asa1Cells
        w.usnPending=make(chan privateC1SQLJob,w.familyHandoffLimit(privateP6USN))
        w.sourceGatedJobs=make(chan privateC1SQLJob,privateC1SourceGateQueueLimit(max))
        // Preserve the previous envelope: queued jobs plus one gate-owned job.
        w.sourceGateSlots=make(chan struct{},cap(w.sourceGatedJobs)+1)
        w.sourceGateWG.Add(1)
        go w.runSourceGate()
        w.readyOwner,_=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner)
        w.readyTicket,_=ctx.Value(c1ReadyTicketContextKey{}).(*c1ReadyTicket)
    }else if e=w.startWorker(ctx);e!=nil{
        cancel()
        _=parent.Close(context.Background())
        return nil,e
    }
    w.sourceWG.Add(1)
    go w.runSource()
    w.usnWG.Add(1)
    go w.runUSNDispatcher()
    fmt.Printf("FI C1 ASYNC USN DISPATCH START queue_max=%d volume_parallel_max=%d source_gate_queue_max=%d relational_dependency_fences=true legacy_file_dependencies=commit_fences shared_sql_workers=true extra_pg_connections=0\n",
        cap(w.usnPending),max,cap(w.sourceGatedJobs))
    fmt.Printf("FI C1 P6 NATIVE SQL BACKENDS parent=1 workers_max=%d fi_sor_sql_phase=true clone_only=%t persistent_executor=%t\n",max,cloneOnly,w.sharedExecutor!=nil)
    return w,nil
}

// Called at startup or under scaleMu to add ONE verified PostgreSQL
// session. Workers are never pinned to Security, File, Coverage, USN or Other.
func (w *privateC1FiveSQL) startWorker(ctx context.Context)error{
    if w.openSQL==nil{return errors.New("FI C1: unbound SQL connection opener")}
    conn,pid,err:=w.openSQL(ctx,w.dsn,w.pgdata)
    if err!=nil{return fmt.Errorf("FI C1: shared SQL worker connection: %w",err)}
    w.mu.Lock()
    if w.pids[pid]||w.workerCount>=w.maxWorkers{
        w.mu.Unlock()
        _=conn.Close(context.Background())
        return errors.New("FI C1: duplicate backend PID or SQL worker cap exceeded")
    }
    w.pids[pid]=true
    w.workerCount++
    if w.workerCount>w.peakWorkers{w.peakWorkers=w.workerCount}
    if w.peakWorkers>1{w.scaleUps++}
    w.wg.Add(1)
    w.mu.Unlock()
    go w.runWorker(conn,pid)
    return nil
}

// Scale up if queued buffers exceed the currently idle SQL workers. Idle
// retirement uses the executor's lifetime policy, never below one worker.
func (w *privateC1FiveSQL) growWorkers(ctx context.Context)error{
    return w.growWorkersFor(ctx,0)
}

// The USN dispatcher calls this immediately before submitting a ready job,
// not when the reader merely queues a dependency-blocked USN handoff.
// Serializing scale decisions keeps the existing global 1..32 worker cap.
func (w *privateC1FiveSQL) growWorkersFor(ctx context.Context,incoming int)error{
    if w.sharedExecutor!=nil{return w.sharedExecutor.growWorkersFor(ctx,incoming)}
    w.scaleMu.Lock()
    defer w.scaleMu.Unlock()
    for {
        w.mu.Lock()
        needed:=w.sqlQueueLen()+incoming-(w.workerCount-w.busyWorkers)
        if w.readyByteBudget!=nil{
            // Reservations precede scaling and survive channel dequeue.
            // Do not double-count incoming: it already owns a reservation.
            needed=w.readyDemand-w.workerCount
        }
        room:=w.workerCount<w.maxWorkers
        w.mu.Unlock()
        if !room||needed<=0{return nil}
        if w.cpuGrowth!=nil&&!w.cpuGrowth.allow(time.Now()){return nil}
        if err:=w.startWorker(ctx);err!=nil{return err}
    }
}
func (w *privateC1FiveSQL) runWorker(conn *pgx.Conn,pid int64){
    retired:=false
    defer func(){
        _=conn.Close(context.Background())
        w.mu.Lock()
        if !retired{w.workerCount--}
        delete(w.pids,pid)
        w.mu.Unlock()
        w.wg.Done()
    }()
    idleRetire:=w.workerIdleRetire()
    timer:=time.NewTimer(idleRetire)
    defer timer.Stop()
    nextFamily:=int(pid%int64(privateP6FamilyCount))
    for {
        job,ok,idle:=w.nextSQLJob(timer.C,&nextFamily)
        if !ok{return}
        if !idle{
            w.mu.Lock()
            w.busyWorkers++
            w.mu.Unlock()
            owner:=w
            if job.owner!=nil{
                owner=job.owner
                owner.mu.Lock()
                owner.busyWorkers++
                owner.mu.Unlock()
            }
            lane:=owner.lanes[job.family]
            parentStarted:=time.Now()
            err:=privateC1AwaitSource(owner.ctx,job.source)
            parentWait:=time.Since(parentStarted)
            var sqlWall time.Duration
            if err==nil{
                if job.family==privateP6Security{
                    owner.mu.Lock()
                    owner.activeSecuritySQL++
                    if owner.activeSecuritySQL>owner.peakSecuritySQL{
                        owner.peakSecuritySQL=owner.activeSecuritySQL
                    }
                    owner.mu.Unlock()
                }
                sqlStarted:=time.Now()
                err=owner.writeFamily(owner.ctx,lane,conn,job.rows)
                sqlWall=time.Since(sqlStarted)
                if job.family==privateP6Security{
                    owner.mu.Lock()
                    owner.activeSecuritySQL--
                    owner.mu.Unlock()
                }
            }
            lane.mu.Lock()
            lane.sourceParentWaitWall+=parentWait
            lane.sqlWall+=sqlWall
            if err==nil{
                lane.committed+=int64(len(job.rows))
                lane.handoffs++
            }else if lane.err==nil{
                lane.err=err
            }
            lane.mu.Unlock()
            owner.mu.Lock()
            owner.busyWorkers--
            owner.completedJobs++
            if job.family==privateP6USN&&err==nil{
                // Count SQL completion before publishing the consumer ACK,
                // so post-drain statistics cannot lag the last USN commit.
                owner.usnCompleted++
            }
            owner.mu.Unlock()
            if owner!=w{
                w.mu.Lock()
                w.busyWorkers--
                w.completedJobs++
                w.releaseReadyDemandLocked()
                w.mu.Unlock()
            }
            if job.reservedBytes>0{
                w.readyByteBudget.release(job.reservedBytes)
            }
            if job.committed!=nil{
                job.committed.err=err
                close(job.committed.done)
            }
            job.done<-err
            close(job.done)
            if owner!=w{owner.submittedWG.Done()}
            if !timer.Stop(){select{case <-timer.C:default:}}
            timer.Reset(idleRetire)
        }else{
            w.mu.Lock()
            if w.workerCount>1&&w.sqlQueueLen()==0&&w.readyDemand==0{
                w.workerCount--
                w.scaleDowns++
                retired=true
                w.mu.Unlock()
                return
            }
            w.mu.Unlock()
            timer.Reset(idleRetire)
        }
    }
}

// A volume-change-only job has no read-boundary/capture-state prerequisite:
// its exact signed interval/ordinal are original payload facts and its only
// relational dependency is the committed source_record FK. These jobs may
// commit in parallel. Every other USN handoff retains ordered commit fencing.
func privateC1IndependentVolumeChangeJob(job privateC1SQLJob) bool {
    if job.family!=privateP6USN || len(job.rows)==0{return false}
    for _,row:=range job.rows{
        if row.prepared.Record.RecordKind!="USNVolumeChange"{return false}
    }
    return true
}

// USN has distinct dependency classes, not a chronological SQL order.
// Headers, exclusions and raw changes have no earlier typed USN parent.
// Volume headers and retained event jobs supply v1 selective observation
// dependencies. Legacy read-boundary/object records retain their existing
// capture-count and preceding-boundary state checks.
type privateC1USNDependencies uint8
const (
    privateC1USNLegacy privateC1USNDependencies = 1 << iota
    privateC1USNScopedParent
    privateC1USNSelectiveChild
    privateC1USNVolumeParent
)
func privateC1USNJobDependencies(rows []privateP6Record) privateC1USNDependencies {
    var result privateC1USNDependencies
    for _,row:=range rows{
        switch row.prepared.Record.RecordKind {
        case "USNVolumeChange","USNVolumeHeader": result|=privateC1USNVolumeParent
        case "USNCustodyExclusion":
        case "USNScopedCapture": result|=privateC1USNScopedParent
        case "USNSelectiveObservation": result|=privateC1USNSelectiveChild
        default: result|=privateC1USNLegacy
        }
    }
    return result
}
func privateC1USNNeedsFile(rows []privateP6Record)bool{
    // Preserve the legacy File-before-observation contract. The volume and
    // scoped/selective projectors resolve their own NTFS identities.
    return privateC1USNJobDependencies(rows)&privateC1USNLegacy!=0
}
func privateC1USNWaitsFor(current,prior privateC1USNDependencies)bool{
    return (current&privateC1USNLegacy!=0 && prior&privateC1USNLegacy!=0) ||
        (current&privateC1USNSelectiveChild!=0 && prior&privateC1USNVolumeParent!=0)
}

// Dispatch ready work to the original shared pool. No raw volume job is
// drained merely because a boundary or scoped capture follows it. A legacy
// job waits only on earlier legacy work; a selective child waits only on
// earlier volume-parent handoffs. Mixed handoffs keep their in-transaction
// signed order. The final WaitAll and independent B still prove all rows.
func (w *privateC1FiveSQL) runUSNDispatcher(){
    defer w.usnWG.Done()
    max:=w.maxWorkers
    if max>privateC1MaxParallelUSNVolumeHandoffs{max=privateC1MaxParallelUSNVolumeHandoffs}
    if max<1{max=1}
    type pendingUSN struct{
        ack *privateC1SourceAck
        deps privateC1USNDependencies
        volume bool
    }
    pending:=make([]pendingUSN,0,max)
    var failed error
    waitAt:=func(i int){
        started:=time.Now()
        err:=privateC1AwaitSource(w.ctx,pending[i].ack)
        w.mu.Lock()
        w.usnSQLWaitWall+=time.Since(started)
        w.mu.Unlock()
        copy(pending[i:],pending[i+1:])
        pending[len(pending)-1]=pendingUSN{}
        pending=pending[:len(pending)-1]
        if failed==nil&&err!=nil{failed=err}
    }
    for job:=range w.usnPending{
        deps:=privateC1USNJobDependencies(job.rows)
        // Historical stateful jobs keep their existing fence. FI v1 selective
        // dependencies are proven before admission and only wait on their
        // own generation's raw handoffs, never unrelated READY tickets.
        if failed==nil&&deps&(privateC1USNLegacy|privateC1USNScopedParent)!=0&&w.readyTicket!=nil{
            failed=w.readyTicket.waitPrior(w.ctx)
        }
        // Reap any already completed jobs, retaining the first SQL failure.
        for i:=0;i<len(pending);{
            select{
            case <-pending[i].ack.done: waitAt(i)
            default:i++
            }
        }
        // Wait only for earlier transactions that can supply required typed
        // parents. No cross-family or raw-volume barrier.
        for i:=0;failed==nil&&i<len(pending);{
            if privateC1USNWaitsFor(deps,pending[i].deps){waitAt(i)}else{i++}
        }
        if failed==nil&&len(pending)>=max{waitAt(0)}
        if failed==nil{
            started:=time.Now()
            for _,ack:=range job.filePrerequisites{
                if err:=privateC1AwaitSource(w.ctx,ack);err!=nil{
                    failed=fmt.Errorf("FI C1: legacy USN File prerequisite SQL commit: %w",err)
                    break
                }
            }
            w.mu.Lock()
            w.usnFileWaitWall+=time.Since(started)
            w.mu.Unlock()
        }
        if failed==nil&&w.sourceGatedJobs==nil{
            if err:=w.growWorkersFor(w.ctx,1);err!=nil{
                failed=fmt.Errorf("FI C1: adaptive USN SQL pool could not scale: %w",err)
            }
        }
        if failed==nil{
            failed=w.submitSQLJob(w.ctx,job)
            if failed==nil{
                pending=append(pending,pendingUSN{ack:job.committed,deps:deps,volume:privateC1IndependentVolumeChangeJob(job)})
                volume:=0
                for _,p:=range pending{if p.volume{volume++}}
                w.mu.Lock()
                if volume>w.usnVolumeParallelPeak{w.usnVolumeParallelPeak=volume}
                w.mu.Unlock()
                continue
            }
        }
        // An unsubmitted job must still resolve both completion channels.
        job.committed.err=failed
        close(job.committed.done)
        job.done<-failed
        close(job.done)
    }
    for len(pending)>0{waitAt(0)}
}

func privateC1AwaitSource(ctx context.Context, ack *privateC1SourceAck) error {
    if ctx==nil||ack==nil{return errors.New("FI C1: missing ordered source-parent fence")}
    select{
    case <-ctx.Done():return ctx.Err()
    case <-ack.done:return ack.err
    }
}

func(w *privateC1FiveSQL) runSource(){
    defer w.sourceWG.Done()
    var failed error
    for job:=range w.sourceJobs {
        if failed==nil {failed=w.writeSource(w.ctx,job.rows)}
        job.ack.err=failed
        close(job.ack.done)
    }
}



// P6's standard typed-window path installs these original COPY states and
// caches before invoking any child projector. Each concurrent C1 family
// transaction needs its own copies: never share a mutable COPY buffer across
// five SQL writers, and NEVER enable SendBatch on privateProjectionTx.
func privateC1BoundedProjectorContext(ctx context.Context)(
    context.Context,*contentHashCopyState,*aceCopyState,*usnChangeCopyState){
    ctx=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
    ctx=context.WithValue(ctx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
    hashCopy:=newContentHashCopyState()
    aceCopy:=newACECopyState()
    usnCopy:=newUSNChangeCopyState()
    ctx=context.WithValue(ctx,contentHashCopyContextKey{},hashCopy)
    ctx=context.WithValue(ctx,aceCopyContextKey{},aceCopy)
    ctx=context.WithValue(ctx,usnChangeCopyContextKey{},usnCopy)
    ctx=context.WithValue(ctx,ntfsStageTimingContextKey{},&ntfsStageTimingCounters{})
    return ctx,hashCopy,aceCopy,usnCopy
}

// Merge already-captured COPY call distributions after each successful
// Security SQL module. This is constant-time per handoff and does not
// instrument COPY's hot row path, SQL, or transaction ordering.
func privateC1MergeCopyCallLatency(dst *copyCallLatency, src copyCallLatency){
    if dst==nil||src.Calls==0{return}
    if dst.Calls==0||src.Min<dst.Min{dst.Min=src.Min}
    if src.Max>dst.Max{dst.Max=src.Max}
    dst.Calls+=src.Calls
    dst.Total+=src.Total
    dst.AtLeastOneSecond+=src.AtLeastOneSecond
    dst.AtLeastFiveSeconds+=src.AtLeastFiveSeconds
}

// A PostgreSQL deadlock aborts one SQL transaction; it is not a source-record
// rejection. Retry ONLY after the entire attempt has received an acknowledged
// ROLLBACK. Never retry an uncertain COMMIT, committed family, source ledger,
// Accepted publisher, or verifier result. The original signed rows are unchanged.
const privateC1DeadlockMaxAttempts = 4

type privateC1RolledBackDeadlock struct{cause error}
func (e *privateC1RolledBackDeadlock) Error()string{return e.cause.Error()}
func (e *privateC1RolledBackDeadlock) Unwrap()error{return e.cause}

func privateC1RetryDeadlockedFamily(ctx context.Context,f privateP6Family,run func()error)error{
    if ctx==nil||run==nil||f>=privateP6FamilyCount{
        return errors.New("FI C1: invalid deadlock transaction retry request")
    }
    for attempt:=1;attempt<=privateC1DeadlockMaxAttempts;attempt++{
        if err:=ctx.Err();err!=nil{return err}
        err:=run()
        if err==nil{return nil}
        var rolled *privateC1RolledBackDeadlock
        if !errors.As(err,&rolled){return err}
        if attempt==privateC1DeadlockMaxAttempts{
            return fmt.Errorf("FI C1: %s SQL deadlock after %d rollback-confirmed attempts; acceptance withheld: %w",
                privateP6FamilyNames[f],attempt,err)
        }
        // Bounded, context-aware backoff; a rejected transaction is recreated
        // on the same authenticated PostgreSQL connection, not replayed from
        // sender custody or from a second ingestion path.
        delay:=time.Duration(25<<uint(attempt-1))*time.Millisecond
        fmt.Printf("FI C1 SQL DEADLOCK ROLLBACK CONFIRMED family=%s attempt=%d/%d retry_delay=%s signed_rows_unchanged=true accepted=false\\n",
            privateP6FamilyNames[f],attempt,privateC1DeadlockMaxAttempts,delay)
        timer:=time.NewTimer(delay)
        select{
        case <-ctx.Done():
            if !timer.Stop(){select{case <-timer.C:default:}}
            return ctx.Err()
        case <-timer.C:
        }
    }
    return errors.New("FI C1: exhausted deadlock attempts without result")
}

// This is the single shared rollback-qualification gate used by production
// and the real PostgreSQL deadlock fixture. A failed or unconfirmed rollback
// remains fatal even when the original SQLSTATE was 40P01.
func privateC1ClassifyRolledBackFamilySQL(tx pgx.Tx,failed error)error{
    rollbackCtx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
    defer cancel()
    if err:=tx.Rollback(rollbackCtx);err!=nil{
        return errors.Join(failed,fmt.Errorf("FI C1: SQL rollback not confirmed; no retry: %w",err))
    }
    var pgErr *pgconn.PgError
    if failed!=nil&&errors.As(failed,&pgErr)&&pgErr.Code=="40P01"{
        return &privateC1RolledBackDeadlock{cause:failed}
    }
    return failed
}

func(w *privateC1FiveSQL) writeFamily(ctx context.Context,lane *privateC1SQLLane,conn *pgx.Conn,rows []privateP6Record)error{
    return privateC1RetryDeadlockedFamily(ctx,lane.family,func()error{
        return w.writeFamilyAttempt(ctx,lane,conn,rows)
    })
}

func(w *privateC1FiveSQL) writeFamilyAttempt(ctx context.Context,lane *privateC1SQLLane,conn *pgx.Conn,rows []privateP6Record)(returnErr error){
    lane.mu.Lock()
    previous:=lane.err
    lane.mu.Unlock()
    if previous!=nil{return previous}
    if err:=ctx.Err();err!=nil{return err}
    tx,err:=conn.Begin(ctx)
    if err!=nil{return err}
    // PostgreSQL may have aborted this transaction with SQLSTATE 40P01.
    // No automatic retry is legal until ROLLBACK is independently ACKed.
    // Any COMMIT attempt is uncertain on error and is deliberately nonretryable.
    commitAttempted:=false
    defer func(){
        if !commitAttempted{
            returnErr=privateC1ClassifyRolledBackFamilySQL(tx,returnErr)
        }
    }()
    profile:=&ingestStageProfile{}
    coordinator,err:=newPrivateP6SQLCoordinator(privateProjectionTx{Tx:tx,schema:w.projectionSchema,canonicalDirect:w.projectionSchema=="fi"},
        w.sourceID,profile)
    if err!=nil{return err}
    writeCtx,hashCopy,aceCopy,usnCopy:=privateC1BoundedProjectorContext(ctx)
    var committed *ntfsCommittedIdentityCache
    if w.sharedExecutor!=nil&&w.projectionSchema=="fi"&&!w.cloneOnly{
        writeCtx=withC1LiveFileBulkLimits(writeCtx)
        committed=w.sharedExecutor.committedNTFS
        if committed!=nil{committed.attach(writeCtx)}
    }
    if w.asa1BatchID>0 {
        if w.cloneOnly||w.projectionSchema!="fi"||w.asa1Cells==nil{return errors.New("ASA-1: canonical native SQL owner required")}
        if err:=asa1ValidateNativeRows(w.asa1BatchID,rows);err!=nil{return err}
        // Modern raw and selective USN projectors do not require the
        // generation-scoped legacy capture context. Unsupported legacy
        // stateful kinds fail closed until native capture adaptation.
        if lane.family==privateP6USN&&privateC1USNJobDependencies(rows)&privateC1USNLegacy!=0{
            return errors.New("ASA-1: legacy stateful USN requires native capture adaptation")
        }
        writeCtx=context.WithValue(writeCtx,asa1ProjectionBatchKey{},w.asa1BatchID)
    }else if lane.family==privateP6USN && !w.cloneOnly {
        // The C1 fi-sor worker reuses the original P6 USN projector, which
        // requires signed generation-scoped M6.1 capture state. The ordered
        // USN dispatcher persists each handoff independently; a fresh context
        // must restore earlier captures from the same Pending generation.
        writeCtx,err=c1SoRUSNCaptureContext(writeCtx,w.sourceID,w.usnGenerationID)
        if err!=nil{return err}
    }
    if !w.cloneOnly{
        // The constructor that sets cloneOnly=false is confined to the
        // authenticated local-socket fi-sor runtime. Retain the exact
        // frozen 65,536-row/16 MiB Security field COPY profile.
        writeCtx=context.WithValue(writeCtx,c1NativeFrozenSecurityContextKey{},true)
    }
    // Each lane owns its family-specific P6 projection module. The common
    // coordinator is used only for the exact signed (batch,ordinal) FK lookup.
    // The original central five-family SQL switch is not on this path.
    lookupTime,projectTime,e:=lane.module.execute(coordinator,writeCtx,rows)
    lane.mu.Lock()
    lane.identityLookup+=lookupTime
    lane.projectionWall+=projectTime
    lane.mu.Unlock()
    if e!=nil{return e}
    // The same privateProjectionTx rewrites all five family's COPY
    // targets into fi_recovery_projection. Drain *before* SQL COMMIT:
    // pending hashes/ACEs/USN changes and reasons are real FK children.
    projector:=privateProjectionTx{Tx:tx,schema:w.projectionSchema,canonicalDirect:w.projectionSchema=="fi"}
    if err=usnCopy.flushAll(writeCtx,projector);err!=nil{
        return fmt.Errorf("FI C1: USN/reason child COPY: %w",err)
    }
    if err=hashCopy.flush(writeCtx,projector);err!=nil{
        return fmt.Errorf("FI C1: content-hash child COPY: %w",err)
    }
    if err=aceCopy.flushAll(writeCtx,projector);err!=nil{
        return fmt.Errorf("FI C1: DACL/SACL child COPY: %w",err)
    }
    startedCommit:=time.Now()
    commitAttempted=true
    err=tx.Commit(ctx)
    lane.mu.Lock()
    lane.commitWall+=time.Since(startedCommit)
    lane.mu.Unlock()
    if err!=nil{return err}
    // Never promote on failed, uncertain or rolled-back COMMIT. Identities
    // are immutable canonical rows, not generation acceptance decisions.
    if committed!=nil{
        if err:=committed.promoteConfirmed(writeCtx);err!=nil{return err}
    }
    if lane.family==privateP6Security {
        // Aggregate successful committed COPY only; rolled back attempts
        // must not inflate the authoritative row or identity-reuse counters.
        // No instrumentation is placed inside event or field COPY loops.
        counters:=profile.SecurityBulk
        lane.mu.Lock()
        s:=&lane.securityCopies
        s.Batches+=counters.Batches
        s.Events+=counters.Events
        s.Scopes+=counters.Scopes
        s.Fields+=counters.Fields
        s.SourceBytes+=counters.SourceBytes
        s.Prepare+=counters.Prepare
        s.SourceCopy+=counters.SourceCopy
        s.IDLookup+=counters.IDLookup
        s.SourceIDsReused+=counters.SourceIDsReused
        s.FieldMaxRows=counters.FieldMaxRows
        s.FieldMaxBytes=counters.FieldMaxBytes
        s.EventCopy+=counters.EventCopy
        s.ChildPrepare+=counters.ChildPrepare
        s.ScopeCopy+=counters.ScopeCopy
        s.FieldCopy+=counters.FieldCopy
        privateC1MergeCopyCallLatency(&s.SourceLatency,counters.SourceLatency)
        privateC1MergeCopyCallLatency(&s.EventLatency,counters.EventLatency)
        privateC1MergeCopyCallLatency(&s.ScopeLatency,counters.ScopeLatency)
        privateC1MergeCopyCallLatency(&s.FieldLatency,counters.FieldLatency)
        lane.mu.Unlock()
    }
    if lane.family==privateP6File {
        if n,ok:=writeCtx.Value(ntfsStageTimingContextKey{}).(*ntfsStageTimingCounters);ok&&n!=nil{
            lane.mu.Lock()
            if lane.ntfsStages==nil{lane.ntfsStages=make(map[string]int64)}
            for k,v:=range c1NTFSStageSnapshot(n){lane.ntfsStages[k]+=v}
            // Include the last COPY drain, which occurs outside module
            // execution. These are committed row counts and cumulative
            // COPY call times, not generation wall time.
            lane.ntfsStages["dacl_ace_rows"]+=aceCopy.daclRows
            lane.ntfsStages["sacl_ace_rows"]+=aceCopy.saclRows
            lane.ntfsStages["ace_copy_calls"]+=aceCopy.calls
            lane.ntfsStages["ace_copy_ns"]+=int64(aceCopy.duration)
            lane.mu.Unlock()
        }
    }
    if lane.family==privateP6Other{
        lane.mu.Lock()
        lane.baselineCopyRows+=profile.ServerBaselineCopyRows
        lane.baselineCopyCalls+=profile.ServerBaselineCopyCalls
        lane.baselineCopyWall+=profile.ServerBaselineCopyWall
        lane.mu.Unlock()
    }
    // DEVELOPMENT FAILURE INJECTION: the File transaction is deliberately
    // already durable when this error is returned. Finish/MarkTyped must
    // refuse the incomplete generation; the next attempt must fail its
    // clean-start guard unless it runs from a new, verified private clone.
    // This never runs without the exact C1 private clone selection gate.
    if privateC1PostCommitFailpoint(lane.family) {
        return errors.New("FI C1 DEVELOPMENT INJECTION: File SQL committed; typed checkpoint must not advance; discard dirty clone")
    }
    // PostgreSQL COMMIT ACK is the only event that makes typed rows durable.
    // Do not count a queued or prepared SQL handoff as verified input.
    if w.commitReady!=nil{
        if err:=w.commitReady.CommitFamily(rows);err!=nil{
            return fmt.Errorf("FI C1: committed family readiness: %w",err)
        }
    }
    return nil
}


// privateC1PostCommitFailpoint is deliberately restricted to C1's private
// clone. It is NOT a production SQL behavior or an automatic retry.
func privateC1PostCommitFailpoint(f privateP6Family) bool {
    return f==privateP6File && privateC1Enabled() &&
        os.Getenv("FI_C1_DEV_FAIL_AFTER_FILE_SQL_COMMIT")=="1"
}

// Only the source goroutine uses the ordered PostgreSQL parent connection.
func(w *privateC1FiveSQL) writeSource(ctx context.Context,rows []privateP6Record)error{
    startedSource:=time.Now()
    tx,err:=w.parent.Begin(ctx)
    beginWall:=time.Since(startedSource)
    if err!=nil{return err}
    defer tx.Rollback(context.Background())
    profile:=&ingestStageProfile{}
    var sourceCopyTiming privateC1SourceCopyTiming
    var sourceTx pgx.Tx=tx
    if w.sourceProfile {
        sourceTx=&privateC1TimedSourceTx{Tx:tx,timing:&sourceCopyTiming}
    }
    coordinator,err:=newPrivateP6SQLCoordinator(privateProjectionTx{Tx:sourceTx,schema:w.projectionSchema,canonicalDirect:w.projectionSchema=="fi"},
        w.sourceID,profile)
    sourceStarted:=time.Now()
    if err==nil{err=coordinator.Source(ctx,rows)}
    sourceWall:=time.Since(sourceStarted)
    if w.sourceProfile && err==nil {
        preCopy:=sourceWall-sourceCopyTiming.CopyWall
        if preCopy<0{preCopy=0}
        w.parentPreCopyWall+=preCopy
        w.parentCursorNextWall+=sourceCopyTiming.NextWall
        w.parentCursorValuesWall+=sourceCopyTiming.ValuesWall
        w.parentCOPYRemainderWall+=sourceCopyTiming.Remainder()
        w.parentProfiledCopyCalls+=sourceCopyTiming.Calls
        w.parentProfiledValues+=sourceCopyTiming.ValuesCalls
    }
    commitStarted:=time.Now()
    if err==nil{err=tx.Commit(ctx)}
    commitWall:=time.Since(commitStarted)
    if err!=nil{return fmt.Errorf("FI C1: ordered P6 source parent failed: %w",err)}
    readinessStarted:=time.Now()
    if w.commitReady!=nil{
        if err:=w.commitReady.CommitSource(rows);err!=nil{
            return fmt.Errorf("FI C1: committed source readiness: %w",err)
        }
    }
    readinessWall:=time.Since(readinessStarted)
    w.parentRows+=int64(len(rows))
    w.parentHandoffs++
    w.parentSQLWall+=time.Since(startedSource)
    w.parentBeginWall+=beginWall
    w.parentCopyWall+=profile.SourceSQL
    w.parentCommitWall+=commitWall
    w.parentReadinessWall+=readinessWall
    return nil
}

// Source enqueues signed-order parent rows; there is one PostgreSQL
// writer, no staging table, and at most four bounded in-flight handoffs.
// Child writers await the precise most recent parent ACK in their own lanes.
func(w *privateC1FiveSQL) Source(ctx context.Context,rows []privateP6Record)error{
    if w==nil||w.closed||len(rows)==0||w.sourceJobs==nil{
        return errors.New("FI C1: invalid source parent handoff")
    }
    if w.failed!=nil{return w.failed}
    if w.asa1BatchID>0{
        if err:=asa1ValidateNativeRows(w.asa1BatchID,rows);err!=nil{return err}
    }
    if len(w.sourceOutstanding)>=privateC1MaxFamilyHandoffsInFlight {
        started:=time.Now()
        w.sourceBackpressureWaits++
        err:=w.waitNextSource(ctx)
        waited:=time.Since(started)
        w.sourceBackpressureWall+=waited
        if waited>=300*time.Millisecond{
            fmt.Printf("FI C1 STALL EVENT utc=%s stage=SQL_SOURCE_PARENT_BACKPRESSURE wait=%s outstanding=%d error=%t\n",
                time.Now().UTC().Format(time.RFC3339Nano),waited,len(w.sourceOutstanding),err!=nil)
        }
        if err!=nil{return err}
    }
    ack:=&privateC1SourceAck{done:make(chan struct{})}
    job:=privateC1SourceJob{rows:rows,ack:ack}
    select {
    case <-ctx.Done():return ctx.Err()
    case <-w.ctx.Done():return w.ctx.Err()
    case w.sourceJobs<-job:
    }
    w.sourceOutstanding=append(w.sourceOutstanding,ack)
    w.sourceLast=ack
    return nil
}

func(w *privateC1FiveSQL) waitNextSource(ctx context.Context)error{
    if w==nil||ctx==nil||len(w.sourceOutstanding)==0{
        return errors.New("FI C1: invalid ordered parent acknowledgment")
    }
    ack:=w.sourceOutstanding[0]
    if err:=privateC1AwaitSource(ctx,ack);err!=nil{
        w.failed=fmt.Errorf("FI C1: ordered source parent commit: %w",err)
        return w.failed
    }
    w.sourceOutstanding[0]=nil
    w.sourceOutstanding=w.sourceOutstanding[1:]
    return nil
}

func(w *privateC1FiveSQL) WaitSource(ctx context.Context)error{
    if w==nil{return errors.New("FI C1: missing ordered source writer")}
    for len(w.sourceOutstanding)>0{
        if err:=w.waitNextSource(ctx);err!=nil{return err}
    }
    return nil
}

// Native File and Security SQL use independent bounded transactions. P6
// producer and ordered SourceParent COPY retain their original buffer sizes.
// Every fragment depends on the SAME original source fence and receives
// its own commit acknowledgement. No extra workers, source flush or new
// family is introduced. Historical isolated clone profiles remain intact.
const privateC1NativeFileJobRows = 8192
const privateC1NativeFileJobBytes = 32 << 20
const privateC1NativeSecurityJobRows = 8192
const privateC1NativeSecurityJobBytes = 32 << 20

func privateC1NativeFileJobEnd(rows []privateP6Record) int {
    return privateC1NativeJobEnd(rows,privateC1NativeFileJobRows,privateC1NativeFileJobBytes)
}

func privateC1NativeJobEnd(rows []privateP6Record,maxRows int,maxBytes int64) int {
    bytes:=int64(0)
    for i,r:=range rows{
        size:=int64(r.prepared.RecordBytes)
        // One original oversize record is always admitted as a singleton.
        if i>0&&(i>=maxRows||size>maxBytes-bytes){return i}
        bytes+=size
        if bytes>=maxBytes{return i+1}
    }
    return len(rows)
}

func(w *privateC1FiveSQL) Family(ctx context.Context,f privateP6Family,rows []privateP6Record)error{
    if w==nil||w.closed||f>=privateP6FamilyCount||len(rows)==0||!w.hasSQLQueue(){
        return errors.New("FI C1: invalid shared SQL family handoff")
    }
    if w.failed!=nil{return w.failed}
    if w.cloneOnly||(f!=privateP6File&&f!=privateP6Security){
        return w.enqueueFamily(ctx,f,rows)
    }
    for len(rows)>0{
        end:=privateC1NativeFileJobEnd(rows)
        if f==privateP6Security{
            end=privateC1NativeJobEnd(rows,privateC1NativeSecurityJobRows,privateC1NativeSecurityJobBytes)
        }
        if err:=w.enqueueFamily(ctx,f,rows[:end:end]);err!=nil{
            // A previously admitted fragment may already be durable. Fail
            // the whole handoff rather than resubmitting or counting it.
            w.failed=err
            return err
        }
        rows=rows[end:]
    }
    return nil
}

func(w *privateC1FiveSQL) enqueueFamily(ctx context.Context,f privateP6Family,rows []privateP6Record)error{
    lane:=w.lanes[f]
    if len(lane.outstanding)>=w.familyHandoffLimit(f){
        started:=time.Now()
        lane.backpressureWaits++
        var err error
        if w.sharedExecutor!=nil {
            // Broadcast commit fences own dependencies. The reader's credit
            // is not a signed-order dependency in any independent family.
            err=w.waitAnyFamily(ctx,f)
        }else{
            err=w.waitNextFamily(ctx,f)
        }
        waited:=time.Since(started)
        lane.backpressureWaitWall+=waited
        if waited>=300*time.Millisecond{
            fmt.Printf("FI C1 STALL EVENT utc=%s stage=SQL_FAMILY_ACK_BACKPRESSURE family=%s wait=%s outstanding=%d error=%t\n",
                time.Now().UTC().Format(time.RFC3339Nano),
                privateP6FamilyNames[f],waited,len(lane.outstanding),err!=nil)
        }
        if err!=nil{return err}
    }
    if w.sourceLast==nil{return errors.New("FI C1: family has no ordered source-parent fence")}
    job:=privateC1SQLJob{family:f,rows:rows,source:w.sourceLast,
        done:make(chan error,1)}
    // Every family carries an independent COMMIT broadcast fence for the
    // fi-sor mTLS ACK writer. The original signed-reader FIFO still owns
    // job.done; no second goroutine may steal its ordered completion.
    job.committed=&privateC1SourceAck{done:make(chan struct{})}
    if f==privateP6USN{
        if w.usnPending==nil||w.lanes[privateP6File]==nil{
            return errors.New("FI C1: missing bounded asynchronous USN dispatcher or File prerequisites")
        }
        // Snapshot every earlier unresolved File SQL commit, not merely
        // the last File ACK: File handoffs themselves may run concurrently.
        if privateC1USNNeedsFile(job.rows){
            job.filePrerequisites=append(job.filePrerequisites,
                w.lanes[privateP6File].fileReceipts...)
        }
        select{
        case <-ctx.Done():return ctx.Err()
        case <-w.ctx.Done():return w.ctx.Err()
        case w.usnPending<-job:
        }
        lane.outstanding=append(lane.outstanding,job.done)
        lane.latestCommitted=job.committed
        if len(lane.outstanding)>w.usnPeakOutstanding{
            w.usnPeakOutstanding=len(lane.outstanding)
        }
        // Dependency-blocked work is not ready. The dispatcher grows the
        // shared pool at actual SQL admission after the required fences.
        return nil
    }
    if err:=w.submitSQLJob(ctx,job);err!=nil{return err}
    lane.outstanding=append(lane.outstanding,job.done)
    lane.latestCommitted=job.committed
    if f==privateP6File{
        lane.fileReceipts=append(lane.fileReceipts,job.committed)
    }
    if w.sourceGatedJobs==nil{
        if err:=w.growWorkers(ctx);err!=nil{
            w.failed=fmt.Errorf("FI C1: adaptive SQL pool could not scale: %w",err)
            return w.failed
        }
    }
    return nil
}

// A persistent executor never owns generation state. Every admitted job
// carries its exact owner, and the owner joins its own jobs before closing
// the source connection or releasing the generation custody/lock.
func(w *privateC1FiveSQL) submitSQLJob(ctx context.Context,job privateC1SQLJob)error{
    if w.sourceGatedJobs!=nil{
        if w.sourceGateSlots==nil||job.source==nil||job.source.done==nil{
            return errors.New("FI C1: incomplete source-gated job or admission bound")
        }
        select{
        case <-ctx.Done():return ctx.Err()
        case <-w.ctx.Done():return w.ctx.Err()
        case w.sourceGateSlots<-struct{}{}:
        }
        select{
        case <-ctx.Done():<-w.sourceGateSlots;return ctx.Err()
        case <-w.ctx.Done():<-w.sourceGateSlots;return w.ctx.Err()
        case w.sourceGatedJobs<-job:return nil
        }
    }
    return w.submitReadySQLJob(ctx,job)
}

// A generation's ordered SourceParent writer is independent of the SQL
// executor. Await its exact commit fence here, not on a pooled connection.
// A blocked generation cannot consume another generation's ready workers.
func(w *privateC1FiveSQL) runSourceGate(){
    defer w.sourceGateWG.Done()
    type waitingJob struct{
        job privateC1SQLJob
        arrived time.Time
    }
    input:=w.sourceGatedJobs
    pending:=make([]waitingJob,0,cap(w.sourceGateSlots))
    var failed error
    // Only this goroutine owns pending jobs and their failure state.
    finish:=func(p waitingJob){
        job:=p.job
        defer func(){<-w.sourceGateSlots}()
        lane:=w.lanes[job.family]
        if failed==nil{
            // The caller selected an already closed parent fence.
            failed=privateC1AwaitSource(w.ctx,job.source)
            lane.mu.Lock()
            lane.sourceParentWaitWall+=time.Since(p.arrived)
            lane.mu.Unlock()
        }
        if failed==nil{
            failed=w.submitReadySQLJob(w.ctx,job)
            if failed==nil{return}
        }
        lane.mu.Lock()
        if lane.err==nil{lane.err=failed}
        lane.mu.Unlock()
        job.committed.err=failed
        close(job.committed.done)
        job.done<-failed
        close(job.done)
    }
    take:=func(i int)waitingJob{
        p:=pending[i]
        copy(pending[i:],pending[i+1:])
        pending[len(pending)-1]=waitingJob{}
        pending=pending[:len(pending)-1]
        return p
    }
    for input!=nil||len(pending)>0{
        if failed==nil{failed=w.ctx.Err()}
        if failed!=nil{
            // Resolve every held or subsequently queued job. Do not wait
            // for source fences after cancellation or a failed admission.
            if len(pending)>0{finish(take(0));continue}
            job,ok:=<-input
            if !ok{input=nil;continue}
            finish(waitingJob{job:job,arrived:time.Now()})
            continue
        }
        // Prefer a ready job already held, in arrival order among ready
        // jobs. A newer uncommitted parent must not block an older durable
        // parent submitted later by the independent USN dispatcher.
        ready:=-1
        for i,p:=range pending{
            select{
            case <-p.job.source.done:ready=i
            default:
            }
            if ready>=0{break}
        }
        if ready>=0{finish(take(ready));continue}
        if len(pending)==0{
            select{
            case <-w.ctx.Done():failed=w.ctx.Err()
            case job,ok:=<-input:
                if !ok{input=nil;continue}
                pending=append(pending,waitingJob{job:job,arrived:time.Now()})
            }
            continue
        }
        // No held job is runnable. Sleep on the bounded set of exact
        // parent fences, incoming admissions, or owner cancellation.
        cases:=make([]reflect.SelectCase,0,len(pending)+2)
        cases=append(cases,reflect.SelectCase{Dir:reflect.SelectRecv,Chan:reflect.ValueOf(w.ctx.Done())},
            reflect.SelectCase{Dir:reflect.SelectRecv,Chan:reflect.ValueOf(input)})
        for _,p:=range pending{
            cases=append(cases,reflect.SelectCase{Dir:reflect.SelectRecv,Chan:reflect.ValueOf(p.job.source.done)})
        }
        i,v,ok:=reflect.Select(cases)
        switch i{
        case 0:failed=w.ctx.Err()
        case 1:
            if !ok{input=nil;continue}
            pending=append(pending,waitingJob{job:v.Interface().(privateC1SQLJob),arrived:time.Now()})
        default:finish(take(i-2))
        }
    }
}

// Exact demand includes each source-ready, byte-admitted job once, from
// before scaling until SQL completion or failed submission. Dependency
// blocked work never reaches this reservation.
func(w *privateC1FiveSQL) reserveReadyDemand(){
    w.mu.Lock()
    defer w.mu.Unlock()
    w.readyDemand++
    if w.readyDemand>w.peakReadyDemand{w.peakReadyDemand=w.readyDemand}
}
func(w *privateC1FiveSQL) releaseReadyDemandLocked(){
    if w.readyDemand<=0{panic("FI C1: unmatched shared SQL demand release")}
    w.readyDemand--
}
func(w *privateC1FiveSQL) releaseReadyDemand(){
    w.mu.Lock()
    defer w.mu.Unlock()
    w.releaseReadyDemandLocked()
}
func(w *privateC1FiveSQL) submitReadySQLJob(ctx context.Context,job privateC1SQLJob)error{
    shared:=w.sharedExecutor!=nil
    if shared{
        job.owner=w
        // Dependency-blocked USN work never reaches this admission point.
        // SourceParent has its own writer and does not need this budget.
        if budget:=w.sharedExecutor.readyByteBudget;budget!=nil{
            bytes,err:=c1SQLJobSignedBytes(job.rows)
            if err!=nil{return err}
            if err=budget.acquire(ctx,w.ctx,bytes);err!=nil{return err}
            job.reservedBytes=bytes
        }
        w.sharedExecutor.reserveReadyDemand()
        if w.sourceGatedJobs!=nil{
            if err:=w.growWorkersFor(ctx,1);err!=nil{
                w.sharedExecutor.releaseReadyDemand()
                if job.reservedBytes>0{w.sharedExecutor.readyByteBudget.release(job.reservedBytes)}
                return err
            }
        }
        w.submittedWG.Add(1)
    }
    err:=w.enqueueReadySQLJob(ctx,job)
    if err==nil{return nil}
    if shared{
        w.sharedExecutor.releaseReadyDemand()
        if job.reservedBytes>0{w.sharedExecutor.readyByteBudget.release(job.reservedBytes)}
        w.submittedWG.Done()
    }
    return err
}

// The signed reader owns the outstanding FIFO. An ACK is retired only
// after its SQL transaction completes. This is the same FIFO used for
// File-before-USN dependency fences and for C1's final five-family gate.
func(w *privateC1FiveSQL) waitNextFamily(ctx context.Context,f privateP6Family)error{
    if w==nil||ctx==nil||w.ctx==nil||f>=privateP6FamilyCount||w.lanes[f]==nil{
        return errors.New("FI C1: invalid oldest SQL family acknowledgment")
    }
    lane:=w.lanes[f]
    if len(lane.outstanding)==0{return nil}
    ack:=lane.outstanding[0]
    select{
    case <-ctx.Done():return ctx.Err()
    case <-w.ctx.Done():return w.ctx.Err()
    case err,ok:=<-ack:
        // Retire only the acknowledged handoff. Other completed or
        // in-progress SQL jobs remain queued, maintaining continuity.
        lane.outstanding[0]=nil
        lane.outstanding=lane.outstanding[1:]
        if f==privateP6File{
            if len(lane.fileReceipts)==0{
                return errors.New("FI C1: missing File commit broadcast fence")
            }
            lane.fileReceipts[0]=nil
            lane.fileReceipts=lane.fileReceipts[1:]
        }
        if !ok&&err==nil{err=errors.New("missing SQL writer acknowledgment")}
        if err!=nil{
            w.failed=fmt.Errorf("FI C1: family %s SQL commit: %w",privateP6FamilyNames[f],err)
            return w.failed
        }
        return nil
    }
}

// Only the signed reader owns these one-shot acknowledgments. Dependency
// dispatch retains separate broadcast commit fences. Retire the matching
// File fence only after its SQL ACK; retain every other unresolved fence.
func(w *privateC1FiveSQL) waitAnyFamily(ctx context.Context,f privateP6Family)error{
    if w==nil||ctx==nil||w.ctx==nil||f>=privateP6FamilyCount||w.lanes[f]==nil{
        return errors.New("FI C1: invalid SQL family acknowledgment")
    }
    lane:=w.lanes[f]
    if f==privateP6File&&len(lane.fileReceipts)!=len(lane.outstanding){
        return errors.New("FI C1: mismatched File commit broadcast fences")
    }
    if len(lane.outstanding)==0{return nil}
    retire:=func(i int,err error,ok bool)error{
        if f==privateP6File{
            // The worker publishes the broadcast receipt before its reader
            // ACK. A missing or unclosed fence must never disappear.
            fence:=lane.fileReceipts[i]
            if fence==nil||fence.done==nil{
                w.failed=errors.New("FI C1: missing File commit broadcast fence")
                return w.failed
            }
            select{
            case <-fence.done:
                if fence.err!=nil&&err==nil{err=fence.err}
            default:
                w.failed=errors.New("FI C1: File ACK preceded commit broadcast fence")
                return w.failed
            }
            copy(lane.fileReceipts[i:],lane.fileReceipts[i+1:])
            lane.fileReceipts[len(lane.fileReceipts)-1]=nil
            lane.fileReceipts=lane.fileReceipts[:len(lane.fileReceipts)-1]
        }
        copy(lane.outstanding[i:],lane.outstanding[i+1:])
        last:=len(lane.outstanding)-1
        lane.outstanding[last]=nil
        lane.outstanding=lane.outstanding[:last]
        if !ok&&err==nil{err=errors.New("missing SQL writer acknowledgment")}
        if err!=nil{
            w.failed=fmt.Errorf("FI C1: family %s SQL commit: %w",privateP6FamilyNames[f],err)
            return w.failed
        }
        return nil
    }
    if err:=ctx.Err();err!=nil{return err}
    if err:=w.ctx.Err();err!=nil{return err}
    // Usually an existing commit is already available; no allocation or
    // dynamic select is needed on that path.
    for i,ack:=range lane.outstanding{
        select{
        case err,ok:=<-ack:return retire(i,err,ok)
        default:
        }
    }
    // No job has finished. Sleep until any exact ACK or cancellation.
    // The select is bounded by the existing per-family credit limit.
    cases:=make([]reflect.SelectCase,0,len(lane.outstanding)+2)
    cases=append(cases,reflect.SelectCase{Dir:reflect.SelectRecv,Chan:reflect.ValueOf(ctx.Done())},
        reflect.SelectCase{Dir:reflect.SelectRecv,Chan:reflect.ValueOf(w.ctx.Done())})
    for _,ack:=range lane.outstanding{
        cases=append(cases,reflect.SelectCase{Dir:reflect.SelectRecv,Chan:reflect.ValueOf(ack)})
    }
    i,v,ok:=reflect.Select(cases)
    if i==0{return ctx.Err()}
    if i==1{return w.ctx.Err()}
    var err error
    if ok&&!v.IsNil(){err=v.Interface().(error)}
    return retire(i-2,err,ok)
}

func(w *privateC1FiveSQL) waitAnyUSNFamily(ctx context.Context)error{
    return w.waitAnyFamily(ctx,privateP6USN)
}

func(w *privateC1FiveSQL) WaitFamily(ctx context.Context,f privateP6Family)error{
    if w==nil||ctx==nil||f>=privateP6FamilyCount||w.lanes[f]==nil{
        return errors.New("FI C1: invalid SQL family barrier")
    }
    for len(w.lanes[f].outstanding)>0{
        if err:=w.waitNextFamily(ctx,f);err!=nil{return err}
    }
    return nil
}
func(w *privateC1FiveSQL) WaitAll(ctx context.Context)error{
    if w==nil{return errors.New("FI C1: missing five SQL lanes")}
    // Ensure every source parent is durable before the final typed marker.
    // Already-running family connections can still process earlier parents.
    joined:=w.WaitSource(ctx)
    // All 5 can run concurrently; wait only after all family buffers
    // have handed off their final batches.
    for f:=privateP6Family(0);f<privateP6FamilyCount;f++{
        joined=errors.Join(joined,w.WaitFamily(ctx,f))
    }
    if joined!=nil{return joined}
    var total int64
    for _,lane:=range w.lanes{
        lane.mu.Lock()
        total+=lane.committed
        lane.mu.Unlock()
    }
    if total!=w.parentRows {
        return fmt.Errorf("FI C1: shared pool committed child count %d differs from signed parent count %d",total,w.parentRows)
    }
    return nil
}
func(w *privateC1FiveSQL) Stats()(int64,int64,[privateP6FamilyCount]int64){
    var family [privateP6FamilyCount]int64
    if w==nil{return 0,0,family}
    var total int64
    fmt.Printf("FI C1 SQL PROFILE family=SourceParent rows=%d handoffs=%d sql_wall=%s\n",
        w.parentRows,w.parentHandoffs,w.parentSQLWall)
    parentOther:=w.parentSQLWall-w.parentBeginWall-w.parentCopyWall-
        w.parentCommitWall-w.parentReadinessWall
    if parentOther<0{parentOther=0}
    fmt.Printf("FI C1 SOURCE PARENT STAGES rows=%d handoffs=%d total=%s begin=%s copy=%s commit=%s commit_readiness=%s other=%s single_connection=true no_schema_change=true\n",
        w.parentRows,w.parentHandoffs,w.parentSQLWall,w.parentBeginWall,
        w.parentCopyWall,w.parentCommitWall,w.parentReadinessWall,parentOther)

    if w.sourceProfile {
        fmt.Printf("FI C1 SOURCE PARENT COPY DETAIL backend_pid=%d rows=%d handoffs=%d copy_calls=%d values_calls=%d pre_copy=%s cursor_next=%s cursor_values=%s copy_remainder=%s copy_total=%s commit=%s commit_readiness=%s phase_remainder_includes_pgx_encode_io_server=true one_parent_connection=true clone_only=true\n",
            w.parentBackendPID,w.parentRows,w.parentHandoffs,
            w.parentProfiledCopyCalls,w.parentProfiledValues,
            w.parentPreCopyWall,w.parentCursorNextWall,w.parentCursorValuesWall,
            w.parentCOPYRemainderWall,w.parentCopyWall,w.parentCommitWall,w.parentReadinessWall)
    }
    fmt.Printf("FI C1 ORDERED SOURCE BACKPRESSURE max_outstanding=%d waits=%d wall=%s remaining_ack=%d\n",
        privateC1MaxFamilyHandoffsInFlight,w.sourceBackpressureWaits,
        w.sourceBackpressureWall,len(w.sourceOutstanding))
    for _,lane:=range w.lanes{
        lane.mu.Lock()
        family[lane.family]=lane.committed
        total+=lane.committed
        fmt.Printf("FI C1 SQL PROFILE family=%s rows=%d handoffs=%d sql_wall=%s parent_wait=%s fk_lookup=%s projector=%s commit=%s\n",
            privateP6FamilyNames[lane.family],lane.committed,lane.handoffs,lane.sqlWall,
            lane.sourceParentWaitWall,lane.identityLookup,lane.projectionWall,lane.commitWall)
        lane.mu.Unlock()
        fmt.Printf("FI C1 P6 CONTINUOUS FAMILY family=%s max_outstanding=%d backpressure_waits=%d backpressure_wall=%s remaining_ack=%d\n",
            privateP6FamilyNames[lane.family],w.familyHandoffLimit(lane.family),
            lane.backpressureWaits,lane.backpressureWaitWall,len(lane.outstanding))
    }
    w.mu.Lock()
    fmt.Printf("FI C1 ASYNC USN DISPATCH COMPLETE queue_max=%d peak_outstanding=%d committed_handoffs=%d file_dependency_wait=%s sql_wait=%s reader_backpressure_waits=%d reader_backpressure_wall=%s relational_dependency_fences=true volume_parallel_peak=%d shared_sql=true\n",
        w.familyHandoffLimit(privateP6USN),w.usnPeakOutstanding,
        w.usnCompleted,w.usnFileWaitWall,w.usnSQLWaitWall,
        w.lanes[privateP6USN].backpressureWaits,
        w.lanes[privateP6USN].backpressureWaitWall,w.usnVolumeParallelPeak)
    w.mu.Unlock()
    s:=w.lanes[privateP6Security].securityCopies
    fmt.Printf("FI C1 SECURITY COPY PROFILE batches=%d events=%d scopes=%d fields=%d source_bytes=%d source_copy=%s event_copy=%s scope_copy=%s field_copy=%s child_prepare=%s bulk_id_lookup=%s bulk_prepare=%s\n",
        s.Batches,s.Events,s.Scopes,s.Fields,s.SourceBytes,
        s.SourceCopy,s.EventCopy,s.ScopeCopy,s.FieldCopy,
        s.ChildPrepare,s.IDLookup,s.Prepare)
    // Call totals are the SUM over concurrent SQL workers, not elapsed
    // ingestion wall time. A long call includes client encode and PG waits.
    var avgFieldRows float64
    if s.FieldLatency.Calls>0{
        avgFieldRows=float64(s.Fields)/float64(s.FieldLatency.Calls)
    }
    fieldMaxRows,fieldMaxBytes:=s.FieldMaxRows,s.FieldMaxBytes
    fmt.Printf("FI C1 SECURITY PARENT ID REUSE rows=%d duplicate_lookup_ns=%d field_profile_observed=%t\n",s.SourceIDsReused,int64(s.IDLookup),s.Batches>0)
    fmt.Printf("FI C1 SECURITY COPY CALL PROFILE event_calls=%d event_max=%s event_ge_1s=%d scope_calls=%d scope_max=%s scope_ge_1s=%d field_calls=%d field_rows=%d field_rows_per_call=%.2f field_max_rows=%d field_max_bytes=%d field_call_min=%s field_call_max=%s field_ge_1s=%d field_ge_5s=%d field_total=%s concurrent_time_sum=true\n",
        s.EventLatency.Calls,s.EventLatency.Max,s.EventLatency.AtLeastOneSecond,
        s.ScopeLatency.Calls,s.ScopeLatency.Max,s.ScopeLatency.AtLeastOneSecond,
        s.FieldLatency.Calls,s.Fields,avgFieldRows,fieldMaxRows,fieldMaxBytes,s.FieldLatency.Min,
        s.FieldLatency.Max,s.FieldLatency.AtLeastOneSecond,
        s.FieldLatency.AtLeastFiveSeconds,s.FieldLatency.Total)

    stats:=w.sqlPoolSnapshot()
    fmt.Printf("FI C1 SHARED SQL POOL workers_min=1 workers_max=%d workers_peak=%d workers_current=%d busy=%d scale_ups=%d scale_downs=%d security_sql_peak=%d jobs_completed=%d persistent_executor=%d\n",
        stats["workers_max"],stats["workers_peak"],stats["workers_current"],stats["busy"],
        stats["scale_ups"],stats["scale_downs"],stats["security_sql_peak"],stats["jobs_completed"],stats["persistent_executor"])
    return w.parentRows,total,family
}

func(w *privateC1FiveSQL) Close(){
    if w==nil||w.closed{return}
    w.closed=true
    if w.usnPending!=nil{
        close(w.usnPending)
        w.usnWG.Wait() // all queued USN work finished before closing shared jobs
    }
    if w.sourceGatedJobs!=nil{
        close(w.sourceGatedJobs)
        w.sourceGateWG.Wait() // all source-gated submissions and failures resolved
    }
    if w.sourceJobs!=nil {close(w.sourceJobs)}
    if w.sharedExecutor==nil {
        if w.jobs!=nil{close(w.jobs)}
        if w.asa1Cells!=nil{w.asa1Cells.close()}
    }
    // Never close a process-owned executor from a generation. Join only
    // the jobs belonging to this signed generation after all submissions
    // and parent ACKs are complete.
    w.sourceWG.Wait()
    if w.sharedExecutor!=nil{w.submittedWG.Wait()}else{w.wg.Wait()}
    w.cancel()
    if w.parent!=nil {_=w.parent.Close(context.Background())}
}

var _ privateP6SQLHandoff=(*privateC1FiveSQL)(nil)
