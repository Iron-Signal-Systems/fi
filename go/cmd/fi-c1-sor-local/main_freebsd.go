//go:build freebsd && fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// One-jail C1. Nothing uses fi-ingest, an inter-jail socket, or host RAM.
// This executable also hosts its own independent B child OS process.
package main

import (
    "context"
    "errors"
    "flag"
    "fmt"
    "os"
    "os/signal"
    "path/filepath"
    "syscall"
    "time"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/c1handoff"
    "github.com/Iron-Signal-Systems/fi/go/internal/recordingest"
)

func main() {
    if len(os.Args)==2&&os.Args[1]=="--c1-b-child"{
        if os.Geteuid()==0{fatal(errors.New("FI C1 B: refuse root execution"))}
        ctx,stop:=signal.NotifyContext(context.Background(),syscall.SIGINT,syscall.SIGTERM)
        defer stop()
        if err:=recordingest.RunC1SoRNativeBChild(ctx,os.Stdin,os.Stdout);err!=nil{fatal(err)}
        return
    }
    f:=flag.NewFlagSet("fi-c1-sor-local",flag.ExitOnError)
    source:=f.String("source-id","","one original sender: explicit generation or single-source READY")
    sources:=f.String("sources","","ordered, comma-separated registered senders for one bounded READY processor")
    gen:=f.String("generation-id","","one original signed generation")
    ready:=f.String("ready-root","","original receiver READY queue (single finite pass)")
    batch:=f.Uint64("ready-batch-size",16,"max READY retirements per process-wide pass")
    continuous:=f.Bool("continuous",false,"run rolling governed READY scheduler until interrupted; disabled by default")
    poll:=f.Duration("poll-interval",5*time.Second,"idle/deferred READY discovery interval; only with continuous")
    custody:=f.String("custody-root","","receiver original generation custody mounted read-only in fi-sor")
    recorded:=f.String("recorded-root","","receiver original recorded receipts mounted read-only in fi-sor")
    namespaces:=f.Bool("source-namespaces",false,"original per-source receipt namespaces")
    db:=f.String("postgres-local","","fi-sor local Unix socket DSN, fi_c1_writer")
    publisher:=f.String("postgres-publisher-local","","fi-sor local canonical publisher Unix socket DSN")
    max:=f.Int("sql-workers-max",32,"process-wide adaptive shared family SQL pool maximum")
    generations:=f.Int("generation-workers",4,"maximum concurrent READY generations (1..8)")
    replay:=f.Bool("reconcile-private-replay",false,"EXPLICIT Pending replay only; not direct canonical recovery")
    recoveryAudit:=f.Bool("reconcile-committed-audit",false,"read-only exact unaccepted canonical generation and typed SQL audit")
    recoveryAccept:=f.Bool("reconcile-committed-accept",false,"operator-approved reverify via separate B and journal-only Accepted; no SQL replay")
    recoveryBaselineRepair:=f.Bool("reconcile-committed-baseline-repair",false,"operator-approved insert-only missing server-baseline typed evidence; Accepted remains withheld")
    recoveryUSNRepair:=f.Bool("reconcile-committed-usn-repair",false,"operator-approved insert-only missing v1 USN typed evidence; Accepted remains withheld")
    staging:=f.String("staging-root","","disposable local fast-pool scratch for receiver-verified batch extraction; never receiver custody")
    preflight:=f.Bool("preflight",false,"read-only: verify local mode, custody mounts and DB without staging or ingestion")
    cloneRoot:=f.String("benchmark-clone-root","","explicit isolated C220 benchmark PGDATA root; enforces physical worker/publisher cluster identity")
    cloneSystemID:=f.String("benchmark-system-id","","independent postgres-administrator-verified unique clone system identifier")
    cacheRoot:=f.String("benchmark-verified-cache-root","","ORIGINAL C1 receiver-authenticated read-only cache; isolated clone only")
    receiverCache:=f.String("receiver-verified-cache-root","","receiver-authenticated batch cache mounted read-only in fi-sor; B uses tested commit-ready relational verification")
    canonical:=f.Uint64("max-canonical-bytes",75161927680,"receiver canonical limit")
    encoded:=f.Uint64("max-encoded-bytes",68719476736,"receiver encoded limit")
    manifest:=f.Uint64("max-manifest-bytes",1048576,"original manifest byte limit")
    nativeRolling:=f.Bool("asa1-native-rolling",false,"explicit native rolling candidate; mutually exclusive with legacy C1")
    acceptanceRoot:=f.String("rolling-acceptance-root","","trusted writable receiver retirement handoff")
    rollingData:=f.Uint64("rolling-max-batch-data-bytes",512<<20,"maximum signed native batch data bytes")
    rollingPark:=f.Int("rolling-park-limit",8,"maximum deferred native batches")
    rollingBMin:=f.Int("rolling-b-workers-min",1,"minimum independent B workers")
    rollingBMax:=f.Int("rolling-b-workers-max",4,"maximum independent B workers")
    rollingBQueue:=f.Int("rolling-b-queue-depth",8,"bounded A/B handoff and B pending queue depth")
    rollingCPU:=f.Int("rolling-b-cpu-target-percent",85,"B host CPU growth threshold")
    if err:=f.Parse(os.Args[1:]);err!=nil{fatal(err)}
    if f.NArg()!=0{fatal(errors.New("FI C1 local: positional arguments forbidden"))}
    if os.Geteuid()==0{fatal(errors.New("FI C1 local: refuse root; run as fi-sor service account"))}
    if *nativeRolling{
        if *gen!=""||*ready!=""||*staging!=""||*namespaces||*replay||*recoveryAudit||*recoveryAccept||*recoveryBaselineRepair||*recoveryUSNRepair||*cloneRoot!=""||*cloneSystemID!=""||*cacheRoot!=""||*receiverCache!=""||!(*continuous||*preflight){fatal(errors.New("ASA-1: native mode requires continuous or preflight; legacy generation, READY, staging and recovery options forbidden"))}
        if (*source=="")==(*sources==""){fatal(errors.New("ASA-1: choose source-id or sources roster"))}
        roster:=[]string{*source};if *sources!=""{roster=strings.Split(*sources,",")}
        if e:=c1handoff.RequireFreeBSDReadOnlyCustody(*custody);e!=nil{fatal(e)}
        if e:=c1handoff.RequireFreeBSDReadOnlyCustody(*recorded);e!=nil{fatal(e)}
        ctx,stop:=signal.NotifyContext(context.Background(),syscall.SIGINT,syscall.SIGTERM);defer stop()
        cfg:=recordingest.ASA1LocalRuntimeConfig{CustodyRoot:*custody,RecordedRoot:*recorded,AcceptanceRoot:*acceptanceRoot,
            WorkerDSN:*db,PublisherDSN:*publisher,Sources:roster,MaxSQLWorkers:*max,ActiveLimit:*generations,ParkLimit:*rollingPark,
            BMinWorkers:*rollingBMin,BMaxWorkers:*rollingBMax,BQueueDepth:*rollingBQueue,BCPUTarget:*rollingCPU,Poll:*poll,
            MaxCanonicalBytes:*canonical,MaxEncodedBytes:*encoded,MaxDataBytes:*rollingData,MaxManifestBytes:*manifest}
        if *preflight{if e:=recordingest.PreflightASA1LocalRuntime(ctx,cfg);e!=nil{fatal(e)};fmt.Println("FI ASA1 PREFLIGHT PASS ingestion_performed=false");return}
        if e:=recordingest.RunASA1LocalRuntime(ctx,cfg);e!=nil&&!(ctx.Err()!=nil&&errors.Is(e,ctx.Err())){fatal(e)}
        return
    }
    invalidRolling:=false
    f.Visit(func(v *flag.Flag){if strings.HasPrefix(v.Name,"rolling-"){invalidRolling=true}})
    if invalidRolling{fatal(errors.New("ASA-1: rolling settings require explicit -asa1-native-rolling"))}
    if (*gen=="")==(*ready=="")||*staging==""||
       *custody==""||*recorded==""||*db==""||*publisher==""{
        fatal(errors.New("FI C1 local: one generation OR READY queue, signed custody and both local SQL roles required"))
    }
    selectedRecoveryModes:=0
    if *recoveryAudit{selectedRecoveryModes++}
    if *recoveryAccept{selectedRecoveryModes++}
    if *recoveryBaselineRepair{selectedRecoveryModes++}
    if *recoveryUSNRepair{selectedRecoveryModes++}
    if selectedRecoveryModes>1 {
        fatal(errors.New("FI C1 recovery: audit, typed repair and publication modes are mutually exclusive"))
    }
    if (*source=="")==(*sources==""){
        fatal(errors.New("FI C1 local: choose one source-id OR a multi-source READY roster"))
    }
    if *sources!="" && *ready==""{
        fatal(errors.New("FI C1 local: multi-source mode requires original READY queue"))
    }
    orderedSources:=make([]string,0,2)
    if *source!=""{
        orderedSources=append(orderedSources,*source)
    }else{
        seen:=make(map[string]bool)
        for _,name:=range strings.Split(*sources,","){
            name=strings.TrimSpace(name)
            if name==""||seen[name]||strings.ContainsAny(name,"/\\"){
                fatal(errors.New("FI C1 local: invalid or duplicate READY source identity"))
            }
            seen[name]=true
            orderedSources=append(orderedSources,name)
        }
    }
    if *ready!="" && (*batch==0||*generations<1||*generations>recordingest.C1MaxReadyGenerations){fatal(errors.New("FI C1 local: READY pass and 1..8 concurrent generations must be bounded"))}
    if *continuous && (*ready==""||*poll<=0){
        fatal(errors.New("FI C1 local: continuous mode requires READY and a positive poll interval"))
    }
    if *replay && *ready!=""{
        fatal(errors.New("FI C1 local: automatic READY ingestion cannot enable Pending replay"))
    }
    if *cloneRoot!="" && (*ready!=""||*gen==""||*continuous||*replay||*cloneSystemID==""){
        fatal(errors.New("FI C1 benchmark: require one original generation, isolated system identifier, no READY, no continuous mode and no Pending replay"))
    }
    if *cacheRoot!="" && (*cloneRoot==""||*cloneSystemID==""||*ready!=""||*replay){
        fatal(errors.New("FI C1 cache: previously authenticated benchmark cache requires isolated clone, no READY and no replay"))
    }
    if *receiverCache!="" && (*cloneRoot!=""||*cacheRoot!=""){
        fatal(errors.New("FI C1 local: live receiver cache and clone benchmark modes are mutually exclusive"))
    }
    if *cloneRoot=="" && *receiverCache==""{
        fatal(errors.New("FI C1 local: all real SoR ingestion requires receiver-published verified batches; refuse full FIGT extraction"))
    }
    if *cloneRoot=="" && *cloneSystemID!=""{
        fatal(errors.New("FI C1 benchmark: PostgreSQL system identifier without physical clone path"))
    }
    if e:=c1handoff.RequireFreeBSDReadOnlyCustody(*custody);e!=nil{fatal(e)}
    if e:=c1handoff.RequireFreeBSDReadOnlyCustody(*recorded);e!=nil{fatal(e)}
    if *cacheRoot!=""{
        if e:=c1handoff.RequireFreeBSDReadOnlyCustody(*cacheRoot);e!=nil{fatal(e)}
    }
    if *receiverCache!=""{
        if e:=c1handoff.RequireFreeBSDReadOnlyCustody(*receiverCache);e!=nil{fatal(e)}
    }
    // The only writable source staging lives on fi-sor's local fast pool.
    // It is disposable, never a second receiver custody authority.
    stageInfo,e:=os.Lstat(*staging)
    if e!=nil||!stageInfo.IsDir()||stageInfo.Mode()&os.ModeSymlink!=0||
        !filepath.IsAbs(*staging){
        fatal(errors.New("FI C1 local: explicit existing non-symlink local staging directory required"))
    }
    config:=recordingest.C1SoRLocalConfig{
        SourceID:orderedSources[0],WorkerDSN:*db,PublisherDSN:*publisher,
        SQLWorkersMax:*max,AllowReplay:*replay,
        Custody:recordingest.C1NativeBCustodyConfig{
            CustodyRoot:*custody,RecordedRoot:*recorded,
            VerifiedCacheRoot:*cacheRoot,ReceiverVerifiedCacheRoot:*receiverCache,
            BenchmarkClone:*cloneRoot!="",
            SourceNamespaces:*namespaces,MaxCanonicalBytes:*canonical,
            MaxEncodedBytes:*encoded,MaxManifestBytes:*manifest,
        },
    }
    ctx,stop:=signal.NotifyContext(context.Background(),syscall.SIGINT,syscall.SIGTERM)
    defer stop()
    // Read-only physical PGDATA fence BEFORE signed generation loading and
    // BEFORE any Pending SQL admission or canonical publication.
    if *cloneRoot!=""{
        if e:=recordingest.PreflightC1SoRBenchmarkClone(ctx,config,*cloneRoot,*cloneSystemID);e!=nil{fatal(e)}
    }
    if *recoveryAudit||*recoveryAccept||*recoveryBaselineRepair||*recoveryUSNRepair{
        if *source==""||*gen==""||*ready!=""||*continuous||*preflight||
           *replay||*cloneRoot!=""||*cloneSystemID!=""||*cacheRoot!=""||
           *receiverCache=="" {
            fatal(errors.New("FI C1 recovery: explicit original source and generation, receiver cache, and standalone non-READY/non-clone mode required"))
        }
        // An active normal C1 worker must never overlap the operator's
        // independent read-only proof and exact journal publication.
        if *recoveryAccept||*recoveryBaselineRepair||*recoveryUSNRepair{
            if st,e:=os.Lstat("/var/run/fi-c1-sor-live.pid");e==nil||!errors.Is(e,os.ErrNotExist){
                _=st
                fatal(errors.New("FI C1 recovery: live C1 PID file exists or is uninspectable; do not publish"))
            }
            expectedApproval:="ACCEPT_REVERIFIED_"+*gen
            if *recoveryBaselineRepair{expectedApproval="REPAIR_MISSING_BASELINE_"+*gen}
            if *recoveryUSNRepair{expectedApproval="REPAIR_MISSING_USN_"+*gen}
            if os.Getenv("FI_C1_RECOVERY_APPROVED")!=expectedApproval{
                fatal(errors.New("FI C1 recovery: exact generation-scoped FI_C1_RECOVERY_APPROVED required"))
            }
        }
        signed,e:=recordingest.LoadC1SoRReceiverVerifiedCache(ctx,config,*gen)
        if e!=nil{fatal(e)}
        if *recoveryBaselineRepair||*recoveryUSNRepair{
            repair:=recordingest.RepairC1DirectCommittedServerBaseline
            if *recoveryUSNRepair{repair=recordingest.RepairC1DirectCommittedUSN}
            result,repairErr:=repair(ctx,config,signed)
            closeErr:=signed.Close()
            if repairErr=errors.Join(repairErr,closeErr);repairErr!=nil{fatal(repairErr)}
            fmt.Printf("FI C1 TYPED REPAIR COMPLETE source=%s generation=%s signed_records=%d previously_missing=%d typed_inserted=%d accepted=0 independent_B_required=true custody_preserved=true ready_unchanged=true\\n",
                result.SourceID,result.GenerationID,result.SignedRecords,result.PreviouslyMissing,result.TypedInserted)
            return
        }
        var audit recordingest.C1DirectCommittedRecoveryAudit
        if *recoveryAudit{
            audit,e=recordingest.AuditC1DirectCommittedRecovery(ctx,config,signed)
        }else{
            audit,e=recordingest.ReverifyC1DirectCommittedRecovery(ctx,config,signed)
        }
        closeErr:=signed.Close()
        if e=errors.Join(e,closeErr);e!=nil{fatal(e)}
        if *recoveryAudit{
            fmt.Printf("FI C1 DIRECT COMMITTED RECOVERY AUDIT PASS source=%s generation=%s batches=%d records=%d groups=%d accepted=0 mutation=false\n",
                audit.SourceID,audit.GenerationID,audit.SignedBatches,audit.SignedRecords,audit.ReportingGroups)
        }else{
            fmt.Printf("FI C1 DIRECT COMMITTED RECOVERY ACCEPTED source=%s generation=%s records=%d independent_B=true journal_only=true custody_preserved=true ready_unchanged=true\n",
                audit.SourceID,audit.GenerationID,audit.SignedRecords)
        }
        return
    }
    if *preflight{
        if e:=recordingest.PreflightC1SoRLocal(ctx,config);e!=nil{fatal(e)}
        if *gen!=""{
            if _,e:=recordingest.C1SoRLocalRecordedReceipt(config,*gen);e!=nil{fatal(e)}
            if *receiverCache!=""{
                signed,e:=recordingest.LoadC1SoRReceiverVerifiedCache(ctx,config,*gen)
                if e!=nil{fatal(e)}
                if e=recordingest.PreflightC1SoRLocalSignedKinds(ctx,signed);e!=nil{fatal(e)}
            }
        }
        mode:="ready_queue"
        sourceLabel:=*sources
        generationLabel:="-"
        if *gen!=""{
            mode="explicit_generation"
            sourceLabel=*source
            generationLabel=*gen
        }
        fmt.Printf("FI C1 SOR PREFLIGHT PASS mode=%s source=%s generation=%s sql_preflight=passed ingestion_performed=false\n",
            mode,sourceLabel,generationLabel)
        return
    }
    // Generation extraction is confined to this explicit fast-pool scratch.
    // This modifies no original receiver custody or canonical PostgreSQL.
    if e=os.Setenv("TMPDIR",*staging);e!=nil{fatal(e)}
    if *ready!=""{
        sharedCtx,closeExecutor,err:=recordingest.NewC1SoRSharedSQLContext(ctx,config.WorkerDSN,config.SQLWorkersMax,*generations)
        if err!=nil{fatal(err)}
        defer closeExecutor()
        ctx=sharedCtx
        if *continuous{
            if e:=recordingest.RunC1SoRLocalReadyContinuous(ctx,config,orderedSources,*ready,*poll);e!=nil{
                if ctx.Err()!=nil&&errors.Is(e,ctx.Err()){return}
                // Release the shared executor after all admitted generations
                // have returned, before fatal exits the process.
                closeExecutor()
                fatal(e)
            }
            return
        }
        retired,e:=recordingest.RunC1SoRLocalReadySourcesPass(ctx,config,orderedSources,*ready,*batch)
        if e!=nil{closeExecutor();fatal(e)}
        fmt.Printf("FI C1 SOR LOCAL READY PASS source=%s accepted=%d original_custody_preserved=true continuous=false\n",
            strings.Join(orderedSources,","),retired)
        return
    }
    receipt,e:=recordingest.C1SoRLocalRecordedReceipt(config,*gen)
    if e!=nil{fatal(e)}
    status,e:=recordingest.C1SoRLocalCanonicalStatus(ctx,config,*gen,receipt)
    if e!=nil{fatal(e)}
    if status==c1handoff.FinalAccepted{
        fmt.Printf("FI C1 SOR LOCAL ALREADY ACCEPTED source=%s generation=%s no_replay=true\n",*source,*gen)
        return
    }
    totalStarted:=time.Now()
    var signed *recordingest.PreparedGeneration
    if *cacheRoot!=""{
        signed,e=recordingest.LoadC1SoRBenchmarkVerifiedCache(ctx,config,*gen)
    }else if *receiverCache!=""{
        signed,e=recordingest.LoadC1SoRReceiverVerifiedCache(ctx,config,*gen)
    }else{
        fatal(errors.New("FI C1 local: no authenticated receiver cache source selected"))
    }
    if e!=nil{fatal(e)}
    extractionElapsed:=time.Since(totalStarted)
    result,runErr:=recordingest.RunC1SoRLocalGeneration(ctx,config,signed)
    closeErr:=signed.Close()
    totalElapsed:=time.Since(totalStarted)
    if e=errors.Join(runErr,closeErr);e!=nil{fatal(e)}
    if !result.CanonicalAccepted{fatal(errors.New("FI C1 local: canonical acceptance withheld"))}
    fmt.Printf("FI C1 SOR LOCAL COMPLETE source=%s generation=%s records=%d verify_extract_seconds=%.3f ingestion_seconds=%.3f ingestion_rec_s=%.2f full_wall_seconds=%.3f effective_rec_s=%.2f independently_verified=true canonical_accepted=true\n",
        result.SourceID,result.GenerationID,result.Records,
        extractionElapsed.Seconds(),result.IngestElapsed.Seconds(),result.IngestRecordsPerSecond,
        totalElapsed.Seconds(),float64(result.Records)/totalElapsed.Seconds())
}
func fatal(err error){fmt.Fprintln(os.Stderr,"FI C1 SOR LOCAL STOP:",err);os.Exit(1)}
