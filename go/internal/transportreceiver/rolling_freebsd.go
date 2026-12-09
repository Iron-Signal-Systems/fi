// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build freebsd

package transportreceiver

import (
    "context"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// RollingListenerConfig is an explicit development opt-in. Nil disables
// FIBI0001. No automatic migration or legacy custody changes. A separate
// trusted acceptance root explicitly enables receiver-owned retirement.
type RollingListenerConfig struct{
    CustodyRoot,RecordedRoot string
    AcceptanceRoot string
    ReclaimInterval time.Duration
    ReclaimBatchLimit int
    MaxEnvelopeBytes,MaxWireBytes,MaxBatchDataBytes,MaxManifestBytes uint64
    DecoderConcurrency int
    CPUTargetPercent int
    MinFreeBytes uint64
    SessionTimeout time.Duration
    Intake generationrecorder.RollingIntakeLimits
}

func rollingRootOverlap(a,b string)bool{
    if a==""||b==""{return false}
    a,b=filepath.Clean(a),filepath.Clean(b)
    return a==b||strings.HasPrefix(a,strings.TrimRight(b,string(os.PathSeparator))+string(os.PathSeparator))||strings.HasPrefix(b,strings.TrimRight(a,string(os.PathSeparator))+string(os.PathSeparator))
}
func validateRollingRoot(root string)error{
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return errors.New("FI rolling root must be absolute and clean")}
    actual,err:=filepath.EvalSymlinks(root)
    if err!=nil{return err}
    if actual!=root{return errors.New("FI rolling root cannot traverse symlinks")}
    st,err:=os.Lstat(root)
    if err!=nil{return err}
    if !st.IsDir()||!(st.Mode().Perm()==0700||(st.Mode().Perm()==0750&&st.Mode()&os.ModeSetgid!=0)){return errors.New("FI rolling root requires private 0700 or setgid 0750 directory")}
    return nil
}
func validateRollingListener(config Config)error{
    r:=config.Rolling
    if r==nil{return nil}
    if err:=validateRollingRoot(r.CustodyRoot);err!=nil{return fmt.Errorf("rolling custody: %w",err)}
    if err:=validateRollingRoot(r.RecordedRoot);err!=nil{return fmt.Errorf("rolling recorded: %w",err)}
    if rollingRootOverlap(r.CustodyRoot,r.RecordedRoot){return errors.New("FI rolling roots must be distinct and non-nested")}
    if r.AcceptanceRoot!=""{
        if err:=generationrecorder.ValidateRollingAcceptanceRoot(r.AcceptanceRoot);err!=nil{return fmt.Errorf("rolling acceptance: %w",err)}
        if rollingRootOverlap(r.CustodyRoot,r.AcceptanceRoot)||rollingRootOverlap(r.RecordedRoot,r.AcceptanceRoot){return errors.New("FI rolling acceptance root overlaps custody or ledger")}
        if r.ReclaimInterval<=0||r.ReclaimBatchLimit<1||r.ReclaimBatchLimit>65536{return errors.New("FI rolling retirement limits invalid")}
    }
    for _,legacy:=range []string{config.CustodyRoot,config.GenerationCustodyRoot,config.GenerationRecordedRoot,config.GenerationReadyRoot,config.GenerationVerifiedCacheRoot}{
        if legacy==""{continue}
        actual,err:=filepath.EvalSymlinks(legacy)
        if err!=nil{return fmt.Errorf("resolve legacy root for rolling isolation: %w",err)}
        if rollingRootOverlap(r.CustodyRoot,actual)||rollingRootOverlap(r.RecordedRoot,actual)||rollingRootOverlap(r.AcceptanceRoot,actual){return errors.New("FI rolling root overlaps legacy custody")}
    }
    if r.MaxEnvelopeBytes==0||r.MaxEnvelopeBytes>uint64(1<<63-1)||r.MaxWireBytes<4||r.MaxWireBytes>uint64(1<<63-1)||r.MaxBatchDataBytes==0||r.MaxManifestBytes==0||r.MaxManifestBytes>64<<20||
       r.MaxManifestBytes>r.MaxEnvelopeBytes||r.MaxBatchDataBytes>r.MaxEnvelopeBytes-r.MaxManifestBytes||
       r.MaxManifestBytes>r.Intake.MaxInFlightBytes||r.MaxBatchDataBytes>r.Intake.MaxInFlightBytes-r.MaxManifestBytes||
       r.DecoderConcurrency<1||r.DecoderConcurrency>4||r.SessionTimeout<time.Minute||r.SessionTimeout>24*time.Hour{
        return errors.New("FI rolling transport limits invalid or batch exceeds independent byte budget")
    }
    if r.MinFreeBytes==0{return errors.New("FI rolling free-space floor must be positive")}
    if r.CPUTargetPercent<1||r.CPUTargetPercent>100{return errors.New("FI rolling CPU growth threshold must be 1..100 percent")}
    if r.Intake.MinWorkers<1||r.Intake.MaxWorkers<r.Intake.MinWorkers||r.Intake.MaxWorkers>128||r.Intake.GrowthInterval<=0||r.Intake.IdleRetirement<=0{return errors.New("FI rolling adaptive worker limits invalid")}
    limit:=config.MaxConcurrentConnections
    if limit==0{limit=DefaultMaxConcurrentConnections}
    if uint64(r.Intake.MaxWorkers)>limit{return errors.New("FI rolling maximum batch workers exceeds connection ceiling")}
    return nil
}

func prepareRollingListener(config *Config)error{
    if config.Rolling==nil{return nil}
    // Freeze configuration before connection-local copies are made.
    r:=*config.Rolling
    cpu:=newRollingCPUPolicy(r.CPUTargetPercent,readRollingHostCPU)
    previousPolicy:=r.Intake.AllowGrowth
    r.Intake.AllowGrowth=func()bool{return cpu.allow(time.Now())&&(previousPolicy==nil||previousPolicy())}
    config.Rolling=&r
    config.rollingCPU=cpu
    config.rollingDisk=newRollingDiskGuard(r.MinFreeBytes,func()(uint64,error){return rollingAvailableBytes(r.CustodyRoot,r.RecordedRoot)})
    ledger,err:=generationrecorder.NewRollingRecordedLedger(r.RecordedRoot)
    if err!=nil{return err}
    queue,err:=generationrecorder.NewRollingReadyQueue(ledger)
    if err!=nil{return err}
    config.rollingCoordinator,err=generationrecorder.NewRollingBatchCoordinatorWithLimits(queue,r.CustodyRoot,r.Intake)
    if err!=nil{return err}
    fmt.Printf("FI RECEIVER ROLLING ENABLED workers_min=%d workers_max=%d inflight_bytes=%d decoder_concurrency=%d cpu_target_percent=%d session_timeout=%s legacy_separate=true reclamation=%t reclaim_interval=%s reclaim_batch_limit=%d\n",r.Intake.MinWorkers,r.Intake.MaxWorkers,r.Intake.MaxInFlightBytes,r.DecoderConcurrency,r.CPUTargetPercent,r.SessionTimeout,r.AcceptanceRoot!="",r.ReclaimInterval,r.ReclaimBatchLimit)
    return nil
}
func receiveRollingAuthenticated(ctx context.Context,reader io.Reader,writer io.Writer,config Config,currentTime time.Time)(Result,error){
    if config.Rolling==nil||config.rollingCoordinator==nil{return Result{},errors.New("FI rolling listener disabled or not initialized")}
    r:=config.Rolling
    result:=Result{Rolling:true,SourceID:config.Source.SourceID}
    started:=time.Now()
    var accepted generationrecorder.RollingAcceptedLookup
    if r.AcceptanceRoot!=""{accepted=config.rollingCoordinator.LookupRetiredAcceptance}
    err:=config.rollingCoordinator.ServeAuthenticatedRollingSession(ctx,reader,writer,generationrecorder.RollingSessionConfig{
        Receive:transportgeneration.ReceiveConfig{Root:config.Root,BatchIssuer:config.BatchIssuer,BatchCRL:config.BatchCRL,Source:config.Source,CurrentTime:currentTime,MaxCanonicalBytes:r.MaxEnvelopeBytes,MaxEncodedBytes:r.MaxWireBytes},
        Semantic:generationrecorder.Config{MaxManifestBytes:r.MaxManifestBytes},
        MaxDataBytes:r.MaxBatchDataBytes,MaxWireData:r.MaxWireBytes,DecoderConcurrency:r.DecoderConcurrency,
        // Accepted retry authority is checked first. Only an exact retained
        // original can recover an unaccepted recorded-only crash state.
        Accepted:accepted,RecoverRecordedOnly:true,ReserveStorage:config.rollingDisk.reserve,
        OnAcknowledged:func(receipt generationrecorder.RollingRecordedReceipt,retry bool){
            if retry{result.RollingRetryBatches++}else{
                result.RollingNewBatches++
                result.RollingNewRecords+=receipt.Records
                result.RollingNewBytes+=receipt.DataBytes
            }
            fmt.Printf("FI RECEIVER ROLLING BATCH ACK source=%s batch=%s records=%d bytes=%d retry=%t\n",receipt.Original.SourceID,receipt.Original.Entry.BatchID,receipt.Records,receipt.DataBytes,retry)
        },
    })
    stats:=config.rollingCoordinator.IntakeStats()
    fmt.Printf("FI RECEIVER ROLLING SESSION source=%s new_batches=%d retry_batches=%d new_records=%d new_bytes=%d elapsed_ns=%d active=%d limit=%d waiting=%d peak_workers=%d peak_inflight_bytes=%d complete=%t\n",result.SourceID,result.RollingNewBatches,result.RollingRetryBatches,result.RollingNewRecords,result.RollingNewBytes,time.Since(started).Nanoseconds(),stats.Active,stats.Limit,stats.Waiting,stats.PeakActive,stats.PeakBytes,err==nil)
    if config.rollingCPU!=nil{
        s:=config.rollingCPU.snapshot()
        fmt.Printf("FI RECEIVER ROLLING CPU target_percent=%d sample_valid=%t utilization_percent=%d growth_holds=%d unavailable=%d\n",r.CPUTargetPercent,s.valid,s.utilization,s.holds,s.unavailable)
    }
    if config.rollingDisk!=nil{
        s:=config.rollingDisk.snapshot()
        fmt.Printf("FI RECEIVER ROLLING DISK min_free_bytes=%d available_bytes=%d reserved_bytes=%d holds=%d unavailable=%d\n",r.MinFreeBytes,s.available,s.reserved,s.holds,s.unavailable)
    }
    return result,err
}

func runRollingReclamation(ctx context.Context,config Config){
    r:=config.Rolling
    ticker:=time.NewTicker(r.ReclaimInterval)
    defer ticker.Stop()
    for{
        if ctx.Err()!=nil{return}
        n,err:=config.rollingCoordinator.ReclaimAccepted(ctx,r.AcceptanceRoot,r.ReclaimBatchLimit)
        if n>0{fmt.Printf("FI RECEIVER ROLLING RECLAIM batches=%d\n",n)}
        if err!=nil&&ctx.Err()==nil{fmt.Fprintf(os.Stderr,"FI RECEIVER ROLLING RECLAIM RETRY: %v\n",err)}
        select{case <-ctx.Done():return;case <-ticker.C:}
    }
}
