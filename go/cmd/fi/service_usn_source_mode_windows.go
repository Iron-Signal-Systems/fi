// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "strings"
    "errors"
    "fmt"
    "io"
    "path/filepath"
    "reflect"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
    "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

// A single exclusive owner and in-process Store mutex protect BOTH independent
// workers for an NTFS volume. Root-specific plans only process the captured
// stream and never obtain additional journal reader cursors.
type serviceUSNSourceBundle struct {
    group serviceUSNVolumeCapture
    owner io.Closer
    store *usncapture.Store
    history *usncapture.DirectoryHistoryIndex
    observations *usncapture.ObservationLedger
    roots []usncapture.GovernedProcessingPlan
    sourceKind string
    nativeDeferred *ficustody.DeferredCapture
}

func runServiceUSNVolumeSourceLoop(
    ctx context.Context,snapshot serviceOperationalSnapshot,
    appendRecord serviceAppendRecordFunc,
    onReady ...func(),
) error {
    if ctx==nil || appendRecord==nil || snapshot.USNMode!="volume-source-v1" ||
        snapshot.USNCaptureDir=="" || snapshot.USNCaptureMaxBytes==0 ||
        snapshot.USNCaptureMinFreeBytes==0 ||
        snapshot.USNProcessingEvery<=0 || snapshot.USNCaptureEvery<=0 ||
        snapshot.USNObservationEvery<=0 ||
        snapshot.USNObservationMaxObjectsPerSegment<=0 {
        return errors.New("FI volume source service requires explicit and complete configuration")
    }
    // Diagnostic-only phase witnesses: fsynced to the FI service runtime
    // journal before each potentially long original-source verification.
    // They do not attest acceptance or advance any source cursor.
    startupStage:=func(stage,scope string)error{
        return appendRecord(serviceRuntimeRecord{
            Version:serviceRuntimeVersion,
            RecordKind:"NativeSourceStartupProgress",
            ObservedAt:serviceNow(),
            ScopeID:scope,
            StartupStage:stage,
        })
    }
    if err:=startupStage("configuration-and-volume-discovery","");err!=nil{return err}
    value,_,err:=config.LoadDefault()
    if err!=nil{return fmt.Errorf("FI native first-release source config unavailable: %w",err)}
    if value.Collector.USNMode!="volume-source-v1"||
        !strings.EqualFold(value.Storage.USNCaptureDir,snapshot.USNCaptureDir)||
        value.Collector.USNCaptureMaxBytes!=snapshot.USNCaptureMaxBytes{
        return fmt.Errorf("%w: FI first-release runtime and installed native custody configuration differ",usncapture.ErrConflict)
    }
    custodyGUID,err:=usn.VerifyFirstReleaseCustodyWriterVolume(value)
    if err!=nil{return err}
    groups,gaps,err:=discoverLiveHostUSNSourceGroups(ctx,snapshot.GovernedRoots)
    if err!=nil{return fmt.Errorf("discover original NTFS volume source ownership: %w",err)}
    // Gap records are fsynced before service source readiness. Missing
    // NTFS/optical/FAT32 coverage remains Partial, never Complete, but must
    // not suppress healthy C:/G: NTFS source capture.
    if err:=appendHostVolumeCoverageGaps(gaps,appendRecord);err!=nil{
        return fmt.Errorf("persist partial native host coverage: %w",err)
    }
    if err:=startupStage("source-plan","");err!=nil{return err}
    physicalPlans,err:=planFirstReleasePhysicalSources(groups,custodyGUID)
    if err!=nil{return err}
    // Source ownership and readback happen before independent worker start.
    // No existing source cursor is initialized or reset here.

    if _,err:=loadVolumeBootstrapWitness(snapshot.USNCaptureDir);err!=nil{return err}
    spoolDir,err:=spool.DefaultDir()
    if err!=nil{return err}
    executable,err:=runtimeidentity.CurrentExecutable()
    if err!=nil{return err}
    collector:=spool.CollectorIdentity{
        ExecutablePath:executable.Path,ExecutableSHA256:executable.SHA256,
    }
    bundles:=make([]serviceUSNSourceBundle,0,len(groups))
    currentRoots:=make(map[string]records.NTFSObjectIdentity,len(snapshot.GovernedRoots)+len(groups))
    defer func(){
        for _,bundle:=range bundles{_ =bundle.owner.Close()}
    }()
    // Perform every identity/custody preflight BEFORE starting ANY source
    // worker. A missing queue is not initialized or rebased by the service.
    for _,group:=range groups {
        queueDir:=filepath.Join(snapshot.USNCaptureDir,group.CaptureScopeID)
        owner,err:=usncapture.AcquireCaptureOwner(queueDir)
        if err!=nil{return fmt.Errorf("acquire %s volume source owner: %w",group.CaptureScopeID,err)}
        bundles=append(bundles,serviceUSNSourceBundle{group:group,owner:owner,sourceKind:physicalPlans[len(bundles)].SourceKind})
        item:=&bundles[len(bundles)-1]
        if err:=startupStage("capture-custody-open",group.CaptureScopeID);err!=nil{return err}
        store,err:=usncapture.Open(queueDir,snapshot.USNCaptureMaxBytes)
        if err!=nil{return fmt.Errorf("open pre-established %s source anchor: %w",group.CaptureScopeID,err)}
        cursor:=store.CaptureCursor()
        if cursor.ScopeID!=group.CaptureScopeID || cursor.JournalID!=group.JournalID ||
            !reflect.DeepEqual(cursor.VolumeIdentity,group.VolumeIdentity){
            return fmt.Errorf("%w: volume source/journal changed since its verified baseline",
                usncapture.ErrConflict)
        }
        if err:=store.SetFreeSpacePolicy(snapshot.USNCaptureMinFreeBytes,
            volumeSourceAvailableFreeBytes);err!=nil{
            return fmt.Errorf("preflight original NTFS capture disk reserve: %w",err)
        }
        if err:=startupStage("directory-history-replay",group.CaptureScopeID);err!=nil{return err}
        index,err:=usncapture.OpenDirectoryHistoryIndex(queueDir,store.CaptureCursor())
        if err!=nil{return fmt.Errorf("open durable native-USN directory ancestry: %w",err)}
        if err:=startupStage("observation-receipt-recovery",group.CaptureScopeID);err!=nil{return err}
        observations,err:=usncapture.OpenObservationLedger(store)
        if err!=nil{return fmt.Errorf("open independent original NTFS observation custody: %w",err)}
        item.store=store
        item.history=index
        item.observations=observations
        plans:=make([]usncapture.GovernedProcessingPlan,0,len(group.GovernedRoots))
        physical,err:=ntfs.CollectPathStructural(ctx,group.CaptureScopeID,
            group.RepresentativeRoot,group.RepresentativeRoot)
        if err!=nil{return fmt.Errorf("resolve physical NTFS volume root %q: %w",group.RepresentativeRoot,err)}
        if !reflect.DeepEqual(physical.GovernedRoot.VolumeIdentity,group.VolumeIdentity){
            return fmt.Errorf("%w: physical NTFS volume root changed since original anchor",usncapture.ErrConflict)
        }
        currentRoots[group.RepresentativeRoot]=physical.GovernedRoot.ObjectIdentity
        // A physical volume root establishes original source custody;
        // it does not create a fictitious governed-root projection.
        for _,root:=range group.GovernedRoots{
            scope:=configuredScopeID(root)
            observation,err:=ntfs.CollectPath(ctx,scope,root,root)
            if err!=nil{return fmt.Errorf("resolve actual NTFS root identity %q: %w",root,err)}
            if !reflect.DeepEqual(observation.GovernedRoot.VolumeIdentity,group.VolumeIdentity){
                return fmt.Errorf("%w: governed root %q changed NTFS volume",usncapture.ErrConflict,root)
            }
            rootID:=observation.GovernedRoot.ObjectIdentity
            currentRoots[root]=rootID
            plans=append(plans,usncapture.GovernedProcessingPlan{
                ScopeID:scope,RootIdentity:rootID,
                Resolve:index.Resolver(scope,group.JournalID,rootID),
            })
        }
        item.roots=plans
    }
    if err:=verifyVolumeBootstrapServiceAuthority(
        snapshot.USNCaptureDir,groups,currentRoots);err!=nil{return err}
    if err:=startupStage("source-staged-acceptance","");err!=nil{return err}
    proof,err:=verifyFirstReleaseStagedSources(
        snapshot.USNCaptureDir,custodyGUID,groups,currentRoots,
        snapshot.USNCaptureMaxBytes,
    )
    if err!=nil{return fmt.Errorf("FI native source staged acceptance: %w",err)}
    live:=make(map[string]records.USNJournalState,len(groups))
    for _,group:=range groups{
        journal,err:=usn.QueryJournal(ctx,group.CaptureScopeID,group.RepresentativeRoot)
        if err!=nil{return err}
        live[group.CaptureScopeID]=journal
    }
    if err:=startupStage("live-usn-continuity","");err!=nil{return err}
    if err:=verifyFirstReleaseLiveSourceContinuity(groups,proof,custodyGUID,live);err!=nil{
        return fmt.Errorf("FI first-release native journal continuity: %w",err)
    }
    for i:=range bundles{
        item:=&bundles[i]
        if item.sourceKind==firstReleaseCustodyNeedsProof{
            if err:=startupStage("native-custody-recovery",item.group.CaptureScopeID);err!=nil{return err}
            item.nativeDeferred,err=recoverNativeV2SourceAtStartup(
                ctx,value,item.group,
                filepath.Join(snapshot.USNCaptureDir,item.group.CaptureScopeID),
                item.store,usn.QueryJournal,
            )
            if err!=nil{return fmt.Errorf("FI protected native custody recovery: %w",err)}
        }else if item.sourceKind==firstReleaseUnfilteredSource{
            if err:=startupStage("unfiltered-source-verification",item.group.CaptureScopeID);err!=nil{return err}
            if err:=item.store.VerifyUnfilteredSourceHistory();err!=nil{return err}
        }else{
            return fmt.Errorf("%w: FI first-release physical source has unknown capture lane",usncapture.ErrConflict)
        }
    }

    if err:=startupStage("source-workers-launch","");err!=nil{return err}
    workers,stop:=context.WithCancel(ctx)
    defer stop()
    count:=len(bundles)*3
    if count==0{return errors.New("volume source service requires one or more proven local NTFS source volumes")}
    exits:=make(chan serviceUSNSourceWorkerExit,count)
    for _,bundle:=range bundles{
        item:=bundle
        go func(){
            exits<-serviceUSNSourceWorkerExit{
                Name:"USNRawCapture",ScopeID:item.group.CaptureScopeID,
                Err:runUSNSourceWithRetry(workers,item.group.CaptureScopeID,
                    func(c context.Context)error{
                        if item.nativeDeferred!=nil{
                            return runServiceUSNRawCaptureDeferredStore(
                                c,snapshot.USNCaptureEvery,
                                item.group.CaptureScopeID,item.group.RepresentativeRoot,
                                item.store,item.nativeDeferred,appendRecord)
                        }
                        return runServiceUSNRawCaptureStore(c,snapshot.USNCaptureEvery,
                            item.group.CaptureScopeID,item.group.RepresentativeRoot,
                            item.store,appendRecord)
                    },appendRecord,func()(string,string){
                        return item.store.CaptureCursor().NextUSN,item.store.ProcessingCursor().NextUSN
                    })}
        }()
        go func(){
            exits<-serviceUSNSourceWorkerExit{
                Name:"USNScopedProcessing",ScopeID:item.group.CaptureScopeID,
                Err:runServiceUSNSourceProcessingLoop(workers,snapshot.USNProcessingEvery,
                    item.store,item.roots,spoolDir,collector,item.group.CaptureScopeID,
                    appendRecord,item.history)}
        }()
        go func(){
            paths:=make(map[string]string,len(item.group.GovernedRoots))
            for _,root:=range item.group.GovernedRoots{
                paths[configuredScopeID(root)]=root
            }
            exits<-serviceUSNSourceWorkerExit{
                Name:"IndependentNTFSObservation",ScopeID:item.group.CaptureScopeID,
                Err:runServiceIndependentNTFSObservationLoop(
                    workers,snapshot.USNObservationEvery,item.store,
                    item.observations,item.roots,paths,spoolDir,collector,
                    usncapture.ObservationPolicy{
                        Version:usncapture.ObservationPolicyVersion,
                        MaxObjectsPerSegment:snapshot.USNObservationMaxObjectsPerSegment,
                    },item.group.CaptureScopeID,appendRecord)}
        }()
    }
    // Two separate child-process families, neither a source journal owner.
    // Failures are recorded independently and NEVER cancel live USN workers.
    go launchGovernedRootEvaluations(workers,snapshot,appendRecord)
    go launchServerVolumeBaselines(workers,appendRecord)
    if len(onReady)>1{return errors.New("FI native source supervisor has multiple readiness callbacks")}
    // Every source owner and lane has started. Native seed/journal/root
    // preflight is complete, and StartPending may now become Running.
    if err:=startupStage("native-source-ready","");err!=nil{return err}
    if len(onReady)==1&&onReady[0]!=nil{onReady[0]()}
    return superviseUSNSourceLanes(workers,count,exits,appendRecord)

}

// The processing lane NEVER reads the live NTFS journal and never affects the
// independent fast capture cursor. An ambiguous prior publication remains
// held for evidence reconciliation while source capture continues, bounded by
// its independent immutable queue capacity.
func runServiceUSNSourceProcessingLoop(
    ctx context.Context,interval time.Duration,store *usncapture.Store,
    roots []usncapture.GovernedProcessingPlan,spoolDir string,
    collector spool.CollectorIdentity,volumeScopeID string,
    appendRecord serviceAppendRecordFunc,
    optionalHistory ...*usncapture.DirectoryHistoryIndex,
) error {
    return runServiceUSNSourceProcessingLoopWithPolicy(
        ctx,interval,store,roots,spoolDir,collector,volumeScopeID,
        appendRecord,usncapture.PublicationGroupLimits{
            MaxSegments:128,MaxRecords:16384,
        },10*time.Second,optionalHistory...)
}

// The explicit policy seam keeps bounded production latency independent
// from short deterministic scheduler tests and controlled lab comparisons.
func runServiceUSNSourceProcessingLoopWithPolicy(
    ctx context.Context,interval time.Duration,store *usncapture.Store,
    roots []usncapture.GovernedProcessingPlan,spoolDir string,
    collector spool.CollectorIdentity,volumeScopeID string,
    appendRecord serviceAppendRecordFunc,
    groupLimits usncapture.PublicationGroupLimits, groupMaxWait time.Duration,
    optionalHistory ...*usncapture.DirectoryHistoryIndex,
) error {
    var history *usncapture.DirectoryHistoryIndex
    if len(optionalHistory)>0{history=optionalHistory[0]}
    if ctx==nil||store==nil||interval<=0||groupMaxWait<=0||
        groupLimits.MaxSegments<=0||groupLimits.MaxRecords<=0||
        spoolDir==""||volumeScopeID==""||appendRecord==nil{
        return errors.New("FI physical volume processing worker requires independent source and custody")
    }
    ticker:=time.NewTicker(interval)
    defer ticker.Stop()
    lastWarning:=time.Time{}
    firstGroupUSN:=""
    firstGroupSeen:=time.Time{}
    for{
        if err:=ctx.Err();err!=nil{return nil}
        worked,err:=(func()(bool,error){
            group,planErr:=store.PendingPublicationGroup(usncapture.PublicationGroupLimits{
                MaxSegments:groupLimits.MaxSegments,MaxRecords:groupLimits.MaxRecords,
            })
            if errors.Is(planErr,usncapture.ErrAmbiguousPublication){
                // Only a previous standalone publisher is eligible for the
                // existing exact per-interval recovery path. Unresolved
                // GROUP intents remain fail-closed, never auto-replayed.
                return processCapturedUSNVolumeOnceWithHistory(ctx,store,roots,spoolDir,collector,history)
            }
            if planErr!=nil{return false,planErr}
            if len(group)==0{
                firstGroupUSN=""
                firstGroupSeen=time.Time{}
                return false,nil
            }
            if firstGroupUSN!=group[0].Batch.StartUSN{
                firstGroupUSN=group[0].Batch.StartUSN
                firstGroupSeen=time.Now()
            }
            count:=0
            for _,seg:=range group{count+=len(seg.Batch.Records)}
            // A group can also be full when the NEXT already captured
            // interval does not fit MaxRecords. Its count and segment count
            // are both then below their limits, but holding it for another
            // 10 seconds would throttle every sustained burst. A durable
            // captured successor proves the prefix is bounded; publish now.
            capturedSuccessor := group[len(group)-1].Batch.NextUSN !=
                store.CaptureCursor().NextUSN
            if !capturedSuccessor &&
                len(group)<groupLimits.MaxSegments && count<groupLimits.MaxRecords &&
                time.Since(firstGroupSeen)<groupMaxWait {
                // Only an unsaturated, fully selected captured prefix may
                // wait to coalesce more short raw-capture intervals.
                return false,nil
            }
            finished,publicationErr:=processCapturedUSNVolumeGroupWithHistory(
                ctx,store,group,roots,spoolDir,collector,history)
            if finished{
                firstGroupUSN=""
                firstGroupSeen=time.Time{}
            }
            return finished,publicationErr
        })()
        if err!=nil {
            if ctx.Err()!=nil{return nil}
            // Source corruption or a missing segment is not a recoverable
            // processing delay. The service fails closed, never rebases.
            if errors.Is(err,usncapture.ErrCorrupt)||
                errors.Is(err,usncapture.ErrGap){
                return err
            }
            now:=time.Now()
            if lastWarning.IsZero()||now.Sub(lastWarning)>=30*time.Second{
                report:=serviceRuntimeRecord{
                    Version:serviceRuntimeVersion,RecordKind:"USNScopedProcessing",
                    ObservedAt:serviceNow(),ScopeID:volumeScopeID,
                    Outcome:serviceOutcomePartial,Error:err.Error(),
                    CaptureNextUSN:store.CaptureCursor().NextUSN,
                    ProcessedNextUSN:store.ProcessingCursor().NextUSN,
                }
                if recordErr:=appendRecord(report);recordErr!=nil{return recordErr}
                lastWarning=now
            }
        }else if worked{
            // Drain bounded source segments without introducing artificial
            // idle waits. Capture uses its own independent goroutine.
            continue
        }
        select{
        case <-ctx.Done():return nil
        case <-ticker.C:
        }
    }
}
