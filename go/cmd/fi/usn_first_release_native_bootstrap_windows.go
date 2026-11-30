// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "path/filepath"
    "reflect"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

// Native first-release sources are created exactly once. Injected readers
// allow all first-start decisions, durable ordering and crash boundaries to
// undergo Windows CI without mutating the runner's live NTFS journals.
type firstReleaseNativeBootstrapReaders struct{
    Anchor func(context.Context,string,string)(records.USNJournalState,records.NTFSObjectIdentity,error)
    Seed func(context.Context,config.Config,serviceUSNVolumeCapture)(nativeV2Seed,error)
    Query captureQuery
}

type firstReleaseNativeOriginal struct{
    group serviceUSNVolumeCapture
    cursor usncapture.Cursor
    roots []volumeBootstrapRoot
    nativeSeed *nativeV2Seed
}

func initializeNativeFirstReleaseUSNVolumeSources(
    ctx context.Context,
)(freshUSNBootstrapSummary,error){
    rejected:=freshUSNBootstrapSummary{Status:"Rejected",Version:"fi-usn-volume-anchor/1"}
    if ctx==nil{return rejected,errors.New("FI v1 native first-start requires a context")}
    value,_,err:=config.LoadDefault()
    if err!=nil{return rejected,err}
    if err:=preflightFreshUSNVolumeBootstrap(value);err!=nil{return rejected,err}
    // This is read-only kernel volume identity proof, not the separately
    // locked installer/service admission boundary.
    custody,err:=usn.VerifyFirstReleaseCustodyWriterVolume(value)
    if err!=nil{return rejected,err}
    free,err:=volumeSourceAvailableFreeBytes(value.Storage.USNCaptureDir)
    if err!=nil{return rejected,err}
    if err:=verifyFreshSourceReserve(free,value.Collector.USNCaptureMinFreeBytes);err!=nil{return rejected,err}
    if err:=applyConfiguredSpoolPolicy(value);err!=nil{return rejected,err}
    groups,gaps,err:=discoverLiveHostUSNSourceGroups(ctx,value.GovernedRoots)
    if err!=nil{return rejected,err}
    // Unsupported/unmounted host volumes are NOT silently upgraded to
    // active NTFS coverage. Preserve every partial-coverage fact in the
    // protected, fsynced service-runtime record before creating any source
    // anchor. The two verified NTFS sources can still capture independently.
    if err:=appendHostVolumeCoverageGaps(gaps,func(record serviceRuntimeRecord)error{
        return appendServiceRuntimeRecordAt(value.Storage.StateDir,record)
    });err!=nil{return rejected,fmt.Errorf("persist native host volume partial coverage before bootstrap: %w",err)}
    readers:=firstReleaseNativeBootstrapReaders{
        Anchor:func(ctx context.Context,scope,path string)(records.USNJournalState,records.NTFSObjectIdentity,error){
            a,err:=captureBaselineAnchor(ctx,scope,path)
            if err!=nil{return records.USNJournalState{},records.NTFSObjectIdentity{},err}
            return a.JournalState,a.GovernedRoot.ObjectIdentity,nil
        },
        Seed:func(ctx context.Context,value config.Config,group serviceUSNVolumeCapture)(nativeV2Seed,error){
            return inspectNativeV2CustodySourceSeed(ctx,value,group,usn.QueryJournal)
        },
        Query:usn.QueryJournal,
    }
    return initializeNativeFirstReleaseSourcesWithReaders(ctx,value,groups,custody,readers)
}

// initializeNativeFirstReleaseSourcesWithReaders has two phases:
// 1. read and verify every native root/journal/ACL witness without mutations;
// 2. establish exact original queues, classifier anchor and native marker;
//    publish the multi-volume activation witness LAST, after full readback.
// A failure in phase 2 leaves recognizable incomplete evidence and prohibits
// automatic restart or resetting the source cursor.
func initializeNativeFirstReleaseSourcesWithReaders(
    ctx context.Context,value config.Config,
    groups []serviceUSNVolumeCapture,custodyGUID string,
    readers firstReleaseNativeBootstrapReaders,
)(freshUSNBootstrapSummary,error){
    result:=freshUSNBootstrapSummary{
        Status:"Rejected",Version:"fi-usn-volume-anchor/1",
        Volumes:[]freshVolumeBootstrap{},
    }
    if ctx==nil||readers.Anchor==nil||readers.Seed==nil||readers.Query==nil{
        return result,errors.New("FI first-release native bootstrap missing original evidence readers")
    }
    if err:=preflightFreshUSNVolumeBootstrap(value);err!=nil{return result,err}
    plan,err:=planFirstReleasePhysicalSources(groups,custodyGUID)
    if err!=nil{return result,err}
    prepared:=make([]firstReleaseNativeOriginal,0,len(groups))
    identities:=make(map[string]records.NTFSObjectIdentity)
    // Do not create ANY queue until all roots and native custody have been
    // observed against their exact source journal, without a moving head.
    for i,group:=range groups{
        if err:=ctx.Err();err!=nil{return result,err}
        paths:=append([]string{group.RepresentativeRoot},group.GovernedRoots...)
        anchors:=make([]volumeBootstrapRoot,0,len(paths))
        var first records.USNJournalState
        for j,path:=range paths{
            scope:=group.CaptureScopeID
            if j!=0{scope=configuredScopeID(path)}
            state,object,e:=readers.Anchor(ctx,scope,path)
            if e!=nil{return result,fmt.Errorf("FI original NTFS root %q: %w",path,e)}
            if e:=records.ValidateUSNJournalState(state);e!=nil{return result,e}
            if e:=records.ValidateNTFSObjectIdentity(object);e!=nil{return result,e}
            if state.ScopeID!=scope||state.JournalID!=group.JournalID||
                state.VolumeIdentity!=group.VolumeIdentity{
                return result,fmt.Errorf("%w: original physical source/root NTFS journal identity changed",usncapture.ErrConflict)
            }
            if j==0{first=state
            }else if state.NextUSN!=first.NextUSN{
                return result,fmt.Errorf("%w: source journal moved during first-release root identity proof; no historical root claim",usncapture.ErrGap)
            }
            if _,exists:=identities[path];exists{
                return result,fmt.Errorf("%w: first-release root observed more than once",usncapture.ErrConflict)
            }
            identities[path]=object
            anchors=append(anchors,volumeBootstrapRoot{Path:path,ScopeID:scope,Identity:object})
        }
        p:=firstReleaseNativeOriginal{group:group,roots:anchors,
            cursor:usncapture.Cursor{
                Version:usncapture.SchemaVersion,
                ScopeID:group.CaptureScopeID,JournalID:first.JournalID,
                VolumeIdentity:first.VolumeIdentity,NextUSN:first.NextUSN,
            },
        }
        if plan[i].SourceKind==firstReleaseCustodyNeedsProof{
            seed,e:=readers.Seed(ctx,value,group)
            if e!=nil{return result,fmt.Errorf("FI native protected directory seed: %w",e)}
            if e:=verifyNativeV2SeedEnvelope(seed,group);e!=nil{return result,e}
            if seed.NextUSN!=first.NextUSN{
                return result,fmt.Errorf("%w: FI custody DACL/FILE_ID seed is not at the original source journal head",usncapture.ErrGap)
            }
            p.nativeSeed=&seed
        }
        latest,e:=readers.Query(ctx,group.CaptureScopeID,group.RepresentativeRoot)
        if e!=nil{return result,e}
        if e:=validateV2NativeSourceJournal(group,latest);e!=nil{return result,e}
        if latest.NextUSN!=first.NextUSN||
            latest.FirstUSN!=first.FirstUSN||
            latest.LowestValidUSN!=first.LowestValidUSN{
            return result,fmt.Errorf("%w: NTFS source moved during first-start native identity inspection",usncapture.ErrGap)
        }
        prepared=append(prepared,p)
        result.Volumes=append(result.Volumes,freshVolumeBootstrap{
            VolumeScopeID:group.CaptureScopeID,
            JournalID:group.JournalID,
            OriginalNextUSN:first.NextUSN,
            QueueDir:filepath.Join(value.Storage.USNCaptureDir,group.CaptureScopeID),
            RootCount:len(group.GovernedRoots),
        })
    }
    // Recheck every source after cross-volume read-only preparation, not just
    // after its own scan. A changed head means the original root claim was
    // not a single unambiguous observation and must not be published.
    for _,p:=range prepared{
        latest,e:=readers.Query(ctx,p.group.CaptureScopeID,p.group.RepresentativeRoot)
        if e!=nil{return result,e}
        if e:=validateV2NativeSourceJournal(p.group,latest);e!=nil{return result,e}
        if latest.NextUSN!=p.cursor.NextUSN{
            return result,fmt.Errorf("%w: source journal moved while preparing another physical NTFS volume",usncapture.ErrGap)
        }
    }
    witness:=volumeBootstrapWitness{Version:volumeBootstrapWitnessVersion,
        Volumes:make([]volumeBootstrapWitnessVolume,0,len(prepared))}
    for i,p:=range prepared{
        if err:=ctx.Err();err!=nil{return result,err}
        dir:=result.Volumes[i].QueueDir
        if err:=usncapture.Initialize(dir,p.cursor);err!=nil{return result,err}
        owner,err:=usncapture.AcquireCaptureOwner(dir)
        if err!=nil{return result,err}
        // Close ownership on every error, but NEVER delete partial custody.
        install:=func()error{
            if err:=usncapture.InitializeObservationCursor(dir,p.cursor);err!=nil{return err}
            if p.nativeSeed!=nil{
                state,err:=json.Marshal(p.nativeSeed.NativeDirectorySnapshot)
                if err!=nil{return err}
                if err:=usncapture.InitializeCustodyAnchor(
                    dir,p.cursor,state,p.nativeSeed.WitnessSHA256);err!=nil{return err}
                if err:=persistNativeV2SourceSeed(dir,p.group,*p.nativeSeed);err!=nil{return err}
            }
            store,err:=usncapture.Open(dir,value.Collector.USNCaptureMaxBytes)
            if err!=nil{return err}
            observed,err:=usncapture.OpenObservationLedger(store)
            if err!=nil{return err}
            if !reflect.DeepEqual(store.CaptureCursor(),p.cursor)||
                !reflect.DeepEqual(store.ProcessingCursor(),p.cursor)||
                !reflect.DeepEqual(observed.Cursor(),p.cursor){
                return fmt.Errorf("%w: fresh native original cursors differ after fsync/readback",usncapture.ErrConflict)
            }
            return nil
        }
        installErr:=install()
        closeErr:=owner.Close()
        if installErr!=nil{return result,installErr}
        if closeErr!=nil{return result,closeErr}
        witness.Volumes=append(witness.Volumes,volumeBootstrapWitnessVolume{
            CaptureScopeID:p.group.CaptureScopeID,
            JournalID:p.group.JournalID,
            VolumeIdentity:p.group.VolumeIdentity,
            OriginalNextUSN:p.cursor.NextUSN,
            Roots:p.roots,
        })
        result.Volumes[i].Initialized=true
        result.Volumes[i].CapturedNextUSN=p.cursor.NextUSN
    }
    if err:=commitVolumeBootstrapWitness(value.Storage.USNCaptureDir,witness);err!=nil{
        return result,fmt.Errorf("FI native original multi-volume witness publication: %w",err)
    }
    if _,err:=verifyFirstReleaseStagedSources(
        value.Storage.USNCaptureDir,custodyGUID,groups,identities,
        value.Collector.USNCaptureMaxBytes,
    );err!=nil{return result,fmt.Errorf("FI original native first-start verification: %w",err)}
    // No source worker has been started here. This is durable source
    // preparation only; activation still requires live native checks and
    // signed sender/backend acceptance.
    result.Status="SourceAnchorsInitialized"
    return result,nil
}
