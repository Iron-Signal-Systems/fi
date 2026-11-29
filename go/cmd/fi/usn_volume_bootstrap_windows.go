// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "reflect"
    "strconv"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

// Bootstrap is permitted ONLY on a completely new FI source state. No legacy
// per-root checkpoint is imported, reset or interpreted as a safe volume
// anchor. The original USN NextUSN is captured BEFORE any baseline scan.
type freshVolumeBootstrap struct {
    VolumeScopeID string `json:"volume_scope_id"`
    JournalID string `json:"journal_id"`
    OriginalNextUSN string `json:"original_next_usn"`
    QueueDir string `json:"queue_dir"`
    RootCount int `json:"root_count"`
    VerifiedBaselines int `json:"verified_baselines"`
    Initialized bool `json:"initialized"`
    CapturedNextUSN string `json:"captured_next_usn,omitempty"`
}
type freshUSNBootstrapSummary struct {
    Status string `json:"status"`
    Version string `json:"version"`
    Volumes []freshVolumeBootstrap `json:"volumes"`
}

func preflightFreshUSNVolumeBootstrap(value config.Config) error {
    if value.VersionID!=config.Version11 ||
        value.Collector.USNMode!="volume-source-v1" ||
        value.Storage.USNCaptureDir=="" ||
        value.Collector.USNCaptureMaxBytes==0 ||
        value.Collector.USNCaptureMinFreeBytes==0 ||
        value.Collector.USNCaptureEvery<=0 ||
        value.Collector.USNObservationEvery<=0 ||
        value.Collector.USNObservationMaxObjectsPerSegment<=0 {
        return errors.New("FI fresh volume bootstrap requires explicit volume-source-v1 authority")
    }
    root,err:=os.Lstat(value.Storage.USNCaptureDir)
    if err!=nil{return fmt.Errorf("secure installer must pre-create original USN queue root: %w",err)}
    if !root.IsDir() || root.Mode()&os.ModeSymlink!=0 {
        return errors.New("FI USN source custody requires a real secure directory")
    }
    queueEntries,err:=os.ReadDir(value.Storage.USNCaptureDir)
    if err!=nil{return err}
    if len(queueEntries)!=0{
        return errors.New("FI fresh volume source directory is not empty; never import or overwrite existing custody")
    }
    // Never declare a previous FI installation "fresh" just because its
    // collector service is stopped. Any retained per-root USN state is a NO GO.
    for _,root:=range value.GovernedRoots {
        scope:=configuredScopeID(root)
        candidates:=[]string{
            filepath.Join(value.Storage.StateDir,scope+"-usn.json"),
        }
        for _,file:=range candidates {
            if _,err:=os.Lstat(file);err==nil{
                return fmt.Errorf("FI legacy USN checkpoint exists at %q; fresh bootstrap refused",file)
            }else if !errors.Is(err,os.ErrNotExist){return err}
        }
    }
    // The sender must not race a fresh baseline. No preexisting finalized
    // batch, interrupted collector file or alternate FI source is imported.
    entries,err:=os.ReadDir(value.Storage.SpoolDir)
    if err==nil{
        if len(entries)!=0{
            return errors.New("FI sender spool is not empty; fresh volume bootstrap refused")
        }
    }else if !errors.Is(err,os.ErrNotExist){return err}
    return nil
}

// The original source must have the full configured free-space floor PLUS
// enough headroom to initialize and fsync source cursor files before work.
// This is intentionally independent of the configured future maximum queue
// size; subsequent batches remain bounded by the queue's own disk policy.
func verifyFreshSourceReserve(free, reserve uint64) error {
    const originalAnchorHeadroom uint64=128<<20
    if reserve==0 || free<reserve || free-reserve<originalAnchorHeadroom {
        return fmt.Errorf("FI source custody insufficient free bytes before original anchor: free=%d reserve=%d additional_initialization_headroom=%d",free,reserve,originalAnchorHeadroom)
    }
    return nil
}

// initializeFreshUSNVolumeSources establishes durable, original NTFS journal
// anchors only. No tree walk, content hash, inventory, or sender dependency
// belongs in this time-critical path. Each configured volume gets exactly one
// capture/processing/observation cursor at its current journal head. Capture
// workers then begin immediately; root inventory is a separate one-shot job.
func initializeFreshUSNVolumeSources(ctx context.Context)(freshUSNBootstrapSummary,error){
    result:=freshUSNBootstrapSummary{Status:"Rejected",
        Version:"fi-usn-volume-anchor/1",Volumes:[]freshVolumeBootstrap{}}
    if ctx==nil{return result,errors.New("FI source anchor requires context")}
    value,_,err:=config.LoadDefault()
    if err!=nil{return result,err}
    if err:=preflightFreshUSNVolumeBootstrap(value);err!=nil{return result,err}
    if err:=usn.VerifyVolumeSourceStorageIsolation(value);err!=nil{
        return result,fmt.Errorf("FI source volume storage isolation: %w",err)
    }
    free,err:=volumeSourceAvailableFreeBytes(value.Storage.USNCaptureDir)
    if err!=nil{return result,err}
    if err:=verifyFreshSourceReserve(free,value.Collector.USNCaptureMinFreeBytes);err!=nil{return result,err}
    if err:=applyConfiguredSpoolPolicy(value);err!=nil{return result,err}
    groups,_,err:=discoverLiveHostUSNSourceGroups(ctx,value.GovernedRoots)
    if err!=nil{return result,err}
    type prepared struct{
        group serviceUSNVolumeCapture
        anchors []baselineAnchor
    }
    preparedGroups:=make([]prepared,0,len(groups))
    // Validate ALL governed-root identities before creating the first queue.
    for _,group:=range groups{
        entry:=freshVolumeBootstrap{VolumeScopeID:group.CaptureScopeID,
            JournalID:group.JournalID,
            QueueDir:filepath.Join(value.Storage.USNCaptureDir,group.CaptureScopeID),
            RootCount:len(group.GovernedRoots)}
        anchors:=make([]baselineAnchor,0,1+len(group.GovernedRoots))
        // Physical volume root is the independent raw journal authority.
        // Governed roots are additional scope witnesses, not source owners.
        source,err:=captureBaselineAnchor(ctx,group.CaptureScopeID,group.RepresentativeRoot)
        if err!=nil{return result,fmt.Errorf("original physical NTFS source identity %q: %w",group.RepresentativeRoot,err)}
        if source.JournalState.JournalID!=group.JournalID ||
            !reflect.DeepEqual(source.JournalState.VolumeIdentity,group.VolumeIdentity){
            return result,fmt.Errorf("%w: source journal identity changed during physical volume bootstrap",usncapture.ErrConflict)
        }
        anchors=append(anchors,source)
        for _,root:=range group.GovernedRoots{
            anchor,err:=captureBaselineAnchor(ctx,configuredScopeID(root),root)
            if err!=nil{return result,fmt.Errorf("original source root identity %q: %w",root,err)}
            if anchor.JournalState.JournalID!=group.JournalID ||
                !reflect.DeepEqual(anchor.JournalState.VolumeIdentity,group.VolumeIdentity){
                return result,fmt.Errorf("%w: journal changed establishing source anchor",usncapture.ErrConflict)
            }
            anchors=append(anchors,anchor)
        }
        entry.OriginalNextUSN=anchors[0].JournalState.NextUSN
        preparedGroups=append(preparedGroups,prepared{group:group,anchors:anchors})
        result.Volumes=append(result.Volumes,entry)
    }
    witness:=volumeBootstrapWitness{Version:volumeBootstrapWitnessVersion,
        Volumes:make([]volumeBootstrapWitnessVolume,0,len(preparedGroups))}
    for i,p:=range preparedGroups{
        original:=p.anchors[0].JournalState
        cursor:=usncapture.Cursor{
            Version:usncapture.SchemaVersion,ScopeID:p.group.CaptureScopeID,
            JournalID:original.JournalID,VolumeIdentity:original.VolumeIdentity,
            NextUSN:original.NextUSN,
        }
        dir:=result.Volumes[i].QueueDir
        if err:=usncapture.Initialize(dir,cursor);err!=nil{
            return result,fmt.Errorf("persist original journal source cursor: %w",err)
        }
        if err:=usncapture.InitializeObservationCursor(dir,cursor);err!=nil{
            return result,fmt.Errorf("persist original independent observation cursor: %w",err)
        }
        // Exact durable readback; no inferred, post-baseline or rebased cursor.
        owner,err:=usncapture.AcquireCaptureOwner(dir)
        if err!=nil{return result,err}
        store,err:=usncapture.Open(dir,value.Collector.USNCaptureMaxBytes)
        if err!=nil{_ =owner.Close();return result,err}
        observation,err:=usncapture.OpenObservationLedger(store)
        if err!=nil{_ =owner.Close();return result,err}
        if !reflect.DeepEqual(store.CaptureCursor(),cursor) ||
            !reflect.DeepEqual(store.ProcessingCursor(),cursor)||
            !reflect.DeepEqual(observation.Cursor(),cursor){
            _ =owner.Close()
            return result,fmt.Errorf("%w: persisted original source cursor readback",usncapture.ErrConflict)
        }
        if err:=owner.Close();err!=nil{return result,err}
        result.Volumes[i].Initialized=true
        result.Volumes[i].CapturedNextUSN=cursor.NextUSN
        entry:=volumeBootstrapWitnessVolume{
            CaptureScopeID:p.group.CaptureScopeID,JournalID:original.JournalID,
            VolumeIdentity:original.VolumeIdentity,OriginalNextUSN:cursor.NextUSN,
            Roots:make([]volumeBootstrapRoot,0,1+len(p.group.GovernedRoots)),
        }
        entry.Roots=append(entry.Roots,volumeBootstrapRoot{
            Path:p.group.RepresentativeRoot,ScopeID:p.group.CaptureScopeID,
            Identity:p.anchors[0].GovernedRoot.ObjectIdentity,
        })
        for j,root:=range p.group.GovernedRoots{
            entry.Roots=append(entry.Roots,volumeBootstrapRoot{
                Path:root,ScopeID:configuredScopeID(root),
                Identity:p.anchors[j+1].GovernedRoot.ObjectIdentity,
            })
        }
        witness.Volumes=append(witness.Volumes,entry)
    }
    if err:=commitVolumeBootstrapWitness(value.Storage.USNCaptureDir,witness);err!=nil{
        return result,fmt.Errorf("publish verified ORIGINAL source anchor: %w",err)
    }
    result.Status="SourceAnchorsInitialized"
    return result,nil
}

// recoverInterruptedVolumeSourceBootstrap NEVER initializes or rebases an
// existing queue. It accepts only matching original capture, processed and
// independent observation cursors and fully verified immutable segments.
// Governed-root identity is observed NOW after the interruption; its earlier
// identity cannot be claimed from a missing prior bootstrap marker.
func recoverInterruptedVolumeSourceBootstrap(ctx context.Context,
    snapshot serviceOperationalSnapshot)(freshUSNBootstrapSummary,error){
    result:=freshUSNBootstrapSummary{Status:"Rejected",
        Version:"fi-usn-volume-anchor/1",Volumes:[]freshVolumeBootstrap{}}
    groups,_,err:=discoverLiveHostUSNSourceGroups(ctx,snapshot.GovernedRoots)
    if err!=nil{return result,err}
    witness:=volumeBootstrapWitness{Version:volumeBootstrapWitnessVersion,
        Volumes:make([]volumeBootstrapWitnessVolume,0,len(groups))}
    for _,group:=range groups{
        dir:=filepath.Join(snapshot.USNCaptureDir,group.CaptureScopeID)
        owner,err:=usncapture.AcquireCaptureOwner(dir)
        if err!=nil{return result,fmt.Errorf("recover existing original owner: %w",err)}
        store,err:=usncapture.Open(dir,snapshot.USNCaptureMaxBytes)
        if err!=nil{_ =owner.Close();return result,fmt.Errorf("read existing immutable source queue: %w",err)}
        observation,err:=usncapture.OpenObservationLedger(store)
        if err!=nil{_ =owner.Close();return result,fmt.Errorf("read original observation cursor: %w",err)}
        captured:=store.CaptureCursor()
        processed:=store.ProcessingCursor()
        observed:=observation.Cursor()
        if captured.ScopeID!=group.CaptureScopeID ||
            captured.JournalID!=group.JournalID ||
            !reflect.DeepEqual(captured.VolumeIdentity,group.VolumeIdentity) ||
            processed.NextUSN!=observed.NextUSN{
            _ =owner.Close()
            return result,fmt.Errorf("%w: interrupted original source identity or observation position differs",usncapture.ErrConflict)
        }
        current,err:=usn.QueryJournal(ctx,group.CaptureScopeID,group.RepresentativeRoot)
        if err!=nil{_ =owner.Close();return result,err}
        first,err:=strconv.ParseUint(current.FirstUSN,10,64)
        if err!=nil{_ =owner.Close();return result,err}
        next,err:=strconv.ParseUint(current.NextUSN,10,64)
        if err!=nil{_ =owner.Close();return result,err}
        capUSN,err:=strconv.ParseUint(captured.NextUSN,10,64)
        if err!=nil{_ =owner.Close();return result,err}
        lowest,err:=strconv.ParseUint(current.LowestValidUSN,10,64)
        if err!=nil{_ =owner.Close();return result,err}
        if capUSN<first||(lowest!=0&&capUSN<lowest)||capUSN>next{
            _ =owner.Close()
            return result,fmt.Errorf("%w: interrupted source cursor outside surviving NTFS journal; original state retained",usncapture.ErrGap)
        }
        if err:=owner.Close();err!=nil{return result,err}
        entry:=volumeBootstrapWitnessVolume{
            CaptureScopeID:group.CaptureScopeID,JournalID:group.JournalID,
            VolumeIdentity:group.VolumeIdentity,OriginalNextUSN:processed.NextUSN,
            RecoveredFromInterruptedCapture:true,
            Roots:make([]volumeBootstrapRoot,0,1+len(group.GovernedRoots)),
        }
        physical,err:=captureBaselineAnchor(ctx,group.CaptureScopeID,group.RepresentativeRoot)
        if err!=nil{return result,fmt.Errorf("recover physical NTFS source root %q: %w",group.RepresentativeRoot,err)}
        if physical.JournalState.JournalID!=group.JournalID ||
            !reflect.DeepEqual(physical.JournalState.VolumeIdentity,group.VolumeIdentity){
            return result,fmt.Errorf("%w: physical volume identity changed during original recovery",usncapture.ErrConflict)
        }
        entry.Roots=append(entry.Roots,volumeBootstrapRoot{
            Path:group.RepresentativeRoot,ScopeID:group.CaptureScopeID,
            Identity:physical.GovernedRoot.ObjectIdentity,
        })
        for _,root:=range group.GovernedRoots{
            identity,err:=captureBaselineAnchor(ctx,configuredScopeID(root),root)
            if err!=nil{return result,fmt.Errorf("recover CURRENT governed root %q: %w",root,err)}
            if identity.JournalState.JournalID!=group.JournalID ||
                !reflect.DeepEqual(identity.JournalState.VolumeIdentity,group.VolumeIdentity){
                return result,fmt.Errorf("%w: root identity changed during source recovery",usncapture.ErrConflict)
            }
            entry.Roots=append(entry.Roots,volumeBootstrapRoot{
                Path:root,ScopeID:configuredScopeID(root),
                Identity:identity.GovernedRoot.ObjectIdentity,
            })
        }
        witness.Volumes=append(witness.Volumes,entry)
        result.Volumes=append(result.Volumes,freshVolumeBootstrap{
            VolumeScopeID:group.CaptureScopeID,JournalID:group.JournalID,
            OriginalNextUSN:processed.NextUSN,QueueDir:dir,
            RootCount:len(group.GovernedRoots),Initialized:true,
            CapturedNextUSN:captured.NextUSN,
        })
    }
    if err:=commitVolumeBootstrapWitness(snapshot.USNCaptureDir,witness);err!=nil{
        return result,fmt.Errorf("persist recovery provenance without rebasing: %w",err)
    }
    result.Status="SourceAnchorsRecoveredFromCustody"
    return result,nil
}
