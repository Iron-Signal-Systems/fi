// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "encoding/json"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strconv"

    "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// A staged-source proof is only a recovery-capable disk preflight. It does NOT
// prove current Windows kernel ACL/FILE_ID/journal state, grant FI exclusion,
// start the retired source worker, or authorize 22B installation. Store.Open
// may reconcile an already-fsynced source segment with its original cursor.
type firstReleaseStagedSourceProof struct {
    CaptureScopeID string
    SourceKind string
    OriginalNextUSN string
    DurableNextUSN string
    ProcessedNextUSN string
    ObservationNextUSN string
}

// verifyFirstReleaseStagedSources enforces source-set completeness and exact
// persisted ancestry on ALL physical NTFS volumes before a future native
// runtime can even consider activating a worker. The caller must separately
// prove live journal continuity, protected gMSA DACL and exclusive ownership.
func verifyFirstReleaseStagedSources(
    queueRoot,custodyVolumeGUID string,
    groups []serviceUSNVolumeCapture,
    currentRoots map[string]records.NTFSObjectIdentity,
    maxPendingBytes uint64,
)([]firstReleaseStagedSourceProof,error){
    if !filepath.IsAbs(queueRoot)||maxPendingBytes==0{
        return nil,errors.New("FI v1 native source preflight requires absolute custody queue and positive capacity")
    }
    if err:=verifyVolumeBootstrapServiceAuthority(queueRoot,groups,currentRoots);err!=nil{
        return nil,fmt.Errorf("FI first-release source authority: %w",err)
    }
    witness,err:=loadVolumeBootstrapWitness(queueRoot)
    if err!=nil{return nil,err}
    plans,err:=planFirstReleasePhysicalSources(groups,custodyVolumeGUID)
    if err!=nil{return nil,err}
    if len(groups)!=len(witness.Volumes)||len(groups)!=len(plans){
        return nil,fmt.Errorf("%w: FI first-release source plan and original witness differ",usncapture.ErrConflict)
    }
    allowed:=map[string]bool{volumeBootstrapWitnessFile:false}
    for _,group:=range groups{allowed[group.CaptureScopeID]=true}
    entries,err:=os.ReadDir(queueRoot)
    if err!=nil{return nil,err}
    if len(entries)!=len(allowed){
        return nil,fmt.Errorf("%w: FI source custody root has extra or missing entries",usncapture.ErrConflict)
    }
    for _,entry:=range entries{
        wantDir,found:=allowed[entry.Name()]
        if !found||entry.IsDir()!=wantDir{
            return nil,fmt.Errorf("%w: unknown or malformed original source entry %q",usncapture.ErrConflict,entry.Name())
        }
    }
    proofs:=make([]firstReleaseStagedSourceProof,0,len(groups))
    for i,group:=range groups{
        initial:=witness.Volumes[i]
        dir:=filepath.Join(queueRoot,group.CaptureScopeID)
        store,e:=usncapture.Open(dir,maxPendingBytes)
        if e!=nil{return nil,fmt.Errorf("FI first-release source %s open: %w",group.CaptureScopeID,e)}
        capture:=store.CaptureCursor()
        processed:=store.ProcessingCursor()
        if capture.ScopeID!=initial.CaptureScopeID||
            capture.JournalID!=initial.JournalID||
            capture.VolumeIdentity!=initial.VolumeIdentity{
            return nil,fmt.Errorf("%w: FI persisted source diverged from original physical volume",usncapture.ErrConflict)
        }
        originalUSN,e:=strconv.ParseUint(initial.OriginalNextUSN,10,64)
        if e!=nil{return nil,e}
        at,e:=strconv.ParseUint(capture.NextUSN,10,64)
        if e!=nil{return nil,e}
        if at<originalUSN{
            return nil,fmt.Errorf("%w: FI source checkpoint preceded the original verified bootstrap",usncapture.ErrGap)
        }
        observations,e:=usncapture.OpenObservationLedger(store)
        if e!=nil{return nil,fmt.Errorf("FI original independent observation source: %w",e)}
        if plans[i].SourceKind==firstReleaseCustodyNeedsProof{
            seed,e:=loadNativeV2SourceSeed(dir,group)
            if e!=nil{return nil,fmt.Errorf("FI physical custody volume missing native original seed: %w",e)}
            if seed.NextUSN!=initial.OriginalNextUSN{
                return nil,fmt.Errorf("%w: native custody seed rebased the original bootstrap journal",usncapture.ErrConflict)
            }
            bytes,witnessSHA,e:=store.RecoverCustodySnapshot()
            if e!=nil{return nil,fmt.Errorf("FI native original ancestry: %w",e)}
            if witnessSHA!=seed.WitnessSHA256{
                return nil,fmt.Errorf("%w: native custody witness no longer matches immutable source",usncapture.ErrCorrupt)
            }
            var state ficustody.Snapshot
            if e:=json.Unmarshal(bytes,&state);e!=nil{return nil,e}
            if state.Volume!=group.VolumeIdentity||
                state.Root!=seed.NativeDirectorySnapshot.Root{
                return nil,fmt.Errorf("%w: recovered native classifier changed protected source volume/root",usncapture.ErrConflict)
            }
            if _,e:=ficustody.NewDeferredCapture(
                group.CaptureScopeID,group.JournalID,capture.NextUSN,
                seed.WitnessSHA256,state);e!=nil{return nil,e}
        }else{
            if e:=store.VerifyUnfilteredSourceHistory();e!=nil{return nil,e}
            if _,e:=os.Lstat(filepath.Join(dir,nativeV2SeedFilename));e==nil{
                return nil,fmt.Errorf("%w: ordinary volume unexpectedly owns FI custody exclusion seed",usncapture.ErrConflict)
            }else if !errors.Is(e,os.ErrNotExist){return nil,e}
        }
        proofs=append(proofs,firstReleaseStagedSourceProof{
            CaptureScopeID:group.CaptureScopeID,
            SourceKind:plans[i].SourceKind,
            OriginalNextUSN:initial.OriginalNextUSN,
            DurableNextUSN:capture.NextUSN,
            ProcessedNextUSN:processed.NextUSN,
            ObservationNextUSN:observations.Cursor().NextUSN,
        })
    }
    return proofs,nil
}


 // verifyFirstReleaseLiveSourceContinuity binds every previously validated
 // physical source queue to its independently queried current NTFS journal.
 // The map must be populated with fresh OS observations after acquiring the
 // source owners. This function performs no journal read or mutation itself.
func verifyFirstReleaseLiveSourceContinuity(
    groups []serviceUSNVolumeCapture,
    staged []firstReleaseStagedSourceProof,
    custodyVolumeGUID string,
    live map[string]records.USNJournalState,
)error{
    if len(groups)==0||len(groups)!=len(staged)||len(groups)!=len(live){
        return fmt.Errorf("%w: FI first-release live NTFS journal set incomplete or unreviewed",usncapture.ErrConflict)
    }
    physical,err:=planFirstReleasePhysicalSources(groups,custodyVolumeGUID)
    if err!=nil{return err}
    seen:=make(map[string]bool,len(groups))
    for i,group:=range groups{
        proof:=staged[i]
        if proof.CaptureScopeID!=group.CaptureScopeID||
            proof.SourceKind!=physical[i].SourceKind||
            seen[proof.CaptureScopeID]{
            return fmt.Errorf("%w: first-release live source/queue ordering differs",usncapture.ErrConflict)
        }
        seen[proof.CaptureScopeID]=true
        journal,ok:=live[group.CaptureScopeID]
        if !ok{return fmt.Errorf("%w: physical NTFS volume has no fresh journal witness",usncapture.ErrConflict)}
        cursor:=usncapture.Cursor{
            Version:usncapture.SchemaVersion,
            ScopeID:proof.CaptureScopeID,JournalID:group.JournalID,
            VolumeIdentity:group.VolumeIdentity,NextUSN:proof.DurableNextUSN,
        }
        if err:=verifyV2NativeResumeJournal(group,cursor,journal);err!=nil{
            return fmt.Errorf("FI original source %s continuity: %w",group.CaptureScopeID,err)
        }
    }
    return nil
}
