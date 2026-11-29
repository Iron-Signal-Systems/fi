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

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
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
// anchors only. No inferred historical root evidence is permitted after interruption.
// This retired pre-native initializer remains blocked by the first-release
// storage activation gate until the native protected custody seed, capture
// supervisor and signed sender admission are integrated and accepted.
// First-release v1 has ONE native initializer. The abandoned pre-native
// unfiltered queue creation must never authorize FICollector or FISender.
// Existing call sites remain pointed here until the new service supervisor
// and signed backend admission are integrated.
func initializeFreshUSNVolumeSources(ctx context.Context)(freshUSNBootstrapSummary,error){
    return initializeNativeFirstReleaseUSNVolumeSources(ctx)
}
