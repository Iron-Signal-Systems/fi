// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// processCapturedUSNVolumeGroupWithHistory makes a *single* bounded group
// publication from an ordered, already durable prefix of the raw queue. The
// Windows reader/capture thread continues independently. The group receipt
// is committed only after every privately verified output manifest becomes
// sender-visible under the same publication/rollover lock.
//
// This does not do File-ID reobservation or bypass the independent original
// custody source and governed projection facts.
func processCapturedUSNVolumeGroupWithHistory(
    ctx context.Context,
    store *usncapture.Store,
    original []usncapture.Segment,
    roots []usncapture.GovernedProcessingPlan,
    spoolDir string,
    collector spool.CollectorIdentity,
    history *usncapture.DirectoryHistoryIndex,
) (bool,error) {
    if ctx==nil || store==nil || len(original)==0 || spoolDir=="" {
        return false,errors.New("FI USN group requires durable source intervals, governed plans and spool")
    }
    if err:=ctx.Err();err!=nil{return false,err}

    // Compute all source-bound governed projections before the durable intent.
    // Any source/history error remains retryable because nothing became
    // sender-visible and neither capture nor processed cursor moved.
    expected:=make([][]usncapture.ScopedProjection,0,len(original))
    for _,seg:=range original {
        if err:=ctx.Err();err!=nil{return false,err}
        if history!=nil{
            if err:=history.AddSegment(seg);err!=nil{return false,err}
        }
        projections,err:=usncapture.BuildVolumeProjections(seg,roots)
        if err!=nil{return false,err}
        expected=append(expected,projections)
    }

    writer,err:=spool.NewDeferredWriter(spoolDir,spool.DefaultBatchSize,collector)
    if err!=nil{return false,err}
    // The intent MUST precede any private FI spool writes. If writing fails
    // afterward, do not replay until the original group is reconciled.
    if err:=store.BeginGroupedPublication(original);err!=nil{
        _=writer.Abandon()
        return false,fmt.Errorf("begin fail-closed grouped USN source publication: %w",err)
    }
    fail:=func(err error)(bool,error){
        _=writer.Abandon()
        return false,err
    }
    for index,seg:=range original {
        if err:=ctx.Err();err!=nil{return fail(err)}
        header,err:=usncapture.OriginalVolumeHeader(seg)
        if err!=nil{return fail(err)}
        if err:=writer.Append("USNVolumeHeader",seg.Batch.ScopeID,header);err!=nil{
            return fail(fmt.Errorf("USN group interval %d header: %w",index,err))
        }
        if seg.Exclusion!=nil{
            if err:=writer.Append("USNCustodyExclusion",seg.Batch.ScopeID,*seg.Exclusion);err!=nil{
                return fail(fmt.Errorf("USN group interval %d attested custody: %w",index,err))
            }
        }
        for ord,change:=range seg.Batch.Records{
            if err:=ctx.Err();err!=nil{return fail(err)}
            event:=usncapture.OriginalVolumeChangeAt(header,ord,change)
            if err:=writer.Append("USNVolumeChange",seg.Batch.ScopeID,event);err!=nil{
                return fail(fmt.Errorf("USN group interval %d original ordinal %d: %w",index,ord,err))
            }
        }
        for _,projection:=range expected[index]{
            if err:=writer.Append("USNScopedCapture",projection.GovernedScopeID,projection);err!=nil{
                return fail(fmt.Errorf("USN group interval %d governed projection: %w",index,err))
            }
        }
    }
    // Deferred Close finalizes only the private same-volume work artifacts.
    // Unlike the legacy path it does NOT disclose any manifest to the sender.
    if err:=writer.Close();err!=nil{
        return false,fmt.Errorf("finalize private grouped USN source: %w",err)
    }
    var proof usncapture.GroupedPublicationProof
    _,err=writer.PublishDeferredVerified(
        func(private []spool.FinalizedBatch) error {
            verified,verificationErr:=usncapture.VerifyGroupedVolumeSourcePublication(
                original,expected,private)
            if verificationErr==nil{proof=verified}
            return verificationErr
        },
        func(_ []spool.FinalizedBatch, published spool.PublishedGroupProof) error {
            // The sender rollover guard is held. No public-file reopen:
            // durable completion references the private verification proof.
            return store.CommitProcessedGroup(original,proof,published)
        },
    )
    if err!=nil{
        return false,fmt.Errorf("FI grouped USN source publication incomplete; reconcile original custody before replay: %w",err)
    }
    return true,nil
}
