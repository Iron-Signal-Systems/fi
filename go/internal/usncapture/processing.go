// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "context"
    "errors"
    "fmt"
    "sync"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
)

// GovernedProcessingPlan is one consumer of an already-captured NTFS volume
// stream. The same raw segment is never independently reread from Windows for
// each governed root. Historical scope proof is per-root and never shared.
type GovernedProcessingPlan struct {
    ScopeID string
    RootIdentity records.NTFSObjectIdentity
    Resolve ScopeResolver
}

// BuildVolumeProjections produces a separate source-bound projection for every
// configured root on this volume. A failure in any root prevents successful
// publication of the volume batch and advancement of its processed cursor.
// The caller must durably publish ALL outputs before CommitProcessed.
func BuildVolumeProjections(seg Segment, roots []GovernedProcessingPlan) ([]ScopedProjection,error) {
    // A physical NTFS volume may contain zero governed roots. Original
    // USN changes MUST still be published; no imaginary governed scope.
    scope,err:=VolumeCaptureScopeID(seg.Batch.VolumeIdentity)
    if err!=nil || scope!=seg.Batch.ScopeID {
        return nil,errors.New("source segment does not match a unique NTFS volume")
    }
    seen:=make(map[string]struct{},len(roots))
    projections:=make([]ScopedProjection,0,len(roots))
    for _,root:=range roots {
        if root.ScopeID=="" || root.Resolve==nil {
            return nil,errors.New("missing governed-root processing scope or resolver")
        }
        if _,ok:=seen[root.ScopeID];ok {
            return nil,fmt.Errorf("duplicate governed-root consumer %q",root.ScopeID)
        }
        seen[root.ScopeID]=struct{}{}
        selected,err:=SelectCapturedScope(seg.Batch,root.ScopeID,root.RootIdentity,root.Resolve)
        if err!=nil{return nil,fmt.Errorf("scope %s: %w",root.ScopeID,err)}
        projection,err:=BuildScopedProjection(seg,root.ScopeID,root.RootIdentity,selected)
        if err!=nil{return nil,fmt.Errorf("project scope %s: %w",root.ScopeID,err)}
        projections=append(projections,projection)
    }
    return projections,nil
}


// BuildPublicationIntervals prepares independent immutable segments after the
// caller has durably indexed their directory-history prefix in source order.
// The native historical resolver is read-only and resolves ancestry at the
// event USN, not at the current cursor. Callers with non-thread-safe custom
// resolvers must pass one worker. Result order is the original input order;
// failure returns no partial publication membership.
func BuildPublicationIntervals(ctx context.Context,segments []Segment,
    roots []GovernedProcessingPlan,workers int)([]PublicationInterval,error){
    if ctx==nil||workers<1||workers>4{return nil,errors.New("FI USN projection worker bound must be 1..4")}
    if err:=ctx.Err();err!=nil{return nil,err}
    result:=make([]PublicationInterval,len(segments))
    if len(segments)==0{return result,nil}
    if workers>len(segments){workers=len(segments)}
    failures:=make([]error,workers)
    var wg sync.WaitGroup
    for worker:=0;worker<workers;worker++{
        wg.Add(1)
        go func(slot int){
            defer wg.Done()
            for i:=slot;i<len(segments);i+=workers{
                if err:=ctx.Err();err!=nil{failures[slot]=err;return}
                projections,err:=BuildVolumeProjections(segments[i],roots)
                if err!=nil{failures[slot]=fmt.Errorf("source interval %d: %w",i,err);return}
                result[i]=PublicationInterval{Segment:segments[i],Projections:projections}
            }
        }(worker)
    }
    wg.Wait()
    if err:=ctx.Err();err!=nil{return nil,err}
    for _,err:=range failures{if err!=nil{return nil,err}}
    return result,nil
}


// BuildAdaptivePublicationIntervals shares the producer-owned controller
// across physical volumes. The caller must have durably indexed original
// history in chronological order before invoking read-only projections.
// The ordered result is evidence membership, never a scheduling barrier
// between distinct volume capture/processing lanes.
func BuildAdaptivePublicationIntervals(ctx context.Context,segments []Segment,
    roots []GovernedProcessingPlan,controller *adaptivework.Controller,
    sample adaptivework.Sample)([]PublicationInterval,error){
    return adaptivework.MapOrdered(ctx,controller,sample,segments,
        func(ctx context.Context,seg Segment)(PublicationInterval,error){
            if err:=ctx.Err();err!=nil{return PublicationInterval{},err}
            projections,err:=BuildVolumeProjections(seg,roots)
            if err!=nil{return PublicationInterval{},err}
            return PublicationInterval{Segment:seg,Projections:projections},nil
        })
}
