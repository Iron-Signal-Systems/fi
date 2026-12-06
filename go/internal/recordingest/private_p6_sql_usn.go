//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// Decode and validate exactly once, then resolve the distinct identities
// in the same numeric order used by File and server baseline transactions.
func(w *privateP6SQLCoordinator) prepareSelectiveUSN(ctx context.Context,rows []privateP6Record,
    ids []int64)(map[int]c1PreparedSelective,error){
    prepared:=make(map[int]c1PreparedSelective)
    var inputs []ntfsIdentityPrefetchInput
    for i,r:=range rows{
        if r.prepared.Record.RecordKind!="USNSelectiveObservation"{continue}
        if ids[i]<=0{return nil,errors.New("FI P6 USN: missing selective source FK")}
        p,err:=c1SelectivePayloadForProjection(r.prepared)
        if err!=nil{return nil,err}
        objects:=[]records.NTFSObjectIdentity{p.value.RootIdentity,p.value.FileIdentity}
        if p.proof!=nil&&p.proof.observation.ParentBinding.ObjectIdentity!=nil{
            objects=append(objects,*p.proof.observation.ParentBinding.ObjectIdentity)
        }
        inputs=append(inputs,ntfsIdentityPrefetchInput{
            sourceID:w.sourceID,sourceRecordID:ids[i],volume:p.value.VolumeIdentity,objects:objects,
        })
        prepared[i]=p
    }
    if err:=prefetchNTFSIdentities(ctx,w.tx,inputs);err!=nil{return nil,err}
    return prepared,nil
}

// USN is strictly ordered, never generic unordered parallel SQL COPY.
// Existing capture-state validation, preceding-boundary and nested identity
// checks remain the source of truth.
func(w *privateP6SQLCoordinator) usn(ctx context.Context,
    rows []privateP6Record,ids []int64)error{
    if len(rows)!=len(ids){return errors.New("FI P6 USN: source IDs mismatch")}
    // Volume changes need no per-event NTFS identity UPSERT or prior header
    // visibility. Accumulate validated exact signed rows in bounded COPY,
    // within this SAME USN transaction and before its SQL commit acknowledgment.
    copyState:=&usnVolumeChangeCopyState{}
    // A selective observation's nested file is the same relational shape
    // as FileObservation, but keeps its original USN source-record FK.
    // Use a transaction-local bulk state, never a cross-generation queue.
    nested:=newFileObservationBulkState()
    startedPrepare:=time.Now()
    prepared,err:=w.prepareSelectiveUSN(ctx,rows,ids)
    elapsedPrepare:=time.Since(startedPrepare)
    w.profile.Projection+=elapsedPrepare
    w.profile.OtherProjection+=elapsedPrepare
    if err!=nil{return err}
    for i,r:=range rows{
        if ids[i]<=0{return errors.New("FI P6 USN: missing signed source FK")}
        if r.prepared.Record.RecordKind!="USNReadBoundary" &&
            r.prepared.Record.RecordKind!="USNObjectObservation" &&
            r.prepared.Record.RecordKind!="USNScopedCapture" &&
            r.prepared.Record.RecordKind!="USNVolumeHeader" &&
            r.prepared.Record.RecordKind!="USNVolumeChange" &&
            r.prepared.Record.RecordKind!="USNCustodyExclusion" &&
            r.prepared.Record.RecordKind!="USNSelectiveObservation" &&
            r.prepared.Record.RecordKind!="USNContinuityGap"{
            return errors.New("FI P6 USN: unreviewed dependent kind")
        }
        rowCtx:=ctx
        if r.prepared.Record.RecordKind=="USNSelectiveObservation"{
            rowCtx=context.WithValue(rowCtx,fileObservationBulkContextKey{},nested)
            rowCtx=context.WithValue(rowCtx,fileObservationBulkBytesContextKey{},r.prepared.RecordBytes)
        }else{
            // Preserve visibility before any other stateful USN kind.
            if err:=nested.flush(ctx,w.tx);err!=nil{return err}
        }
        if r.prepared.Record.RecordKind=="USNObjectObservation"{
            rowCtx=context.WithValue(ctx,fileObservationBulkBytesContextKey{},
                r.prepared.RecordBytes)
        }
        // Keep the established stateful USN observations ordered and visible
        // to their own subsequent SQL checks. The volume-event COPY remains
        // independent of a potentially earlier/later source header.
        if r.prepared.Record.RecordKind!="USNVolumeChange" &&
            r.prepared.Record.RecordKind!="USNVolumeHeader" &&
            r.prepared.Record.RecordKind!="USNCustodyExclusion" {
            if err:=copyState.flush(ctx,w.tx);err!=nil{return err}
        }
        started:=time.Now()
        rowCtx=context.WithValue(rowCtx,usnVolumeChangeCopyContextKey{},copyState)
        var err error
        if r.prepared.Record.RecordKind=="USNSelectiveObservation"{
            p,ok:=prepared[i]
            if !ok{return errors.New("FI P6 USN: missing prepared selective observation")}
            err=projectValidatedUSNSelectiveObservation(rowCtx,w.tx,w.sourceID,ids[i],r.prepared.Record.ScopeID,p.value,p.proof)
        }else if p:=r.prepared.privateC1ValidatedUSNHeader;p!=nil{
            if r.prepared.Record.RecordKind!="USNVolumeHeader"{return errors.New("FI P6 USN: prepared header kind mismatch")}
            err=projectValidatedUSNVolumeHeader(rowCtx,w.tx,w.sourceID,ids[i],r.prepared.Record.ScopeID,*p)
        }else if p:=r.prepared.privateC1ValidatedUSNChange;p!=nil{
            if r.prepared.Record.RecordKind!="USNVolumeChange"{return errors.New("FI P6 USN: prepared event kind mismatch")}
            err=projectValidatedUSNVolumeChange(rowCtx,w.tx,w.sourceID,ids[i],r.prepared.Record.ScopeID,*p)
        }else{
            err=ProjectSourceRecord(rowCtx,w.tx,w.sourceID,ids[i],r.prepared)
        }
        elapsed:=time.Since(started)
        w.profile.Projection+=elapsed
        w.profile.OtherProjection+=elapsed
        if err!=nil{return err}
    }
    if err:=copyState.flush(ctx,w.tx);err!=nil{return err}
    if err:=nested.flush(ctx,w.tx);err!=nil{return err}
    if copyState.committed>0 {
        fmt.Printf("FI C1 USN VOLUME CHANGE COPY rows=%d calls=%d wall=%s source_parent_preserved=true same_sql_transaction=true\n",
            copyState.committed,copyState.calls,copyState.wall)
    }
    return nil
}
