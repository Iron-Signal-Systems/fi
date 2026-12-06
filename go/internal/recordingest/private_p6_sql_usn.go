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
    "github.com/jackc/pgx/v5"
)

// Decode and validate exactly once, then resolve the distinct identities
// in the same numeric order used by File and server baseline transactions.
func(w *privateP6SQLCoordinator) prepareUSNIdentities(ctx context.Context,rows []privateP6Record,
    ids []int64)(map[int]c1PreparedSelective,map[int]usnScopedCapturePayload,error){
    prepared:=make(map[int]c1PreparedSelective)
    scoped:=make(map[int]usnScopedCapturePayload)
    var inputs []ntfsIdentityPrefetchInput
    for i,r:=range rows{
        if r.prepared.Record.RecordKind=="USNScopedCapture"{
            if ids[i]<=0{return nil,nil,errors.New("FI P6 USN: missing scoped source FK")}
            v,err:=c1ScopedPayloadForProjection(r.prepared)
            if err!=nil{return nil,nil,err}
            scoped[i]=v
            inputs=append(inputs,scopedUSNIdentityInput(w.sourceID,ids[i],v))
            continue
        }
        if r.prepared.Record.RecordKind!="USNSelectiveObservation"{continue}
        if ids[i]<=0{return nil,nil,errors.New("FI P6 USN: missing selective source FK")}
        p,err:=c1SelectivePayloadForProjection(r.prepared)
        if err!=nil{return nil,nil,err}
        objects:=[]records.NTFSObjectIdentity{p.value.RootIdentity,p.value.FileIdentity}
        if p.proof!=nil&&p.proof.observation.ParentBinding.ObjectIdentity!=nil{
            objects=append(objects,*p.proof.observation.ParentBinding.ObjectIdentity)
        }
        inputs=append(inputs,ntfsIdentityPrefetchInput{
            sourceID:w.sourceID,sourceRecordID:ids[i],volume:p.value.VolumeIdentity,objects:objects,
        })
        prepared[i]=p
    }
    // All captures and selective outcomes in this bounded handoff acquire
    // their identity keys in the same numeric SQL order as File/Other.
    // Raw volume changes are not added to this identity work.
    if err:=prefetchNTFSIdentities(ctx,w.tx,inputs);err!=nil{return nil,nil,err}
    return prepared,scoped,nil
}

// USN is strictly ordered, never generic unordered parallel SQL COPY.
// Existing capture-state validation, preceding-boundary and nested identity
// checks remain the source of truth.
func(w *privateP6SQLCoordinator) usn(ctx context.Context,
    rows []privateP6Record,ids []int64)error{
    if len(rows)!=len(ids){return errors.New("FI P6 USN: source IDs mismatch")}
    // Live SQL reports the complete module interval, including buffer
    // drains and identity prefetch. Preserve historical clone timings.
    liveTiming:=w.tx.canonicalDirect&&w.tx.schema=="fi"
    if liveTiming{
        started:=time.Now()
        defer func(){
            elapsed:=time.Since(started)
            w.profile.Projection+=elapsed
            w.profile.OtherProjection+=elapsed
        }()
    }
    // Volume changes need no per-event NTFS identity UPSERT or prior header
    // visibility. Accumulate validated exact signed rows in bounded COPY,
    // within this SAME USN transaction and before its SQL commit acknowledgment.
    copyState:=&usnVolumeChangeCopyState{}
    if w.tx.canonicalDirect&&w.tx.schema=="fi"&&ctx.Value(normalizedUSNProjectionKey{})==nil{
        enabled,err:=c1NormalizedUSNLayout(ctx,w.tx.Tx)
        if err!=nil{return err}
        if enabled{ctx=context.WithValue(ctx,normalizedUSNProjectionKey{},&normalizedUSNProjection{store:normalizedUSNCanonical})}
    }
    if p,ok:=ctx.Value(normalizedUSNProjectionKey{}).(*normalizedUSNProjection);ok&&p!=nil{
        if !w.tx.canonicalDirect||w.tx.schema!="fi"||p.store!=normalizedUSNCanonical{return errors.New("normalized USN projection requires canonical transaction")}
        // The ordinary projector wrapper intentionally rejects temporary
        // DDL/COPY. Only these two fixed normalized writer callbacks may
        // use the underlying canonical transaction; no arbitrary SQL escapes.
        copyState.normalized=func(c context.Context,_ pgx.Tx,rows []usnVolumeChangeCopyRow)(int64,error){
            return p.raw(c,w.tx.Tx,rows)
        }
        ctx=context.WithValue(ctx,scopedUSNNormalizedProjectorKey{},scopedUSNNormalizedProjector(
            func(c context.Context,_ pgx.Tx,source string,rows []scopedUSNProjection,volumes []int64)error{
                return p.scoped(c,w.tx.Tx,source,rows,volumes)
            }))
    }
    // Every row belongs to the same SQL transaction and COPY owner.
    // Bind that immutable context association once per handoff rather
    // than allocating a new context for each raw USN event.
    ctx=context.WithValue(ctx,usnVolumeChangeCopyContextKey{},copyState)
    // A selective observation's nested file is the same relational shape
    // as FileObservation, but keeps its original USN source-record FK.
    // Use a transaction-local bulk state, never a cross-generation queue.
    nested:=newFileObservationBulkState()
    var startedPrepare time.Time
    if !liveTiming{startedPrepare=time.Now()}
    prepared,scoped,err:=w.prepareUSNIdentities(ctx,rows,ids)
    if !liveTiming{
        elapsedPrepare:=time.Since(startedPrepare)
        w.profile.Projection+=elapsedPrepare
        w.profile.OtherProjection+=elapsedPrepare
    }
    if err!=nil{return err}
    // Preserve the historical clone and noncanonical projector paths.
    bulkEnabled:=w.tx.canonicalDirect&&w.tx.schema=="fi"
    var limits c1SelectiveBulkLimits
    if bulkEnabled{
        limits,err=c1SelectiveLimits()
        if err!=nil{return err}
    }
    // Modern source facts have no scoped-to-raw SQL dependency. A
    // mixed legacy/selective handoff retains its original order.
    modernOnly:=bulkEnabled
    if modernOnly{
        for _,r:=range rows{
            switch r.prepared.Record.RecordKind{
            case "USNScopedCapture","USNVolumeHeader","USNVolumeChange","USNCustodyExclusion":
            default:modernOnly=false
            }
        }
    }
    var metadata *usnMetadataCopyState
    if modernOnly{
        metadata=&usnMetadataCopyState{}
        ctx=context.WithValue(ctx,usnMetadataCopyContextKey{},metadata)
    }
    scopedGrouped:=modernOnly&&len(scoped)>0
    if scopedGrouped{
        captures:=make([]scopedUSNProjection,0,len(scoped))
        for i,r:=range rows{
            if v,ok:=scoped[i];ok{
                captures=append(captures,scopedUSNProjection{sourceRecordID:ids[i],scopeID:r.prepared.Record.ScopeID,value:v})
            }
        }
        if err:=projectValidatedUSNScopedCaptures(ctx,w.tx,w.sourceID,captures);err!=nil{return err}
    }
    var pending []c1SelectiveBulkItem
    pendingBytes,pendingTriggers:=0,0
    var bulkCalls,bulkRows int
    var bulkWall time.Duration
    flushSelective:=func()error{
        if len(pending)==0{return nil}
        started:=time.Now()
        if err:=c1ProjectSelectiveBulkWithLimits(ctx,w.tx,w.sourceID,pending,nested,limits);err!=nil{return err}
        elapsed:=time.Since(started)
        bulkWall+=elapsed
        if !liveTiming{w.profile.Projection+=elapsed;w.profile.OtherProjection+=elapsed}
        bulkCalls++
        bulkRows+=len(pending)
        clear(pending)
        pending=pending[:0]
        pendingBytes,pendingTriggers=0,0
        return nil
    }
    for i,r:=range rows{
        if ids[i]<=0{return errors.New("FI P6 USN: missing signed source FK")}
        if scopedGrouped&&r.prepared.Record.RecordKind=="USNScopedCapture"{continue}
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
        if bulkEnabled&&r.prepared.Record.RecordKind=="USNSelectiveObservation"&&
            r.prepared.RecordBytes<=limits.signedBytes{
            p,ok:=prepared[i]
            if !ok{return errors.New("FI P6 USN: missing prepared selective observation")}
            if err:=copyState.flush(ctx,w.tx);err!=nil{return err}
            // Size independently by observations, signed bytes, and
            // trigger cardinality. Encoded SQL parameters are checked
            // separately before executing the group.
            if limits.full(len(pending),pendingBytes,pendingTriggers,r.prepared.RecordBytes,len(p.value.TriggerUSNs)){
                if err:=flushSelective();err!=nil{return err}
            }
            pending=append(pending,c1SelectiveBulkItem{id:ids[i],scope:r.prepared.Record.ScopeID,
                prepared:p,bytes:r.prepared.RecordBytes})
            pendingBytes+=r.prepared.RecordBytes
            pendingTriggers+=len(p.value.TriggerUSNs)
            continue
        }
        // A different kind or oversized singleton retains the original
        // transaction-visible ordering and projector behavior.
        if err:=flushSelective();err!=nil{return err}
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
        var started time.Time
        if !liveTiming{started=time.Now()}
        var err error
        if r.prepared.Record.RecordKind=="USNSelectiveObservation"{
            p,ok:=prepared[i]
            if !ok{return errors.New("FI P6 USN: missing prepared selective observation")}
            err=projectValidatedUSNSelectiveObservation(rowCtx,w.tx,w.sourceID,ids[i],r.prepared.Record.ScopeID,p.value,p.proof)
        }else if r.prepared.Record.RecordKind=="USNScopedCapture"{
            v,ok:=scoped[i]
            if !ok{return errors.New("FI P6 USN: missing prepared scoped capture")}
            err=projectValidatedUSNScopedCapture(rowCtx,w.tx,w.sourceID,ids[i],r.prepared.Record.ScopeID,v)
        }else if p:=r.prepared.privateC1ValidatedUSNHeader;p!=nil{
            if r.prepared.Record.RecordKind!="USNVolumeHeader"{return errors.New("FI P6 USN: prepared header kind mismatch")}
            err=projectValidatedUSNVolumeHeader(rowCtx,w.tx,w.sourceID,ids[i],r.prepared.Record.ScopeID,*p)
        }else if p:=r.prepared.privateC1ValidatedUSNChange;p!=nil{
            if r.prepared.Record.RecordKind!="USNVolumeChange"{return errors.New("FI P6 USN: prepared event kind mismatch")}
            err=projectNativeUSNVolumeChange(rowCtx,w.tx,w.sourceID,ids[i],r.prepared.Record.ScopeID,*p)
        }else{
            err=ProjectSourceRecord(rowCtx,w.tx,w.sourceID,ids[i],r.prepared)
        }
        if !liveTiming{
            elapsed:=time.Since(started)
            w.profile.Projection+=elapsed
            w.profile.OtherProjection+=elapsed
        }
        if err!=nil{return err}
    }
    if err:=copyState.flush(ctx,w.tx);err!=nil{return err}
    if metadata!=nil{
        if err:=metadata.flush(ctx,w.tx,true);err!=nil{return err}
        if err:=metadata.flush(ctx,w.tx,false);err!=nil{return err}
    }
    if err:=flushSelective();err!=nil{return err}
    if err:=nested.flush(ctx,w.tx);err!=nil{return err}
    if bulkCalls>0{
        fmt.Printf("FI C1 USN SELECTIVE BULK rows=%d groups=%d wall=%s max_rows=%d max_signed_bytes=%d max_parameter_bytes=%d max_triggers=%d exact_header_and_multiplicity=true same_sql_transaction=true\n",
            bulkRows,bulkCalls,bulkWall,limits.rows,limits.signedBytes,limits.parameterBytes,limits.triggers)
    }
    if copyState.committed>0 {
        fmt.Printf("FI C1 USN VOLUME CHANGE COPY rows=%d calls=%d wall=%s source_parent_preserved=true same_sql_transaction=true\n",
            copyState.committed,copyState.calls,copyState.wall)
    }
    return nil
}
