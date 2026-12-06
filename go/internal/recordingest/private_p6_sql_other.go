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

// Other owns collector identity, directory/local principals and memberships,
// shares, ACEs and complete error projections; no facts are discarded.

 // A prepared observation owns the exact decoded and validated signed payload
 // at its original handoff index. Resolved identities never escape this SQL
 // transaction; no second decoding, validation or SQL lookup is required.
 type privateP6PreparedBaseline struct {
    payload serverBaselineObservationPayload
    scope string
    volumeID int64
    objectID int64
 }

 // prepareServerBaselineObservations extends the original C1 File
 // family's deterministic NTFS lock-order protection to server-wide baseline
 // records. Other handoffs can run in parallel on independent SQL workers.
 // Without this prepass, traversal order drives identity INSERT order and
 // two concurrent Other transactions can deadlock each other.
 func (w *privateP6SQLCoordinator) prepareServerBaselineObservations(
    ctx context.Context,rows []privateP6Record,
 )(map[int]*privateP6PreparedBaseline,error){
    if w==nil||ctx==nil||w.tx.Tx==nil{return nil,errors.New("FI P6 Other: missing bounded identity prefetch transaction")}
    needsBaselineIdentity:=false
    for _,r:=range rows {
        if r.prepared.Record.RecordKind=="ServerBaselineObservation"{needsBaselineIdentity=true;break}
    }
    if !needsBaselineIdentity{return nil,nil}
    cache,_:=ctx.Value(ntfsObjectCacheContextKey{}).(*ntfsObjectCache)
    if cache==nil{return nil,errors.New("FI P6 Other: C1 NTFS identity prefetch cache missing")}
    var inputs []ntfsIdentityPrefetchInput
    prepared:=make(map[int]*privateP6PreparedBaseline)
    for i,r:=range rows{
        if r.prepared.Record.RecordKind!="ServerBaselineObservation"{continue}
        p,err:=c1BaselinePayloadForProjection(r.prepared)
        if err!=nil{return nil,err}
        object:=p.Evidence.NTFS.ObjectIdentity
        volumeID,err:=ensureNTFSVolume(ctx,w.tx,w.sourceID,p.Evidence.NTFS.VolumeIdentity)
        if err!=nil{return nil,fmt.Errorf("FI P6 Other: server baseline volume identity: %w",err)}
        prepared[i]=&privateP6PreparedBaseline{payload:p,scope:r.prepared.Record.ScopeID,volumeID:volumeID}
        inputs=append(inputs,ntfsIdentityPrefetchInput{
            sourceID:w.sourceID,volume:p.Evidence.NTFS.VolumeIdentity,
            objects:[]records.NTFSObjectIdentity{object},
        })
    }
    if err:=prefetchNTFSIdentities(ctx,w.tx,inputs);err!=nil{
        return nil,fmt.Errorf("FI P6 Other: server baseline identity prefetch: %w",err)
    }
    // All requested identities were checked in numeric lock order. Bind
    // the exact IDs from the transaction-local cache, never from a second
    // SQL query or an assumed sequence allocation.
    for _,p:=range prepared{
        id,found,err:=cache.lookup(p.volumeID,p.payload.Evidence.NTFS.ObjectIdentity)
        if err!=nil{return nil,err}
        if !found||id<=0{return nil,errors.New("FI P6 Other: prepared server baseline identity missing")}
        p.objectID=id
    }
    return prepared,nil
 }

func(w *privateP6SQLCoordinator) other(ctx context.Context,
    rows []privateP6Record,ids []int64)error{
    if len(rows)!=len(ids){return errors.New("FI P6 Other: source IDs mismatch")}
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
    prepared,err:=w.prepareServerBaselineObservations(ctx,rows)
    if err!=nil{return err}
    // Keep the existing bounded Other transaction, source-parent binding and
    // lock-ordered identity prefetch. Only immutable observation INSERTs
    // are collected; other kinds keep their original projector behavior.
    state:=&serverBaselineObservationCopyState{}
    rowCtx:=context.WithValue(ctx,serverBaselineObservationCopyKey{},state)
    for i,r:=range rows{
        if ids[i]<=0{return errors.New("FI P6 Other: missing signed source FK")}
        kind:=r.prepared.Record.RecordKind
        if kind!="CollectorIdentity"&&kind!="DirectoryPrincipalSnapshot" &&
            kind!="LocalPrincipalSnapshot"&&kind!="NTFSCollectionError" &&
            kind!="SMBShareSnapshot"&&kind!="SupportingSourceCollectionError" &&
            kind!="ServerBaselineObservation"&&kind!="ServerBaselineCollectionError"&&kind!="ServerBaselineReceipt"{
            return errors.New("FI P6 Other: unreviewed relational kind")
        }
        var started time.Time
        if !liveTiming{started=time.Now()}
        if kind!="ServerBaselineObservation" {
            if err:=state.flush(ctx,w.tx);err!=nil{return err}
        }
        var err error
        if kind=="ServerBaselineObservation"{
            p:=prepared[i]
            if p==nil||p.scope!=r.prepared.Record.ScopeID{return errors.New("FI P6 Other: exact prepared server baseline missing")}
            err=writeResolvedServerBaselineObservation(rowCtx,w.tx,ids[i],p.scope,p.payload,p.volumeID,p.objectID)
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
    var started time.Time
    if !liveTiming{started=time.Now()}
    if err:=state.flush(ctx,w.tx);err!=nil{return err}
    if !liveTiming{
        elapsed:=time.Since(started)
        w.profile.Projection+=elapsed
        w.profile.OtherProjection+=elapsed
    }
    w.profile.ServerBaselineCopyRows+=state.copied
    w.profile.ServerBaselineCopyCalls+=state.calls
    w.profile.ServerBaselineCopyWall+=state.wall
    if state.copied>0 {
        fmt.Printf("FI C1 SERVER BASELINE COPY rows=%d calls=%d wall=%s source_parent_preserved=true same_sql_transaction=true\n",
            state.copied,state.calls,state.wall)
    }
    return nil
}

// Normal P5 produces a validated, immutable typed payload. Explicit
// standalone/replay fixtures without that proof still decode and validate
// here before resolving any SQL identities.
func c1BaselinePayloadForProjection(source SourceRecord)(serverBaselineObservationPayload,error){
    var p serverBaselineObservationPayload
    if source.Record.RecordKind!="ServerBaselineObservation"{
        return p,errors.New("FI P6 Other: invalid baseline source kind")
    }
    if proof:=source.privateC1ValidatedBaseline;proof!=nil{
        if proof.SourceVolumeScopeID!=source.Record.ScopeID{
            return p,errors.New("FI P6 Other: validated baseline scope changed")
        }
        return *proof,nil
    }
    if err:=decodeStrictPayload(source.Record.Payload,&p);err!=nil{
        return p,fmt.Errorf("FI P6 Other: signed server baseline prefetch decode: %w",err)
    }
    if err:=validateServerBaselineObservation(source.Record.ScopeID,p);err!=nil{
        return p,fmt.Errorf("FI P6 Other: signed server baseline prefetch validation: %w",err)
    }
    return p,nil
}
