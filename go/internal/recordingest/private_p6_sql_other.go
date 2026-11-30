//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "sort"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// Other owns collector identity, directory/local principals and memberships,
// shares, ACEs and complete error projections; no facts are discarded.

 // prefetchServerBaselineNTFSObjectIdentities extends the original C1 File
 // family's deterministic NTFS lock-order protection to server-wide baseline
 // records. Other handoffs can run in parallel on independent SQL workers.
 // Without this prepass, traversal order drives identity INSERT order and
 // two concurrent Other transactions can deadlock each other.
 func (w *privateP6SQLCoordinator) prefetchServerBaselineNTFSObjectIdentities(
    ctx context.Context,rows []privateP6Record,
 )error{
    if w==nil||ctx==nil||w.tx==nil{return errors.New("FI P6 Other: missing bounded identity prefetch transaction")}
    cache,_:=ctx.Value(ntfsObjectCacheContextKey{}).(*ntfsObjectCache)
    if cache==nil{return errors.New("FI P6 Other: C1 NTFS identity prefetch cache missing")}
    byKey:=make(map[ntfsIdentityPrefetchKey]*ntfsIdentityPrefetchRequest)
    requests:=make([]*ntfsIdentityPrefetchRequest,0)
    for _,r:=range rows{
        if r.prepared.Record.RecordKind!="ServerBaselineObservation"{continue}
        var p serverBaselineObservationPayload
        if err:=decodeStrictPayload(r.prepared.Record.Payload,&p);err!=nil{
            return fmt.Errorf("FI P6 Other: signed server baseline prefetch decode: %w",err)
        }
        if err:=validateServerBaselineObservation(r.prepared.Record.ScopeID,p);err!=nil{
            return fmt.Errorf("FI P6 Other: signed server baseline prefetch validation: %w",err)
        }
        object:=p.Evidence.NTFS.ObjectIdentity
        volumeID,err:=ensureNTFSVolume(ctx,w.tx,w.sourceID,p.Evidence.NTFS.VolumeIdentity)
        if err!=nil{return fmt.Errorf("FI P6 Other: server baseline volume identity: %w",err)}
        frn,err:=canonicalNTFSIdentityNumber(object.FileReferenceNumber)
        if err!=nil{return err}
        sequence,err:=canonicalNTFSIdentityNumber(object.SequenceNumber)
        if err!=nil{return err}
        key:=ntfsIdentityPrefetchKey{volumeID:volumeID,frn:frn,sequence:sequence}
        req,found:=byKey[key]
        if !found{
            req=&ntfsIdentityPrefetchRequest{key:key,method:object.MethodVersion}
            byKey[key]=req
            requests=append(requests,req)
        }else if req.method!=object.MethodVersion{
            return errors.New("FI P6 Other: conflicting server baseline NTFS identity methods")
        }
        req.originals=append(req.originals,records.NTFSObjectIdentity{
            MethodVersion:object.MethodVersion,
            FileReferenceNumber:object.FileReferenceNumber,
            SequenceNumber:object.SequenceNumber,
        })
    }
    sort.Slice(requests,func(i,j int)bool{
        a,b:=requests[i].key,requests[j].key
        if a.volumeID!=b.volumeID{return a.volumeID<b.volumeID}
        if len(a.frn)!=len(b.frn){return len(a.frn)<len(b.frn)}
        if a.frn!=b.frn{return a.frn<b.frn}
        if len(a.sequence)!=len(b.sequence){return len(a.sequence)<len(b.sequence)}
        return a.sequence<b.sequence
    })
    for start:=0;start<len(requests);start+=ntfsIdentityPrefetchBatchRows{
        end:=start+ntfsIdentityPrefetchBatchRows
        if end>len(requests){end=len(requests)}
        if err:=prefetchNTFSObjectBatch(ctx,w.tx,cache,requests[start:end]);err!=nil{
            return fmt.Errorf("FI P6 Other: sorted server baseline identities %d-%d: %w",start+1,end,err)
        }
    }
    return nil
 }

func(w *privateP6SQLCoordinator) other(ctx context.Context,
    rows []privateP6Record,ids []int64)error{
    if len(rows)!=len(ids){return errors.New("FI P6 Other: source IDs mismatch")}
    if err:=w.prefetchServerBaselineNTFSObjectIdentities(ctx,rows);err!=nil{return err}
    for i,r:=range rows{
        if ids[i]<=0{return errors.New("FI P6 Other: missing signed source FK")}
        kind:=r.prepared.Record.RecordKind
        if kind!="CollectorIdentity"&&kind!="DirectoryPrincipalSnapshot" &&
            kind!="LocalPrincipalSnapshot"&&kind!="NTFSCollectionError" &&
            kind!="SMBShareSnapshot"&&kind!="SupportingSourceCollectionError" &&
            kind!="ServerBaselineObservation"&&kind!="ServerBaselineCollectionError"&&kind!="ServerBaselineReceipt"{
            return errors.New("FI P6 Other: unreviewed relational kind")
        }
        started:=time.Now()
        err:=ProjectSourceRecord(ctx,w.tx,w.sourceID,ids[i],r.prepared)
        elapsed:=time.Since(started)
        w.profile.Projection+=elapsed
        w.profile.OtherProjection+=elapsed
        if err!=nil{return err}
    }
    return nil
}
