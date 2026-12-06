//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "os"
    "github.com/jackc/pgx/v5"
)

// Security owns the source-anchored event, scope, and field COPY.
// P6's common source ledger already inserted original source parents.
// The clone-only change to copySecurityBulk skips only duplicate parent COPY;
// audited forty-column events and child streamers remain unchanged.
func(w *privateP6SQLCoordinator) security(ctx context.Context,
    rows []privateP6Record,ids []int64)error{
    if len(rows)!=len(ids){return errors.New("FI P6 Security: source IDs mismatch")}
    // The native fi-sor SQL process uses the already-approved, frozen P4
    // Security candidate. The old disposable-clone experiment guard stays
    // unchanged for every existing benchmark/replay call.
    tune,e:=privateC1FrozenSecuritySelected(ctx)
    if e!=nil{return e}
    profile:="P3"
    if tune{profile="P4"}
    ctx,err:=withFixedSecurityBulkProfile(ctx,profile)
    if err!=nil{return err}
    if tune{ctx=withC1SecurityCOPYExperiment(ctx)}
    if ctx.Value(c1NativeFrozenSecurityContextKey{})==true{
        limits,err:=parseSecurityLiveFieldLimits(os.Getenv("FI_C1_SECURITY_FIELD_COPY_ROWS"),os.Getenv("FI_C1_SECURITY_FIELD_COPY_MIB"))
        if err!=nil{return err}
        ctx=context.WithValue(ctx,securityLiveFieldLimitsKey{},limits)
    }
    ctx=context.WithValue(ctx,privateP6SourceAlreadyInsertedKey{},true)
    pending:=make([]securityBulkRecord,len(rows))
    for i,r:=range rows{
        if r.selectedSinglePass{
            if r.singlePassSecurity==nil{return errors.New("FI P6 Security: selected event proof missing")}
            pending[i]=*r.singlePassSecurity
            if pending[i].prepared.Record.RecordKind!="WindowsSecurityEvent"{
                return errors.New("FI P6 Security: invalid pre-decoded event")
            }
        }else{
            pending[i],err=prepareSecurityBulkRecord(r.ordinal,
                r.prepared,r.prepared.RecordDigest[:])
            if err!=nil{return err}
        }
        pending[i].ordinal=r.ordinal
        pending[i].prepared=r.prepared
        pending[i].digest=r.prepared.RecordDigest[:]
        pending[i].sourceBatchID=r.sourceBatchID
        pending[i].sourceRecordID=ids[i]
    }
    // The coordinator already resolved exact signed (batch, ordinal) IDs.
    // Reuse those IDs in the same transaction instead of querying twice.
    if err=copySecurityBulkWithParents(ctx,w.tx,pending[0].sourceBatchID,pending,w.profile,ids);err!=nil{
        return err
    }
    for i:=range pending{
        if pending[i].sourceRecordID!=ids[i]{
            return errors.New("FI P6 Security: returned FK differs from original source")
        }
    }
    return nil
}
var _ pgx.Tx = privateProjectionTx{}

// The frozen native-SoR path is a different trust/selection boundary from
// the old opt-in clone experiment. Both use identical P4/COPY parameters.
func privateC1FrozenSecuritySelected(ctx context.Context)(bool,error){
    if ctx!=nil && ctx.Value(c1NativeFrozenSecurityContextKey{})==true{
        return true,nil
    }
    return privateC1Security8GiBExperiment()
}
