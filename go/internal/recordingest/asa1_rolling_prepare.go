//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "bufio"
    "context"
    "errors"
    "fmt"
    "io"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// ASA-1 preparation consumes original signed bytes through the existing
// typed P5 preparer. Keep stable batch and ordinal identity, not a
// fabricated generation or a transport-session sequence. A SQL worker
// may attach its exact canonical source_batch_id after ledger admission.
// No mutation of the prepared record or its referenced raw/typed bytes.
type rollingPreparedRecord struct{
    ordinal int64
    family privateP6Family
    source SourceRecord
    selectedSinglePass bool
    security *securityBulkRecord
}

func rollingPreparedFromLine(line privateParallelLine,ordinal int64)(rollingPreparedRecord,error){
    if line.readErr!=nil{return rollingPreparedRecord{},line.readErr}
    if line.prepareErr!=nil{return rollingPreparedRecord{},line.prepareErr}
    if ordinal<1||line.ordinal!=ordinal||len(line.raw)==0||
        line.source.RecordBytes!=len(line.raw)||
        len(line.source.RawRecordBytes)!=len(line.raw)||
        line.source.Record.RecordKind!=line.headerKind||
        line.source.Record.Version!=SpoolRecordVersion||
        line.source.Record.ScopeID==""{
        return rollingPreparedRecord{},errors.New("ASA-1 preparation: signed ordinal or prepared record mismatch")
    }
    if err:=asa1NativeKindAdmission(line.headerKind);err!=nil{return rollingPreparedRecord{},err}
    family,err:=privateP6KindFamily(line.headerKind)
    if err!=nil{return rollingPreparedRecord{},err}
    // If the legacy header-first path did not select the single-pass
    // Security decoder, prepare the typed event once here, before A or B.
    // The P6 writer consumes this same immutable payload.
    proof:=privateP6SecurityProof(&line)
    selected:=line.selected
    if line.headerKind=="WindowsSecurityEvent"&&proof==nil{
        p,err:=prepareSecurityBulkRecord(ordinal,line.source,line.source.RecordDigest[:])
        if err!=nil{return rollingPreparedRecord{},err}
        proof=&p;selected=true
    }
    // Native coverage fallback shares its validated typed value with A.
    if line.headerKind=="WindowsSecurityCoverage" && line.source.PrivateFamilyP3Coverage==nil {
        var v records.WindowsSecurityCoverageObservation
        if err:=decodeStrictPayload(line.source.Record.Payload,&v);err!=nil{return rollingPreparedRecord{},err}
        if err:=records.ValidateWindowsSecurityCoverageObservation(v);err!=nil{return rollingPreparedRecord{},err}
        at,err:=parseRFC3339(v.ObservedAt,"windows_security_coverage.observed_at")
        if err!=nil{return rollingPreparedRecord{},err}
        line.source.PrivateFamilyP3Coverage=&privateFamilyP3CoverageValue{value:v,observedAt:at}
    }
    if line.headerKind=="WindowsSecurityContinuityGap" {
        var v records.WindowsSecurityContinuityGapObservation
        if err:=decodeStrictPayload(line.source.Record.Payload,&v);err!=nil{return rollingPreparedRecord{},err}
        if err:=records.ValidateWindowsSecurityContinuityGapObservation(v);err!=nil{return rollingPreparedRecord{},err}
        line.source.privateASA1SecurityGap=&v
    }
    if err:=prepareASA1Support(&line.source);err!=nil{return rollingPreparedRecord{},err}
    return rollingPreparedRecord{ordinal:ordinal,family:family,source:line.source,selectedSinglePass:selected,security:proof},nil
}

// Use the original five-family row contract only after a durable exact
// batch ledger has assigned the source identity. This helper is not that
// ledger or SQL admission; no record is written by preparation.
func(r rollingPreparedRecord)bindSQLIdentity(batchIndex int,sqlBatchID int64)(privateP6Record,error){
    out:=privateP6Record{signedBatchIndex:batchIndex,sourceBatchID:sqlBatchID,ordinal:r.ordinal,prepared:r.source,selectedSinglePass:r.selectedSinglePass,singlePassSecurity:r.security}
    if !out.valid(){return privateP6Record{},errors.New("ASA-1 preparation: exact source batch SQL identity required")}
    return out,nil
}

type rollingPreparationResult struct{
    Ready generationrecorder.RollingReadyEntry
    Records,Bytes int64
    Families [privateP6FamilyCount]int64
}

// prepareRollingBatch uses one shared P5 process-wide pool and one source
// reader for the admitted batch. Existing header-first parser, typed
// validators, bounded P5 credits and worker queues remain authoritative.
// A begin callback sees exact original evidence before the first record;
// per-record callback receives provisional prepared work, not B proof.
// The final result is returned ONLY after original custody stream digest
// and counts pass. Neither callback may publish acceptance or reclaim.
// A future SQL/independent B coordinator owns transactional completion,
// exact dependency eligibility and partial-work reconciliation.
func prepareRollingBatch(ctx context.Context,pool *privateP5Pool,q *generationrecorder.RollingReadyQueue,name,custodyRoot string,config generationrecorder.Config,begin func(generationrecorder.RollingPreparedInput)error,deliver func(rollingPreparedRecord)error)(rollingPreparationResult,error){
    var result rollingPreparationResult
    if ctx==nil||pool==nil||q==nil||begin==nil||deliver==nil{return result,errors.New("ASA-1 preparation: incomplete batch input")}
    err:=q.ConsumeOriginal(name,custodyRoot,config,func(input generationrecorder.RollingPreparedInput,r io.Reader)error{
        if err:=ctx.Err();err!=nil{return err}
        if err:=begin(input);err!=nil{return err}
        counts,err:=prepareRollingTypedStream(ctx,pool,r,int64(input.Manifest.RecordCount),input.Manifest.DataBytes,c1SoRLocalBenchmarkedPrepare(),deliver)
        if err!=nil{return err}
        result=counts
        result.Ready=input.Ready
        return nil
    })
    if err!=nil{return rollingPreparationResult{},err}
    return result,nil
}

// Kept separate from filesystem admission for deterministic stream tests.
// No per-batch preparation worker creation: the owner supplies the pool.
func prepareRollingTypedStream(ctx context.Context,pool *privateP5Pool,r io.Reader,expectedRecords,expectedBytes int64,prepare privateHeaderPrepareFunc,deliver func(rollingPreparedRecord)error)(rollingPreparationResult,error){
    var result rollingPreparationResult
    if ctx==nil||pool==nil||r==nil||expectedRecords<1||expectedBytes<expectedRecords||prepare==nil||deliver==nil{return result,errors.New("ASA-1 preparation: invalid typed stream")}
    consumerCtx,cancel:=context.WithCancel(ctx)
    stream,err:=pool.newStream(consumerCtx,bufio.NewReaderSize(r,128<<10),prepare)
    if err!=nil{cancel();return result,err}
    defer func(){cancel();stream.Close()}()
    for{
        if err=ctx.Err();err!=nil{return rollingPreparationResult{},err}
        line,ok:=stream.Next()
        if !ok{break}
        if result.Records>=expectedRecords||int64(len(line.raw))>expectedBytes-result.Bytes{
            return rollingPreparationResult{},errors.New("ASA-1 preparation: source exceeds exact manifest totals")
        }
        record,err:=rollingPreparedFromLine(line,result.Records+1)
        if err!=nil{return rollingPreparationResult{},fmt.Errorf("ASA-1 preparation ordinal %d: %w",result.Records+1,err)}
        if err=deliver(record);err!=nil{return rollingPreparationResult{},err}
        result.Records++
        result.Bytes+=int64(len(line.raw))
        result.Families[record.family]++
    }
    if err=ctx.Err();err!=nil{return rollingPreparationResult{},err}
    if result.Records!=expectedRecords||result.Bytes!=expectedBytes{return rollingPreparationResult{},errors.New("ASA-1 preparation: incomplete exact manifest totals")}
    return result,nil
}

// Native rolling admission is deliberately narrower than historical
// generation replay. Every admitted kind has a dedicated typed B proof.
// Old stateful read/object pairs must retain their original generation
// dependency context; never reinterpret them as modern volume captures.
func asa1NativeKindAdmission(kind string)error{
    switch kind{
    case "CollectorIdentity","DirectoryPrincipalSnapshot","LocalPrincipalSnapshot","SMBShareSnapshot",
        "NTFSCollectionError","SupportingSourceCollectionError","FileObservation",
        "USNContinuityGap","USNScopedCapture","USNCustodyExclusion","USNVolumeHeader","USNVolumeChange","USNSelectiveObservation",
        "ServerBaselineObservation","ServerBaselineCollectionError","ServerBaselineReceipt",
        "WindowsSecurityEvent","WindowsSecurityCoverage","WindowsSecurityContinuityGap":
        return nil
    case "USNReadBoundary","USNObjectObservation":
        return errors.New("ASA-1: legacy stateful USN requires native capture adaptation")
    default:
        return fmt.Errorf("ASA-1: no reviewed native typed proof for %q",kind)
    }
}
