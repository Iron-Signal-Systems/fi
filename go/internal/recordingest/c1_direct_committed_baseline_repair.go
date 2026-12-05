//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// OPERATOR-ONLY, exact-generation, insert-only repair of interrupted C1
// ServerBaselineObservation/ServerBaselineCollectionError typed projections.
// Original immutable source/receiver custody is neither replaced nor replayed.
// Accepted is NEVER written here; the independently verified journal-only
// recovery remains a separate, explicitly approved command.
package recordingest

import (
    "bufio"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"
    "os"
    "sort"

    "github.com/jackc/pgx/v5"
)

const c1BaselineRepairAuditChunk = 256
const c1BaselineRepairWriteChunk = 128
const c1BaselineRepairMaxMissing = 131072
const c1BaselineRepairMaxMissingRawBytes int64 = 256 << 20
const c1BaselineRepairMaxRecordBytes = 256 << 20

type C1DirectBaselineRepairReport struct {
    SourceID string
    GenerationID string
    SignedBatches int
    SignedRecords int64
    PreviouslyMissing int64
    TypedInserted int64
    AcceptedEvents int64
}

type c1BaselineRepairRow struct {
    record privateP6Record
    sourceRecordID int64
}

// Reading authenticated input must remain bounded even if a cache inode
// unexpectedly loses its LF delimiters. ReadBytes would allocate the entire
// corrupt batch before noticing a limit; ReadSlice enforces it incrementally.
func c1ReadBoundedSignedRecord(reader *bufio.Reader)([]byte,error){
    if reader==nil{return nil,errors.New("FI C1 typed repair: missing bounded signed reader")}
    raw:=make([]byte,0,4096)
    for{
        piece,err:=reader.ReadSlice('\n')
        if len(piece)>c1BaselineRepairMaxRecordBytes-len(raw){
            return nil,errors.New("FI C1 typed repair: signed record exceeds 256 MiB")
        }
        raw=append(raw,piece...)
        if err==nil{return raw,nil}
        if errors.Is(err,bufio.ErrBufferFull){continue}
        if errors.Is(err,io.EOF){
            if len(raw)==0{return nil,io.EOF}
            return nil,errors.New("FI C1 typed repair: signed record missing LF framing")
        }
        return nil,err
    }
}

func c1RepairableBaselineKind(kind string)bool {
    return kind=="ServerBaselineObservation"||kind=="ServerBaselineCollectionError"
}

// Every signed batch, ordinal, original raw SHA-256, stored source digest,
// signed timestamp, record kind, and typed-root status is verified before the
// first INSERT. The incomplete SQL rows are the ONLY records admitted for
// typed-only repair; no rewrite or fallback to Windows sender is permitted.
func RepairC1DirectCommittedServerBaseline(ctx context.Context,c C1SoRLocalConfig,
    g *PreparedGeneration)(C1DirectBaselineRepairReport,error){
    return repairC1DirectCommittedTyped(ctx,c,g,false)
}

// Only the four v1 volume-source kinds are permitted by the separate USN
// recovery authorization. A completed source ledger is mandatory.
func c1USNRepairRank(kind string)int{
    switch kind{
    case "USNVolumeHeader":return 1
    case "USNVolumeChange":return 2
    case "USNCustodyExclusion":return 3
    case "USNSelectiveObservation":return 4
    default:return 0
    }
}
func RepairC1DirectCommittedUSN(ctx context.Context,c C1SoRLocalConfig,
    g *PreparedGeneration)(C1DirectBaselineRepairReport,error){
    return repairC1DirectCommittedTyped(ctx,c,g,true)
}

func repairC1DirectCommittedTyped(ctx context.Context,c C1SoRLocalConfig,
    g *PreparedGeneration,usn bool)(C1DirectBaselineRepairReport,error){
    var result C1DirectBaselineRepairReport
    if ctx==nil||g==nil||c.AllowReplay||c.Custody.BenchmarkClone||
        c.Custody.ReceiverVerifiedCacheRoot==""||
        c.Custody.VerifiedCacheRoot!="" {
        return result,errors.New("FI C1 typed repair: exact receiver-authenticated signed source required")
    }
    // Same session lock as normal READY admission, not a separate
    // repair-only lock. Hold ownership through audit and all inserts.
    owner:=&C1SoRService{DSN:c.WorkerDSN}
    if err:=owner.acquirePendingSessionLock(ctx);err!=nil{return result,err}
    defer owner.pendingSession.Close(context.Background())
    plan,audit,err:=c1DirectCommittedRecoverySourcePlan(ctx,c,g,false)
    if err!=nil{return result,fmt.Errorf("FI C1 typed repair: signed ledger preflight: %w",err)}
    result.SourceID,result.GenerationID=audit.SourceID,audit.GenerationID
    result.SignedBatches,result.SignedRecords=audit.SignedBatches,audit.SignedRecords
    result.AcceptedEvents=audit.AcceptedEvents

    conn,_,err:=openC1SoRLocalSQL(ctx,c.WorkerDSN,"")
    if err!=nil{return result,err}
    defer conn.Close(context.Background())

    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
    if err!=nil{return result,err}
    // Read-only audit MUST finish before any mutation. Keep only originally
    // missing typed records; no source/typed SQL IDs or bytes are synthesized.
    missing:=make([]c1BaselineRepairRow,0,4096)
    var missingBytes int64
    var scanned int64
    auditRows:=func(rows []privateP6Record)error{
        if len(rows)==0{return nil}
        states,e:=c1AuditCommittedRowStates(ctx,tx,rows,"fi")
        if e!=nil{return fmt.Errorf("FI C1 typed repair: signed row audit: %w",e)}
        for i,state:=range states{
            if !state.ParentCommitted||state.SourceRecordID<=0{
                return errors.New("FI C1 typed repair: source ledger is not completely committed")
            }
            if state.TypedRootCommitted{continue}
            row:=rows[i]
            if (!usn&&!c1RepairableBaselineKind(row.prepared.Record.RecordKind))||
                (usn&&c1USNRepairRank(row.prepared.Record.RecordKind)==0){
                return fmt.Errorf("FI C1 typed repair: missing kind %s outside explicit repair authorization",
                    row.prepared.Record.RecordKind)
            }
            if len(missing)>=c1BaselineRepairMaxMissing||
                int64(len(row.prepared.RawRecordBytes))>c1BaselineRepairMaxMissingRawBytes-missingBytes{
                return errors.New("FI C1 typed repair: bounded missing-record memory capacity exceeded")
            }
            missingBytes+=int64(len(row.prepared.RawRecordBytes))
            missing=append(missing,c1BaselineRepairRow{record:row,sourceRecordID:state.SourceRecordID})
        }
        return nil
    }
    for i,b:=range g.Batches{
        if err=ctx.Err();err!=nil{break}
        if b.DataPath==""||b.Manifest.RecordCount<=0||b.Manifest.DataBytes<=0||
            i>=len(plan.SQLIDs)||plan.SQLIDs[i]<=0{
            err=errors.New("FI C1 typed repair: incomplete signed batch identity")
            break
        }
        var info os.FileInfo
        info,err=os.Lstat(b.DataPath)
        if err!=nil{break}
        if !info.Mode().IsRegular()||info.Size()!=b.Manifest.DataBytes{
            err=fmt.Errorf("FI C1 typed repair: signed batch %d is not a regular exact-size file",i)
            break
        }
        var f *os.File
        f,err=os.Open(b.DataPath)
        if err!=nil{break}
        reader:=bufio.NewReaderSize(f,128<<10)
        digest:=sha256.New()
        rows:=make([]privateP6Record,0,c1BaselineRepairAuditChunk)
        var count,byteCount int64
        for{
            var raw []byte
            var readErr error
            raw,readErr=c1ReadBoundedSignedRecord(reader)
            if errors.Is(readErr,io.EOF)&&len(raw)==0{break}
            if readErr!=nil{
                err=fmt.Errorf("FI C1 typed repair: unterminated or unreadable signed record batch=%d: %w",i,readErr)
                break
            }
            if len(raw)==0||raw[len(raw)-1]!='\n'||len(raw)>c1BaselineRepairMaxRecordBytes{
                err=errors.New("FI C1 typed repair: unbounded or unterminated signed source record")
                break
            }
            _,_=digest.Write(raw)
            count++
            byteCount+=int64(len(raw))
            if count>int64(b.Manifest.RecordCount)||byteCount>b.Manifest.DataBytes{
                err=errors.New("FI C1 typed repair: source exceeded signed batch counts or bytes")
                break
            }
            var prepared SourceRecord
            prepared,err=PrepareSourceRecord(raw)
            if err!=nil{break}
            rows=append(rows,privateP6Record{
                signedBatchIndex:i,sourceBatchID:plan.SQLIDs[i],ordinal:count,prepared:prepared,
            })
            if len(rows)==c1BaselineRepairAuditChunk{
                err=auditRows(rows)
                if err!=nil{break}
                rows=make([]privateP6Record,0,c1BaselineRepairAuditChunk)
            }
        }
        closeErr:=f.Close()
        if err==nil{err=closeErr}
        if err!=nil{break}
        if err=auditRows(rows);err!=nil{break}
        if count!=int64(b.Manifest.RecordCount)||byteCount!=b.Manifest.DataBytes||
            hex.EncodeToString(digest.Sum(nil))!=b.Manifest.DataSHA256{
            err=fmt.Errorf("FI C1 typed repair: signed batch %d SHA/count/byte proof mismatch",i)
            break
        }
        scanned+=count
    }
    if err==nil&&scanned!=audit.SignedRecords{
        err=fmt.Errorf("FI C1 typed repair: original signed source rows %d != %d",scanned,audit.SignedRecords)
    }
    if err!=nil{
        _=tx.Rollback(context.Background())
        return result,err
    }
    if err=tx.Commit(ctx);err!=nil{return result,err}
    result.PreviouslyMissing=int64(len(missing))
    if usn{
        // Original header/events must exist before dependent observations.
        // Keep original signed order within each kind and never rewrite parents.
        sort.SliceStable(missing,func(i,j int)bool{
            return c1USNRepairRank(missing[i].record.prepared.Record.RecordKind)<c1USNRepairRank(missing[j].record.prepared.Record.RecordKind)
        })
    }

    // Project ONLY the explicitly authorized missing typed children. No source_record,
    // source_batch, recorded_generation, journal or custody row is written.
    // Each bounded transaction is fully rolled back on projection error.
    // An uncertain COMMIT is fatal and is never retried automatically.
    for start:=0;start<len(missing);start+=c1BaselineRepairWriteChunk{
        if err=owner.pendingLockHealthy(ctx);err!=nil{return result,err}
        end:=start+c1BaselineRepairWriteChunk
        if end>len(missing){end=len(missing)}
        writeTx,e:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.ReadCommitted})
        if e!=nil{return result,e}
        for _,item:=range missing[start:end]{
            var notCommitted bool
            switch item.record.prepared.Record.RecordKind{
            case "ServerBaselineObservation":
                e=writeTx.QueryRow(ctx,`SELECT NOT EXISTS (
                    SELECT 1 FROM fi.server_baseline_observation WHERE source_record_id=$1)`,
                    item.sourceRecordID).Scan(&notCommitted)
            case "ServerBaselineCollectionError":
                e=writeTx.QueryRow(ctx,`SELECT NOT EXISTS (
                    SELECT 1 FROM fi.server_baseline_collection_error WHERE source_record_id=$1)`,
                    item.sourceRecordID).Scan(&notCommitted)
            case "USNVolumeHeader":
                if !usn{e=errors.New("FI C1 typed repair: USN mode required");break}
                e=writeTx.QueryRow(ctx,`SELECT NOT EXISTS (
                    SELECT 1 FROM fi.usn_volume_header WHERE source_record_id=$1)`,
                    item.sourceRecordID).Scan(&notCommitted)
            case "USNVolumeChange":
                if !usn{e=errors.New("FI C1 typed repair: USN mode required");break}
                e=writeTx.QueryRow(ctx,`SELECT NOT EXISTS (
                    SELECT 1 FROM fi.usn_volume_change WHERE source_record_id=$1)`,
                    item.sourceRecordID).Scan(&notCommitted)
            case "USNCustodyExclusion":
                if !usn{e=errors.New("FI C1 typed repair: USN mode required");break}
                e=writeTx.QueryRow(ctx,`SELECT NOT EXISTS (
                    SELECT 1 FROM fi.usn_custody_exclusion WHERE source_record_id=$1)`,
                    item.sourceRecordID).Scan(&notCommitted)
            case "USNSelectiveObservation":
                if !usn{e=errors.New("FI C1 typed repair: USN mode required");break}
                e=writeTx.QueryRow(ctx,`SELECT NOT EXISTS (
                    SELECT 1 FROM fi.usn_selective_observation WHERE source_record_id=$1)`,
                    item.sourceRecordID).Scan(&notCommitted)
            default:
                e=errors.New("FI C1 typed repair: unapproved typed projection")
            }
            if e!=nil||!notCommitted{
                if e==nil{e=errors.New("FI C1 typed repair: typed row appeared after signed read-only audit")}
                break
            }
            e=ProjectSourceRecord(ctx,writeTx,audit.SourceID,item.sourceRecordID,
                item.record.prepared)
            if e!=nil{break}
        }
        if e!=nil{
            _=writeTx.Rollback(context.Background())
            return result,fmt.Errorf("FI C1 typed repair: typed-only batch %d: %w",start,e)
        }
        if e=writeTx.Commit(ctx);e!=nil{
            return result,fmt.Errorf("FI C1 typed repair: SQL commit uncertain; inspect exact typed state before rerun: %w",e)
        }
        result.TypedInserted+=int64(end-start)
    }
    // The original strict audit remains authoritative. This test must now
    // prove all signed typed rows and USN dependencies before any later B run.
    _,proved,e:=c1DirectCommittedRecoveryPlan(ctx,c,g)
    if e!=nil{return result,fmt.Errorf("FI C1 typed repair: typed rows written but strict final read-only coverage failed (Accepted still withheld): %w",e)}
    if proved.CommittedRecords!=audit.SignedRecords||proved.AcceptedEvents!=0||
        result.TypedInserted!=result.PreviouslyMissing{
        return result,errors.New("FI C1 typed repair: strict post-repair accounting conflict")
    }
    return result,nil
}
