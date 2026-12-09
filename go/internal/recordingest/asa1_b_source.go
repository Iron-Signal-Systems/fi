//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/binary"
    "encoding/hex"
    "errors"
    "fmt"
    "hash"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/jackc/pgx/v5"
)

// Source proof is one constituent of B, NOT independent typed proof or
// acceptance authority. A and B share the validated decode and original
// record SHA, but B's commitment is formed before A dispatch and checked
// against actual ordered SQL values using a separate read-only snapshot.
// No source payload retention or second decode.
type asa1SourceEvidence struct{
    Ready generationrecorder.RollingReadyEntry
    Manifest spool.Manifest
    Records,Bytes int64
    Commitment [32]byte
    RawUSN asa1RawUSNEvidence
    USNMetadata asa1USNMetadataEvidence
    USNAdditional asa1USNAdditionalEvidence
    Security asa1SecurityEvidence
    Coverage asa1CoverageEvidence
    File asa1RawUSNEvidence
    FileChildren asa1FileChildEvidence
    Support asa1SupportEvidence
}
type asa1SourceAccumulator struct{
    h hash.Hash
    raw *asa1RawUSNAccumulator
    metadata *asa1USNMetadataAccumulator
    additional *asa1USNAdditionalAccumulator
    security *asa1SecurityAccumulator
    coverage *asa1CoverageAccumulator
    file *asa1FileAccumulator
    support *asa1SupportAccumulator
    result asa1SourceEvidence
}
func newASA1SourceAccumulator(in generationrecorder.RollingPreparedInput)(*asa1SourceAccumulator,error){
    if err:=in.Ready.Receipt.Validate();err!=nil{return nil,err}
    if _,err:=asa1Digest(in.Ready.ReceiptSHA256);err!=nil{return nil,err}
    if in.Manifest.RecordCount<1||uint64(in.Manifest.RecordCount)!=in.Ready.Receipt.Records||
        in.Manifest.DataBytes<1||uint64(in.Manifest.DataBytes)!=in.Ready.Receipt.DataBytes{
        return nil,errors.New("ASA-1 B source: manifest totals do not bind receipt")
    }
    a:=&asa1SourceAccumulator{h:sha256.New(),result:asa1SourceEvidence{Ready:in.Ready,Manifest:in.Manifest}}
    asa1SourceDomain(a.h,in.Ready.ReceiptSHA256)
    a.raw=newASA1RawUSNAccumulator(in.Ready.ReceiptSHA256,in.Ready.Receipt.Original.SourceID)
    a.metadata=newASA1USNMetadataAccumulator(in.Ready.ReceiptSHA256,in.Ready.Receipt.Original.SourceID)
    a.additional=newASA1USNAdditionalAccumulator(in.Ready.ReceiptSHA256,in.Ready.Receipt.Original.SourceID)
    a.security=newASA1SecurityAccumulator(in.Ready.ReceiptSHA256)
    a.coverage=newASA1CoverageAccumulator(in.Ready.ReceiptSHA256)
    a.file=newASA1FileAccumulator(in.Ready.ReceiptSHA256,in.Ready.Receipt.Original.SourceID)
    a.support=newASA1SupportAccumulator(in.Ready.ReceiptSHA256,in.Ready.Receipt.Original.SourceID)
    return a,nil
}
func asa1HashInt(h hash.Hash,n int64){
    var b [8]byte
    binary.BigEndian.PutUint64(b[:],uint64(n))
    _,_=h.Write(b[:])
}
func asa1HashString(h hash.Hash,s string){
    asa1HashInt(h,int64(len(s)))
    _,_=h.Write([]byte(s))
}
func asa1SourceDomain(h hash.Hash,receipt string){
    _,_=h.Write([]byte("FI-ASA1-B-SOURCE-ROWS/1\x00"))
    asa1HashString(h,receipt)
}
func asa1HashSourceRow(h hash.Hash,ordinal int64,version,kind,scope string,at time.Time,n int64,digest []byte){
    asa1HashInt(h,ordinal)
    asa1HashString(h,version)
    asa1HashString(h,kind)
    asa1HashString(h,scope)
    // PostgreSQL binary timestamptz stores microseconds. Do not
    // compare unavailable nanoseconds or change original record SHA.
    asa1HashInt(h,at.UTC().UnixMicro())
    asa1HashInt(h,n)
    _,_=h.Write(digest)
}
func(a *asa1SourceAccumulator)add(r rollingPreparedRecord)error{
    if a==nil||a.h==nil{return errors.New("ASA-1 B source: missing accumulator")}
    s:=r.source
    n:=int64(s.RecordBytes)
    if r.ordinal!=a.result.Records+1||r.ordinal>int64(a.result.Manifest.RecordCount)||
        n<1||n>a.result.Manifest.DataBytes-a.result.Bytes||s.Record.Version!=SpoolRecordVersion||
        s.Record.RecordKind==""||s.Record.ScopeID==""||s.WrittenAtUTC.IsZero(){
        return errors.New("ASA-1 B source: invalid original record identity")
    }
    if err:=a.raw.add(r);err!=nil{return err}
    if err:=a.metadata.add(r);err!=nil{return err}
    if err:=a.additional.add(r);err!=nil{return err}
    if err:=a.security.add(r);err!=nil{return err}
    if err:=a.coverage.add(r);err!=nil{return err}
    if err:=a.file.add(r);err!=nil{return err}
    if err:=a.support.add(r);err!=nil{return err}
    asa1HashSourceRow(a.h,r.ordinal,s.Record.Version,s.Record.RecordKind,s.Record.ScopeID,s.WrittenAtUTC,n,s.RecordDigest[:])
    a.result.Records++
    a.result.Bytes+=n
    return nil
}
func(a *asa1SourceAccumulator)finish()(asa1SourceEvidence,error){
    if a==nil||a.h==nil||a.result.Records!=int64(a.result.Manifest.RecordCount)||a.result.Bytes!=a.result.Manifest.DataBytes{
        return asa1SourceEvidence{},errors.New("ASA-1 B source: incomplete original commitment")
    }
    copy(a.result.Commitment[:],a.h.Sum(nil))
    a.result.RawUSN=a.raw.finish()
    a.result.USNMetadata=a.metadata.finish()
    a.result.USNAdditional=a.additional.finish()
    a.result.Security=a.security.finish()
    a.result.Coverage=a.coverage.finish()
    a.result.File=a.file.finish()
    a.result.FileChildren=a.file.children.finish()
    a.result.Support=a.support.finish()
    a.h=nil
    return a.result,nil
}

// verifyASA1SourceSnapshot requires an independent read-only
// repeatable-read transaction. It validates exact canonical parent
// metadata, then reads every source row once in ordinal order and
// independently reconstructs the expected commitment. Never write.
func verifyASA1SourceSnapshot(ctx context.Context,tx pgx.Tx,batchID int64,e asa1SourceEvidence)error{
    if ctx==nil||tx==nil||batchID<1||e.Records<1||e.Bytes<1||e.Commitment==([32]byte{}){
        return errors.New("ASA-1 B source: incomplete proof input")
    }
    var readOnly,isolation string
    if err:=tx.QueryRow(ctx,"SELECT current_setting('transaction_read_only'),current_setting('transaction_isolation')").Scan(&readOnly,&isolation);err!=nil{return err}
    if readOnly!="on"||isolation!="repeatable read"{return errors.New("ASA-1 B source: independent read-only repeatable-read snapshot required")}
    r,m:=e.Ready.Receipt,e.Manifest
    if err:=r.Validate();err!=nil{return err}
    if e.Records!=int64(m.RecordCount)||uint64(e.Records)!=r.Records||e.Bytes!=m.DataBytes||uint64(e.Bytes)!=r.DataBytes||
        m.BatchID!=r.Original.Entry.BatchID||m.DataSHA256!=r.Original.Entry.DataSHA256{
        return errors.New("ASA-1 B source: original totals or identity conflict")
    }
    receipt,err:=asa1Digest(e.Ready.ReceiptSHA256);if err!=nil{return err}
    inventory,err:=asa1Digest(r.Original.ProofSHA256);if err!=nil{return err}
    data,err:=asa1Digest(m.DataSHA256);if err!=nil{return err}
    manifest,err:=asa1Digest(r.Original.Entry.ManifestSHA256);if err!=nil{return err}
    collector,err:=asa1Digest(m.Collector.ExecutableSHA256);if err!=nil{return err}
    created,err:=time.Parse(time.RFC3339Nano,m.CreatedAt);if err!=nil{return err}
    completed,err:=time.Parse(time.RFC3339Nano,m.CompletedAt);if err!=nil{return err}
    var exact bool
    err=tx.QueryRow(ctx,`SELECT EXISTS(SELECT 1 FROM fi.source_batch b
       WHERE b.source_batch_id=$1 AND b.recorded_generation_id IS NULL
       AND b.rolling_source_id=$2 AND b.batch_id=$3 AND b.rolling_receipt_sha256=$4
       AND b.rolling_inventory_sha256=$5 AND b.manifest_version=$6 AND b.target_batch_size=$7
       AND b.record_count=$8 AND b.data_bytes=$9 AND b.data_sha256=$10 AND b.data_file=$11
       AND b.collector_executable_path=$12 AND b.collector_executable_sha256=$13
       AND b.created_at=$14 AND b.completed_at=$15 AND b.manifest_bytes=$16
       AND b.manifest_sha256=$17 AND b.manifest_artifact_name=$18 AND b.data_artifact_name=$11
       AND NOT EXISTS(SELECT 1 FROM fi.asa1_batch_acceptance a WHERE a.source_batch_id=b.source_batch_id))`,
       batchID,r.Original.SourceID,m.BatchID,receipt,inventory,m.Version,m.TargetBatchSize,e.Records,e.Bytes,
       data,m.DataFile,m.Collector.ExecutablePath,collector,created,completed,int64(r.Original.Entry.ManifestBytes),
       manifest,"batch-"+m.BatchID+".manifest.json").Scan(&exact)
    if err!=nil{return err}
    if !exact{return errors.New("ASA-1 B source: canonical batch metadata conflict or prior acceptance")}
    rows,err:=tx.Query(ctx,`SELECT record_ordinal::bigint,version,record_kind,scope_id,written_at,
        record_bytes::bigint,record_sha256
        FROM fi.source_record WHERE source_batch_id=$1 ORDER BY record_ordinal`,batchID)
    if err!=nil{return err}
    defer rows.Close()
    h:=sha256.New()
    asa1SourceDomain(h,e.Ready.ReceiptSHA256)
    var records,total int64
    for rows.Next(){
        var ordinal,n int64
        var version,kind,scope string
        var at time.Time
        var digest []byte
        if err=rows.Scan(&ordinal,&version,&kind,&scope,&at,&n,&digest);err!=nil{return err}
        if ordinal!=records+1||records>=e.Records||n<1||n>e.Bytes-total||
            version!=SpoolRecordVersion||kind==""||scope==""||len(digest)!=sha256.Size{
            return fmt.Errorf("ASA-1 B source: invalid committed row at ordinal %d",ordinal)
        }
        asa1HashSourceRow(h,ordinal,version,kind,scope,at,n,digest)
        records++
        total+=n
    }
    if err=rows.Err();err!=nil{return err}
    if records!=e.Records||total!=e.Bytes||!bytes.Equal(h.Sum(nil),e.Commitment[:]){
        return errors.New("ASA-1 B source: committed ordered row proof differs from original-bound evidence")
    }
    return nil
}

// Use a separately opened local SQL session, never A's parent
// connection or its write transaction. This check does not confer
// acceptance: typed fields, children, trust and dependencies remain.
func verifyASA1SourceOnLocalSQL(ctx context.Context,dsn string,batchID int64,e asa1SourceEvidence)error{
    conn,_,err:=openC1SoRLocalSQL(ctx,dsn,"")
    if err!=nil{return err}
    defer conn.Close(context.Background())
    if _,err=conn.Exec(ctx,"SET default_transaction_read_only=on");err!=nil{return err}
    return verifyASA1SourceOnBConnection(ctx,conn,batchID,e)
}
// Worker-local B connection, never shared with A or the publisher.
func verifyASA1SourceOnBConnection(ctx context.Context,conn *pgx.Conn,batchID int64,e asa1SourceEvidence)error{
    if conn==nil||conn.IsClosed(){return errors.New("ASA-1 B: missing read-only connection")}
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
    if err!=nil{return err}
    defer tx.Rollback(context.Background())
    if err=verifyASA1SourceSnapshot(ctx,tx,batchID,e);err!=nil{return err}
    if err=verifyASA1RawUSNSnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.Ready.Receipt.Original.SourceID,e.RawUSN);err!=nil{return err}
    if err=verifyASA1USNMetadataSnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.Ready.Receipt.Original.SourceID,e.USNMetadata);err!=nil{return err}
    if err=verifyASA1USNAdditionalSnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.Ready.Receipt.Original.SourceID,e.USNAdditional);err!=nil{return err}
    if _,err=verifyASA1USNConservationSnapshot(ctx,tx,batchID,e.Ready.Receipt.Original.SourceID);err!=nil{return err}
    if err=verifyASA1SecuritySnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.Security);err!=nil{return err}
    if err=verifyASA1CoverageSnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.Coverage);err!=nil{return err}
    if err=verifyASA1FileSnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.Ready.Receipt.Original.SourceID,e.File);err!=nil{return err}
    if err=verifyASA1FileChildrenSnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.FileChildren);err!=nil{return err}
    if err=verifyASA1SupportSnapshot(ctx,tx,batchID,e.Ready.ReceiptSHA256,e.Support);err!=nil{return err}
    return tx.Commit(ctx)
}
func(e asa1SourceEvidence)digest()string{return hex.EncodeToString(e.Commitment[:])}
