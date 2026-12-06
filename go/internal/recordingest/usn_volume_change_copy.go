// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Bounded COPY of immutable, individually validated original NTFS USN volume
// changes. SourceParent is already durably committed before the P6 transaction.
// COPY does not relax source ordinal, interval, digest, FK or verifier-B checks.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "math"
    "math/big"
    "time"

    "github.com/jackc/pgx/v5"
    "github.com/jackc/pgx/v5/pgtype"
)

type usnVolumeChangeCopyContextKey struct{}

const (
    usnVolumeChangeCopyMaxRows = 8192
    usnVolumeChangeCopyMaxBytes = 8 << 20
)

type usnVolumeChangeCopyCandidate struct {
    sourceRecordID int64
    sourceID, scope string
    payload usnVolumeChangePayload
    digest, fileName []byte
    fileID, fileSequence, parentID, parentSequence uint64
    minor, reason, sourceInfo, securityID, attributes, usn uint64
    observedAt time.Time
}

type usnVolumeChangeCopyState struct {
    rows [][]any
    bytes int
    committed int64
    calls int64
    wall time.Duration
}

func usnVolumeNumeric(n uint64) pgtype.Numeric {
    return pgtype.Numeric{Int: new(big.Int).SetUint64(n), Exp: 0, Valid: true}
}

func usnVolumeNumericString(s string) (pgtype.Numeric,error) {
    n,err:=strictScopedDecimal(s)
    if err!=nil{return pgtype.Numeric{},err}
    return usnVolumeNumeric(n),nil
}

var usnVolumeChangeCopyColumns = []string{
    "source_record_id","source_id","capture_scope_id","journal_id",
    "start_usn","next_usn","source_batch_sha256","source_record_count",
    "change_ordinal","file_identity_method","file_reference_number",
    "file_sequence_number","parent_identity_method","parent_reference_number",
    "parent_sequence_number","usn","event_timestamp","major_version",
    "minor_version","reason_raw","source_info_raw","security_id",
    "file_attributes_raw","file_name_utf16le",
}

func(s *usnVolumeChangeCopyState) add(ctx context.Context,tx pgx.Tx,c usnVolumeChangeCopyCandidate)error{
    if s==nil||ctx==nil||tx==nil||c.sourceRecordID<=0||c.sourceID==""||
       c.scope==""||len(c.digest)!=32{
        return errors.New("FI USN volume COPY: incomplete signed source projection")
    }
    if c.fileSequence>math.MaxInt32||c.parentSequence>math.MaxInt32{
        return errors.New("FI USN volume COPY: NTFS sequence exceeds SQL integer bounds")
    }
    journal,err:=usnVolumeNumericString(c.payload.JournalID);if err!=nil{return err}
    start,err:=usnVolumeNumericString(c.payload.StartUSN);if err!=nil{return err}
    next,err:=usnVolumeNumericString(c.payload.NextUSN);if err!=nil{return err}
    // Conservative retained-value accounting includes interface slots,
    // numeric objects, fixed fields and variable text/byte values. Keep
    // the SQL COPY buffer bounded independently of the signed P6 lane.
    size:=1024+len(c.sourceID)+len(c.scope)+len(c.fileName)+len(c.digest)+
        len(c.payload.Change.FileIdentity.MethodVersion)+len(c.payload.Change.ParentIdentity.MethodVersion)
    if size>usnVolumeChangeCopyMaxBytes{
        return errors.New("FI USN volume COPY: row exceeds byte limit")
    }
    if len(s.rows)>0&&(len(s.rows)>=usnVolumeChangeCopyMaxRows||
        size>usnVolumeChangeCopyMaxBytes-s.bytes){
        if err=s.flush(ctx,tx);err!=nil{return err}
    }
    s.rows=append(s.rows,[]any{
        c.sourceRecordID,c.sourceID,c.scope,journal,start,next,
        c.digest,c.payload.SourceRecordCount,c.payload.RecordOrdinal,
        c.payload.Change.FileIdentity.MethodVersion,usnVolumeNumeric(c.fileID),
        int32(c.fileSequence),c.payload.Change.ParentIdentity.MethodVersion,
        usnVolumeNumeric(c.parentID),int32(c.parentSequence),usnVolumeNumeric(c.usn),
        c.observedAt,int16(2),int16(c.minor),int64(c.reason),
        int64(c.sourceInfo),int64(c.securityID),int64(c.attributes),c.fileName,
    })
    s.bytes+=size
    if len(s.rows)>=usnVolumeChangeCopyMaxRows||s.bytes>=usnVolumeChangeCopyMaxBytes{return s.flush(ctx,tx)}
    return nil
}

func(s *usnVolumeChangeCopyState) flush(ctx context.Context,tx pgx.Tx)error{
    if s==nil||ctx==nil||tx==nil{return errors.New("FI USN volume COPY: invalid transaction")}
    if len(s.rows)==0{return nil}
    n:=int64(len(s.rows))
    started:=time.Now()
    copied,err:=tx.CopyFrom(ctx,pgx.Identifier{"fi","usn_volume_change"},
        usnVolumeChangeCopyColumns,pgx.CopyFromRows(s.rows))
    s.wall+=time.Since(started)
    if err!=nil{return fmt.Errorf("FI original USN volume change COPY: %w",err)}
    if copied!=n{return fmt.Errorf("FI original USN volume change COPY short write %d of %d",copied,n)}
    s.committed+=copied
    s.calls++
    clear(s.rows)
    s.rows=s.rows[:0]
    s.bytes=0
    return nil
}
