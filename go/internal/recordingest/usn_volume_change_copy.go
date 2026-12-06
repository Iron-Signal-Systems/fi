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
    journal,start,next uint64
    nativeInterval bool
}

type usnVolumeChangeCopyState struct {
    normalized func(context.Context,pgx.Tx,[]usnVolumeChangeCopyRow)(int64,error)
    rows []usnVolumeChangeCopyRow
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
    journal,start,next:=c.journal,c.start,c.next
    var err error
    if !c.nativeInterval{
        journal,err=strictScopedDecimal(c.payload.JournalID);if err!=nil{return err}
        start,err=strictScopedDecimal(c.payload.StartUSN);if err!=nil{return err}
        next,err=strictScopedDecimal(c.payload.NextUSN);if err!=nil{return err}
    }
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
    s.rows=append(s.rows,usnVolumeChangeCopyRow{
        candidate:c,journal:journal,start:start,next:next,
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
    var copied int64
    var err error
    if s.normalized!=nil{copied,err=s.normalized(ctx,tx,s.rows)}else{
    copied,err=tx.CopyFrom(ctx,pgx.Identifier{"fi","usn_volume_change"},
        usnVolumeChangeCopyColumns,&usnVolumeChangeCopySource{rows:s.rows})
    }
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

// Keep exact validated native values, not a materialized interface matrix.
// pgx encodes each Values result before calling Next again. The six big
// integers and 24-column interface vector belong only to this synchronous
// cursor and may be reused without retaining per-row numeric allocations.
type usnVolumeChangeCopyRow struct{
    candidate usnVolumeChangeCopyCandidate
    journal,start,next uint64
}
type usnVolumeChangeCopySource struct{
    rows []usnVolumeChangeCopyRow
    index int
    ready bool
    values [24]any
    numbers [6]big.Int
}
func(s *usnVolumeChangeCopySource)numeric(i int,n uint64)pgtype.Numeric{
    s.numbers[i].SetUint64(n)
    return pgtype.Numeric{Int:&s.numbers[i],Exp:0,Valid:true}
}
func(s *usnVolumeChangeCopySource)Next()bool{
    s.ready=false
    if s.index>=len(s.rows){return false}
    r:=&s.rows[s.index]
    c:=&r.candidate
    s.values=[24]any{
        c.sourceRecordID,c.sourceID,c.scope,
        s.numeric(0,r.journal),s.numeric(1,r.start),s.numeric(2,r.next),
        c.digest,c.payload.SourceRecordCount,c.payload.RecordOrdinal,
        c.payload.Change.FileIdentity.MethodVersion,s.numeric(3,c.fileID),
        int32(c.fileSequence),c.payload.Change.ParentIdentity.MethodVersion,
        s.numeric(4,c.parentID),int32(c.parentSequence),s.numeric(5,c.usn),
        c.observedAt,int16(2),int16(c.minor),int64(c.reason),
        int64(c.sourceInfo),int64(c.securityID),int64(c.attributes),c.fileName,
    }
    s.index++
    s.ready=true
    return true
}
func(s *usnVolumeChangeCopySource)Values()([]any,error){
    if !s.ready{return nil,errors.New("FI USN volume COPY: Values called without active row")}
    return s.values[:],nil
}
func(s *usnVolumeChangeCopySource)Err()error{return nil}
