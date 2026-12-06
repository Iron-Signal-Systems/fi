// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "time"

    "github.com/jackc/pgx/v5"
    "github.com/jackc/pgx/v5/pgtype"
)

// This is private benchmarking state, scoped to ONE SQL transaction. It does
// not divide the original signed batches, reset cross-window identities,
// publish journal outcomes, or establish intermediate durability checkpoints.
type backlogTypedChunkContextKey struct{}
type backlogTypedChunkDirective struct {
    state *backlogTypedChunkState
    finish bool
}
type backlogTypedChunkState struct {
    security []securityBulkRecord
    securityBytes int64
    files []fileSourceBulkRecord
    fileBytes int64
    fileBulk *fileObservationBulkState
    dependencies []privateDependencySourceRecord
    dependencyBytes int64
}
func (s *backlogTypedChunkState) filesBytes() int64 {
    if s == nil { return -1 }
    return s.securityBytes+s.fileBytes+s.fileBulk.bytes
}
type backlogTypedChunkSample struct {
    firstBatch, endBatch, records int
    duration time.Duration
}

func bulkSourceBatchID(explicit, legacy int64) int64 {
    if explicit != 0 { return explicit }
    return legacy
}

func shouldFinishBacklogTypedChunk(rows, next, limit int) (bool,error) {
    if limit <= 0 || rows <= 0 || rows > limit || next < 0 || next > limit {
        return false, errors.New("FI typed chunk: impossible signed batch boundary")
    }
    return next == 0 || next > limit-rows,nil
}

// Source parent identities must be mapped by the original signed pair.
// No assumption that SQL sequence IDs are contiguous or preserve COPY order.
// Retain the original, fast single-batch lookup for production and legacy
// projection; use an ordinal-preserving keyed lookup only across batches.
func lookupBulkSourceRecordIDs(ctx context.Context, tx pgx.Tx, batchIDs, ordinals []int64) ([]int64, error) {
    if ctx == nil || tx == nil || len(batchIDs) == 0 || len(batchIDs) != len(ordinals) {
        return nil, errors.New("FI bulk source: invalid key lookup")
    }
    for i := range batchIDs {
        if batchIDs[i] <= 0 || ordinals[i] <= 0 {
            return nil, fmt.Errorf("FI bulk source: invalid key at %d", i)
        }
    }
    // The range lookup is valid ONLY for contiguous ordinals. Independent
    // Security/File buffering produces legitimate gaps within one batch.
    // Route those to the exact (batch ID, ordinal) keyed lookup instead.
    single := bulkSourceIDsAreContiguousSingleBatch(batchIDs, ordinals)
    ids := make([]int64, len(batchIDs))
    if single {
        rows, err := tx.Query(ctx, `SELECT record_ordinal, source_record_id FROM fi.source_record
WHERE source_batch_id=$1 AND record_ordinal BETWEEN $2 AND $3 ORDER BY record_ordinal`,
            batchIDs[0], ordinals[0], ordinals[len(ordinals)-1])
        if err != nil { return nil, err }
        i := 0
        for rows.Next() {
            var ordinal, id int64
            if err := rows.Scan(&ordinal, &id); err != nil { rows.Close(); return nil, err }
            if i >= len(ids) || ordinal != ordinals[i] || id <= 0 {
                rows.Close(); return nil, errors.New("FI bulk source: single-batch identity mismatch")
            }
            ids[i] = id
            i++
        }
        err = rows.Err()
        rows.Close()
        if err != nil { return nil, err }
        if i != len(ids) { return nil, errors.New("FI bulk source: missing single-batch identities") }
        return ids, nil
    }
    // A contiguous handoff spanning signed batches need not transmit
    // one requested key per record. Each range is exact; sparse or
    // reordered input retains the existing keyed lookup.
    if ranges:=bulkSourceContiguousRanges(batchIDs,ordinals);len(ranges)>0{
        return lookupBulkSourceRangeIDs(ctx,tx,batchIDs,ordinals,ids,ranges)
    }
    rows, err := tx.Query(ctx, `WITH wanted AS (
  SELECT batch_id, ordinal, seq
  FROM unnest($1::bigint[], $2::bigint[]) WITH ORDINALITY AS w(batch_id, ordinal, seq)
)
SELECT w.seq, sr.source_record_id
FROM wanted w LEFT JOIN fi.source_record sr
  ON sr.source_batch_id=w.batch_id AND sr.record_ordinal=w.ordinal
ORDER BY w.seq`, batchIDs, ordinals)
    if err != nil { return nil, err }
    i := 0
    for rows.Next() {
        var seq int64
        var id pgtype.Int8
        if err := rows.Scan(&seq, &id); err != nil { rows.Close(); return nil, err }
        if seq != int64(i+1) || i >= len(ids) || !id.Valid || id.Int64 <= 0 {
            rows.Close(); return nil, errors.New("FI bulk source: cross-batch identity mismatch")
        }
        ids[i] = id.Int64
        i++
    }
    err = rows.Err()
    rows.Close()
    if err != nil { return nil, err }
    if i != len(ids) { return nil, errors.New("FI bulk source: incomplete cross-batch IDs") }
    return ids, nil
}

type bulkSourceRange struct{batch,first,last int64}

// Select the range path only when every consecutive batch segment has
// contiguous ordinals and the three range vectors contain fewer elements
// than the two exact-key vectors. Never widen a range across a gap.
func bulkSourceContiguousRanges(batches,ordinals []int64)[]bulkSourceRange{
    if len(batches)<2||len(batches)!=len(ordinals){return nil}
    count:=1
    for i:=1;i<len(batches);i++{
        if batches[i]!=batches[i-1]{
            count++
        }else if ordinals[i]<=ordinals[i-1]||ordinals[i]-ordinals[i-1]!=1{
            return nil
        }
    }
    if count<2||count>=(len(batches)*2+2)/3{return nil}
    ranges:=make([]bulkSourceRange,0,count)
    start:=0
    for i:=1;i<=len(batches);i++{
        if i==len(batches)||batches[i]!=batches[start]{
            ranges=append(ranges,bulkSourceRange{batches[start],ordinals[start],ordinals[i-1]})
            start=i
        }
    }
    return ranges
}

func lookupBulkSourceRangeIDs(ctx context.Context,tx pgx.Tx,batchIDs,ordinals,ids []int64,ranges []bulkSourceRange)([]int64,error){
    batches,first,last:=make([]int64,len(ranges)),make([]int64,len(ranges)),make([]int64,len(ranges))
    for i,r:=range ranges{batches[i],first[i],last[i]=r.batch,r.first,r.last}
    rows,err:=tx.Query(ctx,`WITH wanted AS (
 SELECT batch_id, first_ordinal, last_ordinal, seq
 FROM unnest($1::bigint[], $2::bigint[], $3::bigint[]) WITH ORDINALITY
 AS w(batch_id, first_ordinal, last_ordinal, seq)
)
SELECT sr.source_batch_id, sr.record_ordinal, sr.source_record_id
FROM wanted w JOIN fi.source_record sr
 ON sr.source_batch_id=w.batch_id
 AND sr.record_ordinal BETWEEN w.first_ordinal AND w.last_ordinal
ORDER BY w.seq, sr.record_ordinal`,batches,first,last)
    if err!=nil{return nil,err}
    defer rows.Close()
    i:=0
    for rows.Next(){
        var batch,ordinal,id int64
        if err:=rows.Scan(&batch,&ordinal,&id);err!=nil{return nil,err}
        if i>=len(ids)||batch!=batchIDs[i]||ordinal!=ordinals[i]||id<=0{
            return nil,errors.New("FI bulk source: contiguous cross-batch identity mismatch")
        }
        ids[i]=id
        i++
    }
    if err:=rows.Err();err!=nil{return nil,err}
    if i!=len(ids){return nil,errors.New("FI bulk source: incomplete contiguous cross-batch identities")}
    return ids,nil
}

// h16FamilyDrainAtBoundary preserves the existing atomic W128 transaction
// while allowing the already selected independent Security/File/coverage/USN
// buffers to retain partial rows between K32 processing chunks. K32 is a
// SOURCE processing unit, not an SQL COPY or transaction boundary.
//
// Ordinary H16 and all other private profiles keep their historical K32
// flushing. In the specifically enabled private dependency-buffer candidate,
// the final W128 batch is the sole mandatory buffer drain (in addition to each
// family's own record/byte capacity and audited dependency barriers).
// Carrying typed buffers into the next W128 would change H16's atomic commit
// contract and is deliberately NOT introduced here.
func h16FamilyDrainAtBoundary(ctx context.Context, k32Finished, finalWindowBatch bool) bool {
    if !privateDependencyBuffersEnabled(ctx) {
        return k32Finished
    }
    return finalWindowBatch
}
