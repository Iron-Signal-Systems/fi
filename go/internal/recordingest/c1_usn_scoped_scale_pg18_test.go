//go:build fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "strconv"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
)

// Test-only reference from deployed d2733755, not a production alternative.
// Its SQL and per-event identity behavior remain deliberately unchanged.
func baselineScopedUSNProjection(ctx context.Context,tx pgx.Tx,sourceID string,sourceRecordID int64,scopeID string,v usnScopedCapturePayload) error{
    if ctx==nil||tx==nil||sourceID==""||sourceRecordID<=0{return errors.New("invalid USN scoped projection context")}
    if err:=validateUSNScopedCapture(scopeID,v);err!=nil{return err}
    volumeID,err:=ensureNTFSVolume(ctx,tx,sourceID,v.VolumeIdentity);if err!=nil{return err}
    rootID,err:=ensureNTFSObject(ctx,tx,volumeID,v.RootIdentity);if err!=nil{return err}
    capturedAt,_:=time.Parse(time.RFC3339Nano,v.CapturedAt)
    digest,_:=hex.DecodeString(v.SourceBatchSHA256)
    _,err=tx.Exec(ctx,`
INSERT INTO fi.usn_scoped_capture
 (source_record_id,captured_at,collection_method,capture_scope_id,governed_scope_id,
  ntfs_volume_id,root_ntfs_object_id,journal_id,start_usn,next_usn,
  source_batch_sha256,source_record_count,included_record_count,
  governed_record_count,unresolved_record_count,proven_outside_record_count)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::numeric,$9::numeric,$10::numeric,
        $11,$12,$13,$14,$15,$16)`,
        sourceRecordID,capturedAt,v.CollectionMethod,v.CaptureScopeID,scopeID,
        volumeID,rootID,v.JournalID,v.StartUSN,v.NextUSN,digest,
        v.SourceRecordCount,v.IncludedRecordCount,v.GovernedRecordCount,
        v.UnresolvedRecordCount,v.ProvenOutsideRecordCount)
    if err!=nil{return fmt.Errorf("insert FI scoped USN capture: %w",err)}
    // A single journal capture may contain many original change events.
    // Use C1's existing schema-routed COPY path, which is also allowed by
    // the private/Pending projector. Never issue SQL per original event.
    // Bounded chunks cap RAM while preserving original source ordinals.
    const scopedUSNCopyChunk=512
    columns:=[]string{
        "source_record_id","change_ordinal","file_ntfs_object_id",
        "parent_ntfs_object_id","usn","event_timestamp","major_version",
        "minor_version","scope_class","scope_reason","reason_raw",
        "source_info_raw","security_id","file_attributes_raw","file_name_utf16le",
    }
    rows:=make([][]any,0,scopedUSNCopyChunk)
    flush:=func()error{
        if len(rows)==0{return nil}
        committed,e:=tx.CopyFrom(ctx,pgx.Identifier{"fi","usn_scoped_change"},
            columns,pgx.CopyFromRows(rows))
        if e!=nil{return fmt.Errorf("COPY source-bound FI scoped USN events: %w",e)}
        if committed!=int64(len(rows)){
            return errors.New("FI scoped USN COPY lost original source-event rows")
        }
        rows=rows[:0]
        return nil
    }
    for index,entry:=range v.Included{
        fileID,err:=ensureNTFSObject(ctx,tx,volumeID,entry.Source.FileIdentity)
        if err!=nil{return err}
        parentID,err:=ensureNTFSObject(ctx,tx,volumeID,entry.Source.ParentIdentity)
        if err!=nil{return err}
        timestamp,err:=time.Parse(time.RFC3339Nano,entry.Source.Timestamp)
        if err!=nil{return err}
        filename,err:=base64.RawURLEncoding.DecodeString(entry.Source.FileNameUTF16LEBase64URL)
        if err!=nil{return err}
        minor,err:=strconv.ParseUint(entry.Source.MinorVersion,10,15);if err!=nil{return err}
        reason,err:=strconv.ParseUint(entry.Source.ReasonRaw,10,32);if err!=nil{return err}
        sourceInfo,err:=strconv.ParseUint(entry.Source.SourceInfoRaw,10,32);if err!=nil{return err}
        security,err:=strconv.ParseUint(entry.Source.SecurityID,10,32);if err!=nil{return err}
        attributes,err:=strconv.ParseUint(entry.Source.FileAttributesRaw,10,32);if err!=nil{return err}
        rows=append(rows,[]any{
            sourceRecordID,index+1,fileID,parentID,entry.Source.USN,timestamp,
            2,int(minor),entry.Class,entry.Reason,int64(reason),int64(sourceInfo),
            int64(security),int64(attributes),filename,
        })
        if len(rows)==scopedUSNCopyChunk{
            if err:=flush();err!=nil{return err}
        }
    }
    if err:=flush();err!=nil{return err}
    return nil
}


// Compare the same 16,384 events and 32 captures on the same disposable
// PostgreSQL instance. A savepoint removes all typed rows and identities
// between runs; the authoritative source parent IDs stay identical. This is
// scoped SQL module timing, NOT a signed end-to-end throughput benchmark.
func proveScopedUSNScaleComparison(t *testing.T,ctx context.Context,tx pgx.Tx,source string,seedRecord int64){
    t.Helper()
    const capturesN=32
    const eventsN=512
    var batch int64
    if err:=tx.QueryRow(ctx,"SELECT source_batch_id FROM fi.source_record WHERE source_record_id=$1",seedRecord).Scan(&batch);err!=nil{t.Fatal(err)}
    if _,err:=tx.Exec(ctx,"SAVEPOINT ci_scoped_scale");err!=nil{t.Fatal(err)}
    fixtures:=make([]scopedUSNProjection,0,capturesN)
    inputs:=make([]ntfsIdentityPrefetchInput,0,capturesN)
    for i:=0;i<capturesN;i++{
        v:=testUSNScopedCapturePayload()
        // Keep roots/parents shared, use cold unique file identities, and
        // preserve repeated numeric USNs at distinct signed ordinals.
        v.GovernedScopeID="ci-scale-root"
        v.JournalID="991"
        base:=uint64(100000+i*1024)
        v.StartUSN=strconv.FormatUint(base,10)
        v.NextUSN=strconv.FormatUint(base+1024,10)
        template:=v.Included[0]
        v.Included=make([]usnScopedChangePayload,0,eventsN)
        raw:=records.USNReadBatch{ObservedAt:v.CapturedAt,CollectionMethod:v.CollectionMethod,
            ScopeID:v.CaptureScopeID,VolumeIdentity:v.VolumeIdentity,JournalID:v.JournalID,
            StartUSN:v.StartUSN,NextUSN:v.NextUSN,Records:make([]records.USNChangeObservation,0,eventsN)}
        for j:=0;j<eventsN;j++{
            e:=template
            e.Source.FileIdentity.FileReferenceNumber=strconv.Itoa(1000000+i*eventsN+j)
            e.Source.USN=strconv.FormatUint(base+uint64(j/2),10)
            v.Included=append(v.Included,e)
            raw.Records=append(raw.Records,e.Source)
        }
        v.SourceRecordCount=eventsN
        v.IncludedRecordCount=eventsN
        v.GovernedRecordCount=eventsN
        encoded,err:=json.Marshal(raw);if err!=nil{t.Fatal(err)}
        digest:=sha256.Sum256(encoded)
        v.SourceBatchSHA256=hex.EncodeToString(digest[:])
        if err:=validateUSNScopedCapture(v.GovernedScopeID,v);err!=nil{t.Fatal(err)}
        var id int64
        if err:=tx.QueryRow(ctx,`
INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,
 written_at,record_bytes,record_sha256,ingest_version)
VALUES ($1,$2,$3,'USNScopedCapture',$4,$5,$6,$7,$8)
RETURNING source_record_id`,batch,10000+i,SpoolRecordVersion,v.GovernedScopeID,time.Now().UTC(),len(encoded),digest[:],IngestVersion).Scan(&id);err!=nil{t.Fatal(err)}
        fixtures=append(fixtures,scopedUSNProjection{sourceRecordID:id,scopeID:v.GovernedScopeID,value:v})
        inputs=append(inputs,scopedUSNIdentityInput(source,id,v))
    }
    // Compare actual persisted facts with relational identities translated
    // back to their natural keys, not sequence-generated surrogate IDs.
    ids:=make([]int64,0,capturesN)
    for _,f:=range fixtures{ids=append(ids,f.sourceRecordID)}
    readback:=func()(int64,string){
        var count int64
        var digest string
        err:=tx.QueryRow(ctx,`
SELECT count(*),coalesce(md5(string_agg(
 (to_jsonb(c)-'file_ntfs_object_id'-'parent_ntfs_object_id'
 ||jsonb_build_object('file_frn',f.file_reference_number,'file_sequence',f.sequence_number,
 'file_method',f.identity_method_version,'parent_frn',p.file_reference_number,
 'parent_sequence',p.sequence_number,'parent_method',p.identity_method_version))::text,
 '' ORDER BY c.source_record_id,c.change_ordinal)), '')
FROM fi.usn_scoped_change c
JOIN fi.ntfs_object f ON f.ntfs_object_id=c.file_ntfs_object_id
JOIN fi.ntfs_object p ON p.ntfs_object_id=c.parent_ntfs_object_id
WHERE c.source_record_id=ANY($1::bigint[])`,ids).Scan(&count,&digest)
        if err!=nil{t.Fatal(err)}
        return count,digest
    }
    if _,err:=tx.Exec(ctx,"SAVEPOINT ci_scoped_baseline");err!=nil{t.Fatal(err)}
    baselineCtx:=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
    baselineCtx=context.WithValue(baselineCtx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
    baseline:=&scopedUSNSQLCounter{Tx:tx}
    started:=time.Now()
    for _,f:=range fixtures{
        if err:=baselineScopedUSNProjection(baselineCtx,baseline,source,f.sourceRecordID,f.scopeID,f.value);err!=nil{t.Fatal(err)}
    }
    oldWall:=time.Since(started)
    oldCount,oldDigest:=readback()
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT ci_scoped_baseline");err!=nil{t.Fatal(err)}
    candidateCtx:=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
    candidateCtx=context.WithValue(candidateCtx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
    candidate:=&scopedUSNSQLCounter{Tx:tx}
    started=time.Now()
    for _,f:=range fixtures{if err:=validateUSNScopedCapture(f.scopeID,f.value);err!=nil{t.Fatal(err)}}
    if err:=prefetchNTFSIdentities(candidateCtx,candidate,inputs);err!=nil{t.Fatal(err)}
    if err:=projectValidatedUSNScopedCaptures(candidateCtx,candidate,source,fixtures);err!=nil{t.Fatal(err)}
    newWall:=time.Since(started)
    newCount,newDigest:=readback()
    if oldCount!=capturesN*eventsN||newCount!=oldCount||newDigest!=oldDigest{
        t.Fatalf("scoped scale relational mismatch baseline=%d/%s candidate=%d/%s",oldCount,oldDigest,newCount,newDigest)
    }
    if baseline.singles<capturesN*eventsN||candidate.singles!=0||candidate.batches==0||
        candidate.captureCopies!=1||candidate.childCopies>=baseline.childCopies{
        t.Fatalf("scoped scale SQL shape regression baseline=%+v candidate=%+v",baseline,candidate)
    }
    t.Logf("FI SCOPED SQL SCALE captures=%d events=%d baseline_wall=%s candidate_wall=%s baseline_identity_single=%d candidate_identity_single=%d candidate_identity_batches=%d baseline_child_copy=%d candidate_child_copy=%d exact_facts=true scoped_module_only=true",capturesN,eventsN,oldWall,newWall,baseline.singles,candidate.singles,candidate.batches,baseline.childCopies,candidate.childCopies)
    proveNormalizedUSNScale(t,ctx,tx,source,batch,fixtures)
    if _,err:=tx.Exec(ctx,"ROLLBACK TO SAVEPOINT ci_scoped_scale");err!=nil{t.Fatal(err)}
}
