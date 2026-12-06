//go:build fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "testing"
    "time"

    "github.com/jackc/pgx/v5"
)

// Compare normalized storage to the actual candidate legacy tables on the
// same 16,384 events and source origins. Conversion timing deliberately
// excludes production Go decode and signed custody; report it separately.
// Native size includes indexes and TOAST, and excludes identical source
// parents, scoped envelopes and shared NTFS identity tables.
func proveNormalizedUSNScale(t *testing.T,ctx context.Context,tx pgx.Tx,source string,batch int64,fixtures []scopedUSNProjection){
    t.Helper()
    exec:=func(sql string,args ...any){
        t.Helper()
        if _,err:=tx.Exec(ctx,sql,args...);err!=nil{t.Fatal(err)}
    }
    size:=func(schema string,names []string)int64{
        t.Helper()
        var bytes int64
        err:=tx.QueryRow(ctx,`
SELECT coalesce(sum(pg_total_relation_size(c.oid)),0)::bigint
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname=$1 AND c.relname=ANY($2::text[])`,schema,names).Scan(&bytes)
        if err!=nil{t.Fatal(err)}
        return bytes
    }
    exec("SAVEPOINT ci_normalized_scale")
    exec(ciNormalizedUSNDDL,pgx.QueryExecModeSimpleProtocol)
    scopedIDs:=make([]int64,0,len(fixtures))
    var expected int64
    for _,f:=range fixtures{
        scopedIDs=append(scopedIDs,f.sourceRecordID)
        expected+=int64(len(f.value.Included))
    }
    // Allocate real source parents for each independently signed raw
    // origin using a single SQL statement. The fixture payload hashes
    // are synthetic, not a claim of signed end-to-end acceptance.
    rawIDs:=make([]int64,0,expected)
    rows,err:=tx.Query(ctx,`
INSERT INTO fi.source_record(source_batch_id,record_ordinal,version,record_kind,scope_id,
 written_at,record_bytes,record_sha256,ingest_version)
SELECT $1,20000+row_number() OVER(ORDER BY c.source_record_id,ch.change_ordinal),
 $2,'USNVolumeChange',c.capture_scope_id,c.captured_at,512,c.source_batch_sha256,$3
FROM fi.usn_scoped_capture c JOIN fi.usn_scoped_change ch USING(source_record_id)
WHERE c.source_record_id=ANY($4::bigint[])
ORDER BY c.source_record_id,ch.change_ordinal
RETURNING source_record_id`,batch,SpoolRecordVersion,IngestVersion,scopedIDs)
    if err!=nil{t.Fatal(err)}
    for rows.Next(){
        var id int64
        if err:=rows.Scan(&id);err!=nil{rows.Close();t.Fatal(err)}
        rawIDs=append(rawIDs,id)
    }
    err=rows.Err()
    rows.Close()
    if err!=nil||int64(len(rawIDs))!=expected{t.Fatalf("raw source parent count=%d expected=%d err=%v",len(rawIDs),expected,err)}
    // Map deterministic source ordinal, not RETURNING order.
    started:=time.Now()
    exec(`
WITH originals AS (
 SELECT c.*,ch.change_ordinal,ch.file_ntfs_object_id,ch.parent_ntfs_object_id,
  ch.usn,ch.event_timestamp,ch.major_version,ch.minor_version,ch.reason_raw,
  ch.source_info_raw,ch.security_id,ch.file_attributes_raw,ch.file_name_utf16le,
  row_number() OVER(ORDER BY c.source_record_id,ch.change_ordinal)+20000 AS parent_ordinal
 FROM fi.usn_scoped_capture c JOIN fi.usn_scoped_change ch USING(source_record_id)
 WHERE c.source_record_id=ANY($2::bigint[])
)
INSERT INTO fi.usn_volume_change(source_record_id,source_id,capture_scope_id,journal_id,
 start_usn,next_usn,source_batch_sha256,source_record_count,change_ordinal,
 file_identity_method,file_reference_number,file_sequence_number,parent_identity_method,
 parent_reference_number,parent_sequence_number,usn,event_timestamp,major_version,minor_version,
 reason_raw,source_info_raw,security_id,file_attributes_raw,file_name_utf16le)
SELECT sr.source_record_id,$3,c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn,
 c.source_batch_sha256,c.source_record_count,c.change_ordinal-1,
 f.identity_method_version,f.file_reference_number,f.sequence_number,
 p.identity_method_version,p.file_reference_number,p.sequence_number,
 c.usn,c.event_timestamp,c.major_version,c.minor_version,c.reason_raw,c.source_info_raw,
 c.security_id,c.file_attributes_raw,c.file_name_utf16le
FROM originals c JOIN fi.source_record sr ON sr.source_batch_id=$1 AND sr.record_ordinal=c.parent_ordinal
JOIN fi.ntfs_object f ON f.ntfs_object_id=c.file_ntfs_object_id
JOIN fi.ntfs_object p ON p.ntfs_object_id=c.parent_ntfs_object_id
`,batch,scopedIDs,source)
    legacyRawWall:=time.Since(started)
    // Use new empty copies of the two legacy event tables for physical size
    // so earlier rolled-back benchmark pages cannot inflate the baseline.
    exec("CREATE TABLE fi_ci_usn_normalized.legacy_raw (LIKE fi.usn_volume_change INCLUDING ALL)")
    exec("CREATE TABLE fi_ci_usn_normalized.legacy_scoped (LIKE fi.usn_scoped_change INCLUDING ALL)")
    exec("INSERT INTO fi_ci_usn_normalized.legacy_raw SELECT * FROM fi.usn_volume_change WHERE source_record_id=ANY($1::bigint[])",rawIDs)
    exec("INSERT INTO fi_ci_usn_normalized.legacy_scoped SELECT * FROM fi.usn_scoped_change WHERE source_record_id=ANY($1::bigint[])",scopedIDs)
    legacyBytes:=size("fi_ci_usn_normalized",[]string{"legacy_raw","legacy_scoped"})
    started=time.Now()
    // Bound stage windows by existing capture groups; no whole-generation
    // temp table. Both origins arrive separately, as in live FI.
    for i:=0;i<len(rawIDs);i+=8192{
        end:=i+8192
        if end>len(rawIDs){end=len(rawIDs)}
        exec(ciNormalizedRawStage,rawIDs[i:end])
        if err:=ciNormalizedUSNFlush(ctx,tx);err!=nil{t.Fatal(err)}
    }
    rawWall:=time.Since(started)
    started=time.Now()
    for i:=0;i<len(scopedIDs);i+=8{
        end:=i+8
        if end>len(scopedIDs){end=len(scopedIDs)}
        exec(ciNormalizedScopedStage,scopedIDs[i:end])
        if err:=ciNormalizedUSNFlush(ctx,tx);err!=nil{t.Fatal(err)}
    }
    scopedWall:=time.Since(started)
    normalizedBytes:=size("fi_ci_usn_normalized",[]string{"interval","event","raw_origin","scoped_origin"})
    var facts,raw,scoped,intervals int64
    if err:=tx.QueryRow(ctx,`SELECT
 (SELECT count(*) FROM fi_ci_usn_normalized.event),
 (SELECT count(*) FROM fi_ci_usn_normalized.raw_origin),
 (SELECT count(*) FROM fi_ci_usn_normalized.scoped_origin),
 (SELECT count(*) FROM fi_ci_usn_normalized.interval)`).Scan(&facts,&raw,&scoped,&intervals);err!=nil{t.Fatal(err)}
    if facts!=expected||raw!=expected||scoped!=expected||intervals!=int64(len(fixtures)){
        t.Fatalf("normalized scale lost multiplicity facts=%d raw=%d scoped=%d intervals=%d expected=%d",facts,raw,scoped,intervals,expected)
    }
    // The full logical event facts and scope classifications must remain
    // identical. Use both directions of EXCEPT ALL rather than a count
    // alone, with independent native-key readback of legacy scoped rows.
    var mismatches int64
    if err:=tx.QueryRow(ctx,`
WITH original AS (
 SELECT ch.source_record_id,ch.change_ordinal,f.identity_method_version AS fm,
 f.file_reference_number AS fn,f.sequence_number AS fs,p.identity_method_version AS pm,
 p.file_reference_number AS pn,p.sequence_number AS ps,ch.usn,ch.event_timestamp,
 ch.major_version,ch.minor_version,ch.reason_raw,ch.source_info_raw,ch.security_id,
 ch.file_attributes_raw,ch.file_name_utf16le,ch.scope_class,ch.scope_reason
 FROM fi.usn_scoped_change ch
 JOIN fi.ntfs_object f ON f.ntfs_object_id=ch.file_ntfs_object_id
 JOIN fi.ntfs_object p ON p.ntfs_object_id=ch.parent_ntfs_object_id
 WHERE ch.source_record_id=ANY($1::bigint[])
), normalized AS (
 SELECT s.source_record_id,s.ordinal+1,e.file_method,e.file_number,e.file_sequence,
 e.parent_method,e.parent_number,e.parent_sequence,e.usn,e.event_timestamp,
 e.major_version,e.minor_version,e.reason_raw,e.source_info_raw,e.security_id,
 e.attributes,e.filename,s.scope_class,s.scope_reason
 FROM fi_ci_usn_normalized.scoped_origin s JOIN fi_ci_usn_normalized.event e USING(interval_id,ordinal)
)
SELECT count(*) FROM (
 (SELECT * FROM original EXCEPT ALL SELECT * FROM normalized)
 UNION ALL
 (SELECT * FROM normalized EXCEPT ALL SELECT * FROM original)
) d`,scopedIDs).Scan(&mismatches);err!=nil||mismatches!=0{t.Fatalf("normalized scoped readback mismatch=%d err=%v",mismatches,err)}
    t.Logf("FI NORMALIZED USN SCALE intervals=%d facts=%d raw_links=%d scoped_links=%d legacy_bytes=%d normalized_bytes=%d legacy_raw_sql_wall=%s normalized_raw_conversion_wall=%s normalized_scoped_conversion_wall=%s exact_facts=true conversion_only=true provisional_indexes=true",intervals,facts,raw,scoped,legacyBytes,normalizedBytes,legacyRawWall,rawWall,scopedWall)
    proveCompactNormalizedUSNScale(t,ctx,tx,source,batch,fixtures,expected)
    exec("ROLLBACK TO SAVEPOINT ci_normalized_scale")
    exec("RELEASE SAVEPOINT ci_normalized_scale")
}
