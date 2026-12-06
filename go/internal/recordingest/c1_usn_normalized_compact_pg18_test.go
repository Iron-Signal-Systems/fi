//go:build fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "encoding/base64"
    "encoding/hex"
    "errors"
    "math/big"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/jackc/pgx/v5"
    "github.com/jackc/pgx/v5/pgtype"
)

// The direct candidate transfers compact SQL interval IDs once resolved
// from exact native keys. It never materializes a second legacy event row
// or stages the wide interval tuple for every event. This fixture uses
// validated Go payloads and a bounded pgx COPY cursor, not SQL conversion.
const ciCompactStageDDL = `
CREATE TEMP TABLE fi_ci_usn_compact_stage (
 source_record_id bigint NOT NULL,
 interval_id bigint NOT NULL,
 ordinal integer NOT NULL,
 file_method text NOT NULL,file_number numeric(20,0) NOT NULL,file_sequence integer NOT NULL,
 parent_method text NOT NULL,parent_number numeric(20,0) NOT NULL,parent_sequence integer NOT NULL,
 usn numeric(20,0) NOT NULL,event_timestamp timestamptz NOT NULL,
 major_version smallint NOT NULL,minor_version smallint NOT NULL,
 reason_raw bigint NOT NULL,source_info_raw bigint NOT NULL,security_id bigint NOT NULL,
 attributes bigint NOT NULL,filename bytea NOT NULL,
 scope_class text,scope_reason text
) ON COMMIT DROP
`
var ciCompactColumns=[]string{
 "source_record_id","interval_id","ordinal","file_method","file_number","file_sequence",
 "parent_method","parent_number","parent_sequence","usn","event_timestamp","major_version",
 "minor_version","reason_raw","source_info_raw","security_id","attributes","filename","scope_class","scope_reason",
}
type ciCompactRow struct{
 source,interval int64
 ordinal int
 event records.USNChangeObservation
 class,reason string
 raw bool
}
type ciCompactCursor struct{
 rows []ciCompactRow
 offset int
 values [20]any
 numeric [3]big.Int
 err error
}
func(c *ciCompactCursor) number(i int,s string)pgtype.Numeric{
 n,e:=strictScopedDecimal(s)
 if e!=nil{c.err=e;return pgtype.Numeric{}}
 c.numeric[i].SetUint64(n)
 return pgtype.Numeric{Int:&c.numeric[i],Valid:true}
}
func(c *ciCompactCursor) integer(s string)int64{
 n,e:=strictScopedDecimal(s)
 if e!=nil{c.err=e}
 return int64(n)
}
func(c *ciCompactCursor)Next()bool{
 if c.err!=nil||c.offset>=len(c.rows){return false}
 r:=c.rows[c.offset]
 e:=r.event
 at,err:=time.Parse(time.RFC3339Nano,e.Timestamp)
 if err!=nil{c.err=err;return false}
 name,err:=base64.RawURLEncoding.DecodeString(e.FileNameUTF16LEBase64URL)
 if err!=nil{c.err=err;return false}
 var class,reason any
 if !r.raw{class,reason=r.class,r.reason}
 c.values=[20]any{r.source,r.interval,r.ordinal,
 e.FileIdentity.MethodVersion,c.number(0,e.FileIdentity.FileReferenceNumber),int32(c.integer(e.FileIdentity.SequenceNumber)),
 e.ParentIdentity.MethodVersion,c.number(1,e.ParentIdentity.FileReferenceNumber),int32(c.integer(e.ParentIdentity.SequenceNumber)),
 c.number(2,e.USN),at,int16(2),int16(c.integer(e.MinorVersion)),
 c.integer(e.ReasonRaw),c.integer(e.SourceInfoRaw),c.integer(e.SecurityID),c.integer(e.FileAttributesRaw),name,class,reason}
 c.offset++
 return c.err==nil
}
func(c *ciCompactCursor)Values()([]any,error){return c.values[:],c.err}
func(c *ciCompactCursor)Err()error{return c.err}

func ciCompactResolve(ctx context.Context,tx pgx.Tx,source string,fs []scopedUSNProjection)([]int64,error){
 scopes,journals,starts,ends:=make([]string,0,len(fs)),make([]string,0,len(fs)),make([]string,0,len(fs)),make([]string,0,len(fs))
 digests:=make([][]byte,0,len(fs))
 counts:=make([]int32,0,len(fs))
 for _,f:=range fs{
  v:=f.value
  d,err:=hex.DecodeString(v.SourceBatchSHA256);if err!=nil{return nil,err}
  scopes=append(scopes,v.CaptureScopeID)
  journals=append(journals,v.JournalID)
  starts=append(starts,v.StartUSN)
  ends=append(ends,v.NextUSN)
  digests=append(digests,d)
  counts=append(counts,int32(v.SourceRecordCount))
 }
 const input=`unnest($2::text[],$3::text[],$4::text[],$5::text[],$6::bytea[],$7::int[]) WITH ORDINALITY AS v(scope,journal,first,last,digest,n,pos)`
 args:=[]any{source,scopes,journals,starts,ends,digests,counts}
 if _,err:=tx.Exec(ctx,`INSERT INTO fi_ci_usn_normalized.interval(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest,record_count)
 SELECT DISTINCT $1::text,scope,journal::numeric,first::numeric,last::numeric,digest,n FROM `+input+`
 ORDER BY 1,2,3,4,5,6,7 ON CONFLICT DO NOTHING`,args...);err!=nil{return nil,err}
 rows,err:=tx.Query(ctx,`SELECT v.pos,i.id FROM `+input+`
 JOIN fi_ci_usn_normalized.interval i ON i.source_id=$1 AND i.capture_scope_id=v.scope AND i.journal_id=v.journal::numeric
 AND i.start_usn=v.first::numeric AND i.next_usn=v.last::numeric AND i.digest=v.digest AND i.record_count=v.n
 ORDER BY v.pos`,args...)
 if err!=nil{return nil,err}
 defer rows.Close()
 ids:=make([]int64,0,len(fs))
 for rows.Next(){
  var pos,id int64
  if err:=rows.Scan(&pos,&id);err!=nil{return nil,err}
  if pos!=int64(len(ids)+1)||id<=0{return nil,errors.New("compact normalized interval binding mismatch")}
  ids=append(ids,id)
 }
 if err:=rows.Err();err!=nil{return nil,err}
 if len(ids)!=len(fs){return nil,errors.New("compact normalized interval cardinality mismatch")}
 return ids,nil
}

// Each flush contains one origin kind and a bounded number of events.
// Exact stored field comparison occurs after the conflict-safe event insert
// (a fresh READ COMMITTED snapshot), before either signed-origin link.
func ciCompactFlush(ctx context.Context,tx pgx.Tx,rows []ciCompactRow,raw bool)error{
 if len(rows)==0{return nil}
 if len(rows)>8192{return errors.New("compact normalized stage too large")}
 copied,err:=tx.CopyFrom(ctx,pgx.Identifier{"pg_temp","fi_ci_usn_compact_stage"},ciCompactColumns,&ciCompactCursor{rows:rows})
 if err!=nil{return err}
 if copied!=int64(len(rows)){return errors.New("compact normalized stage short COPY")}
 if _,err=tx.Exec(ctx,`
INSERT INTO fi_ci_usn_normalized.event
SELECT DISTINCT ON (s.interval_id,s.ordinal) s.interval_id,s.ordinal,s.file_method,s.file_number,s.file_sequence,
 s.parent_method,s.parent_number,s.parent_sequence,s.usn,s.event_timestamp,
 s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,s.security_id,s.attributes,s.filename
FROM pg_temp.fi_ci_usn_compact_stage s
WHERE NOT EXISTS(SELECT 1 FROM fi_ci_usn_normalized.event e WHERE e.interval_id=s.interval_id AND e.ordinal=s.ordinal)
ORDER BY s.interval_id,s.ordinal
ON CONFLICT DO NOTHING`);err!=nil{return err}
 var bad bool
 if err=tx.QueryRow(ctx,`SELECT EXISTS(
 SELECT 1 FROM pg_temp.fi_ci_usn_compact_stage s
 LEFT JOIN fi_ci_usn_normalized.interval i ON i.id=s.interval_id
 LEFT JOIN fi_ci_usn_normalized.event e ON e.interval_id=s.interval_id AND e.ordinal=s.ordinal
 WHERE i.id IS NULL OR s.ordinal<0 OR s.ordinal>=i.record_count OR s.usn<i.start_usn OR s.usn>=i.next_usn
 OR e.interval_id IS NULL OR
 ROW(e.file_method,e.file_number,e.file_sequence,e.parent_method,e.parent_number,e.parent_sequence,
 e.usn,e.event_timestamp,e.major_version,e.minor_version,e.reason_raw,e.source_info_raw,e.security_id,e.attributes,e.filename)
 IS DISTINCT FROM
 ROW(s.file_method,s.file_number,s.file_sequence,s.parent_method,s.parent_number,s.parent_sequence,
 s.usn,s.event_timestamp,s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,s.security_id,s.attributes,s.filename)
 )`).Scan(&bad);err!=nil{return err}
 if bad{return errors.New("compact normalized USN fact conflict")}
 q:=`INSERT INTO fi_ci_usn_normalized.scoped_origin SELECT source_record_id,interval_id,ordinal,scope_class,scope_reason FROM pg_temp.fi_ci_usn_compact_stage`
 if raw{q=`INSERT INTO fi_ci_usn_normalized.raw_origin SELECT source_record_id,interval_id,ordinal FROM pg_temp.fi_ci_usn_compact_stage`}
 tag,err:=tx.Exec(ctx,q)
 if err!=nil{return err}
 if tag.RowsAffected()!=copied{return errors.New("compact normalized origin short insert")}
 _,err=tx.Exec(ctx,"TRUNCATE pg_temp.fi_ci_usn_compact_stage")
 return err
}

func proveCompactNormalizedUSNScale(t *testing.T,ctx context.Context,tx pgx.Tx,source string,batch int64,fixtures []scopedUSNProjection,want int64){
 t.Helper()
 exec:=func(sql string,args ...any){t.Helper();if _,err:=tx.Exec(ctx,sql,args...);err!=nil{t.Fatal(err)}}
 exec("SAVEPOINT compact_normalized_scale")
 exec("TRUNCATE fi_ci_usn_normalized.raw_origin,fi_ci_usn_normalized.scoped_origin,fi_ci_usn_normalized.event,fi_ci_usn_normalized.interval RESTART IDENTITY")
 exec(ciCompactStageDDL)
 // SourceParent fixture ordinals were assigned in source_record_id then
 // child ordinal order. Fetch that mapping explicitly, not RETURNING order.
 ids:=make([]int64,0,want)
 rs,err:=tx.Query(ctx,`SELECT source_record_id FROM fi.source_record WHERE source_batch_id=$1 AND record_ordinal>20000 AND record_ordinal<=20000+$2 AND record_kind='USNVolumeChange' ORDER BY record_ordinal`,batch,want)
 if err!=nil{t.Fatal(err)}
 for rs.Next(){var id int64;if err:=rs.Scan(&id);err!=nil{rs.Close();t.Fatal(err)};ids=append(ids,id)}
 err=rs.Err();rs.Close()
 if err!=nil||int64(len(ids))!=want{t.Fatalf("compact source parent count=%d/%d: %v",len(ids),want,err)}
 for i:=1;i<len(fixtures);i++{if fixtures[i-1].sourceRecordID>=fixtures[i].sourceRecordID{t.Fatal("unordered compact fixture parent IDs")}}
 // Compare the existing live Go/COPY event path against compact COPY
 // on the same fixture and already present source parents. Include the
 // existing scoped capture envelope and prefetch in BOTH paths separately.
 // Retain exact legacy data for independent readback after rollback.
 exec("SAVEPOINT compact_legacy_direct")
 scopedIDs:=make([]int64,0,len(fixtures))
 inputs:=make([]ntfsIdentityPrefetchInput,0,len(fixtures))
 for _,f:=range fixtures{
  scopedIDs=append(scopedIDs,f.sourceRecordID)
  inputs=append(inputs,scopedUSNIdentityInput(source,f.sourceRecordID,f.value))
 }
 exec("DELETE FROM fi.usn_volume_change WHERE source_record_id=ANY($1::bigint[])",ids)
 exec("DELETE FROM fi.usn_scoped_change WHERE source_record_id=ANY($1::bigint[])",scopedIDs)
 exec("DELETE FROM fi.usn_scoped_capture WHERE source_record_id=ANY($1::bigint[])",scopedIDs)
 startedLegacy:=time.Now()
 state:=&usnVolumeChangeCopyState{}
 rawCtx:=context.WithValue(ctx,usnVolumeChangeCopyContextKey{},state)
 ordinal:=0
 for _,f:=range fixtures{
  v:=f.value
  for j,e:=range v.Included{
   p:=usnVolumeChangePayload{Version:usnOriginalVolumeVersion,CaptureScopeID:v.CaptureScopeID,
    JournalID:v.JournalID,StartUSN:v.StartUSN,NextUSN:v.NextUSN,
    SourceBatchSHA256:v.SourceBatchSHA256,SourceRecordCount:v.SourceRecordCount,RecordOrdinal:j,Change:e.Source}
   if err:=projectValidatedUSNVolumeChange(rawCtx,tx,source,ids[ordinal],v.CaptureScopeID,p);err!=nil{t.Fatal(err)}
   ordinal++
  }
 }
 if err:=state.flush(ctx,tx);err!=nil{t.Fatal(err)}
 if state.committed!=want{t.Fatal("legacy direct raw COPY count changed")}
 legacyRawWall:=time.Since(startedLegacy)
 identityCtx:=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
 identityCtx=context.WithValue(identityCtx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
 startedLegacy=time.Now()
 if err:=prefetchNTFSIdentities(identityCtx,tx,inputs);err!=nil{t.Fatal(err)}
 if err:=projectValidatedUSNScopedCaptures(identityCtx,tx,source,fixtures);err!=nil{t.Fatal(err)}
 legacyScopedWall:=time.Since(startedLegacy)
 exec("ROLLBACK TO SAVEPOINT compact_legacy_direct")
 exec("RELEASE SAVEPOINT compact_legacy_direct")
 t.Logf("FI LEGACY DIRECT USN COPY facts=%d raw_wall=%s scoped_wall=%s warm_identity_tables=true typed_go_input=true source_parents_excluded=true scoped_envelope_included=true",want,legacyRawWall,legacyScopedWall)
 for _,rawFirst:=range []bool{true,false}{
  exec("SAVEPOINT compact_arrival")
  started:=time.Now()
  intervalIDs,err:=ciCompactResolve(ctx,tx,source,fixtures)
  if err!=nil{t.Fatal(err)}
  resolveWall:=time.Since(started)
  load:=func(raw bool)time.Duration{
   t.Helper()
   start:=time.Now()
   rows:=make([]ciCompactRow,0,4096)
   cursor:=0
   for i,f:=range fixtures{
    for j,e:=range f.value.Included{
     id:=f.sourceRecordID
     if raw{id=ids[cursor]}
     rows=append(rows,ciCompactRow{source:id,interval:intervalIDs[i],ordinal:j,event:e.Source,class:e.Class,reason:e.Reason,raw:raw})
     cursor++
     if len(rows)==cap(rows){if err:=ciCompactFlush(ctx,tx,rows,raw);err!=nil{t.Fatal(err)};clear(rows);rows=rows[:0]}
    }
   }
   if err:=ciCompactFlush(ctx,tx,rows,raw);err!=nil{t.Fatal(err)}
   return time.Since(start)
  }
  first:=load(rawFirst)
  second:=load(!rawFirst)
  var facts,raw,scoped int64
  if err:=tx.QueryRow(ctx,`SELECT (SELECT count(*) FROM fi_ci_usn_normalized.event),(SELECT count(*) FROM fi_ci_usn_normalized.raw_origin),(SELECT count(*) FROM fi_ci_usn_normalized.scoped_origin)`).Scan(&facts,&raw,&scoped);err!=nil{t.Fatal(err)}
  if facts!=want||raw!=want||scoped!=want{t.Fatalf("compact normalized counts=%d/%d/%d wanted=%d",facts,raw,scoped,want)}
  var mismatch int64
  if err:=tx.QueryRow(ctx,`
SELECT count(*) FROM fi_ci_usn_normalized.raw_origin o
JOIN fi_ci_usn_normalized.event e USING(interval_id,ordinal)
JOIN fi_ci_usn_normalized.interval i ON i.id=o.interval_id
LEFT JOIN fi.usn_volume_change v ON v.source_record_id=o.source_record_id
WHERE v.source_record_id IS NULL OR ROW(i.source_id,i.capture_scope_id,i.journal_id,i.start_usn,i.next_usn,i.digest,i.record_count,
 o.ordinal,e.file_method,e.file_number,e.file_sequence,e.parent_method,e.parent_number,e.parent_sequence,e.usn,e.event_timestamp,
 e.major_version,e.minor_version,e.reason_raw,e.source_info_raw,e.security_id,e.attributes,e.filename)
 IS DISTINCT FROM ROW(v.source_id,v.capture_scope_id,v.journal_id,v.start_usn,v.next_usn,v.source_batch_sha256,v.source_record_count,
 v.change_ordinal,v.file_identity_method,v.file_reference_number,v.file_sequence_number,v.parent_identity_method,v.parent_reference_number,v.parent_sequence_number,v.usn,v.event_timestamp,
 v.major_version,v.minor_version,v.reason_raw,v.source_info_raw,v.security_id,v.file_attributes_raw,v.file_name_utf16le)`).Scan(&mismatch);err!=nil||mismatch!=0{t.Fatalf("compact raw exact readback mismatch=%d err=%v",mismatch,err)}
  if err:=tx.QueryRow(ctx,`
SELECT count(*) FROM fi_ci_usn_normalized.scoped_origin o
JOIN fi_ci_usn_normalized.event e USING(interval_id,ordinal)
LEFT JOIN fi.usn_scoped_change v ON v.source_record_id=o.source_record_id AND v.change_ordinal=o.ordinal+1
LEFT JOIN fi.ntfs_object f ON f.ntfs_object_id=v.file_ntfs_object_id
LEFT JOIN fi.ntfs_object p ON p.ntfs_object_id=v.parent_ntfs_object_id
WHERE v.source_record_id IS NULL OR ROW(e.file_method,e.file_number,e.file_sequence,e.parent_method,e.parent_number,e.parent_sequence,e.usn,e.event_timestamp,
 e.major_version,e.minor_version,e.reason_raw,e.source_info_raw,e.security_id,e.attributes,e.filename,o.scope_class,o.scope_reason)
 IS DISTINCT FROM ROW(f.identity_method_version,f.file_reference_number,f.sequence_number,p.identity_method_version,p.file_reference_number,p.sequence_number,v.usn,v.event_timestamp,
 v.major_version,v.minor_version,v.reason_raw,v.source_info_raw,v.security_id,v.file_attributes_raw,v.file_name_utf16le,v.scope_class,v.scope_reason)`).Scan(&mismatch);err!=nil||mismatch!=0{t.Fatalf("compact scoped exact readback mismatch=%d err=%v",mismatch,err)}
  t.Logf("FI COMPACT NORMALIZED DIRECT COPY facts=%d raw_first=%t resolve_wall=%s first_wall=%s second_wall=%s exact_facts=true typed_go_input=true source_parents_excluded=true scoped_envelope_excluded=true prototype_only=true",facts,rawFirst,resolveWall,first,second)
  exec("ROLLBACK TO SAVEPOINT compact_arrival")
  exec("RELEASE SAVEPOINT compact_arrival")
 }
 exec("ROLLBACK TO SAVEPOINT compact_normalized_scale")
 exec("RELEASE SAVEPOINT compact_normalized_scale")
}
