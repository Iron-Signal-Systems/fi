//go:build fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "strings"
    "testing"
    "time"

    "github.com/jackc/pgx/v5"
)

// Exact pre-optimization origin proof from deployed base 2750b62387183dfa67526204d064853c7a310a85.
// Test only: never selected by the runtime writer.
const normalizedUSNDeployedOriginProofSQL = `SELECT EXISTS(
 SELECT 1 FROM pg_temp.fi_usn_normalized_stage s
 JOIN fi_ci_usn_normalized.interval i ON i.id=s.interval_id
 LEFT JOIN LATERAL (
  SELECT sr.record_kind,sr.scope_id,g.source_id
  FROM fi.source_record sr
  JOIN fi.source_batch b ON b.source_batch_id=sr.source_batch_id
  JOIN fi.recorded_generation g ON g.recorded_generation_id=b.recorded_generation_id
  WHERE sr.source_record_id=s.source_record_id OFFSET 0
 ) ledger ON true
 LEFT JOIN LATERAL (
  SELECT c.source_record_id,c.capture_scope_id,c.governed_scope_id,c.journal_id,
         c.start_usn,c.next_usn,c.source_batch_sha256,c.source_record_count,
         c.included_record_count
  FROM fi.usn_scoped_capture c WHERE c.source_record_id=s.source_record_id AND NOT $1
  OFFSET 0
 ) c ON true
 WHERE ledger.source_id IS DISTINCT FROM i.source_id
 OR ($1 AND (ledger.record_kind IS DISTINCT FROM 'USNVolumeChange'
          OR ledger.scope_id IS DISTINCT FROM i.capture_scope_id
          OR s.scope_class IS NOT NULL OR s.scope_reason IS NOT NULL))
 OR (NOT $1 AND (ledger.record_kind IS DISTINCT FROM 'USNScopedCapture'
          OR c.source_record_id IS NULL
          OR ledger.scope_id IS DISTINCT FROM c.governed_scope_id
          OR ROW(c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn,c.source_batch_sha256,c.source_record_count)
             IS DISTINCT FROM ROW(i.capture_scope_id,i.journal_id,i.start_usn,i.next_usn,i.digest,i.record_count)
          OR s.ordinal>=c.included_record_count
          OR s.scope_class IS NULL OR s.scope_reason IS NULL))
)`

func checkNormalizedOriginProofParity(t *testing.T,ctx context.Context,tx pgx.Tx,store normalizedUSNStore,raw,want bool){
 t.Helper()
 var baseline bool
 if err:=tx.QueryRow(ctx,store.sql(normalizedUSNDeployedOriginProofSQL),raw).Scan(&baseline);err!=nil||baseline!=want{
  t.Fatalf("deployed origin proof raw=%t got=%t want=%t err=%v",raw,baseline,want,err)
 }
 if candidate,err:=store.originConflict(ctx,tx,raw);err!=nil||candidate!=want{
  t.Fatalf("candidate origin proof raw=%t got=%t want=%t err=%v",raw,candidate,want,err)
 }
}

// Compare identical read-only proofs over the exact same staged rows.
// Reverse execution order after ANALYZE, and retain actual executor plans,
// buffers and loop counts. The first pass is un-analyzed, NOT a cold-cache
// guarantee. Neither these SQL-only times nor their sum is accepted throughput.
func profileNormalizedOriginProof(t *testing.T,ctx context.Context,tx pgx.Tx,store normalizedUSNStore,raw bool,n int){
 t.Helper()
 candidate:=normalizedUSNScopedOriginProofSQL
 if raw{candidate=normalizedUSNRawOriginProofSQL}
 type proof struct{name,sql string;args []any}
 old:=proof{"deployed_2750b623",normalizedUSNDeployedOriginProofSQL,[]any{raw}}
 next:=proof{"candidate",candidate,nil}
 for _,analyzed:=range []bool{false,true}{
  order:=[]proof{old,next}
  if analyzed{
   if _,err:=tx.Exec(ctx,"ANALYZE pg_temp.fi_usn_normalized_stage");err!=nil{t.Fatal(err)}
   order=[]proof{next,old}
  }
  for _,p:=range order{
   started:=time.Now()
   rows,err:=tx.Query(ctx,"EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, SUMMARY ON) "+store.sql(p.sql),p.args...)
   if err!=nil{t.Fatal(err)}
   var plan []string
   for rows.Next(){
    var line string
    if err:=rows.Scan(&line);err!=nil{rows.Close();t.Fatal(err)}
    plan=append(plan,line)
   }
   err=rows.Err();rows.Close()
   if err!=nil||len(plan)==0{t.Fatalf("missing origin proof plan: %v",err)}
   t.Logf("FI NORMALIZED ORIGIN PROFILE variant=%s raw=%t staged_rows=%d stage_analyzed=%t sql_calls=1 explain_wall=%s proof_only=true\n%s",p.name,raw,n,analyzed,time.Since(started),strings.Join(plan,"\n"))
  }
 }
 checkNormalizedOriginProofParity(t,ctx,tx,store,raw,false)
}

// The direct candidate transfers compact SQL interval IDs once resolved
// from exact native keys. It never materializes a second legacy event row
// or stages the wide interval tuple for every event. This fixture uses
// validated Go payloads and a bounded pgx COPY cursor, not SQL conversion.
func proveCompactNormalizedUSNScale(t *testing.T,ctx context.Context,tx pgx.Tx,source string,batch int64,fixtures []scopedUSNProjection,want int64){
 t.Helper()
 exec:=func(sql string,args ...any){t.Helper();if _,err:=tx.Exec(ctx,sql,args...);err!=nil{t.Fatal(err)}}
 exec("SAVEPOINT compact_normalized_scale")
 exec("TRUNCATE fi_ci_usn_normalized.raw_origin,fi_ci_usn_normalized.scoped_origin,fi_ci_usn_normalized.event,fi_ci_usn_normalized.interval RESTART IDENTITY")
 exec(normalizedUSNStageDDL)
 store:=normalizedUSNDisposable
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
  intervalIDs,err:=store.resolve(ctx,tx,source,fixtures)
  if err!=nil{t.Fatal(err)}
  resolveWall:=time.Since(started)
  load:=func(raw bool)time.Duration{
   t.Helper()
   start:=time.Now()
   rows:=make([]normalizedUSNRow,0,4096)
   cursor:=0
   for i,f:=range fixtures{
    for j,e:=range f.value.Included{
     id:=f.sourceRecordID
     if raw{id=ids[cursor]}
     rows=append(rows,normalizedUSNRow{source:id,interval:intervalIDs[i],ordinal:j,event:e.Source,class:e.Class,reason:e.Reason,raw:raw})
     cursor++
     if len(rows)==cap(rows){if err:=store.flush(ctx,tx,rows,raw);err!=nil{t.Fatal(err)};clear(rows);rows=rows[:0]}
    }
   }
   if err:=store.flush(ctx,tx,rows,raw);err!=nil{t.Fatal(err)}
   return time.Since(start)
  }
  first:=load(rawFirst)
  // A valid event cannot acquire an origin of the wrong signed kind.
  exec("SAVEPOINT compact_wrong_origin")
  f:=fixtures[0]
  wrong:=normalizedUSNRow{source:f.sourceRecordID,interval:intervalIDs[0],ordinal:0,event:f.value.Included[0].Source,raw:true}
  if err:=store.flush(ctx,tx,[]normalizedUSNRow{wrong},true);err==nil||err.Error()!="normalized USN exact signed origin conflict"{t.Fatalf("wrong signed origin not rejected: %v",err)}
  exec("ROLLBACK TO SAVEPOINT compact_wrong_origin")
  exec("RELEASE SAVEPOINT compact_wrong_origin")
  // Exercise the grouped proof directly with multiple children of one
  // signed capture. A bad last ordinal or a single null scope must
  // invalidate the entire group, not just its representative row.
  exec("SAVEPOINT compact_grouped_origin_proof")
  if len(f.value.Included)<2{t.Fatal("grouped origin fixture requires multiple children")}
  sample:=make([]normalizedUSNRow,0,2)
  for j,e:=range f.value.Included[:2]{
   sample=append(sample,normalizedUSNRow{source:f.sourceRecordID,interval:intervalIDs[0],ordinal:j,event:e.Source,class:e.Class,reason:e.Reason})
  }
  if n,err:=tx.CopyFrom(ctx,pgx.Identifier{"pg_temp","fi_usn_normalized_stage"},normalizedUSNColumns,&normalizedUSNCursor{rows:sample});err!=nil||n!=2{t.Fatalf("grouped origin stage: %d %v",n,err)}
  checkGroup:=func(want bool){
   t.Helper()
   checkNormalizedOriginProofParity(t,ctx,tx,store,false,want)
  }
  checkGroup(false)
  exec("SAVEPOINT compact_grouped_bad_ordinal")
  exec("UPDATE pg_temp.fi_usn_normalized_stage SET ordinal=(SELECT included_record_count FROM fi.usn_scoped_capture WHERE source_record_id=$1) WHERE ordinal=1",f.sourceRecordID)
  checkGroup(true)
  exec("ROLLBACK TO SAVEPOINT compact_grouped_bad_ordinal")
  exec("RELEASE SAVEPOINT compact_grouped_bad_ordinal")
  exec("SAVEPOINT compact_grouped_bad_scope")
  exec("UPDATE pg_temp.fi_usn_normalized_stage SET scope_reason=NULL WHERE ordinal=1")
  checkGroup(true)
  exec("ROLLBACK TO SAVEPOINT compact_grouped_bad_scope")
  exec("RELEASE SAVEPOINT compact_grouped_bad_scope")
  exec("UPDATE pg_temp.fi_usn_normalized_stage SET source_record_id=$1 WHERE ordinal=1",ids[0])
  checkGroup(true)
  exec("ROLLBACK TO SAVEPOINT compact_grouped_origin_proof")
  exec("RELEASE SAVEPOINT compact_grouped_origin_proof")
  t.Log("FI NORMALIZED GROUPED ORIGIN PROOF PASS exact_origin=true child_ordinal_bound=true child_null_scope_rejected=true")
  // Use a bounded dense scoped stage rather than the two-row rejection fixture.
  exec("SAVEPOINT compact_dense_scoped_profile")
  denseScoped:=make([]normalizedUSNRow,0,4096)
  for i,f:=range fixtures{
   for j,e:=range f.value.Included{
    if len(denseScoped)==cap(denseScoped){break}
    denseScoped=append(denseScoped,normalizedUSNRow{source:f.sourceRecordID,interval:intervalIDs[i],ordinal:j,event:e.Source,class:e.Class,reason:e.Reason})
   }
   if len(denseScoped)==cap(denseScoped){break}
  }
  if len(denseScoped)<2{t.Fatal("dense scoped profile fixture too small")}
  if n,err:=tx.CopyFrom(ctx,pgx.Identifier{"pg_temp","fi_usn_normalized_stage"},normalizedUSNColumns,&normalizedUSNCursor{rows:denseScoped});err!=nil||n!=int64(len(denseScoped)){t.Fatalf("dense scoped profile stage: %d %v",n,err)}
  profileNormalizedOriginProof(t,ctx,tx,store,false,len(denseScoped))
  exec("ROLLBACK TO SAVEPOINT compact_dense_scoped_profile")
  exec("RELEASE SAVEPOINT compact_dense_scoped_profile")
  // Exercise raw ledger grouping with many distinct source parents in
  // the same source batch, including a missing signed origin and a bad
  // per-event scope field. This is proof-only timing, not throughput.
  exec("SAVEPOINT compact_raw_batch_proof")
  rawSample:=make([]normalizedUSNRow,0,4096)
  for i,f:=range fixtures{
   for j,e:=range f.value.Included{
    if len(rawSample)==cap(rawSample){break}
    rawSample=append(rawSample,normalizedUSNRow{source:ids[len(rawSample)],interval:intervalIDs[i],ordinal:j,event:e.Source,raw:true})
   }
   if len(rawSample)==cap(rawSample){break}
  }
  if len(rawSample)<2{t.Fatal("raw batch proof fixture too small")}
  if n,err:=tx.CopyFrom(ctx,pgx.Identifier{"pg_temp","fi_usn_normalized_stage"},normalizedUSNColumns,&normalizedUSNCursor{rows:rawSample});err!=nil||n!=int64(len(rawSample)){t.Fatalf("raw batch proof stage: %d %v",n,err)}
  checkRaw:=func(want bool){
   t.Helper()
   checkNormalizedOriginProofParity(t,ctx,tx,store,true,want)
  }
  profileNormalizedOriginProof(t,ctx,tx,store,true,len(rawSample))
  exec("SAVEPOINT compact_raw_missing")
  exec("UPDATE pg_temp.fi_usn_normalized_stage SET source_record_id=-1 WHERE source_record_id=$1",rawSample[0].source)
  checkRaw(true)
  exec("ROLLBACK TO SAVEPOINT compact_raw_missing")
  exec("RELEASE SAVEPOINT compact_raw_missing")
  exec("SAVEPOINT compact_raw_bad_scope")
  exec("UPDATE pg_temp.fi_usn_normalized_stage SET scope_class='unexpected' WHERE source_record_id=$1",rawSample[0].source)
  checkRaw(true)
  exec("ROLLBACK TO SAVEPOINT compact_raw_bad_scope")
  exec("RELEASE SAVEPOINT compact_raw_bad_scope")
  exec("UPDATE pg_temp.fi_usn_normalized_stage SET source_record_id=$1 WHERE source_record_id=$2",fixtures[0].sourceRecordID,rawSample[0].source)
  checkRaw(true)
  exec("ROLLBACK TO SAVEPOINT compact_raw_batch_proof")
  exec("RELEASE SAVEPOINT compact_raw_batch_proof")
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
 proveCanonicalNormalizedUSNLayout(t,ctx,tx,source,fixtures,ids,scopedIDs,want)
 proveNormalizedUSNOfflineBackfill(t,ctx,tx,ids[0],source,fixtures[0])
 exec("ROLLBACK TO SAVEPOINT compact_normalized_scale")
 exec("RELEASE SAVEPOINT compact_normalized_scale")
}

func proveCanonicalNormalizedUSNLayout(t *testing.T,ctx context.Context,tx pgx.Tx,source string,fixtures []scopedUSNProjection,rawIDs,scopedIDs []int64,want int64){
 t.Helper()
 exec:=func(q string,args ...any){t.Helper();if _,err:=tx.Exec(ctx,q,args...);err!=nil{t.Fatal(err)}}
 exec("SAVEPOINT canonical_normalized_layout")
 exec(normalizedUSNSchemaCandidate,pgx.QueryExecModeSimpleProtocol)
 // Preserve original scoped rows in a transaction-local reference table
 // and exercise the actual envelope projector, without dual writing.
 exec("CREATE TEMP TABLE fi_normalized_reference_scoped ON COMMIT DROP AS SELECT * FROM fi.usn_scoped_change WHERE source_record_id=ANY($1::bigint[])",scopedIDs)
 exec("DELETE FROM fi.usn_scoped_change WHERE source_record_id=ANY($1::bigint[])",scopedIDs)
 exec("DELETE FROM fi.usn_scoped_capture WHERE source_record_id=ANY($1::bigint[])",scopedIDs)
 p:=&normalizedUSNProjection{store:normalizedUSNCanonical,stageReady:true}
 state:=&usnVolumeChangeCopyState{normalized:p.raw}
 rawCtx:=context.WithValue(ctx,usnVolumeChangeCopyContextKey{},state)
 started:=time.Now()
 cursor:=0
 for _,f:=range fixtures{
  v:=f.value
  for j,e:=range v.Included{
   payload:=usnVolumeChangePayload{Version:usnOriginalVolumeVersion,CaptureScopeID:v.CaptureScopeID,
    JournalID:v.JournalID,StartUSN:v.StartUSN,NextUSN:v.NextUSN,SourceBatchSHA256:v.SourceBatchSHA256,
    SourceRecordCount:v.SourceRecordCount,RecordOrdinal:j,Change:e.Source}
   if err:=projectValidatedUSNVolumeChange(rawCtx,tx,source,rawIDs[cursor],v.CaptureScopeID,payload);err!=nil{t.Fatal(err)}
   cursor++
  }
 }
 if err:=state.flush(rawCtx,tx);err!=nil{t.Fatal(err)}
 if state.committed!=want{t.Fatal("normalized raw projector lost rows")}
 rawWall:=time.Since(started)
 scopedCtx:=context.WithValue(ctx,ntfsObjectCacheContextKey{},newNTFSObjectCache())
 scopedCtx=context.WithValue(scopedCtx,ntfsScopeIdentityCacheContextKey{},newNTFSScopeIdentityCache())
 scopedCtx=context.WithValue(scopedCtx,scopedUSNNormalizedProjectorKey{},scopedUSNNormalizedProjector(p.scoped))
 inputs:=make([]ntfsIdentityPrefetchInput,0,len(fixtures))
 for _,f:=range fixtures{inputs=append(inputs,scopedUSNIdentityInput(source,f.sourceRecordID,f.value))}
 started=time.Now()
 if err:=prefetchNTFSIdentities(scopedCtx,tx,inputs);err!=nil{t.Fatal(err)}
 if err:=projectValidatedUSNScopedCaptures(scopedCtx,tx,source,fixtures);err!=nil{t.Fatal(err)}
 scopedWall:=time.Since(started)
 t.Logf("FI NORMALIZED ACTUAL PROJECTORS raw_records=%d scoped_events=%d raw_wall=%s scoped_wall=%s scoped_envelope_included=true legacy_child_dual_write=false source_parents_excluded=true",want,want,rawWall,scopedWall)
 for _,check:=range []struct{legacy,readback string;ids []int64}{
  {"fi.usn_volume_change","usn_normalized_raw_readback",rawIDs},
  {"pg_temp.fi_normalized_reference_scoped","usn_normalized_scoped_readback",scopedIDs},
 }{
  // Identifiers are fixed in the fixture. Both directions catch missing,
  // changed and additional rows including exact scoped surrogate FKs.
  q:="WITH original AS (SELECT * FROM "+check.legacy+" WHERE source_record_id=ANY($1::bigint[])), projected AS (SELECT * FROM fi."+check.readback+") SELECT (SELECT count(*) FROM projected), (SELECT count(*) FROM ((SELECT * FROM original EXCEPT ALL SELECT * FROM projected) UNION ALL (SELECT * FROM projected EXCEPT ALL SELECT * FROM original)) d)"
  var n,bad int64
  if err:=tx.QueryRow(ctx,q,check.ids).Scan(&n,&bad);err!=nil||n!=want||bad!=0{t.Fatalf("canonical normalized %s rows=%d/%d mismatch=%d error=%v",check.legacy,n,want,bad,err)}
 }
 var facts,bytes,legacyBytes int64
 if err:=tx.QueryRow(ctx,`SELECT
 (SELECT count(*) FROM fi.usn_normalized_event),
 (SELECT sum(pg_total_relation_size(c.oid))::bigint FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='fi' AND c.relname IN ('usn_normalized_interval','usn_normalized_event','usn_normalized_raw_origin','usn_normalized_scoped_origin')),
 (SELECT sum(pg_total_relation_size(c.oid))::bigint FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='fi_ci_usn_normalized' AND c.relname IN ('legacy_raw','legacy_scoped'))`).Scan(&facts,&bytes,&legacyBytes);err!=nil||facts!=want{t.Fatalf("canonical normalized facts=%d/%d error=%v",facts,want,err)}
 t.Logf("FI NORMALIZED CANONICAL CANDIDATE facts=%d raw_links=%d scoped_links=%d legacy_bytes=%d normalized_bytes=%d indexed_readbacks=true exact_rows=true migration_installed=false",facts,want,want,legacyBytes,bytes)
 exec("ROLLBACK TO SAVEPOINT canonical_normalized_layout")
 exec("RELEASE SAVEPOINT canonical_normalized_layout")
 var absent bool
 if err:=tx.QueryRow(ctx,"SELECT to_regclass('fi.usn_normalized_event') IS NULL AND to_regclass('fi.usn_normalized_raw_readback') IS NULL").Scan(&absent);err!=nil||!absent{t.Fatal("normalized candidate DDL rollback left canonical residue")}
}

func proveNormalizedUSNOfflineBackfill(t *testing.T,ctx context.Context,tx pgx.Tx,conflictID int64,source string,fixture scopedUSNProjection){
 t.Helper()
 exec:=func(q string,args ...any){t.Helper();if _,err:=tx.Exec(ctx,q,args...);err!=nil{t.Fatal(err)}}
 exec("SAVEPOINT normalized_offline_backfill")
 // The deployed C220 has no fi_ingest role. Rename the disposable fixture
 // role transactionally (its OID/dependencies are preserved) and test the
 // actual storage, backfill, cutover, ACL and rollback without that name.
 exec("ALTER ROLE fi_ingest RENAME TO fi_ingest_normalized_fixture_only")
 var legacyAbsent bool
 if err:=tx.QueryRow(ctx,"SELECT to_regrole('fi_ingest') IS NULL").Scan(&legacyAbsent);err!=nil||!legacyAbsent{t.Fatalf("legacy role still present: %v",err)}
 if active,err:=c1NormalizedUSNLayout(ctx,tx);err!=nil||active{t.Fatalf("legacy layout rejected: %t %v",active,err)}
 exec(normalizedUSNSchemaCandidate,pgx.QueryExecModeSimpleProtocol)
 if _,err:=c1NormalizedUSNLayout(ctx,tx);err==nil{t.Fatal("partial normalized layout accepted")}
 exec("SAVEPOINT normalized_offline_conflict")
 exec("UPDATE fi.usn_volume_change SET source_info_raw=CASE WHEN source_info_raw=0 THEN 1 ELSE 0 END WHERE source_record_id=$1",conflictID)
 if _,err:=tx.Exec(ctx,normalizedUSNBackfillCandidate,pgx.QueryExecModeSimpleProtocol);err==nil{t.Fatal("offline backfill accepted inconsistent original facts")}
 exec("ROLLBACK TO SAVEPOINT normalized_offline_conflict")
 exec("RELEASE SAVEPOINT normalized_offline_conflict")
 started:=time.Now()
 exec(normalizedUSNBackfillCandidate,pgx.QueryExecModeSimpleProtocol)
 var raw,scoped,facts int64
 if err:=tx.QueryRow(ctx,"SELECT (SELECT count(*) FROM fi.usn_normalized_raw_origin),(SELECT count(*) FROM fi.usn_normalized_scoped_origin),(SELECT count(*) FROM fi.usn_normalized_event)").Scan(&raw,&scoped,&facts);err!=nil{t.Fatal(err)}
 if raw<16384||scoped<16384||facts<16384{t.Fatalf("offline backfill incomplete: %d/%d/%d",raw,scoped,facts)}
 t.Logf("FI NORMALIZED OFFLINE BACKFILL raw_links=%d scoped_links=%d facts=%d wall=%s exact_readback=true conflicting_facts_rejected=true legacy_retained=true",raw,scoped,facts,time.Since(started))
 exec("CREATE TEMP TABLE fi_cutover_reference_raw ON COMMIT DROP AS SELECT * FROM fi.usn_volume_change")
 exec("CREATE TEMP TABLE fi_cutover_reference_scoped ON COMMIT DROP AS SELECT * FROM fi.usn_scoped_change")
 exec("CREATE TEMP TABLE fi_cutover_reference_coverage ON COMMIT DROP AS SELECT * FROM fi.usn_volume_interval_coverage")
 exec("CREATE TEMP TABLE fi_cutover_reference_unmatched ON COMMIT DROP AS SELECT * FROM fi.usn_volume_unmatched_changes")
 exact:=func(){
  t.Helper()
  for _,pair:=range [][2]string{
   {"fi.usn_volume_change","pg_temp.fi_cutover_reference_raw"},
   {"fi.usn_scoped_change","pg_temp.fi_cutover_reference_scoped"},
   {"fi.usn_volume_interval_coverage","pg_temp.fi_cutover_reference_coverage"},
   {"fi.usn_volume_unmatched_changes","pg_temp.fi_cutover_reference_unmatched"},
  }{
   var bad bool
   q:="SELECT EXISTS((SELECT * FROM "+pair[0]+" EXCEPT ALL SELECT * FROM "+pair[1]+") UNION ALL (SELECT * FROM "+pair[1]+" EXCEPT ALL SELECT * FROM "+pair[0]+"))"
   if err:=tx.QueryRow(ctx,q).Scan(&bad);err!=nil||bad{t.Fatalf("normalized cutover %s changed: %v",pair[0],err)}
  }
 }
 exec(normalizedUSNCutoverCandidate,pgx.QueryExecModeSimpleProtocol)
 if active,err:=c1NormalizedUSNLayout(ctx,tx);err!=nil||!active{t.Fatalf("complete normalized layout rejected: %t %v",active,err)}
 exact()
 // Test actual least-privilege roles in this disposable savepoint;
 // subsequent publisher fixture setup must see no role residue.
 exec("SAVEPOINT normalized_live_acl")
 exec("CREATE ROLE fi_c1_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE")
 exec("CREATE ROLE fi_c1_publisher NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE")
 exec("GRANT USAGE ON SCHEMA fi TO fi_c1_writer,fi_c1_publisher")
 exec("GRANT SELECT,INSERT ON fi.ingest_journal TO fi_c1_publisher")
 exec(normalizedUSNACLCandidate,pgx.QueryExecModeSimpleProtocol)
 // Use the production-equivalent writer's existing base read permissions.
 exec("GRANT SELECT ON fi.source_record,fi.source_batch,fi.recorded_generation,fi.usn_scoped_capture TO fi_c1_writer")
 // This is a disposable fixture only. Remove one origin and prove that
 // the actual Go COPY projector can restore it under the writer role.
 exec("DELETE FROM fi.usn_normalized_raw_origin WHERE source_record_id=$1",conflictID)
 exec("DROP TABLE pg_temp.fi_usn_normalized_stage")
 exec("SET LOCAL ROLE fi_c1_writer")
 if err:=c1NormalizedUSNWorkerPermissions(ctx,tx);err!=nil{t.Fatal(err)}
 v:=fixture.value
 payload:=usnVolumeChangePayload{Version:usnOriginalVolumeVersion,CaptureScopeID:v.CaptureScopeID,
  JournalID:v.JournalID,StartUSN:v.StartUSN,NextUSN:v.NextUSN,SourceBatchSHA256:v.SourceBatchSHA256,
  SourceRecordCount:v.SourceRecordCount,RecordOrdinal:0,Change:v.Included[0].Source}
 projection:=&normalizedUSNProjection{store:normalizedUSNCanonical}
 state:=&usnVolumeChangeCopyState{normalized:projection.raw}
 liveCtx:=context.WithValue(ctx,usnVolumeChangeCopyContextKey{},state)
 if err:=projectValidatedUSNVolumeChange(liveCtx,tx,source,conflictID,v.CaptureScopeID,payload);err!=nil{t.Fatal(err)}
 if err:=state.flush(liveCtx,tx);err!=nil{t.Fatal(err)}
 if state.committed!=1{t.Fatal("live role normalized projection did not commit one origin")}
 var restored int64
 if err:=tx.QueryRow(ctx,"SELECT count(*) FROM fi.usn_volume_change WHERE source_record_id=$1",conflictID).Scan(&restored);err!=nil||restored!=1{t.Fatal("live role readback did not restore one exact origin",err)}

 exec("CREATE TEMP TABLE fi_normalized_acl_probe(id bigint) ON COMMIT DROP")
 exec("INSERT INTO pg_temp.fi_normalized_acl_probe VALUES (1)")
 exec("SAVEPOINT normalized_acl_denied")
 if _,err:=tx.Exec(ctx,"INSERT INTO fi.usn_volume_change_rollback SELECT * FROM fi.usn_volume_change LIMIT 1");err==nil{t.Fatal("worker could write rollback tables")}
 exec("ROLLBACK TO SAVEPOINT normalized_acl_denied")
 exec("RESET ROLE")
 exec("SET LOCAL ROLE fi_c1_publisher")
 exec("SAVEPOINT normalized_publisher_denied")
 if _,err:=tx.Exec(ctx,"INSERT INTO fi.usn_normalized_raw_origin SELECT * FROM fi.usn_normalized_raw_origin LIMIT 1");err==nil{t.Fatal("publisher could write normalized evidence")}
 exec("ROLLBACK TO SAVEPOINT normalized_publisher_denied")
 exec("RESET ROLE")
 // Also exercise optional legacy revocation when an older fixture has
 // the role. Return to the absent-role layout before checking reversal.
 exec("SAVEPOINT normalized_legacy_acl")
 exec("ALTER ROLE fi_ingest_normalized_fixture_only RENAME TO fi_ingest")
 exec(normalizedUSNACLCandidate,pgx.QueryExecModeSimpleProtocol)
 exec("ROLLBACK TO SAVEPOINT normalized_legacy_acl")
 exec("RELEASE SAVEPOINT normalized_legacy_acl")
 exec("ROLLBACK TO SAVEPOINT normalized_live_acl")
 exec("RELEASE SAVEPOINT normalized_live_acl")
 t.Log("FI NORMALIZED LIVE ACL PASS legacy_role_absent=true legacy_role_optional_revoke=true writer_temp=true writer_insert_only=true publisher_evidence_insert=false rollback_write=false actual_writer_copy=true")

 var oldRows int64
 if err:=tx.QueryRow(ctx,"SELECT (SELECT count(*) FROM fi.usn_volume_change_rollback)+(SELECT count(*) FROM fi.usn_scoped_change_rollback)").Scan(&oldRows);err!=nil||oldRows!=0{t.Fatal("normalized cutover retains duplicate physical event rows")}
 // Test reversal against changed origin state in this disposable fixture.
 // The rollback table must reconstruct current data, not a snapshot.
 exec("DELETE FROM fi.usn_normalized_raw_origin WHERE source_record_id=$1",conflictID)
 var missing int64
 if err:=tx.QueryRow(ctx,"SELECT count(*) FROM fi.usn_volume_change WHERE source_record_id=$1",conflictID).Scan(&missing);err!=nil||missing!=0{t.Fatal("legacy compatibility view ignored current normalized origin")}
 exec("DELETE FROM pg_temp.fi_cutover_reference_raw WHERE source_record_id=$1",conflictID)
 // Recompute only derived reference coverage for the deliberately absent
 // origin. Exact raw/scoped reconstruction is still compared separately.
 exec("TRUNCATE pg_temp.fi_cutover_reference_coverage,pg_temp.fi_cutover_reference_unmatched")
 exec("INSERT INTO pg_temp.fi_cutover_reference_coverage SELECT * FROM fi.usn_volume_interval_coverage")
 exec("INSERT INTO pg_temp.fi_cutover_reference_unmatched SELECT * FROM fi.usn_volume_unmatched_changes")
 exec(normalizedUSNRollbackCandidate,pgx.QueryExecModeSimpleProtocol)
 if active,err:=c1NormalizedUSNLayout(ctx,tx);err!=nil||active{t.Fatalf("rollback legacy layout rejected: %t %v",active,err)}
 exact()
 t.Log("FI NORMALIZED CUTOVER ROUNDTRIP PASS exact_rows=true coverage_views_rebound=true legacy_duplicate_rows=0 current_origin_state_restored=true")

 exec("ROLLBACK TO SAVEPOINT normalized_offline_backfill")
 exec("RELEASE SAVEPOINT normalized_offline_backfill")
 var absent bool
 if err:=tx.QueryRow(ctx,"SELECT to_regclass('fi.usn_normalized_event') IS NULL").Scan(&absent);err!=nil||!absent{t.Fatal("offline backfill rollback left residue")}
}
