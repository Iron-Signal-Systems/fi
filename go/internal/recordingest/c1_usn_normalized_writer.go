//go:build fi_c1_sor_dev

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
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/jackc/pgx/v5"
 "github.com/jackc/pgx/v5/pgtype"
)

// Candidate writer shared by the native test and the future canonical
// projector. The existing live tables are not replaced by this commit.
// Only two fixed layouts are accepted; no external SQL identifiers.
type normalizedUSNStore uint8
const (
 normalizedUSNCanonical normalizedUSNStore = iota+1
 normalizedUSNDisposable
)
func(s normalizedUSNStore) valid()bool{return s==normalizedUSNCanonical||s==normalizedUSNDisposable}
func(s normalizedUSNStore) sql(q string)string{
 if s==normalizedUSNCanonical{return strings.ReplaceAll(q,"fi_ci_usn_normalized.","fi.usn_normalized_")}
 return q
}
const normalizedUSNStageDDL = `
CREATE TEMP TABLE fi_usn_normalized_stage (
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
var normalizedUSNColumns=[]string{
 "source_record_id","interval_id","ordinal","file_method","file_number","file_sequence",
 "parent_method","parent_number","parent_sequence","usn","event_timestamp","major_version",
 "minor_version","reason_raw","source_info_raw","security_id","attributes","filename","scope_class","scope_reason",
}
type normalizedUSNRow struct{
 source,interval int64
 ordinal int
 event records.USNChangeObservation
 class,reason string
 raw bool
 native *usnVolumeChangeCopyCandidate
}
type normalizedUSNCursor struct{
 rows []normalizedUSNRow
 offset int
 values [20]any
 numeric [3]big.Int
 err error
}
func(c *normalizedUSNCursor) number(i int,s string)pgtype.Numeric{
 n,e:=strictScopedDecimal(s)
 if e!=nil{c.err=e;return pgtype.Numeric{}}
 c.numeric[i].SetUint64(n)
 return pgtype.Numeric{Int:&c.numeric[i],Valid:true}
}
func(c *normalizedUSNCursor) nativeNumber(i int,n uint64)pgtype.Numeric{
 c.numeric[i].SetUint64(n)
 return pgtype.Numeric{Int:&c.numeric[i],Valid:true}
}
func(c *normalizedUSNCursor) integer(s string)int64{
 n,e:=strictScopedDecimal(s)
 if e!=nil{c.err=e}
 return int64(n)
}
func(c *normalizedUSNCursor)Next()bool{
 if c.err!=nil||c.offset>=len(c.rows){return false}
 r:=c.rows[c.offset]
 if p:=r.native;p!=nil{
  c.values=[20]any{r.source,r.interval,r.ordinal,p.payload.Change.FileIdentity.MethodVersion,
   c.nativeNumber(0,p.fileID),int32(p.fileSequence),p.payload.Change.ParentIdentity.MethodVersion,
   c.nativeNumber(1,p.parentID),int32(p.parentSequence),c.nativeNumber(2,p.usn),p.observedAt,
   int16(2),int16(p.minor),int64(p.reason),int64(p.sourceInfo),int64(p.securityID),int64(p.attributes),p.fileName,nil,nil}
  c.offset++;return true
 }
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
func(c *normalizedUSNCursor)Values()([]any,error){return c.values[:],c.err}
func(c *normalizedUSNCursor)Err()error{return c.err}

func (s normalizedUSNStore) resolve(ctx context.Context,tx pgx.Tx,source string,fs []scopedUSNProjection)([]int64,error){
 if !s.valid()||ctx==nil||tx==nil||source==""||len(fs)==0||len(fs)>8192{return nil,errors.New("invalid normalized interval resolution input")}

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
 if _,err:=tx.Exec(ctx,s.sql(`INSERT INTO fi_ci_usn_normalized.interval(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest,record_count)
 SELECT DISTINCT $1::text,scope,journal::numeric,first::numeric,last::numeric,digest,n FROM `+input+`
 ORDER BY 1,2,3,4,5,6,7 ON CONFLICT DO NOTHING`),args...);err!=nil{return nil,err}
 rows,err:=tx.Query(ctx,s.sql(`SELECT v.pos,i.id FROM `+input+`
 JOIN fi_ci_usn_normalized.interval i ON i.source_id=$1 AND i.capture_scope_id=v.scope AND i.journal_id=v.journal::numeric
 AND i.start_usn=v.first::numeric AND i.next_usn=v.last::numeric AND i.digest=v.digest AND i.record_count=v.n
 ORDER BY v.pos`),args...)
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
func (s normalizedUSNStore) flush(ctx context.Context,tx pgx.Tx,rows []normalizedUSNRow,raw bool)error{
 if !s.valid()||ctx==nil||tx==nil{return errors.New("invalid normalized USN transaction")}

 if len(rows)==0{return nil}
 if len(rows)>8192{return errors.New("compact normalized stage too large")}
 var retained int64
 for _,r:=range rows{
  if r.source<=0||r.interval<=0||r.ordinal<0||r.raw!=raw{return errors.New("invalid normalized USN origin")}
  retained+=256+int64(len(r.event.FileNameUTF16LEBase64URL)+len(r.class)+len(r.reason))
  if r.native!=nil{retained+=int64(len(r.native.fileName))}
  if retained>8<<20{return errors.New("normalized USN stage byte budget exceeded")}
 }
 copied,err:=tx.CopyFrom(ctx,pgx.Identifier{"pg_temp","fi_usn_normalized_stage"},normalizedUSNColumns,&normalizedUSNCursor{rows:rows})
 if err!=nil{return err}
 if copied!=int64(len(rows)){return errors.New("compact normalized stage short COPY")}
 if _,err=tx.Exec(ctx,s.sql(`
INSERT INTO fi_ci_usn_normalized.event
SELECT DISTINCT ON (s.interval_id,s.ordinal) s.interval_id,s.ordinal,s.file_method,s.file_number,s.file_sequence,
 s.parent_method,s.parent_number,s.parent_sequence,s.usn,s.event_timestamp,
 s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,s.security_id,s.attributes,s.filename
FROM pg_temp.fi_usn_normalized_stage s
WHERE NOT EXISTS(SELECT 1 FROM fi_ci_usn_normalized.event e WHERE e.interval_id=s.interval_id AND e.ordinal=s.ordinal)
ORDER BY s.interval_id,s.ordinal
ON CONFLICT DO NOTHING`));err!=nil{return err}
 var bad bool
 if err=tx.QueryRow(ctx,s.sql(`SELECT EXISTS(
 SELECT 1 FROM pg_temp.fi_usn_normalized_stage s
 LEFT JOIN fi_ci_usn_normalized.interval i ON i.id=s.interval_id
 LEFT JOIN fi_ci_usn_normalized.event e ON e.interval_id=s.interval_id AND e.ordinal=s.ordinal
 WHERE i.id IS NULL OR s.ordinal<0 OR s.ordinal>=i.record_count OR s.usn<i.start_usn OR s.usn>=i.next_usn
 OR e.interval_id IS NULL OR
 ROW(e.file_method,e.file_number,e.file_sequence,e.parent_method,e.parent_number,e.parent_sequence,
 e.usn,e.event_timestamp,e.major_version,e.minor_version,e.reason_raw,e.source_info_raw,e.security_id,e.attributes,e.filename)
 IS DISTINCT FROM
 ROW(s.file_method,s.file_number,s.file_sequence,s.parent_method,s.parent_number,s.parent_sequence,
 s.usn,s.event_timestamp,s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,s.security_id,s.attributes,s.filename)
 )`)).Scan(&bad);err!=nil{return err}
 if bad{return errors.New("compact normalized USN fact conflict")}
 // A shared event fact is not proof that the specific signed origin
 // exists. Check its original ledger and (for scoped origin) capture
 // envelope independently, before granting any provenance link.
 if bad,err=s.originConflict(ctx,tx,raw);err!=nil{return err}
 if bad{return errors.New("normalized USN exact signed origin conflict")}
 q:=`INSERT INTO fi_ci_usn_normalized.scoped_origin SELECT source_record_id,interval_id,ordinal,scope_class,scope_reason FROM pg_temp.fi_usn_normalized_stage`
 if raw{q=`INSERT INTO fi_ci_usn_normalized.raw_origin SELECT source_record_id,interval_id,ordinal FROM pg_temp.fi_usn_normalized_stage`}
 tag,err:=tx.Exec(ctx,s.sql(q))
 if err!=nil{return err}
 if tag.RowsAffected()!=copied{return errors.New("compact normalized origin short insert")}
 _,err=tx.Exec(ctx,"TRUNCATE pg_temp.fi_usn_normalized_stage")
 return err
}

 
// Raw origins have a distinct signed source record per event, but many
// share one immutable source batch. Resolve the source record by its
// indexed ID, then prove the batch/generation only once per distinct
// batch. Missing ledger rows still fail the exact per-event predicates.
const normalizedUSNRawOriginProofSQL = `
WITH origin_ids AS MATERIALIZED (
 SELECT DISTINCT source_record_id FROM pg_temp.fi_usn_normalized_stage
), ledger AS MATERIALIZED (
 SELECT o.source_record_id,sr.record_kind,sr.scope_id,sr.source_batch_id
 FROM origin_ids o
 LEFT JOIN LATERAL (
  SELECT r.record_kind,r.scope_id,r.source_batch_id
  FROM fi.source_record r WHERE r.source_record_id=o.source_record_id OFFSET 0
 ) sr ON true
), batch_ids AS MATERIALIZED (
 SELECT DISTINCT source_batch_id FROM ledger WHERE source_batch_id IS NOT NULL
), batches AS MATERIALIZED (
 SELECT k.source_batch_id,g.source_id
 FROM batch_ids k
 LEFT JOIN LATERAL (
  SELECT gen.source_id FROM fi.source_batch b
  JOIN fi.recorded_generation gen ON gen.recorded_generation_id=b.recorded_generation_id
  WHERE b.source_batch_id=k.source_batch_id OFFSET 0
 ) g ON true
)
SELECT EXISTS(
 SELECT 1 FROM pg_temp.fi_usn_normalized_stage s
 JOIN fi_ci_usn_normalized.interval i ON i.id=s.interval_id
 LEFT JOIN ledger l ON l.source_record_id=s.source_record_id
 LEFT JOIN batches b ON b.source_batch_id=l.source_batch_id
 WHERE b.source_id IS DISTINCT FROM i.source_id
 OR l.record_kind IS DISTINCT FROM 'USNVolumeChange'
 OR l.scope_id IS DISTINCT FROM i.capture_scope_id
 OR s.scope_class IS NOT NULL OR s.scope_reason IS NOT NULL
)`

// A scoped signed origin can contain thousands of child events. Prove
// its immutable ledger and envelope once per distinct origin/interval,
// rather than executing the same correlated probes for every child.
// MAX and BOOL_OR preserve the previous per-row rejection predicates;
// exact event-field, USN and lower-ordinal checks remain in flush.
const normalizedUSNScopedOriginProofSQL = `
WITH origins AS MATERIALIZED (
 SELECT source_record_id,interval_id,max(ordinal) AS max_ordinal,
        bool_or(scope_class IS NULL OR scope_reason IS NULL) AS missing_scope
 FROM pg_temp.fi_usn_normalized_stage
 GROUP BY source_record_id,interval_id
)
SELECT EXISTS(
 SELECT 1 FROM origins s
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
  FROM fi.usn_scoped_capture c WHERE c.source_record_id=s.source_record_id
  OFFSET 0
 ) c ON true
 WHERE ledger.source_id IS DISTINCT FROM i.source_id
 OR ledger.record_kind IS DISTINCT FROM 'USNScopedCapture'
 OR c.source_record_id IS NULL
 OR ledger.scope_id IS DISTINCT FROM c.governed_scope_id
 OR ROW(c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn,c.source_batch_sha256,c.source_record_count)
    IS DISTINCT FROM ROW(i.capture_scope_id,i.journal_id,i.start_usn,i.next_usn,i.digest,i.record_count)
 OR s.max_ordinal>=c.included_record_count
 OR s.missing_scope
)`

// A native ASA1 writer already owns one exact, registered signed batch.
// Do not fabricate a recorded_generation or use B acceptance as a
// prerequisite for A's own rows. Preserve every other origin predicate.
// Keep the legacy queries unchanged for the pre-ASA1 schema.
func normalizedUSNNativeOriginProofSQL(raw bool) string {
 if raw {
  return strings.Replace(normalizedUSNRawOriginProofSQL,
   "SELECT gen.source_id FROM fi.source_batch b\n  JOIN fi.recorded_generation gen ON gen.recorded_generation_id=b.recorded_generation_id\n  WHERE b.source_batch_id=k.source_batch_id",
   "SELECT b.rolling_source_id AS source_id FROM fi.source_batch b\n  WHERE b.source_batch_id=k.source_batch_id AND b.source_batch_id=$1 AND b.recorded_generation_id IS NULL AND octet_length(b.rolling_receipt_sha256)=32 AND octet_length(b.rolling_inventory_sha256)=32",1)
 }
 return strings.Replace(normalizedUSNScopedOriginProofSQL,
  "SELECT sr.record_kind,sr.scope_id,g.source_id\n  FROM fi.source_record sr\n  JOIN fi.source_batch b ON b.source_batch_id=sr.source_batch_id\n  JOIN fi.recorded_generation g ON g.recorded_generation_id=b.recorded_generation_id\n  WHERE sr.source_record_id=s.source_record_id",
  "SELECT sr.record_kind,sr.scope_id,b.rolling_source_id AS source_id\n  FROM fi.source_record sr\n  JOIN fi.source_batch b ON b.source_batch_id=sr.source_batch_id\n  WHERE sr.source_record_id=s.source_record_id AND b.source_batch_id=$1 AND b.recorded_generation_id IS NULL AND octet_length(b.rolling_receipt_sha256)=32 AND octet_length(b.rolling_inventory_sha256)=32",1)
}

func(s normalizedUSNStore) originConflict(ctx context.Context,tx pgx.Tx,raw bool)(bool,error){
 q:=normalizedUSNScopedOriginProofSQL
 if raw{q=normalizedUSNRawOriginProofSQL}
 var args []any
 if id,ok:=ctx.Value(asa1ProjectionBatchKey{}).(int64);ok{
  if id<=0{return false,errors.New("normalized USN native batch identity required")}
  q=normalizedUSNNativeOriginProofSQL(raw)
  args=[]any{id}
 }
 var bad bool
 err:=tx.QueryRow(ctx,s.sql(q),args...).Scan(&bad)
 return bad,err
}


// Explicit transaction-local selection. Until the offline migration and
// independent verifier are integrated no live caller installs this context.
type normalizedUSNProjectionKey struct{}
type normalizedUSNProjection struct{store normalizedUSNStore;stageReady bool}
func(p *normalizedUSNProjection) stage(ctx context.Context,tx pgx.Tx)error{
 if p.stageReady{return nil}
 if _,err:=tx.Exec(ctx,normalizedUSNStageDDL);err!=nil{return err}
 p.stageReady=true
 return nil
}
func(p *normalizedUSNProjection) raw(ctx context.Context,tx pgx.Tx,rows []usnVolumeChangeCopyRow)(int64,error){
 if len(rows)==0{return 0,nil}
 if err:=p.stage(ctx,tx);err!=nil{return 0,err}
 // Deduplicate exact interval descriptors before the SQL array binding.
 type key struct{scope,journal,start,next,digest string;count int}
 seen:=make(map[key]int)
 keys:=make([]scopedUSNProjection,0)
 positions:=make([]int,len(rows))
 source:=rows[0].candidate.sourceID
 for i:=range rows{
  c:=&rows[i].candidate
  if c.sourceID!=source{return 0,errors.New("normalized raw mixed source")}
  v:=c.payload
  k:=key{v.CaptureScopeID,v.JournalID,v.StartUSN,v.NextUSN,v.SourceBatchSHA256,v.SourceRecordCount}
  pos,ok:=seen[k]
  if !ok{
   pos=len(keys);seen[k]=pos
   keys=append(keys,scopedUSNProjection{value:usnScopedCapturePayload{
    CaptureScopeID:k.scope,JournalID:k.journal,StartUSN:k.start,NextUSN:k.next,
    SourceBatchSHA256:k.digest,SourceRecordCount:k.count,
   }})
  }
  positions[i]=pos
 }
 ids,err:=p.store.resolve(ctx,tx,source,keys)
 if err!=nil{return 0,err}
 events:=make([]normalizedUSNRow,0,len(rows))
 for i:=range rows{
  c:=&rows[i].candidate
  events=append(events,normalizedUSNRow{source:c.sourceRecordID,interval:ids[positions[i]],ordinal:c.payload.RecordOrdinal,raw:true,native:c})
 }
 if err:=p.store.flush(ctx,tx,events,true);err!=nil{return 0,err}
 return int64(len(events)),nil
}
func(p *normalizedUSNProjection) scoped(ctx context.Context,tx pgx.Tx,source string,captures []scopedUSNProjection,volumes []int64)error{
 if len(captures)!=len(volumes){return errors.New("normalized scoped volume binding missing")}
 if err:=p.stage(ctx,tx);err!=nil{return err}
 ids,err:=p.store.resolve(ctx,tx,source,captures)
 if err!=nil{return err}
 rows:=make([]normalizedUSNRow,0,8192)
 var used int
 flush:=func()error{
  if err:=p.store.flush(ctx,tx,rows,false);err!=nil{return err}
  clear(rows);rows=rows[:0];used=0
  return nil
 }
 for i,c:=range captures{
  for j,e:=range c.value.Included{
   // Keep original volume-qualified identity existence checks. The view
   // reconstructs the exact surrogate FKs from these natural keys.
   if _,err:=ensureNTFSObject(ctx,tx,volumes[i],e.Source.FileIdentity);err!=nil{return err}
   if _,err:=ensureNTFSObject(ctx,tx,volumes[i],e.Source.ParentIdentity);err!=nil{return err}
   size:=256+len(e.Source.FileNameUTF16LEBase64URL)+len(e.Class)+len(e.Reason)
   if len(rows)>0&&(len(rows)>=8192||used+size>8<<20){if err:=flush();err!=nil{return err}}
   rows=append(rows,normalizedUSNRow{source:c.sourceRecordID,interval:ids[i],ordinal:j,event:e.Source,class:e.Class,reason:e.Reason})
   used+=size
  }
 }
 return flush()
}
