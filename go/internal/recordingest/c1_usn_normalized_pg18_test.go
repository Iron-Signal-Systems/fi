//go:build fi_c1_sor_dev && fi_c1_schema_pg_integration

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "testing"

    "github.com/jackc/pgx/v5"
)

// Experimental normalized physical layout, exercised only inside the native
// disposable transaction. Not an installed migration or second live writer.
// An interval is created from either signed origin, not a guessed header.
// The event key includes exact interval digest and ordinal, never USN alone.
// Source parents and scope classification are independent links.
const ciNormalizedUSNDDL = `
CREATE SCHEMA fi_ci_usn_normalized;
CREATE TABLE fi_ci_usn_normalized.interval (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 source_id text NOT NULL,
 capture_scope_id text NOT NULL,
 journal_id numeric(20,0) NOT NULL,
 start_usn numeric(20,0) NOT NULL,
 next_usn numeric(20,0) NOT NULL CHECK(next_usn>start_usn),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 record_count integer NOT NULL CHECK(record_count>=0),
 UNIQUE(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest)
);
CREATE TABLE fi_ci_usn_normalized.event (
 interval_id bigint NOT NULL REFERENCES fi_ci_usn_normalized.interval(id),
 ordinal integer NOT NULL CHECK(ordinal>=0),
 file_method text NOT NULL,
 file_number numeric(20,0) NOT NULL,
 file_sequence integer NOT NULL,
 parent_method text NOT NULL,
 parent_number numeric(20,0) NOT NULL,
 parent_sequence integer NOT NULL,
 usn numeric(20,0) NOT NULL,
 event_timestamp timestamptz NOT NULL,
 major_version smallint NOT NULL CHECK(major_version=2),
 minor_version smallint NOT NULL,
 reason_raw bigint NOT NULL,
 source_info_raw bigint NOT NULL,
 security_id bigint NOT NULL,
 attributes bigint NOT NULL,
 filename bytea NOT NULL,
 PRIMARY KEY(interval_id,ordinal)
);
CREATE TABLE fi_ci_usn_normalized.raw_origin (
 source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
 interval_id bigint NOT NULL,
 ordinal integer NOT NULL,
 UNIQUE(interval_id,ordinal),
 FOREIGN KEY(interval_id,ordinal) REFERENCES fi_ci_usn_normalized.event(interval_id,ordinal)
);
CREATE TABLE fi_ci_usn_normalized.scoped_origin (
 source_record_id bigint NOT NULL REFERENCES fi.source_record(source_record_id),
 interval_id bigint NOT NULL,
 ordinal integer NOT NULL,
 scope_class text NOT NULL CHECK(scope_class IN ('Governed','Unresolved')),
 scope_reason text NOT NULL,
 PRIMARY KEY(source_record_id,ordinal),
 FOREIGN KEY(interval_id,ordinal) REFERENCES fi_ci_usn_normalized.event(interval_id,ordinal)
);
CREATE TEMP TABLE fi_ci_usn_stage (
 source_record_id bigint NOT NULL, origin text NOT NULL CHECK(origin IN ('raw','scoped')),
 source_id text NOT NULL,capture_scope_id text NOT NULL,
 journal_id numeric(20,0) NOT NULL,start_usn numeric(20,0) NOT NULL,next_usn numeric(20,0) NOT NULL,
 digest bytea NOT NULL,record_count integer NOT NULL,ordinal integer NOT NULL,
 file_method text NOT NULL,file_number numeric(20,0) NOT NULL,file_sequence integer NOT NULL,
 parent_method text NOT NULL,parent_number numeric(20,0) NOT NULL,parent_sequence integer NOT NULL,
 usn numeric(20,0) NOT NULL,event_timestamp timestamptz NOT NULL,
 major_version smallint NOT NULL,minor_version smallint NOT NULL,reason_raw bigint NOT NULL,
 source_info_raw bigint NOT NULL,security_id bigint NOT NULL,attributes bigint NOT NULL,filename bytea NOT NULL,
 scope_class text,scope_reason text
) ON COMMIT DROP;
`
const ciNormalizedRawStage = `
INSERT INTO pg_temp.fi_ci_usn_stage
SELECT source_record_id,'raw',source_id,capture_scope_id,journal_id,start_usn,next_usn,
 source_batch_sha256,source_record_count,change_ordinal,
 file_identity_method,file_reference_number,file_sequence_number,
 parent_identity_method,parent_reference_number,parent_sequence_number,
 usn,event_timestamp,major_version,minor_version,reason_raw,
 source_info_raw,security_id,file_attributes_raw,file_name_utf16le,NULL,NULL
FROM fi.usn_volume_change WHERE source_record_id=ANY($1::bigint[])
`
const ciNormalizedScopedStage = `
INSERT INTO pg_temp.fi_ci_usn_stage
SELECT c.source_record_id,'scoped',g.source_id,c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn,
 c.source_batch_sha256,c.source_record_count,ch.change_ordinal-1,
 f.identity_method_version,f.file_reference_number,f.sequence_number,
 p.identity_method_version,p.file_reference_number,p.sequence_number,
 ch.usn,ch.event_timestamp,ch.major_version,ch.minor_version,ch.reason_raw,
 ch.source_info_raw,ch.security_id,ch.file_attributes_raw,ch.file_name_utf16le,
 ch.scope_class,ch.scope_reason
FROM fi.usn_scoped_capture c
JOIN fi.source_record sr USING(source_record_id)
JOIN fi.source_batch sb USING(source_batch_id)
JOIN fi.recorded_generation g USING(recorded_generation_id)
JOIN fi.usn_scoped_change ch USING(source_record_id)
JOIN fi.ntfs_object f ON f.ntfs_object_id=ch.file_ntfs_object_id AND f.ntfs_volume_id=c.ntfs_volume_id
JOIN fi.ntfs_object p ON p.ntfs_object_id=ch.parent_ntfs_object_id AND p.ntfs_volume_id=c.ntfs_volume_id
WHERE c.source_record_id=ANY($1::bigint[])
`
const ciNormalizedStageIntervalJoin = `
 FROM pg_temp.fi_ci_usn_stage s
 JOIN fi_ci_usn_normalized.interval i ON
 (i.source_id,i.capture_scope_id,i.journal_id,i.start_usn,i.next_usn,i.digest)=
 (s.source_id,s.capture_scope_id,s.journal_id,s.start_usn,s.next_usn,s.digest)
`

// Three set-based SQL round trips per stage, with no mutable durable
// facts. The final statement sees concurrent ON CONFLICT winners from
// the preceding statement under READ COMMITTED. Both origin writes are
// gated by the complete native field comparison in that same statement.
func ciNormalizedUSNFlush(ctx context.Context,tx pgx.Tx)error{
    if _,err:=tx.Exec(ctx,`
INSERT INTO fi_ci_usn_normalized.interval(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest,record_count)
SELECT DISTINCT source_id,capture_scope_id,journal_id,start_usn,next_usn,digest,record_count
FROM pg_temp.fi_ci_usn_stage
ORDER BY source_id,capture_scope_id,journal_id,start_usn,next_usn,digest,record_count
ON CONFLICT DO NOTHING`);err!=nil{return err}
    // Skip existing facts before the sort/insert. The conflict target
    // remains a final race fence, not an instruction to ignore a mismatch.
    if _,err:=tx.Exec(ctx,`
INSERT INTO fi_ci_usn_normalized.event
SELECT DISTINCT i.id,s.ordinal,s.file_method,s.file_number,s.file_sequence,
 s.parent_method,s.parent_number,s.parent_sequence,s.usn,s.event_timestamp,
 s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,s.security_id,s.attributes,s.filename
`+ciNormalizedStageIntervalJoin+`
WHERE i.record_count=s.record_count AND s.ordinal>=0 AND s.ordinal<i.record_count
 AND s.usn>=i.start_usn AND s.usn<i.next_usn
 AND NOT EXISTS(SELECT 1 FROM fi_ci_usn_normalized.event e WHERE e.interval_id=i.id AND e.ordinal=s.ordinal)
ORDER BY 1,2
ON CONFLICT DO NOTHING`);err!=nil{return err}
    var intervalBad,factBad bool
    var expectedRaw,expectedScoped,raw,scoped int64
    if err:=tx.QueryRow(ctx,`
WITH resolved AS MATERIALIZED (
 SELECT s.*,i.id AS interval_id,i.record_count AS stored_count
 FROM pg_temp.fi_ci_usn_stage s
 LEFT JOIN fi_ci_usn_normalized.interval i ON
 (i.source_id,i.capture_scope_id,i.journal_id,i.start_usn,i.next_usn,i.digest)=
 (s.source_id,s.capture_scope_id,s.journal_id,s.start_usn,s.next_usn,s.digest)
), checked AS MATERIALIZED (
 SELECT s.source_record_id,s.origin,s.interval_id,s.ordinal,s.scope_class,s.scope_reason,
 (s.interval_id IS NULL OR s.record_count<>s.stored_count OR s.ordinal<0 OR s.ordinal>=s.stored_count
  OR s.usn<s.start_usn OR s.usn>=s.next_usn) AS interval_bad,
 (e.interval_id IS NULL OR
 ROW(e.file_method,e.file_number,e.file_sequence,e.parent_method,e.parent_number,e.parent_sequence,
 e.usn,e.event_timestamp,e.major_version,e.minor_version,e.reason_raw,e.source_info_raw,
 e.security_id,e.attributes,e.filename)
 IS DISTINCT FROM
 ROW(s.file_method,s.file_number,s.file_sequence,s.parent_method,s.parent_number,s.parent_sequence,
 s.usn,s.event_timestamp,s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,
 s.security_id,s.attributes,s.filename)) AS fact_bad
 FROM resolved s
 LEFT JOIN fi_ci_usn_normalized.event e ON e.interval_id=s.interval_id AND e.ordinal=s.ordinal
), gate AS MATERIALIZED (
 SELECT coalesce(bool_or(interval_bad),false) AS interval_bad,
        coalesce(bool_or(fact_bad),false) AS fact_bad,
        count(*) FILTER(WHERE origin='raw') AS raw_expected,
        count(*) FILTER(WHERE origin='scoped') AS scoped_expected
 FROM checked
), raw_insert AS (
 INSERT INTO fi_ci_usn_normalized.raw_origin
 SELECT c.source_record_id,c.interval_id,c.ordinal FROM checked c CROSS JOIN gate g
 WHERE c.origin='raw' AND NOT g.interval_bad AND NOT g.fact_bad
 ORDER BY c.interval_id,c.ordinal
 RETURNING source_record_id
), scoped_insert AS (
 INSERT INTO fi_ci_usn_normalized.scoped_origin
 SELECT c.source_record_id,c.interval_id,c.ordinal,c.scope_class,c.scope_reason FROM checked c CROSS JOIN gate g
 WHERE c.origin='scoped' AND NOT g.interval_bad AND NOT g.fact_bad
 ORDER BY c.source_record_id,c.ordinal
 RETURNING source_record_id
)
SELECT interval_bad,fact_bad,raw_expected,scoped_expected,
 (SELECT count(*) FROM raw_insert),(SELECT count(*) FROM scoped_insert)
FROM gate`).Scan(&intervalBad,&factBad,&expectedRaw,&expectedScoped,&raw,&scoped);err!=nil{return err}
    if intervalBad{return errors.New("normalized USN interval or ordinal conflict")}
    if factBad{return errors.New("normalized USN fact conflict")}
    if raw!=expectedRaw||scoped!=expectedScoped{return errors.New("normalized USN origin cardinality mismatch")}
    _,err:=tx.Exec(ctx,"TRUNCATE pg_temp.fi_ci_usn_stage")
    return err
}

func proveNormalizedUSNArrivalOrders(t *testing.T,ctx context.Context,tx pgx.Tx,scopedID int64,rawIDs []int64){
    t.Helper()
    exec:=func(sql string,args ...any){
        t.Helper()
        if _,err:=tx.Exec(ctx,sql,args...);err!=nil{t.Fatal(err)}
    }
    exec(ciNormalizedUSNDDL,pgx.QueryExecModeSimpleProtocol)
    counts:=func(wantRaw,wantScoped int){
        t.Helper()
        var intervals,events,raw,scoped int
        if err:=tx.QueryRow(ctx,`SELECT
 (SELECT count(*) FROM fi_ci_usn_normalized.interval),
 (SELECT count(*) FROM fi_ci_usn_normalized.event),
 (SELECT count(*) FROM fi_ci_usn_normalized.raw_origin),
 (SELECT count(*) FROM fi_ci_usn_normalized.scoped_origin)`).Scan(&intervals,&events,&raw,&scoped);err!=nil{t.Fatal(err)}
        if intervals!=1||events!=2||raw!=wantRaw||scoped!=wantScoped{
            t.Fatalf("normalized physical rows interval=%d event=%d raw=%d scoped=%d expected links=%d/%d",intervals,events,raw,scoped,wantRaw,wantScoped)
        }
    }
    load:=func(raw bool){
        t.Helper()
        if raw{exec(ciNormalizedRawStage,rawIDs)}else{exec(ciNormalizedScopedStage,[]int64{scopedID})}
        if err:=ciNormalizedUSNFlush(ctx,tx);err!=nil{t.Fatal(err)}
    }
    for _,rawFirst:=range []bool{true,false}{
        exec("SAVEPOINT normalized_arrival")
        load(rawFirst)
        if rawFirst{counts(2,0)}else{counts(0,2)}
        // A later origin with the same ordinal but altered native content
        // cannot replace the already stored fact or gain a provenance link.
        exec("SAVEPOINT normalized_conflict")
        if rawFirst{exec(ciNormalizedScopedStage,[]int64{scopedID})}else{exec(ciNormalizedRawStage,rawIDs)}
        exec("UPDATE pg_temp.fi_ci_usn_stage SET source_info_raw=7 WHERE ordinal=1")
        if err:=ciNormalizedUSNFlush(ctx,tx);err==nil||err.Error()!="normalized USN fact conflict"{t.Fatalf("conflicting facts not rejected: %v",err)}
        exec("ROLLBACK TO SAVEPOINT normalized_conflict")
        exec("RELEASE SAVEPOINT normalized_conflict")
        if rawFirst{counts(2,0)}else{counts(0,2)}
        exec("SAVEPOINT normalized_count_conflict")
        if rawFirst{exec(ciNormalizedScopedStage,[]int64{scopedID})}else{exec(ciNormalizedRawStage,rawIDs)}
        exec("UPDATE pg_temp.fi_ci_usn_stage SET record_count=record_count+1")
        if err:=ciNormalizedUSNFlush(ctx,tx);err==nil||err.Error()!="normalized USN interval or ordinal conflict"{t.Fatalf("conflicting interval count not rejected: %v",err)}
        exec("ROLLBACK TO SAVEPOINT normalized_count_conflict")
        exec("RELEASE SAVEPOINT normalized_count_conflict")
        load(!rawFirst)
        counts(2,2)
        // Both distinct source events share a numeric USN. Their original
        // occurrences and classification must survive exact ordinal joins.
        var verified int
        err:=tx.QueryRow(ctx,`
SELECT count(*)
FROM fi_ci_usn_normalized.event e
JOIN fi_ci_usn_normalized.raw_origin r USING(interval_id,ordinal)
JOIN fi_ci_usn_normalized.scoped_origin s USING(interval_id,ordinal)
JOIN fi.usn_volume_change v ON v.source_record_id=r.source_record_id
JOIN fi.usn_scoped_change ch ON ch.source_record_id=s.source_record_id AND ch.change_ordinal=s.ordinal+1
WHERE e.source_info_raw=v.source_info_raw AND e.source_info_raw=ch.source_info_raw
 AND e.usn=v.usn AND e.usn=ch.usn AND s.scope_class=ch.scope_class AND s.scope_reason=ch.scope_reason
 AND e.filename=v.file_name_utf16le AND e.filename=ch.file_name_utf16le
 AND r.source_record_id=ANY($1::bigint[]) AND s.source_record_id=$2`,rawIDs,scopedID).Scan(&verified)
        if err!=nil||verified!=2{t.Fatalf("normalized origin readback %d: %v",verified,err)}
        exec("ROLLBACK TO SAVEPOINT normalized_arrival")
        exec("RELEASE SAVEPOINT normalized_arrival")
    }
    t.Log("FI NORMALIZED USN PROTOTYPE PASS both_arrival_orders=true raw_events=2 scoped_events=2 physical_facts=2 exact_origin_links=4 conflicts_rejected=true runtime_schema_unchanged=true")
}
