//go:build fi_c1_sor_dev

package recordingest

const normalizedUSNBackfillCandidate = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Candidate offline backfill. Execute only in the same transaction as the
-- candidate DDL with both writers stopped. Never delete or rename legacy
-- relations here. A mismatch aborts the entire transaction.
LOCK TABLE fi.usn_volume_change,fi.usn_scoped_change,fi.usn_scoped_capture,
 fi.source_record,fi.source_batch,fi.recorded_generation,fi.ntfs_object
 IN SHARE MODE;
DO $guard$
BEGIN
 IF EXISTS(SELECT 1 FROM fi.usn_normalized_interval)
 OR EXISTS(SELECT 1 FROM fi.usn_normalized_event)
 OR EXISTS(SELECT 1 FROM fi.usn_normalized_raw_origin)
 OR EXISTS(SELECT 1 FROM fi.usn_normalized_scoped_origin) THEN
  RAISE EXCEPTION 'normalized backfill requires empty target relations';
 END IF;
END
$guard$;

-- At most 8192 source-event rows staged per iteration, even for an
-- unusually large scoped capture. Each origin is independently derived
-- from existing durable rows, never from the opposite origin.
CREATE TEMP TABLE fi_usn_backfill_stage (
 source_record_id bigint NOT NULL,ordinal integer NOT NULL,
 source_id text NOT NULL,capture_scope_id text NOT NULL,journal_id numeric(20,0) NOT NULL,
 start_usn numeric(20,0) NOT NULL,next_usn numeric(20,0) NOT NULL,
 digest bytea NOT NULL,record_count integer NOT NULL,
 file_method text NOT NULL,file_number numeric(20,0) NOT NULL,file_sequence integer NOT NULL,
 parent_method text NOT NULL,parent_number numeric(20,0) NOT NULL,parent_sequence integer NOT NULL,
 usn numeric(20,0) NOT NULL,event_timestamp timestamptz NOT NULL,
 major_version smallint NOT NULL,minor_version smallint NOT NULL,
 reason_raw bigint NOT NULL,source_info_raw bigint NOT NULL,security_id bigint NOT NULL,
 attributes bigint NOT NULL,filename bytea NOT NULL,scope_class text,scope_reason text
) ON COMMIT DROP;

DO $backfill$
DECLARE raw boolean; last_id bigint; last_ordinal integer;
 n bigint; linked bigint; total_raw bigint:=0; total_scoped bigint:=0;
BEGIN
 FOREACH raw IN ARRAY ARRAY[true,false] LOOP
  last_id:=0; last_ordinal:=-1;
  LOOP
   IF raw THEN
    INSERT INTO pg_temp.fi_usn_backfill_stage
    SELECT c.source_record_id,c.change_ordinal,c.source_id,c.capture_scope_id,c.journal_id,
     c.start_usn,c.next_usn,c.source_batch_sha256,c.source_record_count,
     c.file_identity_method,c.file_reference_number,c.file_sequence_number,
     c.parent_identity_method,c.parent_reference_number,c.parent_sequence_number,
     c.usn,c.event_timestamp,c.major_version,c.minor_version,c.reason_raw,c.source_info_raw,
     c.security_id,c.file_attributes_raw,c.file_name_utf16le,NULL,NULL
    FROM fi.usn_volume_change c WHERE c.source_record_id>last_id
    ORDER BY c.source_record_id LIMIT 8192;
   ELSE
    INSERT INTO pg_temp.fi_usn_backfill_stage
    WITH picked AS MATERIALIZED (
     SELECT ch.* FROM fi.usn_scoped_change ch
     WHERE (ch.source_record_id,ch.change_ordinal)>(last_id,last_ordinal)
     ORDER BY ch.source_record_id,ch.change_ordinal LIMIT 8192
    )
    SELECT ch.source_record_id,ch.change_ordinal-1,g.source_id,c.capture_scope_id,c.journal_id,
     c.start_usn,c.next_usn,c.source_batch_sha256,c.source_record_count,
     f.identity_method_version,f.file_reference_number,f.sequence_number,
     p.identity_method_version,p.file_reference_number,p.sequence_number,
     ch.usn,ch.event_timestamp,ch.major_version,ch.minor_version,ch.reason_raw,ch.source_info_raw,
     ch.security_id,ch.file_attributes_raw,ch.file_name_utf16le,ch.scope_class,ch.scope_reason
    FROM picked ch
    LEFT JOIN fi.usn_scoped_capture c USING(source_record_id)
    LEFT JOIN fi.source_record sr USING(source_record_id)
    LEFT JOIN fi.source_batch b USING(source_batch_id)
    LEFT JOIN fi.recorded_generation g USING(recorded_generation_id)
    LEFT JOIN fi.ntfs_object f ON f.ntfs_object_id=ch.file_ntfs_object_id AND f.ntfs_volume_id=c.ntfs_volume_id
    LEFT JOIN fi.ntfs_object p ON p.ntfs_object_id=ch.parent_ntfs_object_id AND p.ntfs_volume_id=c.ntfs_volume_id;
   END IF;
   GET DIAGNOSTICS n=ROW_COUNT;
   EXIT WHEN n=0;
   -- Ledger type/source and scoped volume checks must not be silently
   -- satisfied by an inner join dropping a legacy row.
   IF EXISTS(
    SELECT 1 FROM pg_temp.fi_usn_backfill_stage s
    LEFT JOIN fi.source_record sr USING(source_record_id)
    LEFT JOIN fi.source_batch b USING(source_batch_id)
    LEFT JOIN fi.recorded_generation g USING(recorded_generation_id)
    LEFT JOIN fi.usn_scoped_capture c ON c.source_record_id=s.source_record_id AND NOT raw
    WHERE g.source_id IS DISTINCT FROM s.source_id
    OR (raw AND (sr.record_kind IS DISTINCT FROM 'USNVolumeChange'
        OR sr.scope_id IS DISTINCT FROM s.capture_scope_id))
    OR (NOT raw AND (sr.record_kind IS DISTINCT FROM 'USNScopedCapture'
        OR sr.scope_id IS DISTINCT FROM c.governed_scope_id OR s.ordinal>=c.included_record_count))
    OR s.ordinal<0 OR s.ordinal>=s.record_count OR s.usn<s.start_usn OR s.usn>=s.next_usn
   ) THEN RAISE EXCEPTION 'normalized backfill source/interval mismatch'; END IF;

   INSERT INTO fi.usn_normalized_interval(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest,record_count)
   SELECT DISTINCT source_id,capture_scope_id,journal_id,start_usn,next_usn,digest,record_count
   FROM pg_temp.fi_usn_backfill_stage ORDER BY 1,2,3,4,5,6,7
   ON CONFLICT DO NOTHING;

   INSERT INTO fi.usn_normalized_event
   SELECT DISTINCT i.id,s.ordinal,s.file_method,s.file_number,s.file_sequence,
    s.parent_method,s.parent_number,s.parent_sequence,s.usn,s.event_timestamp,
    s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,s.security_id,s.attributes,s.filename
   FROM pg_temp.fi_usn_backfill_stage s
   JOIN fi.usn_normalized_interval i USING(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest)
   WHERE i.record_count=s.record_count
   ORDER BY 1,2 ON CONFLICT DO NOTHING;

   IF EXISTS(
    SELECT 1 FROM pg_temp.fi_usn_backfill_stage s
    LEFT JOIN fi.usn_normalized_interval i USING(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest)
    LEFT JOIN fi.usn_normalized_event e ON e.interval_id=i.id AND e.ordinal=s.ordinal
    WHERE i.id IS NULL OR i.record_count<>s.record_count OR e.interval_id IS NULL
    OR ROW(e.file_method,e.file_number,e.file_sequence,e.parent_method,e.parent_number,e.parent_sequence,
        e.usn,e.event_timestamp,e.major_version,e.minor_version,e.reason_raw,e.source_info_raw,e.security_id,e.attributes,e.filename)
       IS DISTINCT FROM
       ROW(s.file_method,s.file_number,s.file_sequence,s.parent_method,s.parent_number,s.parent_sequence,
        s.usn,s.event_timestamp,s.major_version,s.minor_version,s.reason_raw,s.source_info_raw,s.security_id,s.attributes,s.filename)
   ) THEN RAISE EXCEPTION 'normalized backfill conflicting original facts'; END IF;

   IF raw THEN
    INSERT INTO fi.usn_normalized_raw_origin
    SELECT s.source_record_id,i.id,s.ordinal FROM pg_temp.fi_usn_backfill_stage s
    JOIN fi.usn_normalized_interval i USING(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest);
    GET DIAGNOSTICS linked=ROW_COUNT;
    total_raw:=total_raw+linked;
   ELSE
    INSERT INTO fi.usn_normalized_scoped_origin
    SELECT s.source_record_id,i.id,s.ordinal,s.scope_class,s.scope_reason FROM pg_temp.fi_usn_backfill_stage s
    JOIN fi.usn_normalized_interval i USING(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest);
    GET DIAGNOSTICS linked=ROW_COUNT;
    total_scoped:=total_scoped+linked;
   END IF;
   IF linked<>n THEN RAISE EXCEPTION 'normalized backfill lost origin rows'; END IF;
   SELECT source_record_id,ordinal+1 INTO last_id,last_ordinal
   FROM pg_temp.fi_usn_backfill_stage ORDER BY source_record_id DESC,ordinal DESC LIMIT 1;
   TRUNCATE pg_temp.fi_usn_backfill_stage;
  END LOOP;
 END LOOP;
 IF total_raw<>(SELECT count(*) FROM fi.usn_volume_change)
 OR total_scoped<>(SELECT count(*) FROM fi.usn_scoped_change) THEN
  RAISE EXCEPTION 'normalized backfill source cardinality differs';
 END IF;
 -- Exact bidirectional comparison, including reconstructed scoped object
 -- IDs and duplicate multiplicity. No digest-only or row-count shortcut.
 IF EXISTS((SELECT * FROM fi.usn_volume_change EXCEPT ALL SELECT * FROM fi.usn_normalized_raw_readback)
 UNION ALL (SELECT * FROM fi.usn_normalized_raw_readback EXCEPT ALL SELECT * FROM fi.usn_volume_change))
 OR EXISTS((SELECT * FROM fi.usn_scoped_change EXCEPT ALL SELECT * FROM fi.usn_normalized_scoped_readback)
 UNION ALL (SELECT * FROM fi.usn_normalized_scoped_readback EXCEPT ALL SELECT * FROM fi.usn_scoped_change)) THEN
  RAISE EXCEPTION 'normalized backfill exact readback differs';
 END IF;
END
$backfill$;
`
