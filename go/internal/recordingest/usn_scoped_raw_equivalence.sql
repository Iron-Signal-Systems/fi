-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Read-only relational equivalence audit, not an acceptance or deletion gate.
-- $1 = scoped source_record_id. Match exact source/volume/interval/digest;
-- original scoped ordinals are one-based, raw ordinals zero-based.
-- Never match only on USN or substitute a differently filtered batch.
WITH scoped AS MATERIALIZED (
 SELECT s.*,g.source_id
 FROM fi.usn_scoped_capture s
 JOIN fi.source_record sr USING(source_record_id)
 JOIN fi.source_batch sb USING(source_batch_id)
 JOIN fi.recorded_generation g USING(recorded_generation_id)
 WHERE s.source_record_id=$1
), header AS MATERIALIZED (
 SELECT h.*
 FROM scoped s
 JOIN fi.usn_volume_header h
   ON h.source_id=s.source_id AND h.ntfs_volume_id=s.ntfs_volume_id
  AND h.capture_scope_id=s.capture_scope_id AND h.journal_id=s.journal_id
  AND h.start_usn=s.start_usn AND h.next_usn=s.next_usn
  AND h.source_batch_sha256=s.source_batch_sha256
  AND h.source_record_count=s.source_record_count
  AND h.captured_at=s.captured_at AND h.collection_method=s.collection_method
), compared AS (
 SELECT ch.change_ordinal, raw.source_record_id AS raw_id,
  (ROW(f.identity_method_version,f.file_reference_number,f.sequence_number,
       p.identity_method_version,p.file_reference_number,p.sequence_number,
       ch.usn,ch.event_timestamp,ch.major_version,ch.minor_version,
       ch.reason_raw,ch.source_info_raw,ch.security_id,ch.file_attributes_raw,ch.file_name_utf16le)
   IS NOT DISTINCT FROM
   ROW(raw.file_identity_method,raw.file_reference_number,raw.file_sequence_number,
       raw.parent_identity_method,raw.parent_reference_number,raw.parent_sequence_number,
       raw.usn,raw.event_timestamp,raw.major_version,raw.minor_version,
       raw.reason_raw,raw.source_info_raw,raw.security_id,raw.file_attributes_raw,raw.file_name_utf16le))
   AND f.ntfs_volume_id=s.ntfs_volume_id AND p.ntfs_volume_id=s.ntfs_volume_id AS identical
 FROM scoped s
 JOIN fi.usn_scoped_change ch USING(source_record_id)
 JOIN fi.ntfs_object f ON f.ntfs_object_id=ch.file_ntfs_object_id
 JOIN fi.ntfs_object p ON p.ntfs_object_id=ch.parent_ntfs_object_id
 LEFT JOIN header h ON true
 LEFT JOIN fi.usn_volume_change raw
   ON raw.source_id=h.source_id AND raw.capture_scope_id=h.capture_scope_id
  AND raw.journal_id=h.journal_id AND raw.start_usn=h.start_usn
  AND raw.next_usn=h.next_usn AND raw.source_batch_sha256=h.source_batch_sha256
  AND raw.source_record_count=h.source_record_count
  AND raw.change_ordinal=ch.change_ordinal-1
), counts AS (
 SELECT count(*) AS scoped_rows,
        count(*) FILTER (WHERE raw_id IS NOT NULL) AS matched_rows,
        count(*) FILTER (WHERE raw_id IS NOT NULL AND identical) AS identical_rows
 FROM compared
)
SELECT s.source_record_id,s.included_record_count,
       EXISTS(SELECT 1 FROM header) AS exact_header,
       c.scoped_rows,c.matched_rows,c.identical_rows,
       CASE WHEN NOT EXISTS(SELECT 1 FROM header) THEN 'NoExactHeader'
            WHEN c.scoped_rows<>s.included_record_count THEN 'ScopedIncomplete'
            WHEN c.matched_rows<>c.identical_rows THEN 'FactMismatch'
            WHEN c.matched_rows<>s.included_record_count THEN 'RawIncomplete'
            ELSE 'RelationallyEquivalent'
       END AS status
FROM scoped s CROSS JOIN counts c;
