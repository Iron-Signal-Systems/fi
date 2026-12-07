//go:build fi_c1_sor_dev

package recordingest

// Candidate DDL mirrors database/candidates/0018_usn_normalized_storage.sql.
const normalizedUSNSchemaCandidate = `-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- FI normalized USN storage candidate. NOT an installed migration.
-- No legacy tables, accepted source ledgers or custody are changed.
CREATE TABLE fi.usn_normalized_interval (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 source_id text NOT NULL CHECK(source_id<>''),
 capture_scope_id text NOT NULL CHECK(capture_scope_id LIKE 'volume-%'),
 journal_id numeric(20,0) NOT NULL CHECK(journal_id>=0),
 start_usn numeric(20,0) NOT NULL CHECK(start_usn>=0),
 next_usn numeric(20,0) NOT NULL CHECK(next_usn>start_usn),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 record_count integer NOT NULL CHECK(record_count>=0),
 UNIQUE(source_id,capture_scope_id,journal_id,start_usn,next_usn,digest)
);
CREATE TABLE fi.usn_normalized_event (
 interval_id bigint NOT NULL REFERENCES fi.usn_normalized_interval(id),
 ordinal integer NOT NULL CHECK(ordinal>=0),
 file_method text NOT NULL,
 file_number numeric(20,0) NOT NULL CHECK(file_number>=0),
 file_sequence integer NOT NULL CHECK(file_sequence>=0),
 parent_method text NOT NULL,
 parent_number numeric(20,0) NOT NULL CHECK(parent_number>=0),
 parent_sequence integer NOT NULL CHECK(parent_sequence>=0),
 usn numeric(20,0) NOT NULL CHECK(usn>=0),
 event_timestamp timestamptz NOT NULL,
 major_version smallint NOT NULL CHECK(major_version=2),
 minor_version smallint NOT NULL CHECK(minor_version>=0),
 reason_raw bigint NOT NULL CHECK(reason_raw BETWEEN 0 AND 4294967295),
 source_info_raw bigint NOT NULL CHECK(source_info_raw BETWEEN 0 AND 4294967295),
 security_id bigint NOT NULL CHECK(security_id BETWEEN 0 AND 4294967295),
 attributes bigint NOT NULL CHECK(attributes BETWEEN 0 AND 4294967295),
 filename bytea NOT NULL,
 PRIMARY KEY(interval_id,ordinal)
);
CREATE TABLE fi.usn_normalized_raw_origin (
 source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
 interval_id bigint NOT NULL,
 ordinal integer NOT NULL,
 UNIQUE(interval_id,ordinal),
 FOREIGN KEY(interval_id,ordinal) REFERENCES fi.usn_normalized_event(interval_id,ordinal)
);
CREATE TABLE fi.usn_normalized_scoped_origin (
 source_record_id bigint NOT NULL REFERENCES fi.usn_scoped_capture(source_record_id),
 interval_id bigint NOT NULL,
 ordinal integer NOT NULL,
 scope_class text NOT NULL CHECK(scope_class IN ('Governed','Unresolved')),
 scope_reason text NOT NULL,
 PRIMARY KEY(source_record_id,ordinal),
 FOREIGN KEY(interval_id,ordinal) REFERENCES fi.usn_normalized_event(interval_id,ordinal)
);
CREATE INDEX usn_normalized_event_file_idx
 ON fi.usn_normalized_event(file_number,file_sequence,usn,interval_id);
CREATE INDEX usn_normalized_event_parent_idx
 ON fi.usn_normalized_event(parent_number,parent_sequence,usn,interval_id);
CREATE INDEX usn_normalized_scoped_origin_event_idx
 ON fi.usn_normalized_scoped_origin(interval_id,ordinal);
-- These readbacks deliberately remain separate from legacy relations
-- until a full offline conversion and verifier integration are validated.
CREATE VIEW fi.usn_normalized_raw_readback AS
SELECT o.source_record_id,i.source_id,i.capture_scope_id,i.journal_id,
 i.start_usn,i.next_usn,i.digest AS source_batch_sha256,i.record_count AS source_record_count,
 o.ordinal AS change_ordinal,e.file_method AS file_identity_method,
 e.file_number AS file_reference_number,e.file_sequence AS file_sequence_number,
 e.parent_method AS parent_identity_method,e.parent_number AS parent_reference_number,
 e.parent_sequence AS parent_sequence_number,e.usn,e.event_timestamp,e.major_version,
 e.minor_version,e.reason_raw,e.source_info_raw,e.security_id,e.attributes AS file_attributes_raw,
 e.filename AS file_name_utf16le
FROM fi.usn_normalized_raw_origin o
JOIN fi.usn_normalized_interval i ON i.id=o.interval_id
JOIN fi.usn_normalized_event e USING(interval_id,ordinal);
CREATE VIEW fi.usn_normalized_scoped_readback AS
SELECT o.source_record_id,o.ordinal+1 AS change_ordinal,
 f.ntfs_object_id AS file_ntfs_object_id,p.ntfs_object_id AS parent_ntfs_object_id,
 e.usn,e.event_timestamp,e.major_version,e.minor_version,o.scope_class,o.scope_reason,
 e.reason_raw,e.source_info_raw,e.security_id,e.attributes AS file_attributes_raw,
 e.filename AS file_name_utf16le
FROM fi.usn_normalized_scoped_origin o
JOIN fi.usn_scoped_capture c USING(source_record_id)
JOIN fi.usn_normalized_event e USING(interval_id,ordinal)
JOIN fi.ntfs_object f ON f.ntfs_volume_id=c.ntfs_volume_id
 AND f.file_reference_number=e.file_number AND f.sequence_number=e.file_sequence
 AND f.identity_method_version=e.file_method
JOIN fi.ntfs_object p ON p.ntfs_volume_id=c.ntfs_volume_id
 AND p.file_reference_number=e.parent_number AND p.sequence_number=e.parent_sequence
 AND p.identity_method_version=e.parent_method;
-- Older disposable fixtures may still have the legacy role. The C220
-- deployment uses only the C1 writer/publisher roles.
DO $legacy_grants$
BEGIN
 IF to_regrole('fi_ingest') IS NOT NULL THEN
  GRANT SELECT,INSERT ON fi.usn_normalized_interval,fi.usn_normalized_event,
   fi.usn_normalized_raw_origin,fi.usn_normalized_scoped_origin TO fi_ingest;
  GRANT USAGE ON SEQUENCE fi.usn_normalized_interval_id_seq TO fi_ingest;
  GRANT SELECT ON fi.usn_normalized_raw_readback,fi.usn_normalized_scoped_readback TO fi_ingest;
 END IF;
END
$legacy_grants$;
`
