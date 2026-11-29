-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the File Intelligence (FI)
-- Source Review License, Version 1.0, found in the repository root LICENSE file.
--
-- Development-only original USN source and independent server-baseline
-- evidence. Unfiltered USN facts are NOT inferred current-file observations.
-- Fresh/disposable SoR schema only, not a live C220 migration.

BEGIN;

CREATE TABLE fi.usn_volume_header (
    source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
    source_id text NOT NULL CHECK(source_id<>''),
    captured_at timestamptz NOT NULL,
    collection_method text NOT NULL CHECK (collection_method='WindowsNTFSUSNJournalV0'),
    capture_scope_id text NOT NULL CHECK (capture_scope_id LIKE 'volume-%'),
    ntfs_volume_id bigint NOT NULL REFERENCES fi.ntfs_volume(ntfs_volume_id),
    journal_id numeric(20,0) NOT NULL CHECK (journal_id>=0),
    start_usn numeric(20,0) NOT NULL CHECK (start_usn>=0),
    next_usn numeric(20,0) NOT NULL CHECK (next_usn>start_usn),
    source_batch_sha256 bytea NOT NULL CHECK (octet_length(source_batch_sha256)=32),
    source_record_count integer NOT NULL CHECK (source_record_count>=0),
    UNIQUE(ntfs_volume_id,journal_id,start_usn,next_usn,source_batch_sha256)
);
CREATE INDEX usn_volume_header_source_idx
    ON fi.usn_volume_header(capture_scope_id,captured_at);

-- One signed source record per original Windows USN record. Deliberately
-- retain exact File-ID/parent-ID and original UTF16LE name (not a guessed
-- current full path). No per-event NTFS identity UPSERT is required.
CREATE TABLE fi.usn_volume_change (
    source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
    source_id text NOT NULL CHECK(source_id<>''),
    capture_scope_id text NOT NULL CHECK(capture_scope_id LIKE 'volume-%'),
    journal_id numeric(20,0) NOT NULL CHECK(journal_id>=0),
    start_usn numeric(20,0) NOT NULL CHECK(start_usn>=0),
    next_usn numeric(20,0) NOT NULL CHECK(next_usn>start_usn),
    source_batch_sha256 bytea NOT NULL CHECK(octet_length(source_batch_sha256)=32),
    source_record_count integer NOT NULL CHECK(source_record_count>0),
    change_ordinal integer NOT NULL CHECK(change_ordinal>=0 AND change_ordinal<source_record_count),
    file_identity_method text NOT NULL,
    file_reference_number numeric(20,0) NOT NULL CHECK (file_reference_number>=0),
    file_sequence_number integer NOT NULL CHECK (file_sequence_number>=0),
    parent_identity_method text NOT NULL,
    parent_reference_number numeric(20,0) NOT NULL CHECK (parent_reference_number>=0),
    parent_sequence_number integer NOT NULL CHECK (parent_sequence_number>=0),
    usn numeric(20,0) NOT NULL CHECK (usn>=0),
    event_timestamp timestamptz NOT NULL,
    major_version smallint NOT NULL CHECK (major_version=2),
    minor_version smallint NOT NULL CHECK (minor_version>=0),
    reason_raw bigint NOT NULL CHECK (reason_raw BETWEEN 0 AND 4294967295),
    source_info_raw bigint NOT NULL CHECK (source_info_raw BETWEEN 0 AND 4294967295),
    security_id bigint NOT NULL CHECK (security_id BETWEEN 0 AND 4294967295),
    file_attributes_raw bigint NOT NULL CHECK (file_attributes_raw BETWEEN 0 AND 4294967295),
    file_name_utf16le bytea NOT NULL,
    UNIQUE(source_id,capture_scope_id,journal_id,start_usn,next_usn,
           source_batch_sha256,change_ordinal)
);
CREATE INDEX usn_volume_change_interval_idx
    ON fi.usn_volume_change(source_id,capture_scope_id,journal_id,start_usn,next_usn,source_batch_sha256);
CREATE INDEX usn_volume_change_file_idx
    ON fi.usn_volume_change(source_id,capture_scope_id,file_reference_number,file_sequence_number,usn);

-- A zero-record interval is verified by the header. For positive records,
-- uniqueness of zero-based ordinals plus min/max and count proves no gaps.
-- A missing or uncommitted event is never reported as complete.
CREATE VIEW fi.usn_volume_interval_coverage AS
SELECT h.source_record_id,h.capture_scope_id,h.ntfs_volume_id,h.journal_id,
       h.start_usn,h.next_usn,h.source_record_count,
       COUNT(c.source_record_id)::bigint AS committed_event_records,
       CASE WHEN h.source_record_count=0 THEN COUNT(c.source_record_id)=0
            ELSE COUNT(c.source_record_id)=h.source_record_count
              AND MIN(c.change_ordinal)=0
              AND MAX(c.change_ordinal)=h.source_record_count-1
       END AS all_source_ordinals_present
FROM fi.usn_volume_header h
LEFT JOIN fi.usn_volume_change c
 ON c.source_id=h.source_id
 AND c.capture_scope_id=h.capture_scope_id
 AND c.journal_id=h.journal_id
 AND c.start_usn=h.start_usn
 AND c.next_usn=h.next_usn
 AND c.source_batch_sha256=h.source_batch_sha256
GROUP BY h.source_record_id;

-- A signed USN change may legitimately reach the SoR in a later generation.
-- Its source row remains authoritative, but the original interval is not
-- falsely called complete if its signed header has not yet been accepted.
CREATE VIEW fi.usn_volume_unmatched_changes AS
SELECT c.source_id,c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn,
       c.source_batch_sha256,COUNT(*)::bigint AS observed_changes
FROM fi.usn_volume_change c
WHERE NOT EXISTS (
 SELECT 1 FROM fi.usn_volume_header h
 WHERE h.source_id=c.source_id
 AND h.capture_scope_id=c.capture_scope_id
 AND h.journal_id=c.journal_id
 AND h.start_usn=c.start_usn
 AND h.next_usn=c.next_usn
 AND h.source_batch_sha256=c.source_batch_sha256)
GROUP BY c.source_id,c.capture_scope_id,c.journal_id,c.start_usn,c.next_usn,c.source_batch_sha256;

-- Server baseline observations belong to a separate namespace, not to
-- governed-root completion or ordinary file-access events.
CREATE TABLE fi.server_baseline_observation (
    source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
    run_id text NOT NULL CHECK(run_id<>''),
    source_volume_scope_id text NOT NULL CHECK(source_volume_scope_id LIKE 'volume-%'),
    root_path text NOT NULL CHECK(root_path<>''),
    ntfs_volume_id bigint NOT NULL REFERENCES fi.ntfs_volume(ntfs_volume_id),
    ntfs_object_id bigint NOT NULL REFERENCES fi.ntfs_object(ntfs_object_id),
    observed_at timestamptz NOT NULL,
    observation_status text NOT NULL CHECK(observation_status<>''),
    ntfs_evidence jsonb NOT NULL,
    content_hash_evidence jsonb NOT NULL
);
CREATE INDEX server_baseline_observation_scope_idx
    ON fi.server_baseline_observation(source_volume_scope_id,run_id,observed_at);

CREATE TABLE fi.server_baseline_collection_error (
    source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
    run_id text NOT NULL CHECK(run_id<>''),
    source_volume_scope_id text NOT NULL CHECK(source_volume_scope_id LIKE 'volume-%'),
    root_path text NOT NULL CHECK(root_path<>''),
    observed_at timestamptz NOT NULL,
    path_display text NOT NULL,
    path_utf16le bytea NOT NULL,
    error_text text NOT NULL CHECK(error_text<>'')
);

GRANT SELECT,INSERT ON fi.usn_volume_header, fi.usn_volume_change,
    fi.server_baseline_observation, fi.server_baseline_collection_error TO fi_ingest;
GRANT SELECT ON fi.usn_volume_interval_coverage,fi.usn_volume_unmatched_changes TO fi_ingest;

COMMIT;
