-- Copyright (c) 2026 John Joseph Wood. All rights reserved.
-- Use of this source code is governed by the FI Source Review License.
-- Development candidate: promote into canonical migrations only with the
-- matching C1 table inventory, privileges, routing and acceptance tests.
BEGIN;
CREATE TABLE fi.windows_security_raw_evidence (
    source_record_id bigint PRIMARY KEY REFERENCES fi.source_record(source_record_id),
    source_id text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 1024),
    version text NOT NULL CHECK (version='fi-security-raw-evidence/1'),
    anchor_sha256 bytea NOT NULL CHECK (octet_length(anchor_sha256)=32),
    segment_sequence numeric(20,0) NOT NULL CHECK (segment_sequence BETWEEN 1 AND 18446744073709551615),
    previous_sha256 bytea NOT NULL CHECK (octet_length(previous_sha256)=32),
    segment_sha256 bytea NOT NULL CHECK (octet_length(segment_sha256)=32),
    encoded_sha256 bytea NOT NULL CHECK (octet_length(encoded_sha256)=32),
    encoded_bytes bigint NOT NULL CHECK (encoded_bytes BETWEEN 1 AND 67108864),
    chunk_index integer NOT NULL CHECK (chunk_index>=0),
    chunk_count integer NOT NULL CHECK (chunk_count BETWEEN 1 AND 512),
    chunk_data bytea NOT NULL,
    CONSTRAINT security_raw_exact_chunk_shape CHECK (
        chunk_count=(encoded_bytes+131071)/131072
        AND chunk_index<chunk_count
        AND octet_length(chunk_data)=CASE WHEN chunk_index=chunk_count-1
            THEN encoded_bytes-chunk_index*131072 ELSE 131072 END
    )
);
-- Original signed parent identity remains authoritative. Do not make a
-- source's sequence number globally unique: a fresh capture can start
-- over, and distinct signed occurrences must not silently overwrite.
CREATE INDEX windows_security_raw_segment_idx ON fi.windows_security_raw_evidence
 (source_id,anchor_sha256,segment_sequence,segment_sha256,chunk_index);
COMMIT;
