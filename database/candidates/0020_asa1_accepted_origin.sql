-- ASA-1 candidate: exact independent B acceptance identity.
-- This schema is not a B verifier. No runtime may insert a marker until
-- independent original-bound relational verification and readback exist.
CREATE TABLE fi.asa1_batch_acceptance (
    source_batch_id bigint PRIMARY KEY REFERENCES fi.source_batch(source_batch_id),
    receipt_sha256 bytea NOT NULL CHECK(octet_length(receipt_sha256)=32),
    inventory_sha256 bytea NOT NULL CHECK(octet_length(inventory_sha256)=32),
    records_committed bigint NOT NULL CHECK(records_committed>0),
    independent_proof_sha256 bytea NOT NULL CHECK(octet_length(independent_proof_sha256)=32),
    proof_version text NOT NULL CHECK(proof_version='fi-asa1-independent-b/1'),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE fi.asa1_batch_acceptance OWNER TO fi_owner;
REVOKE ALL ON fi.asa1_batch_acceptance FROM PUBLIC,fi_c1_writer,fi_c1_publisher;
GRANT SELECT ON fi.asa1_batch_acceptance TO fi_c1_writer;
GRANT SELECT,INSERT ON fi.asa1_batch_acceptance TO fi_c1_publisher;

-- Read-only provenance for both original transport contracts. A mere
-- registered batch or malformed/mismatched acceptance is not accepted.
CREATE VIEW fi.asa1_accepted_batch_origin AS
SELECT b.source_batch_id,b.rolling_source_id AS source_id
FROM fi.source_batch b
JOIN fi.asa1_batch_acceptance a ON a.source_batch_id=b.source_batch_id
 AND a.receipt_sha256=b.rolling_receipt_sha256
 AND a.inventory_sha256=b.rolling_inventory_sha256
 AND a.records_committed=b.record_count
WHERE b.recorded_generation_id IS NULL AND b.rolling_source_id IS NOT NULL
UNION ALL
SELECT b.source_batch_id,g.source_id
FROM fi.source_batch b
JOIN fi.recorded_generation g USING(recorded_generation_id)
WHERE (SELECT count(*) FROM fi.ingest_journal j
       WHERE j.source_id=g.source_id AND j.generation_id=g.generation_id AND j.outcome='Accepted')=1
 AND EXISTS(SELECT 1 FROM fi.ingest_journal j
       WHERE j.source_id=g.source_id AND j.generation_id=g.generation_id
       AND j.outcome='Accepted' AND j.transfer_sha256=g.transfer_sha256
       AND j.records_committed=g.record_count);
REVOKE ALL ON fi.asa1_accepted_batch_origin FROM PUBLIC,fi_c1_writer,fi_c1_publisher;
GRANT SELECT ON fi.asa1_accepted_batch_origin TO fi_c1_writer,fi_c1_publisher;
