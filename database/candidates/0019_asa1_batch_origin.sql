-- ASA-1 development candidate; offline disposable database only.
-- Preserve the canonical source_batch_id and all downstream foreign keys.
-- No FIGT generation is invented. Legacy and rolling origins are exclusive.
ALTER TABLE fi.source_batch
    ALTER COLUMN recorded_generation_id DROP NOT NULL,
    ADD COLUMN rolling_source_id text,
    ADD COLUMN rolling_receipt_sha256 bytea,
    ADD COLUMN rolling_inventory_sha256 bytea,
    ADD CONSTRAINT source_batch_origin_ck CHECK (
        (recorded_generation_id IS NOT NULL AND rolling_source_id IS NULL
          AND rolling_receipt_sha256 IS NULL AND rolling_inventory_sha256 IS NULL)
        OR
        (recorded_generation_id IS NULL AND rolling_source_id IS NOT NULL
          AND length(rolling_source_id)>0
          AND rolling_receipt_sha256 IS NOT NULL AND octet_length(rolling_receipt_sha256)=32
          AND rolling_inventory_sha256 IS NOT NULL AND octet_length(rolling_inventory_sha256)=32)
    );
CREATE UNIQUE INDEX source_batch_rolling_source_batch_uq
    ON fi.source_batch (rolling_source_id,batch_id)
    WHERE rolling_source_id IS NOT NULL;
-- The inventory digest is shared by all batches of an envelope, never unique.
-- Receipt digest is bound to exact source/batch through the receipt format.
CREATE UNIQUE INDEX source_batch_rolling_receipt_uq
    ON fi.source_batch (rolling_receipt_sha256)
    WHERE rolling_receipt_sha256 IS NOT NULL;
