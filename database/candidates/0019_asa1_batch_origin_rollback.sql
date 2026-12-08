-- Offline candidate rollback; never remove an existing rolling origin.
DO $rollback$
BEGIN
    IF EXISTS(SELECT 1 FROM fi.source_batch WHERE recorded_generation_id IS NULL) THEN
        RAISE EXCEPTION 'ASA-1 rollback refused: native batch evidence exists';
    END IF;
END
$rollback$;
DROP INDEX fi.source_batch_rolling_receipt_uq;
DROP INDEX fi.source_batch_rolling_source_batch_uq;
ALTER TABLE fi.source_batch
    DROP CONSTRAINT source_batch_origin_ck,
    DROP COLUMN rolling_inventory_sha256,
    DROP COLUMN rolling_receipt_sha256,
    DROP COLUMN rolling_source_id,
    ALTER COLUMN recorded_generation_id SET NOT NULL;
