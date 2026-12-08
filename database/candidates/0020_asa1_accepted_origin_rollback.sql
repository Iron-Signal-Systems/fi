-- Refuse removal of independently accepted batch evidence.
DO $rollback$
BEGIN
    IF EXISTS(SELECT 1 FROM fi.asa1_batch_acceptance) THEN
        RAISE EXCEPTION 'ASA-1 rollback refused: batch acceptance evidence exists';
    END IF;
END
$rollback$;
DROP VIEW fi.asa1_accepted_batch_origin;
DROP TABLE fi.asa1_batch_acceptance;
