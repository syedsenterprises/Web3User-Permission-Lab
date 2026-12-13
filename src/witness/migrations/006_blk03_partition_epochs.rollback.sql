-- Web3User Permission Lab - BLK-03 Stage 5I.12 (P1): Rollback Migration 006
-- Reverts partition_key metadata and witness_epoch_height_seq.
-- Protected against accidental destructive rollback when partitioned epochs exist.
--
-- Supported forced-rollback invocations (when partitioned rows exist):
--   1. Outer transaction:  BEGIN; SET LOCAL blk03.allow_destructive_rollback = 'true'; \i 006_blk03_partition_epochs.rollback.sql
--   2. Session-scoped:     SET blk03.allow_destructive_rollback = 'true'; \i 006_blk03_partition_epochs.rollback.sql; RESET blk03.allow_destructive_rollback;

BEGIN TRANSACTION;

DO $$
DECLARE
    v_count BIGINT := 0;
    v_allow TEXT := current_setting('blk03.allow_destructive_rollback', true);
BEGIN
    IF to_regclass(format('%I.witness_epochs', current_schema())) IS NOT NULL AND EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'witness_epochs'
          AND column_name = 'partition_key'
    ) THEN
        SELECT COUNT(*) INTO v_count FROM witness_epochs WHERE partition_key IS NOT NULL;
        IF v_count > 0 AND COALESCE(v_allow, 'false') <> 'true' THEN
            RAISE EXCEPTION 'Rollback 006 aborted: witness_epochs contains % partitioned epoch(s). Set blk03.allow_destructive_rollback = true to force.', v_count;
        END IF;
    END IF;
END $$;

DROP INDEX IF EXISTS uq_witness_epochs_active_partition;
DROP INDEX IF EXISTS idx_witness_epochs_partition_key;
DROP SEQUENCE IF EXISTS witness_epoch_height_seq;

ALTER TABLE witness_epochs
DROP COLUMN IF EXISTS partition_key;

COMMIT;
