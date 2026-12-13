-- Web3User Permission Lab - BLK-03 Stage 5I.12 (P1): Partitioned Epoch Metadata
-- Additive, non-destructive schema preparation for per-policy partitioned witness epochs.
-- Preserves all legacy witness_epochs rows (partition_key IS NULL) and epoch_height uniqueness.

BEGIN TRANSACTION;

ALTER TABLE witness_epochs
ADD COLUMN IF NOT EXISTS partition_key VARCHAR(128) NULL;

CREATE INDEX IF NOT EXISTS idx_witness_epochs_partition_key
ON witness_epochs (partition_key)
WHERE partition_key IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_witness_epochs_active_partition
ON witness_epochs (partition_key)
WHERE partition_key IS NOT NULL AND state = 'ACTIVE';

CREATE SEQUENCE IF NOT EXISTS witness_epoch_height_seq
AS BIGINT START WITH 1 INCREMENT BY 1 NO CYCLE;

SELECT setval(
    'witness_epoch_height_seq',
    GREATEST(COALESCE((SELECT MAX(epoch_height) FROM witness_epochs), 0), 1),
    (SELECT COUNT(*) > 0 FROM witness_epochs)
);

COMMIT;
