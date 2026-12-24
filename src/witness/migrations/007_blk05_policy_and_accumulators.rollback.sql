-- Web3User Permission Lab - BLK-05 Phase 3B-1: Rollback Migration 007
-- Protected against destructive rollback when witness_policies or multi-policy accumulator data exists.
--
-- Supported forced-rollback invocations:
--   SET LOCAL blk05.allow_destructive_rollback = 'true';

BEGIN TRANSACTION;

DO $$
DECLARE
    v_policy_count BIGINT := 0;
    v_collision_count BIGINT := 0;
    v_allow TEXT := current_setting('blk05.allow_destructive_rollback', true);
BEGIN
    IF to_regclass(format('%I.witness_policies', current_schema())) IS NOT NULL THEN
        SELECT COUNT(*) INTO v_policy_count FROM witness_policies;
        IF v_policy_count > 0 AND COALESCE(v_allow, 'false') <> 'true' THEN
            RAISE EXCEPTION 'Rollback 007 aborted: witness_policies contains % authoritative policy record(s). Set blk05.allow_destructive_rollback = true to force.', v_policy_count;
        END IF;
    END IF;

    IF to_regclass(format('%I.witness_accumulators', current_schema())) IS NOT NULL AND EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'witness_accumulators'
          AND column_name = 'policy_id'
    ) THEN
        SELECT COUNT(*) INTO v_collision_count
        FROM (
            SELECT window_type, window_start
            FROM witness_accumulators
            GROUP BY window_type, window_start
            HAVING COUNT(*) > 1
        ) col;
        IF v_collision_count > 0 AND COALESCE(v_allow, 'false') <> 'true' THEN
            RAISE EXCEPTION 'Rollback 007 aborted: witness_accumulators contains % multi-policy window collision(s). Set blk05.allow_destructive_rollback = true to force.', v_collision_count;
        END IF;
    END IF;
END $$;

ALTER TABLE witness_accumulators
DROP CONSTRAINT IF EXISTS uq_witness_accumulators_canonical;

ALTER TABLE witness_accumulators
DROP CONSTRAINT IF EXISTS chk_witness_accumulators_policy_rev;

ALTER TABLE witness_accumulators
DROP COLUMN IF EXISTS policy_revision,
DROP COLUMN IF EXISTS policy_id,
DROP COLUMN IF EXISTS cluster_id;

DROP TABLE IF EXISTS witness_accumulator_migration_map;
DROP INDEX IF EXISTS idx_witness_policies_latest;
DROP TABLE IF EXISTS witness_policies;

COMMIT;
