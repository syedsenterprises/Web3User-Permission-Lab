-- Web3User Permission Lab - BLK-05 Phase 3B-1: Migration 007
-- Authoritative Policy Store & Canonical Accumulator Identity
--
-- Adds:
--   1. witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
--   2. witness_accumulator_migration_map (operator mapping table for unmapped legacy accumulators)
--   3. cluster_id, policy_id, policy_revision on witness_accumulators + UNIQUE (cluster_id, policy_id, window_type, window_start)
--
-- Safety:
--   - Never assigns arbitrary default cluster_id, policy_id, or policy_revision to legacy spend.
--   - Never infers policy_revision from max_limit alone or MAX(witness_tickets.policy_revision).
--   - Aborts on ambiguous, unmapped, or duplicate accumulator identities.
--   - Preserves all current_amount, held_amount, max_limit, window_type, and window_start values.

BEGIN TRANSACTION;

CREATE TABLE IF NOT EXISTS witness_policies (
    cluster_id VARCHAR(128) NOT NULL,
    policy_id VARCHAR(64) NOT NULL,
    revision BIGINT NOT NULL CHECK (revision >= 1),
    policy_hash VARCHAR(64) NOT NULL,
    definition_json JSONB NOT NULL,
    updated_at_seconds BIGINT NOT NULL,
    PRIMARY KEY (cluster_id, policy_id, revision)
);

CREATE INDEX IF NOT EXISTS idx_witness_policies_latest
ON witness_policies (cluster_id, policy_id, revision DESC);

CREATE TABLE IF NOT EXISTS witness_accumulator_migration_map (
    window_id VARCHAR(64) PRIMARY KEY,
    cluster_id VARCHAR(128) NOT NULL,
    policy_id VARCHAR(64) NOT NULL,
    policy_revision BIGINT NOT NULL CHECK (policy_revision >= 1)
);

ALTER TABLE witness_accumulators
ADD COLUMN IF NOT EXISTS cluster_id VARCHAR(128) NULL,
ADD COLUMN IF NOT EXISTS policy_id VARCHAR(64) NULL,
ADD COLUMN IF NOT EXISTS policy_revision BIGINT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_witness_accumulators_policy_rev'
          AND connamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())
    ) THEN
        ALTER TABLE witness_accumulators
        ADD CONSTRAINT chk_witness_accumulators_policy_rev CHECK (policy_revision IS NULL OR policy_revision >= 1);
    END IF;
END $$;

DO $$
DECLARE
    rec RECORD;
    v_cluster_id VARCHAR(128);
    v_policy_id VARCHAR(64);
    v_policy_rev BIGINT;
    v_ticket_policy_count INT;
    v_ticket_null_policy_count INT;
    v_epoch_cluster_count INT;
    v_dup_count INT;
BEGIN
    FOR rec IN
        SELECT window_id, window_type, window_start, current_amount, held_amount, max_limit
        FROM witness_accumulators
        WHERE cluster_id IS NULL OR policy_id IS NULL OR policy_revision IS NULL
        FOR UPDATE
    LOOP
        -- 1. Check explicit operator mapping table first
        SELECT m.cluster_id, m.policy_id, m.policy_revision
        INTO v_cluster_id, v_policy_id, v_policy_rev
        FROM witness_accumulator_migration_map m
        WHERE m.window_id = rec.window_id;

        IF NOT FOUND THEN
            -- 2. Attempt deterministic lineage via witness_tickets -> witness_raft_state -> witness_policies
            SELECT
                COUNT(DISTINCT t.policy_id) FILTER (WHERE t.policy_id IS NOT NULL),
                COUNT(*) FILTER (WHERE t.policy_id IS NULL)
            INTO v_ticket_policy_count, v_ticket_null_policy_count
            FROM witness_tickets t
            WHERE t.window_id = rec.window_id;

            IF v_ticket_policy_count = 0 OR v_ticket_null_policy_count > 0 THEN
                RAISE EXCEPTION 'Migration 007 aborted: witness_accumulators row "%" (current_amount=%, held_amount=%) lacks unambiguous policy lineage in witness_tickets. Provide explicit mapping in witness_accumulator_migration_map.',
                    rec.window_id, rec.current_amount, rec.held_amount;
            END IF;

            IF v_ticket_policy_count > 1 THEN
                RAISE EXCEPTION 'Migration 007 aborted: witness_accumulators row "%" is referenced by % distinct policy_ids. Provide explicit mapping in witness_accumulator_migration_map.',
                    rec.window_id, v_ticket_policy_count;
            END IF;

            SELECT DISTINCT t.policy_id
            INTO v_policy_id
            FROM witness_tickets t
            WHERE t.window_id = rec.window_id;

            -- Resolve cluster_id via witness_raft_state for associated epoch(s)
            SELECT COUNT(DISTINCT r.cluster_id)
            INTO v_epoch_cluster_count
            FROM witness_tickets t
            JOIN witness_raft_state r ON r.epoch_id = t.epoch_id
            WHERE t.window_id = rec.window_id;

            IF v_epoch_cluster_count <> 1 THEN
                RAISE EXCEPTION 'Migration 007 aborted: witness_accumulators row "%" (policy_id=%) cannot unambiguously resolve cluster_id via witness_raft_state (found % distinct clusters). Provide explicit mapping in witness_accumulator_migration_map.',
                    rec.window_id, v_policy_id, v_epoch_cluster_count;
            END IF;

            SELECT DISTINCT r.cluster_id
            INTO v_cluster_id
            FROM witness_tickets t
            JOIN witness_raft_state r ON r.epoch_id = t.epoch_id
            WHERE t.window_id = rec.window_id;

            -- Resolve governing policy_revision strictly from authoritative witness_policies (never MAX(witness_tickets.policy_revision) or max_limit alone)
            SELECT MAX(p.revision)
            INTO v_policy_rev
            FROM witness_policies p
            WHERE p.cluster_id = v_cluster_id AND p.policy_id = v_policy_id;

            IF v_policy_rev IS NULL THEN
                RAISE EXCEPTION 'Migration 007 aborted: cannot establish governing policy_revision in witness_policies for (cluster_id=%, policy_id=%) on window "%". Seed witness_policies or provide explicit mapping in witness_accumulator_migration_map.',
                    v_cluster_id, v_policy_id, rec.window_id;
            END IF;
        END IF;

        UPDATE witness_accumulators
        SET cluster_id = v_cluster_id,
            policy_id = v_policy_id,
            policy_revision = v_policy_rev
        WHERE window_id = rec.window_id;
    END LOOP;

    -- Verify zero duplicate canonical identities before adding uniqueness constraint
    SELECT COUNT(*) INTO v_dup_count
    FROM (
        SELECT cluster_id, policy_id, window_type, window_start
        FROM witness_accumulators
        GROUP BY cluster_id, policy_id, window_type, window_start
        HAVING COUNT(*) > 1
    ) dups;

    IF v_dup_count > 0 THEN
        RAISE EXCEPTION 'Migration 007 aborted: detected % duplicate (cluster_id, policy_id, window_type, window_start) accumulator group(s).', v_dup_count;
    END IF;
END $$;

ALTER TABLE witness_accumulators
ALTER COLUMN cluster_id SET NOT NULL,
ALTER COLUMN policy_id SET NOT NULL,
ALTER COLUMN policy_revision SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_witness_accumulators_canonical'
          AND connamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())
    ) THEN
        ALTER TABLE witness_accumulators
        ADD CONSTRAINT uq_witness_accumulators_canonical UNIQUE (cluster_id, policy_id, window_type, window_start);
    END IF;
END $$;

COMMIT;
