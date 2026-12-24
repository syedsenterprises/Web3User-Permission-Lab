-- BLK-05 Phase 4D-3C Gate A Migration 013:
-- Durable Ed25519 Operator-Key Revocation Registry & Per-Generation V2 Authorization Consumption Schema.
-- Independent of Migration 014; does NOT modify Migration 012 (witness_recovery_execution_locks).
-- Idempotent.

BEGIN;

-- ============================================================================
-- 1. Singleton Authoritative Operator-Key Revocation Counter
-- ============================================================================
CREATE TABLE IF NOT EXISTS witness_operator_revocation_state (
  id SMALLINT PRIMARY KEY DEFAULT 1,
  current_revision BIGINT NOT NULL DEFAULT 0,
  updated_at_seconds BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT,
  CONSTRAINT chk_op_rev_state_singleton CHECK (id = 1),
  CONSTRAINT chk_op_rev_state_nonneg CHECK (current_revision >= 0),
  CONSTRAINT chk_op_rev_state_updated_nonneg CHECK (updated_at_seconds >= 0)
);

INSERT INTO witness_operator_revocation_state (id, current_revision)
VALUES (1, 0)
ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION trg_witness_op_rev_state_no_delete_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_operator_revocation_state singleton row cannot be deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_op_rev_state_no_delete ON witness_operator_revocation_state;
CREATE TRIGGER trg_witness_op_rev_state_no_delete
BEFORE DELETE ON witness_operator_revocation_state
FOR EACH ROW EXECUTE FUNCTION trg_witness_op_rev_state_no_delete_func();

CREATE OR REPLACE FUNCTION trg_witness_op_rev_block_truncate_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'TRUNCATE is strictly prohibited on witness operator revocation and authorization consumption tables';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_op_rev_state_no_truncate ON witness_operator_revocation_state;
CREATE TRIGGER trg_witness_op_rev_state_no_truncate
BEFORE TRUNCATE ON witness_operator_revocation_state
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_op_rev_block_truncate_func();

-- ============================================================================
-- 2. Append-Only Ed25519 Operator-Key Revocation Registry
-- ============================================================================
CREATE TABLE IF NOT EXISTS witness_operator_key_revocations (
  key_fingerprint VARCHAR(64) PRIMARY KEY,
  operator_id VARCHAR(128) NOT NULL,
  revocation_revision BIGINT NOT NULL,
  reason VARCHAR(256) NOT NULL,
  revoked_by VARCHAR(128) NOT NULL,
  revoked_at_seconds BIGINT NOT NULL,
  CONSTRAINT uq_op_key_revocations_revision UNIQUE (revocation_revision),
  CONSTRAINT chk_op_key_rev_fp_hex CHECK (key_fingerprint ~ '^[0-9a-f]{64}$'),
  CONSTRAINT chk_op_key_rev_nonempty CHECK (
    length(trim(operator_id)) > 0 AND
    length(trim(reason)) > 0 AND
    length(trim(revoked_by)) > 0
  ),
  CONSTRAINT chk_op_key_rev_revision_pos CHECK (revocation_revision >= 1),
  CONSTRAINT chk_op_key_rev_at_nonneg CHECK (revoked_at_seconds >= 0)
);

CREATE INDEX IF NOT EXISTS idx_op_key_revocations_revision
  ON witness_operator_key_revocations (revocation_revision ASC);

CREATE INDEX IF NOT EXISTS idx_op_key_revocations_operator
  ON witness_operator_key_revocations (operator_id, revoked_at_seconds DESC);

CREATE OR REPLACE FUNCTION trg_witness_op_key_revocations_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_operator_key_revocations is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_op_key_revocations_immutable ON witness_operator_key_revocations;
CREATE TRIGGER trg_witness_op_key_revocations_immutable
BEFORE UPDATE OR DELETE ON witness_operator_key_revocations
FOR EACH ROW EXECUTE FUNCTION trg_witness_op_key_revocations_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_op_key_revocations_no_truncate ON witness_operator_key_revocations;
CREATE TRIGGER trg_witness_op_key_revocations_no_truncate
BEFORE TRUNCATE ON witness_operator_key_revocations
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_op_rev_block_truncate_func();

-- ============================================================================
-- 3. Per-Generation Operational Authorization Consumption Ledger (V2 Only)
-- ============================================================================
CREATE TABLE IF NOT EXISTS witness_recovery_op_auth_consumptions (
  op_auth_digest VARCHAR(64) PRIMARY KEY,
  schema_version SMALLINT NOT NULL,
  intent_id VARCHAR(128) NOT NULL REFERENCES witness_etcd_recovery_intents(intent_id),
  cluster_id VARCHAR(128) NOT NULL,
  proposal_digest VARCHAR(64) NOT NULL,
  target_etcd_cluster_id VARCHAR(32) NOT NULL,
  target_epoch_id VARCHAR(64) NOT NULL,
  target_epoch_height INTEGER NOT NULL,
  proposed_app_log_index BIGINT NOT NULL,
  proposed_chain_head_hash VARCHAR(64) NOT NULL,
  recovery_checkpoint_digest VARCHAR(64) NOT NULL,
  recovery_manifest_digest VARCHAR(64) NULL,
  etcd_generation BIGINT NOT NULL,
  fencing_token BIGINT NOT NULL,
  lock_id VARCHAR(128) NOT NULL,
  owner_id VARCHAR(128) NOT NULL,
  operator_id VARCHAR(128) NOT NULL,
  operator_key_fingerprint VARCHAR(64) NOT NULL,
  issued_at_seconds BIGINT NOT NULL,
  expires_at_seconds BIGINT NOT NULL,
  consumed_at_seconds BIGINT NOT NULL,
  CONSTRAINT chk_op_auth_cons_schema_v2 CHECK (schema_version = 2),
  CONSTRAINT chk_op_auth_cons_hex CHECK (
    op_auth_digest ~ '^[0-9a-f]{64}$' AND
    proposal_digest ~ '^[0-9a-f]{64}$' AND
    proposed_chain_head_hash ~ '^[0-9a-f]{64}$' AND
    recovery_checkpoint_digest ~ '^[0-9a-f]{64}$' AND
    (recovery_manifest_digest IS NULL OR recovery_manifest_digest ~ '^[0-9a-f]{64}$') AND
    operator_key_fingerprint ~ '^[0-9a-f]{64}$'
  ),
  CONSTRAINT chk_op_auth_cons_etcd_cluster CHECK (target_etcd_cluster_id ~ '^[1-9][0-9]{0,19}$'),
  CONSTRAINT chk_op_auth_cons_nonempty CHECK (
    length(trim(intent_id)) > 0 AND
    length(trim(cluster_id)) > 0 AND
    length(trim(target_epoch_id)) > 0 AND
    length(trim(lock_id)) > 0 AND
    length(trim(owner_id)) > 0 AND
    length(trim(operator_id)) > 0
  ),
  CONSTRAINT chk_op_auth_cons_bounds CHECK (
    target_epoch_height >= 2 AND
    proposed_app_log_index >= 1 AND
    etcd_generation >= 1 AND
    fencing_token >= 1
  ),
  CONSTRAINT chk_op_auth_cons_timestamps CHECK (
    issued_at_seconds >= 0 AND
    expires_at_seconds > issued_at_seconds AND
    consumed_at_seconds >= 0
  ),
  CONSTRAINT uq_op_auth_cons_intent_gen UNIQUE (cluster_id, intent_id, etcd_generation),
  CONSTRAINT uq_op_auth_cons_intent_token UNIQUE (cluster_id, intent_id, fencing_token)
);

CREATE INDEX IF NOT EXISTS idx_op_auth_cons_intent_consumed
  ON witness_recovery_op_auth_consumptions (intent_id, consumed_at_seconds DESC);

CREATE OR REPLACE FUNCTION trg_witness_op_auth_cons_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_recovery_op_auth_consumptions is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_op_auth_cons_immutable ON witness_recovery_op_auth_consumptions;
CREATE TRIGGER trg_witness_op_auth_cons_immutable
BEFORE UPDATE OR DELETE ON witness_recovery_op_auth_consumptions
FOR EACH ROW EXECUTE FUNCTION trg_witness_op_auth_cons_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_op_auth_cons_no_truncate ON witness_recovery_op_auth_consumptions;
CREATE TRIGGER trg_witness_op_auth_cons_no_truncate
BEFORE TRUNCATE ON witness_recovery_op_auth_consumptions
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_op_rev_block_truncate_func();

COMMIT;
