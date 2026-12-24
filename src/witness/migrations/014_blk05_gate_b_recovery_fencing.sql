-- BLK-05 Phase 4D-3C Gate B Stage 1 Migration 014:
-- PostgreSQL Execution-Lock Binding (RECOVERY_V2), Signed BIGINT Generation Cap,
-- Accumulator Fence Monotonicity, Intent Evidence Immutability, and Policy/Trusted-Key/Quarantine Guards.
-- Preserves Migrations 011, 012, and 013 invariants.
-- Idempotent.

BEGIN;

CREATE OR REPLACE FUNCTION trg_witness_gate_b_block_truncate_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'TRUNCATE is strictly prohibited on protected Gate B recovery and consensus tables';
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- 1. Extend witness_recovery_execution_locks for RECOVERY_V2 & BIGINT Generation
-- ============================================================================
CREATE OR REPLACE FUNCTION witness_acquire_cluster_recovery_sync_lock(p_cluster_id TEXT)
RETURNS VOID AS $$
DECLARE
  v_lock_key BIGINT;
BEGIN
  -- Shared transaction-scoped cluster advisory lock (1-arg BIGINT, namespace 0x5245 'RE')
  v_lock_key := (
    'x5245' || encode(
      substr(sha256(convert_to('w3u:blk05:rec-sync:v1:' || current_schema() || ':' || p_cluster_id, 'UTF8')), 1, 6),
      'hex'
    )
  )::bit(64)::bigint;
  PERFORM pg_advisory_xact_lock(v_lock_key);
END;
$$ LANGUAGE plpgsql;

ALTER TABLE witness_recovery_execution_locks
  ADD COLUMN IF NOT EXISTS lock_mode VARCHAR(16) NOT NULL DEFAULT 'LEGACY',
  ADD COLUMN IF NOT EXISTS proposal_digest VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS etcd_generation BIGINT NULL,
  ADD COLUMN IF NOT EXISTS active_op_auth_digest VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS max_etcd_generation_seen BIGINT NOT NULL DEFAULT 0;

ALTER TABLE witness_recovery_execution_locks
  DROP CONSTRAINT IF EXISTS chk_rec_lock_mode,
  ADD CONSTRAINT chk_rec_lock_mode CHECK (lock_mode IN ('LEGACY', 'RECOVERY_V2')),
  DROP CONSTRAINT IF EXISTS chk_rec_lock_generation_range,
  ADD CONSTRAINT chk_rec_lock_generation_range CHECK (
    etcd_generation IS NULL OR (etcd_generation >= 1 AND etcd_generation <= 9223372036854775807)
  ),
  DROP CONSTRAINT IF EXISTS chk_rec_lock_max_gen_range,
  ADD CONSTRAINT chk_rec_lock_max_gen_range CHECK (
    max_etcd_generation_seen >= 0 AND max_etcd_generation_seen <= 9223372036854775807
  ),
  DROP CONSTRAINT IF EXISTS chk_rec_lock_v2_binding,
  ADD CONSTRAINT chk_rec_lock_v2_binding CHECK (
    (
      lock_mode = 'LEGACY'
      AND proposal_digest IS NULL
      AND etcd_generation IS NULL
      AND active_op_auth_digest IS NULL
    )
    OR
    (
      lock_mode = 'RECOVERY_V2'
      AND owner_id IS NOT NULL
      AND intent_id IS NOT NULL
      AND proposal_digest ~ '^[0-9a-f]{64}$'
      AND etcd_generation IS NOT NULL
      AND etcd_generation >= 1
      AND etcd_generation <= 9223372036854775807
      AND (active_op_auth_digest IS NULL OR active_op_auth_digest ~ '^[0-9a-f]{64}$')
    )
  );

CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_insert_gate_b_func()
RETURNS TRIGGER AS $$
BEGIN
  PERFORM witness_acquire_cluster_recovery_sync_lock(NEW.cluster_id);

  IF NEW.lock_mode = 'LEGACY' AND NEW.owner_id IS NOT NULL AND NEW.max_etcd_generation_seen > 0 THEN
    RAISE EXCEPTION 'LEGACY recovery lock insert is prohibited for cluster % once max_etcd_generation_seen > 0',
      NEW.cluster_id;
  END IF;

  IF NEW.lock_mode = 'RECOVERY_V2' THEN
    IF NEW.max_etcd_generation_seen < NEW.etcd_generation THEN
      RAISE EXCEPTION 'Recovery execution lock max_etcd_generation_seen (%) cannot be below etcd_generation (%) for %',
        NEW.max_etcd_generation_seen, NEW.etcd_generation, NEW.cluster_id;
    END IF;
    IF NEW.owner_id IS NOT NULL AND NEW.active_op_auth_digest IS NOT NULL THEN
      RAISE EXCEPTION 'New RECOVERY_V2 lock acquisition must initialize active_op_auth_digest to NULL for cluster %',
        NEW.cluster_id;
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_insert_gate_b ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_insert_gate_b
BEFORE INSERT ON witness_recovery_execution_locks
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_execution_locks_insert_gate_b_func();

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_no_truncate ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_no_truncate
BEFORE TRUNCATE ON witness_recovery_execution_locks
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

-- Runs alphabetically AFTER Migration 012's trg_witness_recovery_execution_locks_monotonic
CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_z_gate_b_func()
RETURNS TRIGGER AS $$
BEGIN
  PERFORM witness_acquire_cluster_recovery_sync_lock(NEW.cluster_id);

  IF NEW.max_etcd_generation_seen < OLD.max_etcd_generation_seen THEN
    RAISE EXCEPTION 'Recovery execution lock max_etcd_generation_seen cannot decrease for % (% < %)',
      OLD.cluster_id, NEW.max_etcd_generation_seen, OLD.max_etcd_generation_seen;
  END IF;

  -- Block LEGACY lock downgrades once a cluster has activated RECOVERY_V2 generation tracking
  IF OLD.max_etcd_generation_seen > 0 AND NEW.owner_id IS NOT NULL AND NEW.lock_mode = 'LEGACY' THEN
    RAISE EXCEPTION 'LEGACY recovery lock acquisition is prohibited for cluster % once RECOVERY_V2 generation history exists',
      OLD.cluster_id;
  END IF;

  IF NEW.owner_id IS NOT NULL AND NEW.lock_mode = 'RECOVERY_V2' THEN
    IF NEW.max_etcd_generation_seen < NEW.etcd_generation THEN
      RAISE EXCEPTION 'Recovery execution lock max_etcd_generation_seen (%) cannot be below etcd_generation (%) for %',
        NEW.max_etcd_generation_seen, NEW.etcd_generation, OLD.cluster_id;
    END IF;

    IF OLD.owner_id IS NULL OR NEW.fencing_token <> OLD.fencing_token THEN
      IF NEW.etcd_generation <= OLD.max_etcd_generation_seen THEN
        RAISE EXCEPTION 'Stale etcd_generation % <= max_etcd_generation_seen % on acquisition for cluster %',
          NEW.etcd_generation, OLD.max_etcd_generation_seen, OLD.cluster_id;
      END IF;
      IF NEW.active_op_auth_digest IS NOT NULL THEN
        RAISE EXCEPTION 'New RECOVERY_V2 lock acquisition must initialize active_op_auth_digest to NULL for cluster %',
          OLD.cluster_id;
      END IF;
    ELSE
      IF NEW.lock_mode <> OLD.lock_mode
         OR NEW.proposal_digest IS DISTINCT FROM OLD.proposal_digest
         OR NEW.etcd_generation IS DISTINCT FROM OLD.etcd_generation THEN
        RAISE EXCEPTION 'RECOVERY_V2 lock renewal cannot alter lock_mode, proposal_digest, or etcd_generation within token % for %',
          OLD.fencing_token, OLD.cluster_id;
      END IF;
      IF OLD.active_op_auth_digest IS NOT NULL AND NEW.active_op_auth_digest IS DISTINCT FROM OLD.active_op_auth_digest THEN
        RAISE EXCEPTION 'RECOVERY_V2 active_op_auth_digest is immutable once bound for fencing_token % on %',
          OLD.fencing_token, OLD.cluster_id;
      END IF;
    END IF;
  END IF;

  IF OLD.owner_id IS NOT NULL AND NEW.owner_id IS NULL THEN
    IF OLD.etcd_generation IS NOT NULL AND NEW.max_etcd_generation_seen < OLD.etcd_generation THEN
      RAISE EXCEPTION 'Recovery execution lock release must preserve max_etcd_generation_seen >= % for %',
        OLD.etcd_generation, OLD.cluster_id;
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_z_gate_b ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_z_gate_b
BEFORE UPDATE ON witness_recovery_execution_locks
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_execution_locks_z_gate_b_func();

-- ============================================================================
-- 2. Boundary-Scoped Monotonic Fence Guards on witness_accumulators
-- ============================================================================
ALTER TABLE witness_accumulators
  ADD COLUMN IF NOT EXISTS recovery_fence_intent_id VARCHAR(128) NULL,
  ADD COLUMN IF NOT EXISTS recovery_fence_hold_anchor_seconds BIGINT NULL;

ALTER TABLE witness_accumulators
  DROP CONSTRAINT IF EXISTS chk_acc_fence_intent_nonempty,
  ADD CONSTRAINT chk_acc_fence_intent_nonempty CHECK (
    recovery_fence_intent_id IS NULL OR length(trim(recovery_fence_intent_id)) > 0
  ),
  DROP CONSTRAINT IF EXISTS chk_acc_fence_anchor_nonneg,
  ADD CONSTRAINT chk_acc_fence_anchor_nonneg CHECK (
    recovery_fence_hold_anchor_seconds IS NULL OR recovery_fence_hold_anchor_seconds >= 0
  );

CREATE OR REPLACE FUNCTION trg_witness_accumulators_fence_monotonic_func()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.recovery_fenced = TRUE AND NEW.recovery_fenced = FALSE AND NEW.operator_reconciled = FALSE THEN
    RAISE EXCEPTION 'Cannot clear recovery_fenced on window % while operator_reconciled is FALSE',
      OLD.window_id;
  END IF;

  -- Never allow reverting operator_reconciled TRUE -> FALSE on an already-fenced window for the same (or unattributed NULL) recovery boundary
  IF OLD.recovery_fenced = TRUE AND OLD.operator_reconciled = TRUE AND NEW.operator_reconciled = FALSE THEN
    IF NEW.recovery_fenced = FALSE
       OR NEW.recovery_fence_intent_id IS NULL
       OR NEW.recovery_fence_intent_id IS NOT DISTINCT FROM OLD.recovery_fence_intent_id THEN
      RAISE EXCEPTION 'Cannot revert operator_reconciled from TRUE to FALSE on window % for the same recovery boundary (%)',
        OLD.window_id, COALESCE(OLD.recovery_fence_intent_id, '<NULL>');
    END IF;
  END IF;

  -- Prevent stale retries from modifying hold horizon within same boundary or shortening across boundaries
  IF OLD.recovery_fenced = TRUE AND NEW.recovery_fenced = TRUE THEN
    IF NEW.recovery_fence_intent_id IS NOT DISTINCT FROM OLD.recovery_fence_intent_id
       AND NEW.recovery_hold_until_seconds <> OLD.recovery_hold_until_seconds THEN
      RAISE EXCEPTION 'Cannot modify recovery_hold_until_seconds on window % within the same recovery boundary (%)',
        OLD.window_id, COALESCE(OLD.recovery_fence_intent_id, '<NULL>');
    END IF;
    IF NEW.recovery_hold_until_seconds < OLD.recovery_hold_until_seconds THEN
      RAISE EXCEPTION 'Cannot decrease recovery_hold_until_seconds on window % (% < %)',
        OLD.window_id, NEW.recovery_hold_until_seconds, OLD.recovery_hold_until_seconds;
    END IF;
  END IF;

  IF OLD.quarantine_detail_status = 'PARTIAL_UNKNOWN_PRE_SNAPSHOT'
     AND NEW.quarantine_detail_status = 'COMPLETE'
     AND NEW.operator_reconciled = FALSE THEN
    RAISE EXCEPTION 'Cannot clear PARTIAL_UNKNOWN_PRE_SNAPSHOT on window % without operator_reconciled = TRUE',
      OLD.window_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_accumulators_fence_monotonic ON witness_accumulators;
CREATE TRIGGER trg_witness_accumulators_fence_monotonic
BEFORE UPDATE ON witness_accumulators
FOR EACH ROW EXECUTE FUNCTION trg_witness_accumulators_fence_monotonic_func();

-- ============================================================================
-- 3. Evidence Immutability on witness_etcd_recovery_intents (after 011 trigger)
-- ============================================================================
CREATE OR REPLACE FUNCTION trg_witness_etcd_recovery_intents_z_evidence_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.etcd_seeded_evidence IS NOT NULL AND (
    NEW.etcd_seeded_evidence IS DISTINCT FROM OLD.etcd_seeded_evidence
    OR NEW.etcd_seeded_at_seconds IS DISTINCT FROM OLD.etcd_seeded_at_seconds
  ) THEN
    RAISE EXCEPTION 'witness_etcd_recovery_intents etcd_seeded_evidence is immutable once recorded for %',
      OLD.intent_id;
  END IF;

  IF OLD.pg_projected_evidence IS NOT NULL AND (
    NEW.pg_projected_evidence IS DISTINCT FROM OLD.pg_projected_evidence
    OR NEW.pg_projected_at_seconds IS DISTINCT FROM OLD.pg_projected_at_seconds
  ) THEN
    RAISE EXCEPTION 'witness_etcd_recovery_intents pg_projected_evidence is immutable once recorded for %',
      OLD.intent_id;
  END IF;

  IF OLD.checkpoint_advanced_evidence IS NOT NULL AND (
    NEW.checkpoint_advanced_evidence IS DISTINCT FROM OLD.checkpoint_advanced_evidence
    OR NEW.checkpoint_advanced_at_seconds IS DISTINCT FROM OLD.checkpoint_advanced_at_seconds
  ) THEN
    RAISE EXCEPTION 'witness_etcd_recovery_intents checkpoint_advanced_evidence is immutable once recorded for %',
      OLD.intent_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_z_evidence_immutable ON witness_etcd_recovery_intents;
CREATE TRIGGER trg_witness_etcd_recovery_intents_z_evidence_immutable
BEFORE UPDATE ON witness_etcd_recovery_intents
FOR EACH ROW EXECUTE FUNCTION trg_witness_etcd_recovery_intents_z_evidence_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_no_truncate ON witness_etcd_recovery_intents;
CREATE TRIGGER trg_witness_etcd_recovery_intents_no_truncate
BEFORE TRUNCATE ON witness_etcd_recovery_intents
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

-- ============================================================================
-- 4. Policy, Trusted-Key, and Quarantine Evidence Protections
-- ============================================================================
CREATE OR REPLACE FUNCTION trg_witness_policies_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_policies rows are immutable and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_policies_immutable ON witness_policies;
CREATE TRIGGER trg_witness_policies_immutable
BEFORE UPDATE OR DELETE ON witness_policies
FOR EACH ROW EXECUTE FUNCTION trg_witness_policies_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_policies_no_truncate ON witness_policies;
CREATE TRIGGER trg_witness_policies_no_truncate
BEFORE TRUNCATE ON witness_policies
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

CREATE OR REPLACE FUNCTION trg_witness_trusted_keys_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_trusted_keys rows are immutable and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_trusted_keys_immutable ON witness_trusted_keys;
CREATE TRIGGER trg_witness_trusted_keys_immutable
BEFORE UPDATE OR DELETE ON witness_trusted_keys
FOR EACH ROW EXECUTE FUNCTION trg_witness_trusted_keys_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_trusted_keys_no_truncate ON witness_trusted_keys;
CREATE TRIGGER trg_witness_trusted_keys_no_truncate
BEFORE TRUNCATE ON witness_trusted_keys
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

CREATE OR REPLACE FUNCTION trg_witness_quarantine_records_monotonic_func()
RETURNS TRIGGER AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'witness_quarantine_records are immutable evidence and cannot be deleted';
  END IF;

  IF NEW.ticket_id IS DISTINCT FROM OLD.ticket_id
     OR NEW.cluster_id IS DISTINCT FROM OLD.cluster_id
     OR NEW.epoch_id IS DISTINCT FROM OLD.epoch_id
     OR NEW.window_id IS DISTINCT FROM OLD.window_id
     OR NEW.requested_amount IS DISTINCT FROM OLD.requested_amount
     OR NEW.app_log_index IS DISTINCT FROM OLD.app_log_index
     OR NEW.consensus_entry_hash IS DISTINCT FROM OLD.consensus_entry_hash
     OR NEW.post_application_chain_head_hash IS DISTINCT FROM OLD.post_application_chain_head_hash
     OR NEW.quarantine_reason IS DISTINCT FROM OLD.quarantine_reason
     OR NEW.created_at_seconds IS DISTINCT FROM OLD.created_at_seconds THEN
    RAISE EXCEPTION 'witness_quarantine_records core identity/provenance fields are immutable for ticket %',
      OLD.ticket_id;
  END IF;

  IF OLD.evidence_status IN ('COMMITTED_VIA_ARCHIVE', 'RELEASED_AFTER_AUDIT')
     AND NEW.evidence_status <> OLD.evidence_status THEN
    RAISE EXCEPTION 'Terminal quarantine evidence_status % cannot regress to % for ticket %',
      OLD.evidence_status, NEW.evidence_status, OLD.ticket_id;
  END IF;

  IF OLD.evidence_status IN ('NO_OUTBOX_EVIDENCE', 'ARCHIVED_RECEIPT_PENDING')
     AND NEW.evidence_status NOT IN (OLD.evidence_status, 'COMMITTED_VIA_ARCHIVE', 'RELEASED_AFTER_AUDIT') THEN
    RAISE EXCEPTION 'Invalid quarantine evidence_status transition % -> % for ticket %',
      OLD.evidence_status, NEW.evidence_status, OLD.ticket_id;
  END IF;

  IF NEW.updated_at_seconds < OLD.updated_at_seconds THEN
    RAISE EXCEPTION 'witness_quarantine_records updated_at_seconds cannot decrease for ticket %',
      OLD.ticket_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_quarantine_records_monotonic ON witness_quarantine_records;
CREATE TRIGGER trg_witness_quarantine_records_monotonic
BEFORE UPDATE OR DELETE ON witness_quarantine_records
FOR EACH ROW EXECUTE FUNCTION trg_witness_quarantine_records_monotonic_func();

-- Allow archived-receipt reconcile placeholders to avoid colliding on app_log_index = 1
-- while keeping (cluster_id, epoch_id, app_log_index) unique whenever app_log_index IS NOT NULL.
ALTER TABLE witness_quarantine_records
  ALTER COLUMN app_log_index DROP NOT NULL,
  DROP CONSTRAINT IF EXISTS uq_quarantine_epoch_log,
  DROP CONSTRAINT IF EXISTS chk_quarantine_log_idx_pos,
  ADD CONSTRAINT chk_quarantine_log_idx_pos CHECK (
    (app_log_index IS NOT NULL AND app_log_index >= 1)
    OR (
      app_log_index IS NULL
      AND quarantine_reason = 'ARCHIVED_RECEIPT_RECONCILED'
      AND evidence_status = 'COMMITTED_VIA_ARCHIVE'
    )
  );

DO $$
DECLARE
  v_schema TEXT := current_schema();
BEGIN
  EXECUTE format('DROP INDEX IF EXISTS %I.uq_quarantine_epoch_log', v_schema);
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_quarantine_epoch_log
  ON witness_quarantine_records (cluster_id, epoch_id, app_log_index)
  WHERE app_log_index IS NOT NULL;

DROP TRIGGER IF EXISTS trg_witness_quarantine_records_no_truncate ON witness_quarantine_records;
CREATE TRIGGER trg_witness_quarantine_records_no_truncate
BEFORE TRUNCATE ON witness_quarantine_records
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

-- Explicit signed-BIGINT upper bound alignment on Migration 013 consumption ledger
ALTER TABLE witness_recovery_op_auth_consumptions
  DROP CONSTRAINT IF EXISTS chk_op_auth_cons_etcd_gen_int63,
  ADD CONSTRAINT chk_op_auth_cons_etcd_gen_int63 CHECK (
    etcd_generation >= 1 AND etcd_generation <= 9223372036854775807
  );

COMMIT;
