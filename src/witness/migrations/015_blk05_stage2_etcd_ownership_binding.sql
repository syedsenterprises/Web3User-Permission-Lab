-- BLK-05 Gate B Stage 2A Migration 015 (Revision 6):
-- Additive Nullable Stage 2 Extensions, Audit/Provenance Ledgers,
-- Canonical Hex64 CSV Validation, and Dormant Stage 2A Database Guards.
-- Preserves Migrations 011, 012, 013, and 014 invariants and Gate B Stage 1 compatibility.
-- Idempotent and current_schema()-qualified.

BEGIN;

-- ============================================================================
-- 1. Pure Immutable Helper for Canonical Sorted Unique Hex64 CSV
-- ============================================================================
CREATE OR REPLACE FUNCTION witness_is_canonical_hex64_csv(p_csv TEXT)
RETURNS BOOLEAN AS $$
DECLARE
  v_items TEXT[];
  v_len INT;
  v_i INT;
  v_prev TEXT;
  v_curr TEXT;
BEGIN
  IF p_csv = '' THEN
    RETURN TRUE;
  END IF;
  IF p_csv !~ '^[0-9a-f]{64}(,[0-9a-f]{64})*$' THEN
    RETURN FALSE;
  END IF;
  v_items := string_to_array(p_csv, ',');
  v_len := COALESCE(array_length(v_items, 1), 0);
  IF v_len = 0 THEN
    RETURN FALSE;
  END IF;
  v_prev := v_items[1];
  FOR v_i IN 2..v_len LOOP
    v_curr := v_items[v_i];
    IF (v_curr COLLATE "C") <= (v_prev COLLATE "C") THEN
      RETURN FALSE;
    END IF;
    v_prev := v_curr;
  END LOOP;
  RETURN TRUE;
END;
$$ LANGUAGE plpgsql IMMUTABLE STRICT;

REVOKE ALL ON FUNCTION witness_is_canonical_hex64_csv(TEXT) FROM PUBLIC;

-- ============================================================================
-- 2. Extend witness_epochs (Nullable cluster_id for Stage 2 Readiness)
-- ============================================================================
ALTER TABLE witness_epochs
  ADD COLUMN IF NOT EXISTS cluster_id VARCHAR(128) NULL;

ALTER TABLE witness_epochs
  DROP CONSTRAINT IF EXISTS chk_epochs_cluster_id_nonempty,
  ADD CONSTRAINT chk_epochs_cluster_id_nonempty CHECK (
    cluster_id IS NULL OR length(trim(cluster_id)) > 0
  );

-- ============================================================================
-- 3. Extend witness_recovery_execution_locks (4-Column Lease Bundle + Dormant Guards)
-- ============================================================================
ALTER TABLE witness_recovery_execution_locks
  ADD COLUMN IF NOT EXISTS etcd_lease_id VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS etcd_lease_ttl_seconds BIGINT NULL,
  ADD COLUMN IF NOT EXISTS etcd_lease_granted_at_seconds BIGINT NULL,
  ADD COLUMN IF NOT EXISTS pg_lease_window_seconds BIGINT NULL;

ALTER TABLE witness_recovery_execution_locks
  DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_id_nonempty,
  ADD CONSTRAINT chk_rec_lock_015_lease_id_nonempty CHECK (
    etcd_lease_id IS NULL OR length(trim(etcd_lease_id)) > 0
  ),
  DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_ttl_pos,
  ADD CONSTRAINT chk_rec_lock_015_lease_ttl_pos CHECK (
    etcd_lease_ttl_seconds IS NULL OR etcd_lease_ttl_seconds >= 1
  ),
  DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_granted_nonneg,
  ADD CONSTRAINT chk_rec_lock_015_lease_granted_nonneg CHECK (
    etcd_lease_granted_at_seconds IS NULL OR etcd_lease_granted_at_seconds >= 0
  ),
  DROP CONSTRAINT IF EXISTS chk_rec_lock_015_pg_window_pos,
  ADD CONSTRAINT chk_rec_lock_015_pg_window_pos CHECK (
    pg_lease_window_seconds IS NULL OR pg_lease_window_seconds >= 1
  ),
  DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_bundle,
  ADD CONSTRAINT chk_rec_lock_015_lease_bundle CHECK (
    (etcd_lease_id IS NULL AND etcd_lease_ttl_seconds IS NULL AND
     etcd_lease_granted_at_seconds IS NULL AND pg_lease_window_seconds IS NULL)
    OR
    (lock_mode = 'RECOVERY_V2' AND
     etcd_lease_id IS NOT NULL AND length(trim(etcd_lease_id)) > 0 AND
     etcd_lease_ttl_seconds IS NOT NULL AND
     etcd_lease_granted_at_seconds IS NOT NULL AND
     pg_lease_window_seconds IS NOT NULL)
  );

-- Runs alphabetically AFTER Migration 014's trg_witness_recovery_execution_locks_insert_gate_b
CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_insert_z_stage2_dormant_func()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.etcd_lease_id IS NOT NULL
     OR NEW.etcd_lease_ttl_seconds IS NOT NULL
     OR NEW.etcd_lease_granted_at_seconds IS NOT NULL
     OR NEW.pg_lease_window_seconds IS NOT NULL THEN
    RAISE EXCEPTION 'STAGE2_VERIFIER_BOUNDARY_REQUIRED: Stage 2 execution-lock lease fields are disabled until Migration 016';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_recovery_execution_locks_insert_z_stage2_dormant_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_insert_z_stage2_dormant ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_insert_z_stage2_dormant
BEFORE INSERT ON witness_recovery_execution_locks
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_execution_locks_insert_z_stage2_dormant_func();

-- Runs alphabetically AFTER 012's _monotonic and 014's _z_gate_b
CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_zz_stage2_dormant_func()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.etcd_lease_id IS NOT NULL
     OR NEW.etcd_lease_ttl_seconds IS NOT NULL
     OR NEW.etcd_lease_granted_at_seconds IS NOT NULL
     OR NEW.pg_lease_window_seconds IS NOT NULL THEN
    RAISE EXCEPTION 'STAGE2_VERIFIER_BOUNDARY_REQUIRED: Stage 2 execution-lock lease fields are disabled until Migration 016';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_recovery_execution_locks_zz_stage2_dormant_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_zz_stage2_dormant ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_zz_stage2_dormant
BEFORE UPDATE ON witness_recovery_execution_locks
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_execution_locks_zz_stage2_dormant_func();

-- ============================================================================
-- 4. Extend witness_recovery_op_auth_consumptions (Nullable Bundle + Dormant Guard)
-- ============================================================================
ALTER TABLE witness_recovery_op_auth_consumptions
  ADD COLUMN IF NOT EXISTS etcd_lease_id VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS op_auth_signature_hex VARCHAR(128) NULL,
  ADD COLUMN IF NOT EXISTS verifier_session_user VARCHAR(128) NULL,
  ADD COLUMN IF NOT EXISTS revocation_revision_checked BIGINT NULL,
  ADD COLUMN IF NOT EXISTS max_execution_deadline_seconds BIGINT NULL;

ALTER TABLE witness_recovery_op_auth_consumptions
  DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_lease_nonempty,
  ADD CONSTRAINT chk_op_auth_cons_015_lease_nonempty CHECK (
    etcd_lease_id IS NULL OR length(trim(etcd_lease_id)) > 0
  ),
  DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_sig_hex,
  ADD CONSTRAINT chk_op_auth_cons_015_sig_hex CHECK (
    op_auth_signature_hex IS NULL OR op_auth_signature_hex ~ '^[0-9a-f]{128}$'
  ),
  DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_verifier_nonempty,
  ADD CONSTRAINT chk_op_auth_cons_015_verifier_nonempty CHECK (
    verifier_session_user IS NULL OR length(trim(verifier_session_user)) > 0
  ),
  DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_rev_nonneg,
  ADD CONSTRAINT chk_op_auth_cons_015_rev_nonneg CHECK (
    revocation_revision_checked IS NULL OR revocation_revision_checked >= 0
  ),
  DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_exec_deadline,
  ADD CONSTRAINT chk_op_auth_cons_015_exec_deadline CHECK (
    max_execution_deadline_seconds IS NULL OR max_execution_deadline_seconds >= consumed_at_seconds
  ),
  DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_stage2_bundle,
  ADD CONSTRAINT chk_op_auth_cons_015_stage2_bundle CHECK (
    (etcd_lease_id IS NULL AND op_auth_signature_hex IS NULL AND
     verifier_session_user IS NULL AND revocation_revision_checked IS NULL AND
     max_execution_deadline_seconds IS NULL)
    OR
    (etcd_lease_id IS NOT NULL AND op_auth_signature_hex IS NOT NULL AND
     verifier_session_user IS NOT NULL AND revocation_revision_checked IS NOT NULL AND
     max_execution_deadline_seconds IS NOT NULL)
  );

CREATE OR REPLACE FUNCTION trg_witness_op_auth_cons_stage2_dormant_func()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.etcd_lease_id IS NOT NULL
     OR NEW.op_auth_signature_hex IS NOT NULL
     OR NEW.verifier_session_user IS NOT NULL
     OR NEW.revocation_revision_checked IS NOT NULL
     OR NEW.max_execution_deadline_seconds IS NOT NULL THEN
    RAISE EXCEPTION 'STAGE2_VERIFIER_BOUNDARY_REQUIRED: Stage 2 OpAuth consumption signatures require Migration 016 verifier boundary';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_op_auth_cons_stage2_dormant_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_op_auth_cons_stage2_dormant ON witness_recovery_op_auth_consumptions;
CREATE TRIGGER trg_witness_op_auth_cons_stage2_dormant
BEFORE INSERT ON witness_recovery_op_auth_consumptions
FOR EACH ROW EXECUTE FUNCTION trg_witness_op_auth_cons_stage2_dormant_func();

-- ============================================================================
-- 5. Extend witness_etcd_recovery_intents (Approval Expiry, Hold, Supersession)
-- ============================================================================
ALTER TABLE witness_etcd_recovery_intents
  ADD COLUMN IF NOT EXISTS approver_expires_at_seconds BIGINT NULL,
  ADD COLUMN IF NOT EXISTS provenance_hold_reason TEXT NULL,
  ADD COLUMN IF NOT EXISTS provenance_hold_from_status VARCHAR(32) NULL,
  ADD COLUMN IF NOT EXISTS provenance_held_at_seconds BIGINT NULL,
  ADD COLUMN IF NOT EXISTS hold_entered_version BIGINT NULL,
  ADD COLUMN IF NOT EXISTS supersedes_intent_id VARCHAR(128) NULL,
  ADD COLUMN IF NOT EXISTS supersession_operator_id VARCHAR(128) NULL,
  ADD COLUMN IF NOT EXISTS supersession_key_fingerprint VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS supersession_signature_hex VARCHAR(128) NULL,
  ADD COLUMN IF NOT EXISTS supersession_reason TEXT NULL,
  ADD COLUMN IF NOT EXISTS superseded_at_seconds BIGINT NULL;

DO $$
DECLARE
  v_schema TEXT := current_schema();
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint c
    JOIN pg_class cls ON cls.oid = c.conrelid
    JOIN pg_namespace ns ON ns.oid = cls.relnamespace
    WHERE ns.nspname = v_schema
      AND cls.relname = 'witness_etcd_recovery_intents'
      AND c.conname = 'fk_reseed_supersedes_intent'
  ) THEN
    ALTER TABLE witness_etcd_recovery_intents
      ADD CONSTRAINT fk_reseed_supersedes_intent
      FOREIGN KEY (supersedes_intent_id)
      REFERENCES witness_etcd_recovery_intents(intent_id)
      ON DELETE RESTRICT;
  END IF;
END $$;

ALTER TABLE witness_etcd_recovery_intents
  DROP CONSTRAINT IF EXISTS chk_reseed_status,
  ADD CONSTRAINT chk_reseed_status CHECK (
    status IN (
      'PROPOSED',
      'APPROVED',
      'ETCD_SEEDED',
      'PG_PROJECTED',
      'CHECKPOINT_ADVANCED',
      'PROVENANCE_HOLD',
      'SUPERSEDED_FORWARD_RECOVERY',
      'COMPLETED',
      'ABORTED'
    )
  ),
  DROP CONSTRAINT IF EXISTS chk_reseed_approval_state,
  ADD CONSTRAINT chk_reseed_approval_state CHECK (
    (status IN ('PROPOSED', 'ABORTED') AND
      approver_operator_id IS NULL AND approver_key_fingerprint IS NULL AND
      approver_signature_hex IS NULL AND approval_digest IS NULL AND
      approved_at_seconds IS NULL AND approver_expires_at_seconds IS NULL)
    OR
    (status IN (
        'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED',
        'PROVENANCE_HOLD', 'SUPERSEDED_FORWARD_RECOVERY', 'COMPLETED', 'ABORTED'
      ) AND
      approver_operator_id IS NOT NULL AND length(trim(approver_operator_id)) > 0 AND
      approver_key_fingerprint ~ '^[0-9a-f]{64}$' AND
      approver_signature_hex ~ '^[0-9a-f]{128}$' AND
      approval_digest ~ '^[0-9a-f]{64}$' AND
      approved_at_seconds IS NOT NULL AND approved_at_seconds >= proposed_at_seconds AND
      (approver_expires_at_seconds IS NULL OR approver_expires_at_seconds > approved_at_seconds))
  ),
  DROP CONSTRAINT IF EXISTS chk_reseed_etcd_seeded_evidence,
  ADD CONSTRAINT chk_reseed_etcd_seeded_evidence CHECK (
    (status IN ('PROPOSED', 'APPROVED', 'ABORTED') AND etcd_seeded_evidence IS NULL AND etcd_seeded_at_seconds IS NULL)
    OR
    (status IN ('ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'PROVENANCE_HOLD', 'SUPERSEDED_FORWARD_RECOVERY', 'COMPLETED') AND
      etcd_seeded_evidence IS NOT NULL AND etcd_seeded_at_seconds IS NOT NULL)
  ),
  DROP CONSTRAINT IF EXISTS chk_reseed_pg_projected_evidence,
  ADD CONSTRAINT chk_reseed_pg_projected_evidence CHECK (
    (status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'ABORTED') AND pg_projected_evidence IS NULL AND pg_projected_at_seconds IS NULL)
    OR
    (status IN ('PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'COMPLETED') AND
      pg_projected_evidence IS NOT NULL AND pg_projected_at_seconds IS NOT NULL)
    OR
    (status IN ('PROVENANCE_HOLD', 'SUPERSEDED_FORWARD_RECOVERY') AND
      ((pg_projected_evidence IS NULL AND pg_projected_at_seconds IS NULL) OR
       (pg_projected_evidence IS NOT NULL AND pg_projected_at_seconds IS NOT NULL)))
  ),
  DROP CONSTRAINT IF EXISTS chk_reseed_checkpoint_evidence,
  ADD CONSTRAINT chk_reseed_checkpoint_evidence CHECK (
    (status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'ABORTED') AND checkpoint_advanced_evidence IS NULL AND checkpoint_advanced_at_seconds IS NULL)
    OR
    (status IN ('CHECKPOINT_ADVANCED', 'COMPLETED') AND
      checkpoint_advanced_evidence IS NOT NULL AND checkpoint_advanced_at_seconds IS NOT NULL)
    OR
    (status IN ('PROVENANCE_HOLD', 'SUPERSEDED_FORWARD_RECOVERY') AND
      ((checkpoint_advanced_evidence IS NULL AND checkpoint_advanced_at_seconds IS NULL) OR
       (checkpoint_advanced_evidence IS NOT NULL AND checkpoint_advanced_at_seconds IS NOT NULL AND pg_projected_evidence IS NOT NULL)))
  ),
  DROP CONSTRAINT IF EXISTS chk_reseed_provenance_hold_fields,
  ADD CONSTRAINT chk_reseed_provenance_hold_fields CHECK (
    (status = 'PROVENANCE_HOLD' AND
      provenance_hold_reason IS NOT NULL AND length(trim(provenance_hold_reason)) > 0 AND
      provenance_hold_from_status IN ('ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED') AND
      provenance_held_at_seconds IS NOT NULL AND provenance_held_at_seconds >= 0 AND
      hold_entered_version IS NOT NULL AND hold_entered_version >= 2)
    OR
    (status <> 'PROVENANCE_HOLD' AND
      (
        (provenance_hold_reason IS NULL AND provenance_hold_from_status IS NULL AND
         provenance_held_at_seconds IS NULL AND hold_entered_version IS NULL)
        OR
        (status IN ('ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'SUPERSEDED_FORWARD_RECOVERY', 'COMPLETED') AND
         provenance_hold_reason IS NOT NULL AND length(trim(provenance_hold_reason)) > 0 AND
         provenance_hold_from_status IN ('ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED') AND
         provenance_held_at_seconds IS NOT NULL AND provenance_held_at_seconds >= 0 AND
         hold_entered_version IS NOT NULL AND hold_entered_version >= 2)
      ))
  ),
  DROP CONSTRAINT IF EXISTS chk_reseed_supersession_fields,
  ADD CONSTRAINT chk_reseed_supersession_fields CHECK (
    (status <> 'SUPERSEDED_FORWARD_RECOVERY' AND
      supersession_operator_id IS NULL AND supersession_key_fingerprint IS NULL AND
      supersession_signature_hex IS NULL AND supersession_reason IS NULL AND
      superseded_at_seconds IS NULL)
    OR
    (status = 'SUPERSEDED_FORWARD_RECOVERY' AND
      supersession_operator_id IS NOT NULL AND length(trim(supersession_operator_id)) > 0 AND
      supersession_key_fingerprint IS NOT NULL AND supersession_key_fingerprint ~ '^[0-9a-f]{64}$' AND
      supersession_signature_hex IS NOT NULL AND supersession_signature_hex ~ '^[0-9a-f]{128}$' AND
      supersession_reason IS NOT NULL AND length(trim(supersession_reason)) > 0 AND
      superseded_at_seconds IS NOT NULL AND superseded_at_seconds >= 0)
  ),
  DROP CONSTRAINT IF EXISTS chk_reseed_supersedes_self,
  ADD CONSTRAINT chk_reseed_supersedes_self CHECK (
    supersedes_intent_id IS NULL OR supersedes_intent_id <> intent_id
  );

DO $$
DECLARE
  v_schema TEXT := current_schema();
BEGIN
  EXECUTE format('DROP INDEX IF EXISTS %I.uq_witness_etcd_recovery_active_cluster', v_schema);
  EXECUTE format('DROP INDEX IF EXISTS %I.uq_witness_intents_supersedes', v_schema);
END $$;

CREATE UNIQUE INDEX uq_witness_etcd_recovery_active_cluster
  ON witness_etcd_recovery_intents (cluster_id)
  WHERE status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'PROVENANCE_HOLD');

CREATE UNIQUE INDEX uq_witness_intents_supersedes
  ON witness_etcd_recovery_intents (supersedes_intent_id)
  WHERE supersedes_intent_id IS NOT NULL;

CREATE OR REPLACE FUNCTION trg_witness_etcd_recovery_intents_insert_stage2_dormant_func()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.status IN ('PROVENANCE_HOLD', 'SUPERSEDED_FORWARD_RECOVERY')
     OR NEW.supersedes_intent_id IS NOT NULL
     OR NEW.approver_expires_at_seconds IS NOT NULL
     OR NEW.provenance_hold_reason IS NOT NULL
     OR NEW.provenance_hold_from_status IS NOT NULL
     OR NEW.provenance_held_at_seconds IS NOT NULL
     OR NEW.hold_entered_version IS NOT NULL
     OR NEW.supersession_operator_id IS NOT NULL
     OR NEW.supersession_key_fingerprint IS NOT NULL
     OR NEW.supersession_signature_hex IS NOT NULL
     OR NEW.supersession_reason IS NOT NULL
     OR NEW.superseded_at_seconds IS NOT NULL THEN
    RAISE EXCEPTION 'STAGE2_VERIFIER_BOUNDARY_REQUIRED: Stage 2 recovery intent fields and states are disabled until Migration 016 verifier enforcement is installed';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_etcd_recovery_intents_insert_stage2_dormant_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_insert_stage2_dormant ON witness_etcd_recovery_intents;
CREATE TRIGGER trg_witness_etcd_recovery_intents_insert_stage2_dormant
BEFORE INSERT ON witness_etcd_recovery_intents
FOR EACH ROW EXECUTE FUNCTION trg_witness_etcd_recovery_intents_insert_stage2_dormant_func();

-- Replaces 011 transition trigger while running BEFORE 014's _z_evidence_immutable
CREATE OR REPLACE FUNCTION trg_witness_etcd_recovery_intents_transition_func()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.status IN ('COMPLETED', 'ABORTED', 'SUPERSEDED_FORWARD_RECOVERY') THEN
    RAISE EXCEPTION 'Terminal recovery intent % (%) cannot be modified or reopened', OLD.intent_id, OLD.status;
  END IF;

  IF OLD.status = 'PROVENANCE_HOLD'
     OR NEW.status IN ('PROVENANCE_HOLD', 'SUPERSEDED_FORWARD_RECOVERY')
     OR NEW.provenance_hold_reason IS NOT NULL
     OR NEW.provenance_hold_from_status IS NOT NULL
     OR NEW.provenance_held_at_seconds IS NOT NULL
     OR NEW.hold_entered_version IS NOT NULL
     OR NEW.supersession_operator_id IS NOT NULL
     OR NEW.supersession_key_fingerprint IS NOT NULL
     OR NEW.supersession_signature_hex IS NOT NULL
     OR NEW.supersession_reason IS NOT NULL
     OR NEW.superseded_at_seconds IS NOT NULL THEN
    RAISE EXCEPTION 'STAGE2_VERIFIER_BOUNDARY_REQUIRED: PROVENANCE_HOLD and SUPERSEDED_FORWARD_RECOVERY transitions require Migration 016 verifier enforcement';
  END IF;

  IF NEW.version <> OLD.version + 1 THEN
    RAISE EXCEPTION 'Recovery intent % version conflict: expected %, got %', OLD.intent_id, OLD.version + 1, NEW.version;
  END IF;

  IF NEW.intent_id <> OLD.intent_id OR
     NEW.cluster_id <> OLD.cluster_id OR
     NEW.expected_etcd_cluster_id <> OLD.expected_etcd_cluster_id OR
     NEW.source_epoch_id <> OLD.source_epoch_id OR
     NEW.target_epoch_id <> OLD.target_epoch_id OR
     NEW.source_epoch_height <> OLD.source_epoch_height OR
     NEW.target_epoch_height <> OLD.target_epoch_height OR
     NEW.operation_type <> OLD.operation_type OR
     NEW.recovery_checkpoint_digest <> OLD.recovery_checkpoint_digest OR
     NEW.recovery_manifest_digest IS DISTINCT FROM OLD.recovery_manifest_digest OR
     NEW.proposed_app_log_index <> OLD.proposed_app_log_index OR
     NEW.proposed_chain_head_hash <> OLD.proposed_chain_head_hash OR
     NEW.proposal_digest <> OLD.proposal_digest OR
     NEW.proposer_operator_id <> OLD.proposer_operator_id OR
     NEW.proposer_key_fingerprint <> OLD.proposer_key_fingerprint OR
     NEW.proposer_signature_hex <> OLD.proposer_signature_hex OR
     NEW.proposed_at_seconds <> OLD.proposed_at_seconds OR
     NEW.expires_at_seconds <> OLD.expires_at_seconds OR
     NEW.supersedes_intent_id IS DISTINCT FROM OLD.supersedes_intent_id THEN
    RAISE EXCEPTION 'Immutable proposal fields on recovery intent % cannot be modified', OLD.intent_id;
  END IF;

  IF NOT (
    (OLD.status = 'PROPOSED' AND NEW.status IN ('APPROVED', 'ABORTED')) OR
    (OLD.status = 'APPROVED' AND NEW.status IN ('ETCD_SEEDED', 'ABORTED')) OR
    (OLD.status = 'ETCD_SEEDED' AND NEW.status = 'PG_PROJECTED') OR
    (OLD.status = 'PG_PROJECTED' AND NEW.status = 'CHECKPOINT_ADVANCED') OR
    (OLD.status = 'CHECKPOINT_ADVANCED' AND NEW.status = 'COMPLETED')
  ) THEN
    RAISE EXCEPTION 'Invalid recovery intent transition: % -> %', OLD.status, NEW.status;
  END IF;

  IF OLD.approver_operator_id IS NOT NULL AND (
     NEW.approver_operator_id IS DISTINCT FROM OLD.approver_operator_id OR
     NEW.approver_key_fingerprint IS DISTINCT FROM OLD.approver_key_fingerprint OR
     NEW.approver_signature_hex IS DISTINCT FROM OLD.approver_signature_hex OR
     NEW.approval_digest IS DISTINCT FROM OLD.approval_digest OR
     NEW.approved_at_seconds IS DISTINCT FROM OLD.approved_at_seconds
  ) THEN
    RAISE EXCEPTION 'Approval metadata on recovery intent % is immutable once recorded', OLD.intent_id;
  END IF;

  IF OLD.approver_expires_at_seconds IS NOT NULL
     AND NEW.approver_expires_at_seconds IS DISTINCT FROM OLD.approver_expires_at_seconds THEN
    RAISE EXCEPTION 'Approval expiry approver_expires_at_seconds on recovery intent % is immutable once recorded', OLD.intent_id;
  END IF;

  IF OLD.approver_operator_id IS NOT NULL
     AND OLD.approver_expires_at_seconds IS NULL
     AND NEW.approver_expires_at_seconds IS NOT NULL THEN
    RAISE EXCEPTION 'Approval expiry approver_expires_at_seconds on recovery intent % cannot be backfilled post-approval', OLD.intent_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_etcd_recovery_intents_transition_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_transition ON witness_etcd_recovery_intents;
CREATE TRIGGER trg_witness_etcd_recovery_intents_transition
BEFORE UPDATE ON witness_etcd_recovery_intents
FOR EACH ROW EXECUTE FUNCTION trg_witness_etcd_recovery_intents_transition_func();

-- ============================================================================
-- 6. New Ledger: witness_recovery_lock_pg_events + Lock Lifecycle Trigger
-- ============================================================================
CREATE TABLE IF NOT EXISTS witness_recovery_lock_pg_events (
  event_id BIGSERIAL PRIMARY KEY,
  cluster_id VARCHAR(128) NOT NULL,
  event_type VARCHAR(32) NOT NULL,
  lock_mode VARCHAR(16) NOT NULL,
  lock_id VARCHAR(128) NOT NULL,
  intent_id VARCHAR(128) NULL,
  proposal_digest VARCHAR(64) NULL,
  owner_id VARCHAR(128) NULL,
  fencing_token BIGINT NOT NULL,
  lease_version BIGINT NOT NULL,
  claimed_etcd_generation BIGINT NULL,
  claimed_etcd_lease_id VARCHAR(64) NULL,
  active_op_auth_digest VARCHAR(64) NULL,
  acquired_at_seconds BIGINT NULL,
  expires_at_seconds BIGINT NULL,
  released_at_seconds BIGINT NULL,
  evidence_trust_class VARCHAR(64) NOT NULL DEFAULT 'PG_LOCK_ROW_WITH_CALLER_CLAIMS',
  recorded_by_role NAME NOT NULL DEFAULT session_user,
  db_recorded_at_seconds BIGINT NOT NULL DEFAULT FLOOR(EXTRACT(EPOCH FROM clock_timestamp()))::BIGINT,
  CONSTRAINT chk_rec_lock_pg_events_type CHECK (
    event_type IN (
      'PG_LOCK_INITIALIZED_RELEASED',
      'PG_LOCK_ACQUIRED',
      'PG_LOCK_RELEASED',
      'PG_LOCK_SUPERSEDED',
      'PG_LOCK_RENEWED',
      'PG_AUTH_BOUND',
      'PG_LOCK_METADATA_UPDATED'
    )
  ),
  CONSTRAINT chk_rec_lock_pg_events_mode CHECK (lock_mode IN ('LEGACY', 'RECOVERY_V2')),
  CONSTRAINT chk_rec_lock_pg_events_trust CHECK (evidence_trust_class = 'PG_LOCK_ROW_WITH_CALLER_CLAIMS'),
  CONSTRAINT chk_rec_lock_pg_events_owner CHECK (
    (event_type = 'PG_LOCK_INITIALIZED_RELEASED' AND owner_id IS NULL AND intent_id IS NULL)
    OR
    (event_type <> 'PG_LOCK_INITIALIZED_RELEASED' AND
      owner_id IS NOT NULL AND length(trim(owner_id)) > 0 AND
      intent_id IS NOT NULL AND length(trim(intent_id)) > 0)
  ),
  CONSTRAINT chk_rec_lock_pg_events_hex CHECK (
    (proposal_digest IS NULL OR proposal_digest ~ '^[0-9a-f]{64}$') AND
    (active_op_auth_digest IS NULL OR active_op_auth_digest ~ '^[0-9a-f]{64}$')
  ),
  CONSTRAINT chk_rec_lock_pg_events_bounds CHECK (
    length(trim(cluster_id)) > 0 AND
    length(trim(lock_id)) > 0 AND
    fencing_token >= 1 AND
    lease_version >= 1 AND
    (claimed_etcd_generation IS NULL OR (claimed_etcd_generation >= 1 AND claimed_etcd_generation <= 9223372036854775807)) AND
    (claimed_etcd_lease_id IS NULL OR length(trim(claimed_etcd_lease_id)) > 0) AND
    db_recorded_at_seconds >= 0
  ),
  CONSTRAINT uq_rec_lock_pg_events_ver UNIQUE (cluster_id, fencing_token, lease_version, event_type)
);

CREATE INDEX IF NOT EXISTS idx_rec_lock_pg_events_cluster
  ON witness_recovery_lock_pg_events (cluster_id, fencing_token ASC, lease_version ASC);

-- Two-layer defense-in-depth guard: pg_trigger_depth() + live lock-row consistency check.
-- Note: pg_temp trigger paths remain possible until Migration 016 revokes INSERT/TEMP;
-- this guard blocks top-level SQL writes and arbitrary fabricated tokens/owners.
CREATE OR REPLACE FUNCTION trg_witness_recovery_lock_pg_events_guard_func()
RETURNS TRIGGER AS $$
DECLARE
  v_cur RECORD;
  v_row_count INT := 0;
BEGIN
  IF pg_trigger_depth() < 2 THEN
    RAISE EXCEPTION 'Direct inserts into witness_recovery_lock_pg_events are prohibited (pg_trigger_depth < 2)';
  END IF;

  EXECUTE format(
    'SELECT cluster_id, lock_id, intent_id, proposal_digest, owner_id, fencing_token, lease_version,
            lock_mode, etcd_generation, etcd_lease_id, active_op_auth_digest,
            acquired_at_seconds, expires_at_seconds, released_at_seconds
     FROM %I.witness_recovery_execution_locks
     WHERE cluster_id = $1',
    TG_TABLE_SCHEMA
  ) INTO v_cur USING NEW.cluster_id;
  GET DIAGNOSTICS v_row_count = ROW_COUNT;

  IF v_row_count = 0 THEN
    RAISE EXCEPTION 'witness_recovery_lock_pg_events requires matching witness_recovery_execution_locks row for cluster %',
      NEW.cluster_id;
  END IF;

  IF NEW.lease_version <> v_cur.lease_version OR NEW.lock_id <> v_cur.lock_id THEN
    RAISE EXCEPTION 'witness_recovery_lock_pg_events row mismatches current lock lease_version or lock_id for cluster %',
      NEW.cluster_id;
  END IF;

  IF NEW.event_type = 'PG_LOCK_INITIALIZED_RELEASED' THEN
    IF v_cur.owner_id IS NOT NULL
       OR NEW.fencing_token <> v_cur.fencing_token
       OR NEW.lock_mode <> v_cur.lock_mode
       OR NEW.owner_id IS NOT NULL
       OR NEW.intent_id IS NOT NULL
       OR NEW.proposal_digest IS DISTINCT FROM v_cur.proposal_digest
       OR NEW.claimed_etcd_generation IS DISTINCT FROM v_cur.etcd_generation
       OR NEW.claimed_etcd_lease_id IS DISTINCT FROM v_cur.etcd_lease_id
       OR NEW.active_op_auth_digest IS DISTINCT FROM v_cur.active_op_auth_digest
       OR NEW.acquired_at_seconds IS NOT NULL
       OR NEW.expires_at_seconds IS NOT NULL
       OR NEW.released_at_seconds IS DISTINCT FROM v_cur.released_at_seconds THEN
      RAISE EXCEPTION 'witness_recovery_lock_pg_events PG_LOCK_INITIALIZED_RELEASED mismatch for cluster %',
        NEW.cluster_id;
    END IF;
  ELSIF NEW.event_type = 'PG_LOCK_RELEASED' THEN
    IF v_cur.owner_id IS NOT NULL
       OR NEW.fencing_token <> v_cur.fencing_token
       OR NEW.owner_id IS NULL
       OR NEW.intent_id IS NULL
       OR NEW.acquired_at_seconds IS NULL
       OR NEW.acquired_at_seconds < 0
       OR NEW.expires_at_seconds IS NULL
       OR NEW.expires_at_seconds <= NEW.acquired_at_seconds
       OR NEW.released_at_seconds IS NULL
       OR NEW.released_at_seconds IS DISTINCT FROM v_cur.released_at_seconds
       OR (NEW.lock_mode = 'LEGACY' AND (
            NEW.proposal_digest IS NOT NULL
            OR NEW.claimed_etcd_generation IS NOT NULL
            OR NEW.claimed_etcd_lease_id IS NOT NULL
            OR NEW.active_op_auth_digest IS NOT NULL
          ))
       OR (NEW.lock_mode = 'RECOVERY_V2' AND (
            NEW.proposal_digest IS NULL
            OR NEW.claimed_etcd_generation IS NULL
          )) THEN
      RAISE EXCEPTION 'witness_recovery_lock_pg_events PG_LOCK_RELEASED mismatch for cluster %',
        NEW.cluster_id;
    END IF;
  ELSIF NEW.event_type = 'PG_LOCK_SUPERSEDED' THEN
    IF v_cur.owner_id IS NULL
       OR NEW.fencing_token <> v_cur.fencing_token - 1
       OR NEW.owner_id IS NULL
       OR NEW.intent_id IS NULL
       OR NEW.acquired_at_seconds IS NULL
       OR NEW.acquired_at_seconds < 0
       OR NEW.expires_at_seconds IS NULL
       OR NEW.expires_at_seconds <= NEW.acquired_at_seconds
       OR NEW.released_at_seconds IS NOT NULL
       OR (NEW.lock_mode = 'LEGACY' AND (
            NEW.proposal_digest IS NOT NULL
            OR NEW.claimed_etcd_generation IS NOT NULL
            OR NEW.claimed_etcd_lease_id IS NOT NULL
            OR NEW.active_op_auth_digest IS NOT NULL
          ))
       OR (NEW.lock_mode = 'RECOVERY_V2' AND (
            NEW.proposal_digest IS NULL
            OR NEW.claimed_etcd_generation IS NULL
          )) THEN
      RAISE EXCEPTION 'witness_recovery_lock_pg_events PG_LOCK_SUPERSEDED mismatch for cluster %',
        NEW.cluster_id;
    END IF;
  ELSE
    -- PG_LOCK_ACQUIRED, PG_LOCK_RENEWED, PG_AUTH_BOUND, PG_LOCK_METADATA_UPDATED
    IF v_cur.owner_id IS NULL
       OR NEW.fencing_token <> v_cur.fencing_token
       OR NEW.owner_id IS DISTINCT FROM v_cur.owner_id
       OR NEW.intent_id IS DISTINCT FROM v_cur.intent_id
       OR NEW.lock_mode <> v_cur.lock_mode
       OR NEW.proposal_digest IS DISTINCT FROM v_cur.proposal_digest
       OR NEW.claimed_etcd_generation IS DISTINCT FROM v_cur.etcd_generation
       OR NEW.claimed_etcd_lease_id IS DISTINCT FROM v_cur.etcd_lease_id
       OR NEW.active_op_auth_digest IS DISTINCT FROM v_cur.active_op_auth_digest
       OR NEW.acquired_at_seconds IS DISTINCT FROM v_cur.acquired_at_seconds
       OR NEW.expires_at_seconds IS DISTINCT FROM v_cur.expires_at_seconds
       OR NEW.released_at_seconds IS NOT NULL
       OR NEW.released_at_seconds IS DISTINCT FROM v_cur.released_at_seconds THEN
      RAISE EXCEPTION 'witness_recovery_lock_pg_events % active lock mismatch for cluster %',
        NEW.event_type, NEW.cluster_id;
    END IF;
    IF NEW.event_type = 'PG_AUTH_BOUND' AND NEW.active_op_auth_digest IS NULL THEN
      RAISE EXCEPTION 'witness_recovery_lock_pg_events PG_AUTH_BOUND requires non-null active_op_auth_digest for cluster %',
        NEW.cluster_id;
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_recovery_lock_pg_events_guard_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_recovery_lock_pg_events_guard ON witness_recovery_lock_pg_events;
CREATE TRIGGER trg_witness_recovery_lock_pg_events_guard
BEFORE INSERT ON witness_recovery_lock_pg_events
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_lock_pg_events_guard_func();

CREATE OR REPLACE FUNCTION trg_witness_recovery_lock_pg_events_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_recovery_lock_pg_events is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_recovery_lock_pg_events_immutable_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_recovery_lock_pg_events_immutable ON witness_recovery_lock_pg_events;
CREATE TRIGGER trg_witness_recovery_lock_pg_events_immutable
BEFORE UPDATE OR DELETE ON witness_recovery_lock_pg_events
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_lock_pg_events_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_recovery_lock_pg_events_no_truncate ON witness_recovery_lock_pg_events;
CREATE TRIGGER trg_witness_recovery_lock_pg_events_no_truncate
BEFORE TRUNCATE ON witness_recovery_lock_pg_events
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_z_pg_events_func()
RETURNS TRIGGER AS $$
DECLARE
  v_auth_bound BOOLEAN := FALSE;
  v_extended BOOLEAN := FALSE;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.owner_id IS NULL THEN
      EXECUTE format(
        'INSERT INTO %I.witness_recovery_lock_pg_events (
           cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
           fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
           active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
         ) VALUES ($1, ''PG_LOCK_INITIALIZED_RELEASED'', $2, $3, NULL, $4, NULL, $5, $6, $7, $8, $9, NULL, NULL, $10)',
        TG_TABLE_SCHEMA
      ) USING NEW.cluster_id, NEW.lock_mode, NEW.lock_id, NEW.proposal_digest,
              NEW.fencing_token, NEW.lease_version, NEW.etcd_generation, NEW.etcd_lease_id,
              NEW.active_op_auth_digest, NEW.released_at_seconds;
    ELSE
      EXECUTE format(
        'INSERT INTO %I.witness_recovery_lock_pg_events (
           cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
           fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
           active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
         ) VALUES ($1, ''PG_LOCK_ACQUIRED'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL)',
        TG_TABLE_SCHEMA
      ) USING NEW.cluster_id, NEW.lock_mode, NEW.lock_id, NEW.intent_id, NEW.proposal_digest, NEW.owner_id,
              NEW.fencing_token, NEW.lease_version, NEW.etcd_generation, NEW.etcd_lease_id,
              NEW.active_op_auth_digest, NEW.acquired_at_seconds, NEW.expires_at_seconds;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'UPDATE'
  IF OLD.owner_id IS NULL AND NEW.owner_id IS NOT NULL THEN
    EXECUTE format(
      'INSERT INTO %I.witness_recovery_lock_pg_events (
         cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
         fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
         active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
       ) VALUES ($1, ''PG_LOCK_ACQUIRED'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL)',
      TG_TABLE_SCHEMA
    ) USING NEW.cluster_id, NEW.lock_mode, NEW.lock_id, NEW.intent_id, NEW.proposal_digest, NEW.owner_id,
            NEW.fencing_token, NEW.lease_version, NEW.etcd_generation, NEW.etcd_lease_id,
            NEW.active_op_auth_digest, NEW.acquired_at_seconds, NEW.expires_at_seconds;
    RETURN NEW;
  END IF;

  IF OLD.owner_id IS NOT NULL AND NEW.owner_id IS NULL THEN
    EXECUTE format(
      'INSERT INTO %I.witness_recovery_lock_pg_events (
         cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
         fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
         active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
       ) VALUES ($1, ''PG_LOCK_RELEASED'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)',
      TG_TABLE_SCHEMA
    ) USING NEW.cluster_id, OLD.lock_mode, OLD.lock_id, OLD.intent_id, OLD.proposal_digest, OLD.owner_id,
            OLD.fencing_token, NEW.lease_version, OLD.etcd_generation, OLD.etcd_lease_id,
            OLD.active_op_auth_digest, OLD.acquired_at_seconds, OLD.expires_at_seconds, NEW.released_at_seconds;
    RETURN NEW;
  END IF;

  IF OLD.owner_id IS NOT NULL AND NEW.owner_id IS NOT NULL AND NEW.fencing_token <> OLD.fencing_token THEN
    EXECUTE format(
      'INSERT INTO %I.witness_recovery_lock_pg_events (
         cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
         fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
         active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
       ) VALUES ($1, ''PG_LOCK_SUPERSEDED'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL)',
      TG_TABLE_SCHEMA
    ) USING NEW.cluster_id, OLD.lock_mode, OLD.lock_id, OLD.intent_id, OLD.proposal_digest, OLD.owner_id,
            OLD.fencing_token, NEW.lease_version, OLD.etcd_generation, OLD.etcd_lease_id,
            OLD.active_op_auth_digest, OLD.acquired_at_seconds, OLD.expires_at_seconds;
    EXECUTE format(
      'INSERT INTO %I.witness_recovery_lock_pg_events (
         cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
         fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
         active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
       ) VALUES ($1, ''PG_LOCK_ACQUIRED'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL)',
      TG_TABLE_SCHEMA
    ) USING NEW.cluster_id, NEW.lock_mode, NEW.lock_id, NEW.intent_id, NEW.proposal_digest, NEW.owner_id,
            NEW.fencing_token, NEW.lease_version, NEW.etcd_generation, NEW.etcd_lease_id,
            NEW.active_op_auth_digest, NEW.acquired_at_seconds, NEW.expires_at_seconds;
    RETURN NEW;
  END IF;

  -- Same active fencing_token
  v_auth_bound := (OLD.active_op_auth_digest IS NULL AND NEW.active_op_auth_digest IS NOT NULL);
  v_extended := (NEW.expires_at_seconds > OLD.expires_at_seconds);

  IF v_auth_bound THEN
    EXECUTE format(
      'INSERT INTO %I.witness_recovery_lock_pg_events (
         cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
         fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
         active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
       ) VALUES ($1, ''PG_AUTH_BOUND'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL)',
      TG_TABLE_SCHEMA
    ) USING NEW.cluster_id, NEW.lock_mode, NEW.lock_id, NEW.intent_id, NEW.proposal_digest, NEW.owner_id,
            NEW.fencing_token, NEW.lease_version, NEW.etcd_generation, NEW.etcd_lease_id,
            NEW.active_op_auth_digest, NEW.acquired_at_seconds, NEW.expires_at_seconds;
  END IF;

  IF v_extended THEN
    EXECUTE format(
      'INSERT INTO %I.witness_recovery_lock_pg_events (
         cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
         fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
         active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
       ) VALUES ($1, ''PG_LOCK_RENEWED'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL)',
      TG_TABLE_SCHEMA
    ) USING NEW.cluster_id, NEW.lock_mode, NEW.lock_id, NEW.intent_id, NEW.proposal_digest, NEW.owner_id,
            NEW.fencing_token, NEW.lease_version, NEW.etcd_generation, NEW.etcd_lease_id,
            NEW.active_op_auth_digest, NEW.acquired_at_seconds, NEW.expires_at_seconds;
  END IF;

  IF NOT v_auth_bound AND NOT v_extended THEN
    EXECUTE format(
      'INSERT INTO %I.witness_recovery_lock_pg_events (
         cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest, owner_id,
         fencing_token, lease_version, claimed_etcd_generation, claimed_etcd_lease_id,
         active_op_auth_digest, acquired_at_seconds, expires_at_seconds, released_at_seconds
       ) VALUES ($1, ''PG_LOCK_METADATA_UPDATED'', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL)',
      TG_TABLE_SCHEMA
    ) USING NEW.cluster_id, NEW.lock_mode, NEW.lock_id, NEW.intent_id, NEW.proposal_digest, NEW.owner_id,
            NEW.fencing_token, NEW.lease_version, NEW.etcd_generation, NEW.etcd_lease_id,
            NEW.active_op_auth_digest, NEW.acquired_at_seconds, NEW.expires_at_seconds;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_recovery_execution_locks_z_pg_events_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_z_pg_events ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_z_pg_events
AFTER INSERT OR UPDATE ON witness_recovery_execution_locks
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_execution_locks_z_pg_events_func();

-- ============================================================================
-- 7. New Ledger: witness_recovery_attempt_events (Dormant in Stage 2A)
-- ============================================================================
CREATE TABLE IF NOT EXISTS witness_recovery_attempt_events (
  attempt_event_id BIGSERIAL PRIMARY KEY,
  cluster_id VARCHAR(128) NOT NULL,
  intent_id VARCHAR(128) NOT NULL,
  proposal_digest VARCHAR(64) NOT NULL,
  attempt_generation BIGINT NOT NULL,
  attempt_fencing_token BIGINT NULL,
  attempt_lease_id VARCHAR(64) NULL,
  lock_id VARCHAR(128) NULL,
  owner_id VARCHAR(128) NULL,
  event_type VARCHAR(48) NOT NULL,
  evidence_classification VARCHAR(32) NOT NULL,
  supersedes_ambiguous_event_id BIGINT NULL,
  idempotency_key VARCHAR(128) NULL,
  evidence_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  recorded_by_role NAME NOT NULL DEFAULT session_user,
  recorded_at_seconds BIGINT NOT NULL,
  CONSTRAINT fk_attempt_events_intent FOREIGN KEY (intent_id)
    REFERENCES witness_etcd_recovery_intents(intent_id) ON DELETE RESTRICT,
  CONSTRAINT fk_attempt_events_supersedes_ambiguous FOREIGN KEY (supersedes_ambiguous_event_id)
    REFERENCES witness_recovery_attempt_events(attempt_event_id) ON DELETE RESTRICT,
  CONSTRAINT chk_attempt_events_nonempty CHECK (
    length(trim(cluster_id)) > 0 AND
    length(trim(intent_id)) > 0 AND
    length(trim(event_type)) > 0 AND
    (attempt_lease_id IS NULL OR length(trim(attempt_lease_id)) > 0) AND
    (lock_id IS NULL OR length(trim(lock_id)) > 0) AND
    (owner_id IS NULL OR length(trim(owner_id)) > 0) AND
    (idempotency_key IS NULL OR length(trim(idempotency_key)) > 0)
  ),
  CONSTRAINT chk_attempt_events_hex CHECK (proposal_digest ~ '^[0-9a-f]{64}$'),
  CONSTRAINT chk_attempt_events_bounds CHECK (
    attempt_generation >= 1 AND attempt_generation <= 9223372036854775807 AND
    (attempt_fencing_token IS NULL OR attempt_fencing_token >= 1) AND
    recorded_at_seconds >= 0
  ),
  CONSTRAINT chk_attempt_events_classification CHECK (
    evidence_classification IN (
      'PG_FACT',
      'UNVERIFIED_WORKER_REPORT',
      'AMBIGUOUS_EXTERNAL_OUTCOME',
      'INDEPENDENTLY_RECONCILED'
    )
  ),
  CONSTRAINT chk_attempt_events_supersedes CHECK (
    supersedes_ambiguous_event_id IS NULL OR
    (evidence_classification = 'INDEPENDENTLY_RECONCILED' AND supersedes_ambiguous_event_id <> attempt_event_id)
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_attempt_events_idempotency
  ON witness_recovery_attempt_events (cluster_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_rec_attempt_events_intent
  ON witness_recovery_attempt_events (intent_id, attempt_generation ASC, attempt_event_id ASC);

CREATE OR REPLACE FUNCTION trg_witness_attempt_events_stage2_dormant_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'STAGE2_VERIFIER_BOUNDARY_REQUIRED: witness_recovery_attempt_events writes are disabled until Migration 016 enforcement is installed';
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_attempt_events_stage2_dormant_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_attempt_events_stage2_dormant ON witness_recovery_attempt_events;
CREATE TRIGGER trg_witness_attempt_events_stage2_dormant
BEFORE INSERT ON witness_recovery_attempt_events
FOR EACH ROW EXECUTE FUNCTION trg_witness_attempt_events_stage2_dormant_func();

CREATE OR REPLACE FUNCTION trg_witness_attempt_events_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_recovery_attempt_events is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_attempt_events_immutable_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_attempt_events_immutable ON witness_recovery_attempt_events;
CREATE TRIGGER trg_witness_attempt_events_immutable
BEFORE UPDATE OR DELETE ON witness_recovery_attempt_events
FOR EACH ROW EXECUTE FUNCTION trg_witness_attempt_events_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_attempt_events_no_truncate ON witness_recovery_attempt_events;
CREATE TRIGGER trg_witness_attempt_events_no_truncate
BEFORE TRUNCATE ON witness_recovery_attempt_events
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

-- ============================================================================
-- 8. New Provenance Table: witness_recovery_provenance_reattestations (Dormant in Stage 2A)
-- ============================================================================
CREATE TABLE IF NOT EXISTS witness_recovery_provenance_reattestations (
  schema_version SMALLINT NOT NULL,
  intent_id VARCHAR(128) NOT NULL,
  hold_intent_version BIGINT NOT NULL,
  hold_at_status VARCHAR(32) NOT NULL,
  attestation_slot SMALLINT NOT NULL,
  cluster_id VARCHAR(128) NOT NULL,
  target_etcd_cluster_id VARCHAR(32) NOT NULL,
  proposal_digest VARCHAR(64) NOT NULL,
  source_epoch_id VARCHAR(64) NOT NULL,
  target_epoch_id VARCHAR(64) NOT NULL,
  source_epoch_height INTEGER NOT NULL,
  target_epoch_height INTEGER NOT NULL,
  etcd_generation BIGINT NOT NULL,
  etcd_anchor_key TEXT NOT NULL,
  etcd_txn_revision VARCHAR(32) NOT NULL,
  anchor_mod_revision VARCHAR(32) NOT NULL,
  seeded_log_key TEXT NOT NULL,
  seeded_entry_hash VARCHAR(64) NOT NULL,
  checkpoint_object_key TEXT NULL,
  prior_checkpoint_digest VARCHAR(64) NULL,
  prior_checkpoint_version_id VARCHAR(256) NULL,
  target_checkpoint_digest VARCHAR(64) NOT NULL,
  current_checkpoint_version_id VARCHAR(256) NULL,
  revocation_revision_checked BIGINT NOT NULL,
  revoked_fingerprints_canonical TEXT NOT NULL,
  operator_id VARCHAR(128) NOT NULL,
  operator_key_fingerprint VARCHAR(64) NOT NULL,
  attested_at_seconds BIGINT NOT NULL,
  expires_at_seconds BIGINT NOT NULL,
  canonical_payload_digest VARCHAR(64) NOT NULL,
  signature_hex VARCHAR(128) NOT NULL,
  verifier_session_user VARCHAR(128) NULL,
  recorded_at_seconds BIGINT NOT NULL,
  PRIMARY KEY (intent_id, hold_intent_version, attestation_slot),
  CONSTRAINT fk_reattest_intent FOREIGN KEY (intent_id)
    REFERENCES witness_etcd_recovery_intents(intent_id) ON DELETE RESTRICT,
  CONSTRAINT uq_reattest_digest UNIQUE (canonical_payload_digest),
  CONSTRAINT chk_reattest_schema_v1 CHECK (schema_version = 1),
  CONSTRAINT chk_reattest_slot CHECK (attestation_slot IN (1, 2)),
  CONSTRAINT chk_reattest_hold_version CHECK (hold_intent_version >= 2),
  CONSTRAINT chk_reattest_hold_status CHECK (hold_at_status IN ('ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED')),
  CONSTRAINT chk_reattest_epochs CHECK (
    length(trim(source_epoch_id)) > 0 AND
    length(trim(target_epoch_id)) > 0 AND
    source_epoch_id <> target_epoch_id AND
    source_epoch_height >= 1 AND
    target_epoch_height = source_epoch_height + 1
  ),
  CONSTRAINT chk_reattest_etcd_bounds CHECK (
    target_etcd_cluster_id ~ '^[1-9][0-9]{0,19}$' AND
    etcd_generation >= 1 AND etcd_generation <= 9223372036854775807 AND
    etcd_anchor_key = '/web3user/clusters/' || cluster_id || '/cursor-anchor' AND
    etcd_txn_revision ~ '^[1-9][0-9]{0,19}$' AND
    anchor_mod_revision ~ '^[1-9][0-9]{0,19}$' AND
    length(trim(seeded_log_key)) > 0
  ),
  CONSTRAINT chk_reattest_nonempty CHECK (
    length(trim(intent_id)) > 0 AND
    length(trim(cluster_id)) > 0 AND
    length(trim(operator_id)) > 0 AND
    (checkpoint_object_key IS NULL OR length(trim(checkpoint_object_key)) > 0) AND
    (prior_checkpoint_version_id IS NULL OR length(trim(prior_checkpoint_version_id)) > 0) AND
    (current_checkpoint_version_id IS NULL OR length(trim(current_checkpoint_version_id)) > 0) AND
    (verifier_session_user IS NULL OR length(trim(verifier_session_user)) > 0)
  ),
  CONSTRAINT chk_reattest_hex CHECK (
    proposal_digest ~ '^[0-9a-f]{64}$' AND
    seeded_entry_hash ~ '^[0-9a-f]{64}$' AND
    (prior_checkpoint_digest IS NULL OR prior_checkpoint_digest ~ '^[0-9a-f]{64}$') AND
    target_checkpoint_digest ~ '^[0-9a-f]{64}$' AND
    operator_key_fingerprint ~ '^[0-9a-f]{64}$' AND
    canonical_payload_digest ~ '^[0-9a-f]{64}$' AND
    signature_hex ~ '^[0-9a-f]{128}$'
  ),
  CONSTRAINT chk_reattest_revoked_fp_csv CHECK (
    witness_is_canonical_hex64_csv(revoked_fingerprints_canonical)
  ),
  CONSTRAINT chk_reattest_timestamps CHECK (
    revocation_revision_checked >= 0 AND
    attested_at_seconds >= 0 AND
    expires_at_seconds > attested_at_seconds AND
    recorded_at_seconds >= 0
  )
);

CREATE OR REPLACE FUNCTION trg_witness_prov_reattest_dormant_gate_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'STAGE2_VERIFIER_BOUNDARY_REQUIRED: provenance re-attestation writes are disabled at database level until Migration 016 verifier enforcement is installed';
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_prov_reattest_dormant_gate_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_prov_reattest_dormant_gate ON witness_recovery_provenance_reattestations;
CREATE TRIGGER trg_witness_prov_reattest_dormant_gate
BEFORE INSERT ON witness_recovery_provenance_reattestations
FOR EACH ROW EXECUTE FUNCTION trg_witness_prov_reattest_dormant_gate_func();

CREATE OR REPLACE FUNCTION trg_witness_prov_reattest_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_recovery_provenance_reattestations is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION trg_witness_prov_reattest_immutable_func() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_witness_prov_reattest_immutable ON witness_recovery_provenance_reattestations;
CREATE TRIGGER trg_witness_prov_reattest_immutable
BEFORE UPDATE OR DELETE ON witness_recovery_provenance_reattestations
FOR EACH ROW EXECUTE FUNCTION trg_witness_prov_reattest_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_prov_reattest_no_truncate ON witness_recovery_provenance_reattestations;
CREATE TRIGGER trg_witness_prov_reattest_no_truncate
BEFORE TRUNCATE ON witness_recovery_provenance_reattestations
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_gate_b_block_truncate_func();

COMMIT;
