-- BLK-05 Phase 4D-2 Migration 011:
-- Two-Person Cryptographic Recovery-Intent Workflow (Idempotent).

BEGIN;

CREATE TABLE IF NOT EXISTS witness_etcd_recovery_intents (
  intent_id VARCHAR(128) PRIMARY KEY,
  cluster_id VARCHAR(128) NOT NULL,
  expected_etcd_cluster_id VARCHAR(32) NOT NULL,
  source_epoch_id VARCHAR(64) NOT NULL,
  target_epoch_id VARCHAR(64) NOT NULL,
  source_epoch_height INTEGER NOT NULL,
  target_epoch_height INTEGER NOT NULL,
  operation_type VARCHAR(32) NOT NULL,
  recovery_checkpoint_digest VARCHAR(64) NOT NULL,
  recovery_manifest_digest VARCHAR(64) NULL,
  proposed_app_log_index BIGINT NOT NULL,
  proposed_chain_head_hash VARCHAR(64) NOT NULL,
  proposal_digest VARCHAR(64) NOT NULL,
  proposer_operator_id VARCHAR(128) NOT NULL,
  proposer_key_fingerprint VARCHAR(64) NOT NULL,
  proposer_signature_hex VARCHAR(128) NOT NULL,
  proposed_at_seconds BIGINT NOT NULL,
  expires_at_seconds BIGINT NOT NULL,
  approver_operator_id VARCHAR(128) NULL,
  approver_key_fingerprint VARCHAR(64) NULL,
  approver_signature_hex VARCHAR(128) NULL,
  approval_digest VARCHAR(64) NULL,
  approved_at_seconds BIGINT NULL,
  status VARCHAR(32) NOT NULL,
  version BIGINT NOT NULL DEFAULT 1,
  etcd_seeded_evidence JSONB NULL,
  etcd_seeded_at_seconds BIGINT NULL,
  pg_projected_evidence JSONB NULL,
  pg_projected_at_seconds BIGINT NULL,
  checkpoint_advanced_evidence JSONB NULL,
  checkpoint_advanced_at_seconds BIGINT NULL,
  abort_operator_id VARCHAR(128) NULL,
  abort_key_fingerprint VARCHAR(64) NULL,
  abort_signature_hex VARCHAR(128) NULL,
  abort_reason TEXT NULL,
  aborted_at_seconds BIGINT NULL,
  completed_at_seconds BIGINT NULL,
  terminal_audit_digest VARCHAR(64) NULL,
  CONSTRAINT chk_reseed_nonempty_ids CHECK (
    length(trim(intent_id)) > 0 AND
    length(trim(cluster_id)) > 0 AND
    length(trim(source_epoch_id)) > 0 AND
    length(trim(target_epoch_id)) > 0 AND
    length(trim(proposer_operator_id)) > 0
  ),
  CONSTRAINT chk_reseed_etcd_cluster_id CHECK (expected_etcd_cluster_id ~ '^[1-9][0-9]{0,19}$'),
  CONSTRAINT chk_reseed_epochs CHECK (
    source_epoch_id <> target_epoch_id AND
    source_epoch_height >= 1 AND
    target_epoch_height = source_epoch_height + 1
  ),
  CONSTRAINT chk_reseed_operation_type CHECK (
    operation_type IN ('ETCD_TOTAL_LOSS_RESEED', 'ETCD_QUORUM_REBUILD')
  ),
  CONSTRAINT chk_reseed_digests_hex CHECK (
    recovery_checkpoint_digest ~ '^[0-9a-f]{64}$' AND
    (recovery_manifest_digest IS NULL OR recovery_manifest_digest ~ '^[0-9a-f]{64}$') AND
    proposed_chain_head_hash ~ '^[0-9a-f]{64}$' AND
    proposal_digest ~ '^[0-9a-f]{64}$' AND
    proposer_key_fingerprint ~ '^[0-9a-f]{64}$' AND
    proposer_signature_hex ~ '^[0-9a-f]{128}$'
  ),
  CONSTRAINT chk_reseed_proposed_idx CHECK (proposed_app_log_index >= 1),
  CONSTRAINT chk_reseed_timestamps CHECK (
    proposed_at_seconds >= 0 AND
    expires_at_seconds > proposed_at_seconds
  ),
  CONSTRAINT chk_reseed_status CHECK (
    status IN (
      'PROPOSED',
      'APPROVED',
      'ETCD_SEEDED',
      'PG_PROJECTED',
      'CHECKPOINT_ADVANCED',
      'COMPLETED',
      'ABORTED'
    )
  ),
  CONSTRAINT chk_reseed_version_pos CHECK (version >= 1),
  CONSTRAINT chk_reseed_two_person_operator CHECK (
    approver_operator_id IS NULL OR approver_operator_id <> proposer_operator_id
  ),
  CONSTRAINT chk_reseed_two_person_fingerprint CHECK (
    approver_key_fingerprint IS NULL OR approver_key_fingerprint <> proposer_key_fingerprint
  ),
  CONSTRAINT chk_reseed_approval_state CHECK (
    (status IN ('PROPOSED', 'ABORTED') AND
      approver_operator_id IS NULL AND approver_key_fingerprint IS NULL AND
      approver_signature_hex IS NULL AND approval_digest IS NULL AND approved_at_seconds IS NULL)
    OR
    (status IN ('APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'COMPLETED', 'ABORTED') AND
      approver_operator_id IS NOT NULL AND length(trim(approver_operator_id)) > 0 AND
      approver_key_fingerprint ~ '^[0-9a-f]{64}$' AND
      approver_signature_hex ~ '^[0-9a-f]{128}$' AND
      approval_digest ~ '^[0-9a-f]{64}$' AND
      approved_at_seconds IS NOT NULL AND approved_at_seconds >= proposed_at_seconds)
  ),
  CONSTRAINT chk_reseed_etcd_seeded_evidence CHECK (
    (status IN ('PROPOSED', 'APPROVED', 'ABORTED') AND etcd_seeded_evidence IS NULL AND etcd_seeded_at_seconds IS NULL)
    OR
    (status IN ('ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'COMPLETED') AND
      etcd_seeded_evidence IS NOT NULL AND etcd_seeded_at_seconds IS NOT NULL)
  ),
  CONSTRAINT chk_reseed_pg_projected_evidence CHECK (
    (status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'ABORTED') AND pg_projected_evidence IS NULL AND pg_projected_at_seconds IS NULL)
    OR
    (status IN ('PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'COMPLETED') AND
      pg_projected_evidence IS NOT NULL AND pg_projected_at_seconds IS NOT NULL)
  ),
  CONSTRAINT chk_reseed_checkpoint_evidence CHECK (
    (status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'ABORTED') AND checkpoint_advanced_evidence IS NULL AND checkpoint_advanced_at_seconds IS NULL)
    OR
    (status IN ('CHECKPOINT_ADVANCED', 'COMPLETED') AND
      checkpoint_advanced_evidence IS NOT NULL AND checkpoint_advanced_at_seconds IS NOT NULL)
  ),
  CONSTRAINT chk_reseed_completed_evidence CHECK (
    (status <> 'COMPLETED' AND completed_at_seconds IS NULL AND terminal_audit_digest IS NULL)
    OR
    (status = 'COMPLETED' AND completed_at_seconds IS NOT NULL AND terminal_audit_digest ~ '^[0-9a-f]{64}$')
  ),
  CONSTRAINT chk_reseed_aborted_evidence CHECK (
    (status <> 'ABORTED' AND abort_operator_id IS NULL AND abort_key_fingerprint IS NULL AND abort_signature_hex IS NULL AND aborted_at_seconds IS NULL)
    OR
    (status = 'ABORTED' AND abort_operator_id IS NOT NULL AND length(trim(abort_operator_id)) > 0 AND
      abort_key_fingerprint ~ '^[0-9a-f]{64}$' AND abort_signature_hex ~ '^[0-9a-f]{128}$' AND aborted_at_seconds IS NOT NULL)
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_witness_etcd_recovery_active_cluster
  ON witness_etcd_recovery_intents (cluster_id)
  WHERE status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED');

CREATE INDEX IF NOT EXISTS idx_witness_etcd_recovery_cluster_status
  ON witness_etcd_recovery_intents (cluster_id, status, proposed_at_seconds DESC);

CREATE OR REPLACE FUNCTION trg_witness_etcd_recovery_intents_no_delete_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_etcd_recovery_intents records are append-only and cannot be deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_no_delete ON witness_etcd_recovery_intents;
CREATE TRIGGER trg_witness_etcd_recovery_intents_no_delete
BEFORE DELETE ON witness_etcd_recovery_intents
FOR EACH ROW EXECUTE FUNCTION trg_witness_etcd_recovery_intents_no_delete_func();

CREATE OR REPLACE FUNCTION trg_witness_etcd_recovery_intents_transition_func()
RETURNS TRIGGER AS $$
BEGIN
  IF OLD.status IN ('COMPLETED', 'ABORTED') THEN
    RAISE EXCEPTION 'Terminal recovery intent % (%) cannot be modified or reopened', OLD.intent_id, OLD.status;
  END IF;

  IF NEW.version <> OLD.version + 1 THEN
    RAISE EXCEPTION 'Recovery intent % version conflict: expected %, got %', OLD.intent_id, OLD.version + 1, NEW.version;
  END IF;

  -- Immutable proposal fields cannot be altered after creation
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
     NEW.expires_at_seconds <> OLD.expires_at_seconds THEN
    RAISE EXCEPTION 'Immutable proposal fields on recovery intent % cannot be modified', OLD.intent_id;
  END IF;

  -- Enforce strict state-machine transition edges
  IF NOT (
    (OLD.status = 'PROPOSED' AND NEW.status IN ('APPROVED', 'ABORTED')) OR
    (OLD.status = 'APPROVED' AND NEW.status IN ('ETCD_SEEDED', 'ABORTED')) OR
    (OLD.status = 'ETCD_SEEDED' AND NEW.status = 'PG_PROJECTED') OR
    (OLD.status = 'PG_PROJECTED' AND NEW.status = 'CHECKPOINT_ADVANCED') OR
    (OLD.status = 'CHECKPOINT_ADVANCED' AND NEW.status = 'COMPLETED')
  ) THEN
    RAISE EXCEPTION 'Invalid recovery intent transition: % -> %', OLD.status, NEW.status;
  END IF;

  -- Approval fields become immutable once set
  IF OLD.approver_operator_id IS NOT NULL AND (
     NEW.approver_operator_id IS DISTINCT FROM OLD.approver_operator_id OR
     NEW.approver_key_fingerprint IS DISTINCT FROM OLD.approver_key_fingerprint OR
     NEW.approver_signature_hex IS DISTINCT FROM OLD.approver_signature_hex OR
     NEW.approval_digest IS DISTINCT FROM OLD.approval_digest OR
     NEW.approved_at_seconds IS DISTINCT FROM OLD.approved_at_seconds
  ) THEN
    RAISE EXCEPTION 'Approval metadata on recovery intent % is immutable once recorded', OLD.intent_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_transition ON witness_etcd_recovery_intents;
CREATE TRIGGER trg_witness_etcd_recovery_intents_transition
BEFORE UPDATE ON witness_etcd_recovery_intents
FOR EACH ROW EXECUTE FUNCTION trg_witness_etcd_recovery_intents_transition_func();

COMMIT;
