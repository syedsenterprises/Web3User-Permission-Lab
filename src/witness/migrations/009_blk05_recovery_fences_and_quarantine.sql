-- BLK-05 Phase 4C Migration 009:
-- Recovery Window Fences & Durable Quarantine Records (Idempotent)

BEGIN;

ALTER TABLE witness_accumulators
  ADD COLUMN IF NOT EXISTS recovery_fenced BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS recovery_hold_until_seconds BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS operator_reconciled BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS quarantine_detail_status VARCHAR(32) NOT NULL DEFAULT 'COMPLETE';

ALTER TABLE witness_accumulators
  DROP CONSTRAINT IF EXISTS chk_acc_recovery_hold_nonneg,
  ADD CONSTRAINT chk_acc_recovery_hold_nonneg
    CHECK (recovery_hold_until_seconds >= 0),
  DROP CONSTRAINT IF EXISTS chk_acc_quarantine_detail_status,
  ADD CONSTRAINT chk_acc_quarantine_detail_status
    CHECK (quarantine_detail_status IN ('COMPLETE', 'PARTIAL_UNKNOWN_PRE_SNAPSHOT'));

CREATE TABLE IF NOT EXISTS witness_quarantine_records (
  ticket_id VARCHAR(64) PRIMARY KEY,
  cluster_id VARCHAR(128) NOT NULL,
  epoch_id VARCHAR(64) NOT NULL REFERENCES witness_epochs(epoch_id),
  window_id VARCHAR(128) REFERENCES witness_accumulators(window_id),
  requested_amount NUMERIC(78, 0) NOT NULL,
  app_log_index BIGINT NOT NULL,
  consensus_entry_hash VARCHAR(64) NOT NULL,
  post_application_chain_head_hash VARCHAR(64) NOT NULL,
  quarantine_reason VARCHAR(64) NOT NULL,
  evidence_status VARCHAR(32) NOT NULL,
  created_at_seconds BIGINT NOT NULL,
  updated_at_seconds BIGINT NOT NULL,
  CONSTRAINT uq_quarantine_epoch_log UNIQUE (cluster_id, epoch_id, app_log_index),
  CONSTRAINT chk_quarantine_amount_nonneg CHECK (requested_amount >= 0),
  CONSTRAINT chk_quarantine_log_idx_pos CHECK (app_log_index >= 1),
  CONSTRAINT chk_quarantine_entry_hash_hex CHECK (consensus_entry_hash ~ '^[0-9a-f]{64}$'),
  CONSTRAINT chk_quarantine_chain_hash_hex CHECK (post_application_chain_head_hash ~ '^[0-9a-f]{64}$'),
  CONSTRAINT chk_quarantine_nonempty CHECK (
    length(trim(ticket_id)) > 0 AND length(trim(cluster_id)) > 0 AND length(trim(quarantine_reason)) > 0
  ),
  CONSTRAINT chk_quarantine_evidence_status CHECK (
    evidence_status IN (
      'NO_OUTBOX_EVIDENCE',
      'ARCHIVED_RECEIPT_PENDING',
      'COMMITTED_VIA_ARCHIVE',
      'RELEASED_AFTER_AUDIT'
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_quarantine_records_cluster_epoch_status
  ON witness_quarantine_records (cluster_id, epoch_id, evidence_status);

COMMIT;
