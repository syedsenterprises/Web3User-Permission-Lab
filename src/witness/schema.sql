-- Web3User Permission Lab - Milestone 13-D: PostgreSQL 16 Witness Storage Foundation
-- Strictly ACID-compliant schema with SERIALIZABLE isolation support, immutability triggers,
-- global authorization uniqueness, per-epoch sequence consistency, and append-only audit log protection.

-- ============================================================================
-- 1. Epoch Tracking & Per-Epoch Sequence Allocation (F1)
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_epochs (
    epoch_id VARCHAR(64) PRIMARY KEY,
    epoch_height BIGINT NOT NULL UNIQUE,
    created_at_seconds BIGINT NOT NULL
);

-- Helper function to guarantee dynamic per-epoch monotonic sequence generators starting at 1
CREATE OR REPLACE FUNCTION get_or_create_epoch_sequence(p_epoch_id VARCHAR(64))
RETURNS VARCHAR(128) AS $$
DECLARE
    v_seq_name VARCHAR(128);
BEGIN
    v_seq_name := 'witness_seq_' || regexp_replace(p_epoch_id, '[^a-zA-Z0-9_]', '_', 'g');
    EXECUTE 'CREATE SEQUENCE IF NOT EXISTS ' || quote_ident(v_seq_name) || ' AS BIGINT START WITH 1 INCREMENT BY 1 NO CYCLE CACHE 1';
    RETURN v_seq_name;
END;
$$ LANGUAGE plpgsql;

-- Default fallback sequence
CREATE SEQUENCE IF NOT EXISTS witness_sequence_seq AS BIGINT START WITH 1 INCREMENT BY 1 NO CYCLE;

-- ============================================================================
-- 2. witness_tickets Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_tickets (
    ticket_id VARCHAR(64) PRIMARY KEY,
    authorization_id VARCHAR(128) NOT NULL,
    epoch_id VARCHAR(64) NOT NULL,
    state VARCHAR(32) NOT NULL,
    binding_digest VARCHAR(128) NOT NULL,
    sequence_number BIGINT NULL,
    expires_at_seconds BIGINT NOT NULL,
    created_at_seconds BIGINT NOT NULL,
    updated_at_seconds BIGINT NOT NULL,
    idempotency_key VARCHAR(128) NULL,
    CONSTRAINT uq_witness_auth_id UNIQUE (authorization_id),
    CONSTRAINT uq_tickets_epoch_seq UNIQUE (epoch_id, sequence_number),
    CONSTRAINT chk_ticket_state CHECK (state IN (
        'RESERVED',
        'COMMITTING_SIGNING_PENDING',
        'COMMITTED',
        'RELEASED',
        'QUARANTINED_UNCONFIRMED',
        'QUARANTINED_BLOCKED',
        'RELEASED_AFTER_AUDIT',
        'DISPUTED'
    ))
);

CREATE INDEX IF NOT EXISTS idx_tickets_state_expiry ON witness_tickets (state, expires_at_seconds);
CREATE INDEX IF NOT EXISTS idx_tickets_epoch_seq ON witness_tickets (epoch_id, sequence_number);

-- ============================================================================
-- 3. witness_accumulators Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_accumulators (
    window_id VARCHAR(64) PRIMARY KEY,
    window_type VARCHAR(32) NOT NULL,
    window_start BIGINT NOT NULL,
    current_amount NUMERIC(78, 0) NOT NULL DEFAULT 0,
    held_amount NUMERIC(78, 0) NOT NULL DEFAULT 0,
    max_limit NUMERIC(78, 0) NOT NULL,
    CONSTRAINT chk_positive_amounts CHECK (current_amount >= 0 AND held_amount >= 0),
    CONSTRAINT chk_budget_limit CHECK (current_amount + held_amount <= max_limit)
);

-- ============================================================================
-- 4. witness_signing_outbox Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_signing_outbox (
    intent_id VARCHAR(64) PRIMARY KEY,
    ticket_id VARCHAR(64) NOT NULL REFERENCES witness_tickets(ticket_id) ON DELETE RESTRICT,
    epoch_id VARCHAR(64) NOT NULL,
    sequence_number BIGINT NOT NULL,
    preimage TEXT NOT NULL,
    status VARCHAR(32) NOT NULL,
    retry_count INT NOT NULL DEFAULT 0,
    last_error TEXT NULL,
    created_at_seconds BIGINT NOT NULL,
    updated_at_seconds BIGINT NOT NULL,
    CONSTRAINT uq_outbox_epoch_seq UNIQUE (epoch_id, sequence_number),
    CONSTRAINT chk_outbox_status CHECK (status IN ('PENDING', 'SIGNING', 'COMPLETED', 'FAILED'))
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON witness_signing_outbox (status, created_at_seconds) WHERE status IN ('PENDING', 'SIGNING');

-- ============================================================================
-- 5. witness_receipts Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_receipts (
    ticket_id VARCHAR(64) PRIMARY KEY REFERENCES witness_tickets(ticket_id) ON DELETE RESTRICT,
    authorization_id VARCHAR(128) NOT NULL,
    epoch_id VARCHAR(64) NOT NULL,
    sequence_number BIGINT NOT NULL,
    witness_timestamp_seconds BIGINT NOT NULL,
    binding_digest VARCHAR(128) NOT NULL,
    signature BYTEA NOT NULL,
    receipt_json TEXT NOT NULL,
    receipt_chain_hash VARCHAR(64) NOT NULL,
    CONSTRAINT uq_receipts_epoch_seq UNIQUE (epoch_id, sequence_number),
    CONSTRAINT uq_receipts_auth_id UNIQUE (authorization_id)
);

-- Receipt Immutability Function and Triggers (F4)
CREATE OR REPLACE FUNCTION trg_witness_receipts_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Witness receipts are immutable and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_receipts_immutable ON witness_receipts;
CREATE TRIGGER trg_witness_receipts_immutable
BEFORE UPDATE OR DELETE ON witness_receipts
FOR EACH ROW EXECUTE FUNCTION trg_witness_receipts_immutable_func();

-- Statement-Level TRUNCATE Blocker (F4)
CREATE OR REPLACE FUNCTION trg_witness_block_truncate_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'TRUNCATE is strictly prohibited on witness immutable tables';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_receipts_no_truncate ON witness_receipts;
CREATE TRIGGER trg_witness_receipts_no_truncate
BEFORE TRUNCATE ON witness_receipts
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_block_truncate_func();

-- ============================================================================
-- 6. witness_audit_log Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_audit_log (
    log_id BIGSERIAL PRIMARY KEY,
    ticket_id VARCHAR(64) NULL REFERENCES witness_tickets(ticket_id) ON DELETE NO ACTION,
    authorization_id VARCHAR(128) NULL,
    action VARCHAR(64) NOT NULL,
    from_state VARCHAR(32) NULL,
    to_state VARCHAR(32) NOT NULL,
    actor_id VARCHAR(128) NOT NULL,
    details JSONB NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Audit Log Append-Only Function and Triggers (F4)
CREATE OR REPLACE FUNCTION trg_witness_audit_log_append_only_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'witness_audit_log is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_audit_log_append_only ON witness_audit_log;
CREATE TRIGGER trg_witness_audit_log_append_only
BEFORE UPDATE OR DELETE ON witness_audit_log
FOR EACH ROW EXECUTE FUNCTION trg_witness_audit_log_append_only_func();

DROP TRIGGER IF EXISTS trg_witness_audit_log_no_truncate ON witness_audit_log;
CREATE TRIGGER trg_witness_audit_log_no_truncate
BEFORE TRUNCATE ON witness_audit_log
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_block_truncate_func();

-- ============================================================================
-- 7. witness_sequence_gaps Table (F2: Sequence Gap Accounting & Reconciliation)
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_sequence_gaps (
    epoch_id VARCHAR(64) NOT NULL,
    sequence_number BIGINT NOT NULL,
    gap_reason VARCHAR(64) NOT NULL, -- 'TRANSACTION_ROLLBACK', 'PROCESS_CRASH', 'OUTBOX_FAILED', 'RECONCILED_GAP'
    ticket_id VARCHAR(64) NULL,
    detected_at_seconds BIGINT NOT NULL,
    details JSONB NULL,
    PRIMARY KEY (epoch_id, sequence_number)
);

CREATE INDEX IF NOT EXISTS idx_sequence_gaps_epoch ON witness_sequence_gaps (epoch_id, sequence_number);

DROP TRIGGER IF EXISTS trg_witness_gaps_no_truncate ON witness_sequence_gaps;
CREATE TRIGGER trg_witness_gaps_no_truncate
BEFORE TRUNCATE ON witness_sequence_gaps
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_block_truncate_func();

-- ============================================================================
-- 8. Application Role & Table Ownership Reference Model (F4)
-- ============================================================================
-- Table Owner: web3user_admin (Migration / Provisioning Role ONLY)
-- Runtime Role: web3user_app (Stateless Kubernetes Engine / Witness Pods)
--
-- GRANTS:
-- GRANT USAGE ON SCHEMA public TO web3user_app;
-- GRANT SELECT, INSERT, UPDATE ON witness_tickets TO web3user_app;
-- GRANT SELECT, INSERT, UPDATE ON witness_accumulators TO web3user_app;
-- GRANT SELECT, INSERT, UPDATE ON witness_signing_outbox TO web3user_app;
-- GRANT SELECT, INSERT ON witness_receipts TO web3user_app;
-- GRANT SELECT, INSERT ON witness_audit_log TO web3user_app;
-- GRANT SELECT, INSERT ON witness_sequence_gaps TO web3user_app;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO web3user_app;
--
-- ============================================================================
-- 9. Milestone 13-D Phase D2: Epoch State & Outbox Fencing Augmentations
-- ============================================================================

ALTER TABLE witness_epochs
ADD COLUMN IF NOT EXISTS chain_head_hash VARCHAR(64) NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
ADD COLUMN IF NOT EXISTS last_sequence_number BIGINT NOT NULL DEFAULT 0,
ADD COLUMN IF NOT EXISTS state VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
ADD COLUMN IF NOT EXISTS updated_at_seconds BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT;

ALTER TABLE witness_signing_outbox
ADD COLUMN IF NOT EXISTS fencing_generation BIGINT NOT NULL DEFAULT 1,
ADD COLUMN IF NOT EXISTS owner_worker_id VARCHAR(64) NOT NULL DEFAULT 'worker-bootstrap',
ADD COLUMN IF NOT EXISTS lease_expires_at_seconds BIGINT NOT NULL DEFAULT 0,
ADD COLUMN IF NOT EXISTS request_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
ADD COLUMN IF NOT EXISTS window_id VARCHAR(64) NULL,
ADD COLUMN IF NOT EXISTS requested_amount NUMERIC(78, 0) NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_outbox_unfinalized_lease 
ON witness_signing_outbox (status, lease_expires_at_seconds)
WHERE status IN ('PENDING', 'SIGNING');

ALTER TABLE witness_sequence_gaps
ADD COLUMN IF NOT EXISTS gap_hash VARCHAR(64) NOT NULL DEFAULT '';

ALTER TABLE witness_tickets
ADD COLUMN IF NOT EXISTS owner_identity VARCHAR(128) NOT NULL DEFAULT 'engine-pod-default',
ADD COLUMN IF NOT EXISTS request_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
ADD COLUMN IF NOT EXISTS policy_id VARCHAR(64) NULL,
ADD COLUMN IF NOT EXISTS policy_revision BIGINT NULL,
ADD COLUMN IF NOT EXISTS window_id VARCHAR(64) NULL,
ADD COLUMN IF NOT EXISTS requested_amount NUMERIC(78, 0) NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_audit_log_ticket_action 
ON witness_audit_log (ticket_id, action);

-- ============================================================================
-- 10. Milestone 13-D Phase D3: Consensus State & Quarantine Foundation
-- ============================================================================

ALTER TABLE witness_epochs
ADD COLUMN IF NOT EXISTS is_quarantined BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT true,
ADD COLUMN IF NOT EXISTS quarantined_at_seconds BIGINT NULL,
ADD COLUMN IF NOT EXISTS quarantine_reason VARCHAR(255) NULL,
ADD COLUMN IF NOT EXISTS quarantine_details JSONB NULL;

UPDATE witness_epochs
SET is_quarantined = true,
    is_active = false,
    quarantined_at_seconds = COALESCE(quarantined_at_seconds, updated_at_seconds, created_at_seconds),
    quarantine_reason = COALESCE(quarantine_reason, 'LEGACY_D2_QUARANTINE')
WHERE state = 'QUARANTINED';

UPDATE witness_epochs
SET is_quarantined = false,
    is_active = true,
    quarantined_at_seconds = NULL,
    quarantine_reason = NULL,
    quarantine_details = NULL
WHERE state = 'ACTIVE';

UPDATE witness_epochs
SET is_quarantined = false,
    is_active = false,
    quarantined_at_seconds = NULL,
    quarantine_reason = NULL,
    quarantine_details = NULL
WHERE state IN ('TERMINATED', 'ARCHIVED', 'CLOSED');

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_epochs_quarantine_consistency'
    ) THEN
        ALTER TABLE witness_epochs
        ADD CONSTRAINT chk_epochs_quarantine_consistency
        CHECK (NOT (is_quarantined = true AND is_active = true));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_epochs_state_quarantine_parity'
    ) THEN
        ALTER TABLE witness_epochs
        ADD CONSTRAINT chk_epochs_state_quarantine_parity
        CHECK (
            (is_quarantined = true AND state = 'QUARANTINED') OR
            (is_quarantined = false AND state != 'QUARANTINED')
        );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_epochs_quarantine_metadata'
    ) THEN
        ALTER TABLE witness_epochs
        ADD CONSTRAINT chk_epochs_quarantine_metadata
        CHECK (
            (is_quarantined = true AND quarantined_at_seconds IS NOT NULL AND quarantine_reason IS NOT NULL) OR
            (is_quarantined = false AND quarantined_at_seconds IS NULL AND quarantine_reason IS NULL)
        );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_epochs_quarantine_active
ON witness_epochs (is_quarantined, is_active);

DROP VIEW IF EXISTS witness_epoch_state;
CREATE VIEW witness_epoch_state AS 
SELECT 
    epoch_id, 
    epoch_height, 
    created_at_seconds, 
    chain_head_hash, 
    last_sequence_number, 
    state, 
    updated_at_seconds,
    is_quarantined,
    is_active,
    quarantined_at_seconds,
    quarantine_reason,
    quarantine_details
FROM witness_epochs;

CREATE TABLE IF NOT EXISTS witness_consensus_log (
    epoch_id VARCHAR(64) NOT NULL,
    log_index BIGINT NOT NULL,
    term BIGINT NOT NULL,
    etcd_revision BIGINT NOT NULL,
    payload_type VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    proposal_id VARCHAR(128) NULL,
    committed_at_seconds BIGINT NOT NULL,
    PRIMARY KEY (epoch_id, log_index),
    CONSTRAINT chk_consensus_log_index CHECK (log_index > 0),
    CONSTRAINT chk_consensus_log_term CHECK (term >= 0),
    CONSTRAINT chk_consensus_log_revision CHECK (etcd_revision >= 0)
);

CREATE INDEX IF NOT EXISTS idx_consensus_log_payload_hash 
ON witness_consensus_log (epoch_id, payload_hash);

CREATE INDEX IF NOT EXISTS idx_consensus_log_proposal_id 
ON witness_consensus_log (proposal_id) 
WHERE proposal_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_consensus_log_epoch_time 
ON witness_consensus_log (epoch_id, committed_at_seconds);

CREATE OR REPLACE FUNCTION trg_witness_consensus_log_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'witness_consensus_log is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_consensus_log_immutable ON witness_consensus_log;
CREATE TRIGGER trg_witness_consensus_log_immutable
BEFORE UPDATE OR DELETE ON witness_consensus_log
FOR EACH ROW EXECUTE FUNCTION trg_witness_consensus_log_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_consensus_log_no_truncate ON witness_consensus_log;
CREATE TRIGGER trg_witness_consensus_log_no_truncate
BEFORE TRUNCATE ON witness_consensus_log
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_block_truncate_func();

CREATE TABLE IF NOT EXISTS witness_raft_state (
    cluster_id VARCHAR(64) NOT NULL DEFAULT 'default-cluster',
    epoch_id VARCHAR(64) NOT NULL,
    last_applied_index BIGINT NOT NULL DEFAULT 0,
    last_applied_term BIGINT NOT NULL DEFAULT 0,
    last_applied_hash VARCHAR(64) NOT NULL DEFAULT '',
    etcd_cluster_id VARCHAR(32) NULL,
    updated_at_seconds BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT,
    PRIMARY KEY (cluster_id, epoch_id),
    CONSTRAINT chk_raft_state_applied_index CHECK (last_applied_index >= 0),
    CONSTRAINT chk_raft_state_applied_term CHECK (last_applied_term >= 0),
    CONSTRAINT chk_raft_state_etcd_cluster_id CHECK (etcd_cluster_id IS NULL OR etcd_cluster_id ~ '^[1-9][0-9]{0,19}$')
);

CREATE INDEX IF NOT EXISTS idx_raft_state_cluster 
ON witness_raft_state (cluster_id, last_applied_index);

CREATE OR REPLACE FUNCTION trg_witness_raft_state_no_delete_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'witness_raft_state records cannot be deleted; state progress is permanent';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_raft_state_no_delete ON witness_raft_state;
CREATE TRIGGER trg_witness_raft_state_no_delete
BEFORE DELETE ON witness_raft_state
FOR EACH ROW EXECUTE FUNCTION trg_witness_raft_state_no_delete_func();

DROP TRIGGER IF EXISTS trg_witness_raft_state_no_truncate ON witness_raft_state;
CREATE TRIGGER trg_witness_raft_state_no_truncate
BEFORE TRUNCATE ON witness_raft_state
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_block_truncate_func();

-- Runtime Grants Reference for web3user_app:
-- GRANT SELECT, INSERT ON witness_consensus_log TO web3user_app;
-- GRANT SELECT, INSERT, UPDATE ON witness_raft_state TO web3user_app;

-- ============================================================================
-- 11. BLK-02: Durable Certificate Revocation Registry
-- ============================================================================

CREATE TABLE IF NOT EXISTS witness_revocation_state (
    id SMALLINT PRIMARY KEY DEFAULT 1,
    current_revision BIGINT NOT NULL DEFAULT 0,
    updated_at_seconds BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT,
    CONSTRAINT chk_revocation_state_singleton CHECK (id = 1),
    CONSTRAINT chk_revocation_state_non_negative CHECK (current_revision >= 0)
);

INSERT INTO witness_revocation_state (id, current_revision)
VALUES (1, 0)
ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION trg_witness_revocation_state_no_delete_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'witness_revocation_state singleton row cannot be deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_revocation_state_no_delete ON witness_revocation_state;
CREATE TRIGGER trg_witness_revocation_state_no_delete
BEFORE DELETE ON witness_revocation_state
FOR EACH ROW EXECUTE FUNCTION trg_witness_revocation_state_no_delete_func();

CREATE OR REPLACE FUNCTION trg_witness_revocation_block_truncate_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'TRUNCATE is strictly prohibited on witness revocation tables';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_revocation_state_no_truncate ON witness_revocation_state;
CREATE TRIGGER trg_witness_revocation_state_no_truncate
BEFORE TRUNCATE ON witness_revocation_state
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_revocation_block_truncate_func();

CREATE TABLE IF NOT EXISTS witness_revoked_certificates (
    serial_hex VARCHAR(64) PRIMARY KEY,
    revocation_revision BIGINT NOT NULL,
    reason VARCHAR(128) NOT NULL,
    revoked_by VARCHAR(128) NOT NULL,
    revoked_at_seconds BIGINT NOT NULL,
    expires_at_seconds BIGINT NULL,
    metadata JSONB NULL,
    CONSTRAINT uq_revoked_certs_revision UNIQUE (revocation_revision),
    CONSTRAINT chk_revoked_certs_revision_pos CHECK (revocation_revision >= 1),
    CONSTRAINT chk_revoked_certs_serial_nonempty CHECK (LENGTH(TRIM(serial_hex)) > 0),
    CONSTRAINT chk_revoked_certs_serial_canonical CHECK (serial_hex ~ '^(0|[1-9a-f][0-9a-f]{0,63})$'),
    CONSTRAINT chk_revoked_certs_revoked_at_nonneg CHECK (revoked_at_seconds >= 0),
    CONSTRAINT chk_revoked_certs_expires_nonneg CHECK (expires_at_seconds IS NULL OR expires_at_seconds >= 0)
);

CREATE INDEX IF NOT EXISTS idx_revoked_certs_revision
ON witness_revoked_certificates (revocation_revision ASC);

CREATE INDEX IF NOT EXISTS idx_revoked_certs_revoked_at
ON witness_revoked_certificates (revoked_at_seconds DESC);

CREATE OR REPLACE FUNCTION trg_witness_revoked_certs_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'witness_revoked_certificates is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_revoked_certs_immutable ON witness_revoked_certificates;
CREATE TRIGGER trg_witness_revoked_certs_immutable
BEFORE UPDATE OR DELETE ON witness_revoked_certificates
FOR EACH ROW EXECUTE FUNCTION trg_witness_revoked_certs_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_revoked_certs_no_truncate ON witness_revoked_certificates;
CREATE TRIGGER trg_witness_revoked_certs_no_truncate
BEFORE TRUNCATE ON witness_revoked_certificates
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_revocation_block_truncate_func();

-- GRANT SELECT, INSERT, UPDATE ON witness_revocation_state TO web3user_app;
-- GRANT SELECT, INSERT ON witness_revoked_certificates TO web3user_app;

-- ============================================================================
-- 12. BLK-03 Stage 5I.12 (P1): Partitioned Epoch Metadata
-- ============================================================================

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

-- ============================================================================
-- 13. BLK-05 Migration 008: Durable Signing Evidence & Trusted-Key Provenance
-- ============================================================================

ALTER TABLE witness_signing_outbox
  ADD COLUMN IF NOT EXISTS signature_hex TEXT NULL,
  ADD COLUMN IF NOT EXISTS signer_key_id VARCHAR(512) NULL,
  ADD COLUMN IF NOT EXISTS signer_public_key_hex VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS signing_generation BIGINT NULL;

ALTER TABLE witness_signing_outbox
  DROP CONSTRAINT IF EXISTS chk_outbox_status,
  ADD CONSTRAINT chk_outbox_status
    CHECK (status IN ('PENDING', 'SIGNING', 'COMPLETED', 'FAILED', 'QUARANTINED')),
  DROP CONSTRAINT IF EXISTS chk_outbox_signature_hex_format,
  ADD CONSTRAINT chk_outbox_signature_hex_format
    CHECK (signature_hex IS NULL OR signature_hex ~ '^[0-9a-fA-F]{128}$'),
  DROP CONSTRAINT IF EXISTS chk_outbox_signer_key_id_nonempty,
  ADD CONSTRAINT chk_outbox_signer_key_id_nonempty
    CHECK (signer_key_id IS NULL OR (length(trim(signer_key_id)) > 0 AND length(signer_key_id) <= 512)),
  DROP CONSTRAINT IF EXISTS chk_outbox_signer_pubkey_format,
  ADD CONSTRAINT chk_outbox_signer_pubkey_format
    CHECK (signer_public_key_hex IS NULL OR signer_public_key_hex ~ '^[0-9a-fA-F]{64}$'),
  DROP CONSTRAINT IF EXISTS chk_outbox_signing_generation_pos,
  ADD CONSTRAINT chk_outbox_signing_generation_pos
    CHECK (signing_generation IS NULL OR signing_generation >= 1),
  DROP CONSTRAINT IF EXISTS chk_outbox_signing_evidence_tuple,
  ADD CONSTRAINT chk_outbox_signing_evidence_tuple
    CHECK (
      (
        signature_hex IS NULL
        AND signer_key_id IS NULL
        AND signer_public_key_hex IS NULL
        AND signing_generation IS NULL
      )
      OR
      (
        signature_hex IS NOT NULL
        AND signer_key_id IS NOT NULL
        AND length(trim(signer_key_id)) > 0
        AND signer_public_key_hex IS NOT NULL
        AND signing_generation IS NOT NULL
      )
    ),
  DROP CONSTRAINT IF EXISTS chk_outbox_window_amount_consistency,
  ADD CONSTRAINT chk_outbox_window_amount_consistency
    CHECK (
      (
        window_id IS NULL
        AND requested_amount IS NOT NULL
        AND requested_amount = 0
      )
      OR
      (
        window_id IS NOT NULL
        AND length(trim(window_id)) > 0
        AND requested_amount IS NOT NULL
        AND requested_amount > 0
      )
    );

ALTER TABLE witness_tickets
  DROP CONSTRAINT IF EXISTS chk_ticket_window_amount_consistency,
  ADD CONSTRAINT chk_ticket_window_amount_consistency
    CHECK (
      (
        window_id IS NULL
        AND requested_amount IS NOT NULL
        AND requested_amount = 0
      )
      OR
      (
        window_id IS NOT NULL
        AND length(trim(window_id)) > 0
        AND requested_amount IS NOT NULL
        AND requested_amount > 0
      )
    );

ALTER TABLE witness_accumulators
  ADD COLUMN IF NOT EXISTS quarantined_amount NUMERIC(78, 0) NOT NULL DEFAULT 0;

ALTER TABLE witness_accumulators
  DROP CONSTRAINT IF EXISTS chk_positive_amounts,
  ADD CONSTRAINT chk_positive_amounts
    CHECK (current_amount >= 0 AND held_amount >= 0 AND quarantined_amount >= 0),
  DROP CONSTRAINT IF EXISTS chk_quarantined_within_current,
  ADD CONSTRAINT chk_quarantined_within_current
    CHECK (quarantined_amount <= current_amount);

CREATE TABLE IF NOT EXISTS witness_trusted_keys (
  cluster_id VARCHAR(128) NOT NULL,
  epoch_id VARCHAR(64) NOT NULL,
  witness_id VARCHAR(128) NOT NULL,
  public_key_hex VARCHAR(64) NOT NULL,
  key_fingerprint VARCHAR(64) NOT NULL,
  bootstrap_trust_digest VARCHAR(64) NOT NULL,
  activated_at_seconds BIGINT NOT NULL,
  source_log_index BIGINT NOT NULL CHECK (source_log_index >= 1),
  PRIMARY KEY (cluster_id, epoch_id, witness_id),
  CONSTRAINT chk_trusted_key_pubkey_hex CHECK (public_key_hex ~ '^[0-9a-fA-F]{64}$'),
  CONSTRAINT chk_trusted_key_fingerprint_hex CHECK (key_fingerprint ~ '^[0-9a-fA-F]{64}$'),
  CONSTRAINT chk_trusted_key_bootstrap_digest_hex CHECK (bootstrap_trust_digest ~ '^[0-9a-fA-F]{64}$'),
  CONSTRAINT chk_trusted_key_nonempty CHECK (
    length(trim(cluster_id)) > 0 AND length(trim(epoch_id)) > 0 AND length(trim(witness_id)) > 0
  )
);

ALTER TABLE witness_accumulators
  ADD COLUMN IF NOT EXISTS recovery_fenced BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS recovery_hold_until_seconds BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS operator_reconciled BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS quarantine_detail_status VARCHAR(32) NOT NULL DEFAULT 'COMPLETE',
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

-- Phase 4D-3B: Distributed Recovery Execution Locks (Migration 012)
CREATE TABLE IF NOT EXISTS witness_recovery_execution_locks (
  cluster_id VARCHAR(128) PRIMARY KEY,
  lock_id VARCHAR(128) NOT NULL,
  intent_id VARCHAR(128) NULL,
  owner_id VARCHAR(128) NULL,
  fencing_token BIGINT NOT NULL,
  lease_version BIGINT NOT NULL DEFAULT 1,
  acquired_at_seconds BIGINT NULL,
  expires_at_seconds BIGINT NULL,
  released_at_seconds BIGINT NULL,
  CONSTRAINT chk_rec_lock_nonempty_ids CHECK (
    length(trim(cluster_id)) > 0 AND
    length(trim(lock_id)) > 0
  ),
  CONSTRAINT chk_rec_lock_monotonic_pos CHECK (
    fencing_token >= 1 AND
    lease_version >= 1
  ),
  CONSTRAINT chk_rec_lock_state_consistency CHECK (
    (owner_id IS NOT NULL AND
      intent_id IS NOT NULL AND length(trim(intent_id)) > 0 AND
      length(trim(owner_id)) > 0 AND
      acquired_at_seconds IS NOT NULL AND acquired_at_seconds >= 0 AND
      expires_at_seconds IS NOT NULL AND expires_at_seconds > acquired_at_seconds AND
      released_at_seconds IS NULL)
    OR
    (owner_id IS NULL AND
      intent_id IS NULL AND
      acquired_at_seconds IS NULL AND
      expires_at_seconds IS NULL AND
      released_at_seconds IS NOT NULL AND released_at_seconds >= 0)
  )
);



