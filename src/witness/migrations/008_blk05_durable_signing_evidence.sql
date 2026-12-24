-- BLK-05 Migration 008: Durable Signing Evidence, Trusted-Key Provenance,
-- Quarantine Outbox Status, Accumulator Quarantined Amount, and Window-Amount Consistency.

BEGIN;

-- ============================================================================
-- 0. Mandatory Preflight Checks on Existing Data (Fail Closed, Never Repair)
-- ============================================================================
DO $$
DECLARE
  v_bad_tickets BIGINT;
  v_bad_outbox BIGINT;
BEGIN
  SELECT COUNT(*) INTO v_bad_tickets
  FROM witness_tickets
  WHERE NOT (
    (window_id IS NULL AND requested_amount IS NOT NULL AND requested_amount = 0)
    OR
    (window_id IS NOT NULL AND length(trim(window_id)) > 0 AND requested_amount IS NOT NULL AND requested_amount > 0)
  );

  IF v_bad_tickets > 0 THEN
    RAISE EXCEPTION
      'Migration 008 preflight aborted: % existing witness_tickets rows violate window_id/requested_amount consistency',
      v_bad_tickets;
  END IF;

  SELECT COUNT(*) INTO v_bad_outbox
  FROM witness_signing_outbox
  WHERE NOT (
    (window_id IS NULL AND requested_amount IS NOT NULL AND requested_amount = 0)
    OR
    (window_id IS NOT NULL AND length(trim(window_id)) > 0 AND requested_amount IS NOT NULL AND requested_amount > 0)
  );

  IF v_bad_outbox > 0 THEN
    RAISE EXCEPTION
      'Migration 008 preflight aborted: % existing witness_signing_outbox rows violate window_id/requested_amount consistency',
      v_bad_outbox;
  END IF;
END $$;

-- ============================================================================
-- 1. Durable Signing Evidence & QUARANTINED Status on witness_signing_outbox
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

-- ============================================================================
-- 2. Window-Amount Consistency on witness_tickets
-- ============================================================================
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

-- ============================================================================
-- 3. Accumulator Quarantined Amount on witness_accumulators
-- ============================================================================
ALTER TABLE witness_accumulators
  ADD COLUMN IF NOT EXISTS quarantined_amount NUMERIC(78, 0) NOT NULL DEFAULT 0;

ALTER TABLE witness_accumulators
  DROP CONSTRAINT IF EXISTS chk_positive_amounts,
  ADD CONSTRAINT chk_positive_amounts
    CHECK (current_amount >= 0 AND held_amount >= 0 AND quarantined_amount >= 0),
  DROP CONSTRAINT IF EXISTS chk_quarantined_within_current,
  ADD CONSTRAINT chk_quarantined_within_current
    CHECK (quarantined_amount <= current_amount);

-- ============================================================================
-- 4. Consensus-Projected Authoritative Trusted Keys (witness_trusted_keys)
-- ============================================================================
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

COMMIT;
