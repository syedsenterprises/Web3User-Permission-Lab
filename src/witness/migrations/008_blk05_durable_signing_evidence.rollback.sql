-- BLK-05 Migration 008 Guarded Rollback
-- Irreversible once any durable signing evidence, trusted key, or quarantined state exists.

BEGIN;

DO $$
DECLARE
  v_trusted_key_count BIGINT;
  v_any_evidence_count BIGINT;
  v_quarantined_outbox_count BIGINT;
  v_quarantined_acc_count BIGINT;
BEGIN
  SELECT COUNT(*) INTO v_trusted_key_count
  FROM witness_trusted_keys;

  IF v_trusted_key_count > 0 THEN
    RAISE EXCEPTION
      'ROLLBACK_BLOCKED: witness_trusted_keys contains % historical trust-anchor records; Migration 008 is irreversible once populated',
      v_trusted_key_count;
  END IF;

  SELECT COUNT(*) INTO v_any_evidence_count
  FROM witness_signing_outbox
  WHERE signature_hex IS NOT NULL
     OR signer_key_id IS NOT NULL
     OR signer_public_key_hex IS NOT NULL
     OR signing_generation IS NOT NULL;

  IF v_any_evidence_count > 0 THEN
    RAISE EXCEPTION
      'ROLLBACK_BLOCKED: % witness_signing_outbox rows contain durable signing evidence; Migration 008 is irreversible once evidence exists',
      v_any_evidence_count;
  END IF;

  SELECT COUNT(*) INTO v_quarantined_outbox_count
  FROM witness_signing_outbox
  WHERE status = 'QUARANTINED';

  IF v_quarantined_outbox_count > 0 THEN
    RAISE EXCEPTION
      'ROLLBACK_BLOCKED: % witness_signing_outbox rows have status QUARANTINED',
      v_quarantined_outbox_count;
  END IF;

  SELECT COUNT(*) INTO v_quarantined_acc_count
  FROM witness_accumulators
  WHERE quarantined_amount > 0;

  IF v_quarantined_acc_count > 0 THEN
    RAISE EXCEPTION
      'ROLLBACK_BLOCKED: % witness_accumulators rows have quarantined_amount > 0',
      v_quarantined_acc_count;
  END IF;
END $$;

DROP TABLE IF EXISTS witness_trusted_keys;

ALTER TABLE witness_accumulators
  DROP CONSTRAINT IF EXISTS chk_quarantined_within_current,
  DROP CONSTRAINT IF EXISTS chk_positive_amounts,
  ADD CONSTRAINT chk_positive_amounts CHECK (current_amount >= 0 AND held_amount >= 0),
  DROP COLUMN IF EXISTS quarantined_amount;

ALTER TABLE witness_tickets
  DROP CONSTRAINT IF EXISTS chk_ticket_window_amount_consistency;

ALTER TABLE witness_signing_outbox
  DROP CONSTRAINT IF EXISTS chk_outbox_window_amount_consistency,
  DROP CONSTRAINT IF EXISTS chk_outbox_signing_evidence_tuple,
  DROP CONSTRAINT IF EXISTS chk_outbox_signing_generation_pos,
  DROP CONSTRAINT IF EXISTS chk_outbox_signer_pubkey_format,
  DROP CONSTRAINT IF EXISTS chk_outbox_signer_key_id_nonempty,
  DROP CONSTRAINT IF EXISTS chk_outbox_signature_hex_format,
  DROP CONSTRAINT IF EXISTS chk_outbox_status,
  ADD CONSTRAINT chk_outbox_status CHECK (status IN ('PENDING', 'SIGNING', 'COMPLETED', 'FAILED')),
  DROP COLUMN IF EXISTS signing_generation,
  DROP COLUMN IF EXISTS signer_public_key_hex,
  DROP COLUMN IF EXISTS signer_key_id,
  DROP COLUMN IF EXISTS signature_hex;

COMMIT;
