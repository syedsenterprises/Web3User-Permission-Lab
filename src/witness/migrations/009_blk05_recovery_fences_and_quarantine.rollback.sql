-- BLK-05 Phase 4C Migration 009 Guarded Rollback
-- Irreversible once any recovery fence, partial quarantine status, or quarantine record exists.

BEGIN;

DO $$
DECLARE
  v_quarantine_count BIGINT;
  v_fenced_acc_count BIGINT;
BEGIN
  SELECT COUNT(*) INTO v_quarantine_count
  FROM witness_quarantine_records;

  IF v_quarantine_count > 0 THEN
    RAISE EXCEPTION
      'ROLLBACK_BLOCKED: witness_quarantine_records contains % durable quarantine records',
      v_quarantine_count;
  END IF;

  SELECT COUNT(*) INTO v_fenced_acc_count
  FROM witness_accumulators
  WHERE recovery_fenced = TRUE
     OR recovery_hold_until_seconds > 0
     OR operator_reconciled = FALSE
     OR quarantine_detail_status <> 'COMPLETE';

  IF v_fenced_acc_count > 0 THEN
    RAISE EXCEPTION
      'ROLLBACK_BLOCKED: % witness_accumulators rows have active recovery fences or partial quarantine status',
      v_fenced_acc_count;
  END IF;
END $$;

DROP INDEX IF EXISTS idx_quarantine_records_cluster_epoch_status;
DROP TABLE IF EXISTS witness_quarantine_records;

ALTER TABLE witness_accumulators
  DROP CONSTRAINT IF EXISTS chk_acc_recovery_hold_nonneg,
  DROP CONSTRAINT IF EXISTS chk_acc_quarantine_detail_status,
  DROP COLUMN IF EXISTS recovery_fenced,
  DROP COLUMN IF EXISTS recovery_hold_until_seconds,
  DROP COLUMN IF EXISTS operator_reconciled,
  DROP COLUMN IF EXISTS quarantine_detail_status;

COMMIT;
