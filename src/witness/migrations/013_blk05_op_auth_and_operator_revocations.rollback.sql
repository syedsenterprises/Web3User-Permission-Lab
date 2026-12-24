-- BLK-05 Phase 4D-3C Gate A Migration 013 Rollback:
-- Guarded rollback: aborts if revocation or authorization-consumption history exists
-- unless blk05.allow_destructive_rollback = 'true'.

BEGIN;

DO $$
DECLARE
  v_rev_count BIGINT := 0;
  v_cons_count BIGINT := 0;
  v_allow TEXT := current_setting('blk05.allow_destructive_rollback', true);
BEGIN
  IF to_regclass('public.witness_recovery_op_auth_consumptions') IS NOT NULL THEN
    SELECT COUNT(*) INTO v_cons_count FROM witness_recovery_op_auth_consumptions;
  END IF;
  IF to_regclass('public.witness_operator_key_revocations') IS NOT NULL THEN
    SELECT COUNT(*) INTO v_rev_count FROM witness_operator_key_revocations;
  END IF;

  IF (v_rev_count > 0 OR v_cons_count > 0) AND COALESCE(v_allow, 'false') <> 'true' THEN
    RAISE EXCEPTION
      'Refusing to roll back Migration 013: durable revocation (%) or auth consumption (%) history exists. Set blk05.allow_destructive_rollback = true to force.',
      v_rev_count, v_cons_count;
  END IF;
END $$;

DROP TRIGGER IF EXISTS trg_witness_op_auth_cons_no_truncate ON witness_recovery_op_auth_consumptions;
DROP TRIGGER IF EXISTS trg_witness_op_auth_cons_immutable ON witness_recovery_op_auth_consumptions;
DROP FUNCTION IF EXISTS trg_witness_op_auth_cons_immutable_func();
DROP TABLE IF EXISTS witness_recovery_op_auth_consumptions;

DROP TRIGGER IF EXISTS trg_witness_op_key_revocations_no_truncate ON witness_operator_key_revocations;
DROP TRIGGER IF EXISTS trg_witness_op_key_revocations_immutable ON witness_operator_key_revocations;
DROP FUNCTION IF EXISTS trg_witness_op_key_revocations_immutable_func();
DROP TABLE IF EXISTS witness_operator_key_revocations;

DROP TRIGGER IF EXISTS trg_witness_op_rev_state_no_truncate ON witness_operator_revocation_state;
DROP TRIGGER IF EXISTS trg_witness_op_rev_state_no_delete ON witness_operator_revocation_state;
DROP FUNCTION IF EXISTS trg_witness_op_rev_state_no_delete_func();
DROP FUNCTION IF EXISTS trg_witness_op_rev_block_truncate_func();
DROP TABLE IF EXISTS witness_operator_revocation_state;

COMMIT;
