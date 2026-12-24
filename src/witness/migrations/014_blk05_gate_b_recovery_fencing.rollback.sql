-- BLK-05 Phase 4D-3C Gate B Stage 1 Migration 014 Rollback:
-- Guarded rollback: aborts if monotonic Gate B recovery evidence exists
-- unless blk05.allow_destructive_rollback = 'true'.

BEGIN;

DO $$
DECLARE
  v_schema TEXT := current_schema();
  v_v2_locks BIGINT := 0;
  v_fenced_acc BIGINT := 0;
  v_cons_count BIGINT := 0;
  v_null_idx_quar BIGINT := 0;
  v_allow TEXT := current_setting('blk05.allow_destructive_rollback', true);
BEGIN
  IF to_regclass(format('%I.witness_recovery_execution_locks', v_schema)) IS NOT NULL
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
       WHERE table_schema = v_schema
         AND table_name = 'witness_recovery_execution_locks'
         AND column_name = 'lock_mode'
     ) THEN
    SELECT COUNT(*) INTO v_v2_locks
    FROM witness_recovery_execution_locks
    WHERE lock_mode = 'RECOVERY_V2' OR max_etcd_generation_seen > 0;
  END IF;

  IF to_regclass(format('%I.witness_accumulators', v_schema)) IS NOT NULL
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
       WHERE table_schema = v_schema
         AND table_name = 'witness_accumulators'
         AND column_name = 'recovery_fence_intent_id'
     ) THEN
    SELECT COUNT(*) INTO v_fenced_acc
    FROM witness_accumulators
    WHERE recovery_fence_intent_id IS NOT NULL;
  END IF;

  IF to_regclass(format('%I.witness_recovery_op_auth_consumptions', v_schema)) IS NOT NULL THEN
    SELECT COUNT(*) INTO v_cons_count
    FROM witness_recovery_op_auth_consumptions;
  END IF;

  IF to_regclass(format('%I.witness_quarantine_records', v_schema)) IS NOT NULL THEN
    SELECT COUNT(*) INTO v_null_idx_quar
    FROM witness_quarantine_records
    WHERE app_log_index IS NULL;
  END IF;

  IF (v_v2_locks > 0 OR v_fenced_acc > 0 OR v_cons_count > 0 OR v_null_idx_quar > 0)
     AND COALESCE(v_allow, 'false') <> 'true' THEN
    RAISE EXCEPTION
      'ROLLBACK_BLOCKED: Refusing to roll back Migration 014 while Gate B execution locks (%), boundary-fenced accumulators (%), auth consumptions (%), or nullable placeholder quarantine records (%) exist. Set blk05.allow_destructive_rollback = true to force.',
      v_v2_locks, v_fenced_acc, v_cons_count, v_null_idx_quar;
  END IF;
END $$;

DO $$
DECLARE
  v_schema TEXT := current_schema();
BEGIN
  IF to_regclass(format('%I.witness_recovery_op_auth_consumptions', v_schema)) IS NOT NULL THEN
    ALTER TABLE witness_recovery_op_auth_consumptions
      DROP CONSTRAINT IF EXISTS chk_op_auth_cons_etcd_gen_int63;
  END IF;

  IF to_regclass(format('%I.witness_quarantine_records', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_quarantine_records_no_truncate ON witness_quarantine_records;
    DROP TRIGGER IF EXISTS trg_witness_quarantine_records_monotonic ON witness_quarantine_records;
    ALTER TABLE witness_quarantine_records
      DROP CONSTRAINT IF EXISTS uq_quarantine_epoch_log,
      DROP CONSTRAINT IF EXISTS chk_quarantine_log_idx_pos;
    EXECUTE format('DROP INDEX IF EXISTS %I.uq_quarantine_epoch_log', v_schema);
    IF NOT EXISTS (SELECT 1 FROM witness_quarantine_records WHERE app_log_index IS NULL) THEN
      ALTER TABLE witness_quarantine_records
        ALTER COLUMN app_log_index SET NOT NULL,
        ADD CONSTRAINT uq_quarantine_epoch_log UNIQUE (cluster_id, epoch_id, app_log_index),
        ADD CONSTRAINT chk_quarantine_log_idx_pos CHECK (app_log_index >= 1);
    ELSE
      -- Forced destructive rollback: delete placeholder NULL-index rows so 009 NOT NULL constraint can be restored.
      DELETE FROM witness_quarantine_records WHERE app_log_index IS NULL;
      ALTER TABLE witness_quarantine_records
        ALTER COLUMN app_log_index SET NOT NULL,
        ADD CONSTRAINT uq_quarantine_epoch_log UNIQUE (cluster_id, epoch_id, app_log_index),
        ADD CONSTRAINT chk_quarantine_log_idx_pos CHECK (app_log_index >= 1);
    END IF;
  END IF;
  DROP FUNCTION IF EXISTS trg_witness_quarantine_records_monotonic_func();

  IF to_regclass(format('%I.witness_trusted_keys', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_trusted_keys_no_truncate ON witness_trusted_keys;
    DROP TRIGGER IF EXISTS trg_witness_trusted_keys_immutable ON witness_trusted_keys;
  END IF;
  DROP FUNCTION IF EXISTS trg_witness_trusted_keys_immutable_func();

  IF to_regclass(format('%I.witness_policies', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_policies_no_truncate ON witness_policies;
    DROP TRIGGER IF EXISTS trg_witness_policies_immutable ON witness_policies;
  END IF;
  DROP FUNCTION IF EXISTS trg_witness_policies_immutable_func();

  IF to_regclass(format('%I.witness_etcd_recovery_intents', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_no_truncate ON witness_etcd_recovery_intents;
    DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_z_evidence_immutable ON witness_etcd_recovery_intents;
  END IF;
  DROP FUNCTION IF EXISTS trg_witness_etcd_recovery_intents_z_evidence_immutable_func();

  IF to_regclass(format('%I.witness_accumulators', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_accumulators_fence_monotonic ON witness_accumulators;
    ALTER TABLE witness_accumulators
      DROP CONSTRAINT IF EXISTS chk_acc_fence_anchor_nonneg,
      DROP CONSTRAINT IF EXISTS chk_acc_fence_intent_nonempty,
      DROP COLUMN IF EXISTS recovery_fence_hold_anchor_seconds,
      DROP COLUMN IF EXISTS recovery_fence_intent_id;
  END IF;
  DROP FUNCTION IF EXISTS trg_witness_accumulators_fence_monotonic_func();

  IF to_regclass(format('%I.witness_recovery_execution_locks', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_no_truncate ON witness_recovery_execution_locks;
    DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_z_gate_b ON witness_recovery_execution_locks;
    DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_insert_gate_b ON witness_recovery_execution_locks;
    ALTER TABLE witness_recovery_execution_locks
      DROP CONSTRAINT IF EXISTS chk_rec_lock_v2_binding,
      DROP CONSTRAINT IF EXISTS chk_rec_lock_max_gen_range,
      DROP CONSTRAINT IF EXISTS chk_rec_lock_generation_range,
      DROP CONSTRAINT IF EXISTS chk_rec_lock_mode,
      DROP COLUMN IF EXISTS max_etcd_generation_seen,
      DROP COLUMN IF EXISTS active_op_auth_digest,
      DROP COLUMN IF EXISTS etcd_generation,
      DROP COLUMN IF EXISTS proposal_digest,
      DROP COLUMN IF EXISTS lock_mode;
  END IF;
  DROP FUNCTION IF EXISTS trg_witness_recovery_execution_locks_z_gate_b_func();
  DROP FUNCTION IF EXISTS trg_witness_recovery_execution_locks_insert_gate_b_func();
  DROP FUNCTION IF EXISTS witness_acquire_cluster_recovery_sync_lock(TEXT);

  DROP FUNCTION IF EXISTS trg_witness_gate_b_block_truncate_func();
END $$;

COMMIT;
