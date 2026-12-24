-- BLK-05 Phase 4D-3B Migration 012 Rollback:
-- Guarded rollback: aborts if any lock history exists in witness_recovery_execution_locks.

BEGIN;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'witness_recovery_execution_locks'
  ) THEN
    IF EXISTS (SELECT 1 FROM witness_recovery_execution_locks) THEN
      RAISE EXCEPTION 'Refusing to roll back Migration 012: witness_recovery_execution_locks contains durable fencing-token history';
    END IF;
  END IF;
END $$;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_monotonic ON witness_recovery_execution_locks;
DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_no_delete ON witness_recovery_execution_locks;
DROP FUNCTION IF EXISTS trg_witness_recovery_execution_locks_monotonic_func();
DROP FUNCTION IF EXISTS trg_witness_recovery_execution_locks_no_delete_func();
DROP TABLE IF EXISTS witness_recovery_execution_locks;

COMMIT;
