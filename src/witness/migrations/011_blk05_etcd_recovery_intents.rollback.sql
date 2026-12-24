-- BLK-05 Phase 4D-2 Migration 011 Rollback:
-- Guarded rollback: aborts if any durable recovery intent audit records exist unless explicitly empty.

BEGIN;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'witness_etcd_recovery_intents'
  ) THEN
    IF EXISTS (SELECT 1 FROM witness_etcd_recovery_intents) THEN
      RAISE EXCEPTION 'Refusing to roll back Migration 011: witness_etcd_recovery_intents contains durable audit records';
    END IF;
  END IF;
END $$;

DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_transition ON witness_etcd_recovery_intents;
DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_no_delete ON witness_etcd_recovery_intents;
DROP FUNCTION IF EXISTS trg_witness_etcd_recovery_intents_transition_func();
DROP FUNCTION IF EXISTS trg_witness_etcd_recovery_intents_no_delete_func();
DROP INDEX IF EXISTS idx_witness_etcd_recovery_cluster_status;
DROP INDEX IF EXISTS uq_witness_etcd_recovery_active_cluster;
DROP TABLE IF EXISTS witness_etcd_recovery_intents;

COMMIT;
