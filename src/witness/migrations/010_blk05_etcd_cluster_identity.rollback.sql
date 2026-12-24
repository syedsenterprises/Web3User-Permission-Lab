-- BLK-05 Phase 4D-1 Migration 010 Rollback:
-- Removes etcd_cluster_id column and constraint from witness_raft_state.

BEGIN;

ALTER TABLE witness_raft_state
  DROP CONSTRAINT IF EXISTS chk_raft_state_etcd_cluster_id,
  DROP COLUMN IF EXISTS etcd_cluster_id;

COMMIT;
