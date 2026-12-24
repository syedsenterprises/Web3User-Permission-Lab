-- BLK-05 Phase 4D-1 Migration 010:
-- Bind witness_raft_state to the authoritative uint64 etcd cluster ID (Idempotent).

BEGIN;

ALTER TABLE witness_raft_state
  ADD COLUMN IF NOT EXISTS etcd_cluster_id VARCHAR(32) NULL;

ALTER TABLE witness_raft_state
  DROP CONSTRAINT IF EXISTS chk_raft_state_etcd_cluster_id,
  ADD CONSTRAINT chk_raft_state_etcd_cluster_id
    CHECK (etcd_cluster_id IS NULL OR etcd_cluster_id ~ '^[1-9][0-9]{0,19}$');

COMMIT;
