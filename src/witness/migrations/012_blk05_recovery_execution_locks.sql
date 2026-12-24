-- BLK-05 Phase 4D-3B Migration 012:
-- Distributed Recovery Execution Lock with Monotonic Fencing Tokens (Idempotent).

BEGIN;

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

CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_no_delete_func()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'witness_recovery_execution_locks rows cannot be deleted to preserve monotonic fencing_token history';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_no_delete ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_no_delete
BEFORE DELETE ON witness_recovery_execution_locks
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_execution_locks_no_delete_func();

CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_monotonic_func()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.cluster_id <> OLD.cluster_id THEN
    RAISE EXCEPTION 'Recovery execution lock cluster_id cannot be changed';
  END IF;

  IF NEW.lease_version <> OLD.lease_version + 1 THEN
    RAISE EXCEPTION 'Recovery execution lock lease_version conflict for %: expected %, got %',
      OLD.cluster_id, OLD.lease_version + 1, NEW.lease_version;
  END IF;

  IF NEW.fencing_token < OLD.fencing_token THEN
    RAISE EXCEPTION 'Recovery execution lock fencing_token cannot decrease for % (% < %)',
      OLD.cluster_id, NEW.fencing_token, OLD.fencing_token;
  END IF;

  -- Acquiring from released state or superseding an existing lease must increment fencing_token by 1
  IF NEW.owner_id IS NOT NULL AND (OLD.owner_id IS NULL OR NEW.fencing_token <> OLD.fencing_token) THEN
    IF NEW.fencing_token <> OLD.fencing_token + 1 THEN
      RAISE EXCEPTION 'Recovery execution lock acquisition must increment fencing_token by 1 for % (expected %, got %)',
        OLD.cluster_id, OLD.fencing_token + 1, NEW.fencing_token;
    END IF;
  END IF;

  -- Renewing an active lease keeps fencing_token, owner_id, intent_id, lock_id unchanged
  IF OLD.owner_id IS NOT NULL AND NEW.owner_id IS NOT NULL AND NEW.fencing_token = OLD.fencing_token THEN
    IF NEW.owner_id <> OLD.owner_id OR NEW.intent_id <> OLD.intent_id OR NEW.lock_id <> OLD.lock_id THEN
      RAISE EXCEPTION 'Recovery execution lock renewal cannot change owner, intent, or lock_id without incrementing fencing_token';
    END IF;
  END IF;

  -- Releasing an active lease must preserve fencing_token
  IF OLD.owner_id IS NOT NULL AND NEW.owner_id IS NULL THEN
    IF NEW.fencing_token <> OLD.fencing_token THEN
      RAISE EXCEPTION 'Recovery execution lock release must preserve fencing_token for %', OLD.cluster_id;
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_monotonic ON witness_recovery_execution_locks;
CREATE TRIGGER trg_witness_recovery_execution_locks_monotonic
BEFORE UPDATE ON witness_recovery_execution_locks
FOR EACH ROW EXECUTE FUNCTION trg_witness_recovery_execution_locks_monotonic_func();

COMMIT;
