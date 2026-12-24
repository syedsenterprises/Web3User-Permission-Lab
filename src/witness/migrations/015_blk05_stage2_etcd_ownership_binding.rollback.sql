-- BLK-05 Gate B Stage 2A Migration 015 Rollback (Revision 6):
-- Unconditionally fail-closed whenever ANY Migration 015 durable evidence exists
-- (ZERO GUC bypass — ignores blk05.allow_destructive_rollback).
-- Restores Migration 014 / 011 schema cleanly in current_schema() when unused.

BEGIN;

DO $$
DECLARE
  v_schema TEXT := current_schema();
  v_reattest_cnt BIGINT := 0;
  v_attempt_cnt BIGINT := 0;
  v_pg_event_cnt BIGINT := 0;
  v_intent_015_cnt BIGINT := 0;
  v_lock_015_cnt BIGINT := 0;
  v_op_auth_015_cnt BIGINT := 0;
  v_epoch_015_cnt BIGINT := 0;
BEGIN
  IF to_regclass(format('%I.witness_recovery_provenance_reattestations', v_schema)) IS NOT NULL THEN
    SELECT COUNT(*) INTO v_reattest_cnt FROM witness_recovery_provenance_reattestations;
  END IF;

  IF to_regclass(format('%I.witness_recovery_attempt_events', v_schema)) IS NOT NULL THEN
    SELECT COUNT(*) INTO v_attempt_cnt FROM witness_recovery_attempt_events;
  END IF;

  IF to_regclass(format('%I.witness_recovery_lock_pg_events', v_schema)) IS NOT NULL THEN
    SELECT COUNT(*) INTO v_pg_event_cnt FROM witness_recovery_lock_pg_events;
  END IF;

  IF to_regclass(format('%I.witness_etcd_recovery_intents', v_schema)) IS NOT NULL
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
       WHERE table_schema = v_schema
         AND table_name = 'witness_etcd_recovery_intents'
         AND column_name = 'approver_expires_at_seconds'
     ) THEN
    SELECT COUNT(*) INTO v_intent_015_cnt
    FROM witness_etcd_recovery_intents
    WHERE status IN ('PROVENANCE_HOLD', 'SUPERSEDED_FORWARD_RECOVERY')
       OR approver_expires_at_seconds IS NOT NULL
       OR provenance_hold_reason IS NOT NULL
       OR provenance_hold_from_status IS NOT NULL
       OR provenance_held_at_seconds IS NOT NULL
       OR hold_entered_version IS NOT NULL
       OR supersedes_intent_id IS NOT NULL
       OR supersession_operator_id IS NOT NULL
       OR supersession_key_fingerprint IS NOT NULL
       OR supersession_signature_hex IS NOT NULL
       OR supersession_reason IS NOT NULL
       OR superseded_at_seconds IS NOT NULL;
  END IF;

  IF to_regclass(format('%I.witness_recovery_execution_locks', v_schema)) IS NOT NULL
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
       WHERE table_schema = v_schema
         AND table_name = 'witness_recovery_execution_locks'
         AND column_name = 'etcd_lease_id'
     ) THEN
    SELECT COUNT(*) INTO v_lock_015_cnt
    FROM witness_recovery_execution_locks
    WHERE etcd_lease_id IS NOT NULL
       OR etcd_lease_ttl_seconds IS NOT NULL
       OR etcd_lease_granted_at_seconds IS NOT NULL
       OR pg_lease_window_seconds IS NOT NULL;
  END IF;

  IF to_regclass(format('%I.witness_recovery_op_auth_consumptions', v_schema)) IS NOT NULL
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
       WHERE table_schema = v_schema
         AND table_name = 'witness_recovery_op_auth_consumptions'
         AND column_name = 'etcd_lease_id'
     ) THEN
    SELECT COUNT(*) INTO v_op_auth_015_cnt
    FROM witness_recovery_op_auth_consumptions
    WHERE etcd_lease_id IS NOT NULL
       OR op_auth_signature_hex IS NOT NULL
       OR verifier_session_user IS NOT NULL
       OR revocation_revision_checked IS NOT NULL
       OR max_execution_deadline_seconds IS NOT NULL;
  END IF;

  IF to_regclass(format('%I.witness_epochs', v_schema)) IS NOT NULL
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
       WHERE table_schema = v_schema
         AND table_name = 'witness_epochs'
         AND column_name = 'cluster_id'
     ) THEN
    SELECT COUNT(*) INTO v_epoch_015_cnt
    FROM witness_epochs
    WHERE cluster_id IS NOT NULL;
  END IF;

  IF v_reattest_cnt > 0
     OR v_attempt_cnt > 0
     OR v_pg_event_cnt > 0
     OR v_intent_015_cnt > 0
     OR v_lock_015_cnt > 0
     OR v_op_auth_015_cnt > 0
     OR v_epoch_015_cnt > 0 THEN
    RAISE EXCEPTION
      'ROLLBACK_PROHIBITED_IMMUTABLE_EVIDENCE: Refusing Migration 015 rollback while provenance re-attestations (%), attempt events (%), PG lock events (%), Stage 2 intents (%), Stage 2 locks (%), Stage 2 OpAuth consumptions (%), or epoch cluster bindings (%) exist',
      v_reattest_cnt, v_attempt_cnt, v_pg_event_cnt, v_intent_015_cnt, v_lock_015_cnt, v_op_auth_015_cnt, v_epoch_015_cnt;
  END IF;
END $$;

DO $$
DECLARE
  v_schema TEXT := current_schema();
BEGIN
  -- 1. Drop provenance reattestations table & functions
  IF to_regclass(format('%I.witness_recovery_provenance_reattestations', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_prov_reattest_no_truncate ON witness_recovery_provenance_reattestations;
    DROP TRIGGER IF EXISTS trg_witness_prov_reattest_immutable ON witness_recovery_provenance_reattestations;
    DROP TRIGGER IF EXISTS trg_witness_prov_reattest_dormant_gate ON witness_recovery_provenance_reattestations;
    DROP TABLE IF EXISTS witness_recovery_provenance_reattestations;
  END IF;
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_prov_reattest_immutable_func()', v_schema);
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_prov_reattest_dormant_gate_func()', v_schema);

  -- 2. Drop attempt events table & functions
  IF to_regclass(format('%I.witness_recovery_attempt_events', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_attempt_events_no_truncate ON witness_recovery_attempt_events;
    DROP TRIGGER IF EXISTS trg_witness_attempt_events_immutable ON witness_recovery_attempt_events;
    DROP TRIGGER IF EXISTS trg_witness_attempt_events_stage2_dormant ON witness_recovery_attempt_events;
    EXECUTE format('DROP INDEX IF EXISTS %I.uq_attempt_events_idempotency', v_schema);
    EXECUTE format('DROP INDEX IF EXISTS %I.idx_rec_attempt_events_intent', v_schema);
    DROP TABLE IF EXISTS witness_recovery_attempt_events;
  END IF;
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_attempt_events_immutable_func()', v_schema);
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_attempt_events_stage2_dormant_func()', v_schema);

  -- 3. Drop lock trigger & PG lock events table & functions
  IF to_regclass(format('%I.witness_recovery_execution_locks', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_z_pg_events ON witness_recovery_execution_locks;
  END IF;
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_recovery_execution_locks_z_pg_events_func()', v_schema);

  IF to_regclass(format('%I.witness_recovery_lock_pg_events', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_recovery_lock_pg_events_no_truncate ON witness_recovery_lock_pg_events;
    DROP TRIGGER IF EXISTS trg_witness_recovery_lock_pg_events_immutable ON witness_recovery_lock_pg_events;
    DROP TRIGGER IF EXISTS trg_witness_recovery_lock_pg_events_guard ON witness_recovery_lock_pg_events;
    EXECUTE format('DROP INDEX IF EXISTS %I.idx_rec_lock_pg_events_cluster', v_schema);
    DROP TABLE IF EXISTS witness_recovery_lock_pg_events;
  END IF;
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_recovery_lock_pg_events_immutable_func()', v_schema);
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_recovery_lock_pg_events_guard_func()', v_schema);

  -- 4. Restore witness_etcd_recovery_intents only if 015 columns exist
  IF to_regclass(format('%I.witness_etcd_recovery_intents', v_schema)) IS NOT NULL
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
       WHERE table_schema = v_schema
         AND table_name = 'witness_etcd_recovery_intents'
         AND column_name = 'approver_expires_at_seconds'
     ) THEN
    DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_insert_stage2_dormant ON witness_etcd_recovery_intents;
    EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_etcd_recovery_intents_insert_stage2_dormant_func()', v_schema);

    EXECUTE format('DROP INDEX IF EXISTS %I.uq_witness_intents_supersedes', v_schema);
    EXECUTE format('DROP INDEX IF EXISTS %I.uq_witness_etcd_recovery_active_cluster', v_schema);

    ALTER TABLE witness_etcd_recovery_intents
      DROP CONSTRAINT IF EXISTS chk_reseed_supersedes_self,
      DROP CONSTRAINT IF EXISTS chk_reseed_supersession_fields,
      DROP CONSTRAINT IF EXISTS chk_reseed_provenance_hold_fields,
      DROP CONSTRAINT IF EXISTS fk_reseed_supersedes_intent,
      DROP COLUMN IF EXISTS superseded_at_seconds,
      DROP COLUMN IF EXISTS supersession_reason,
      DROP COLUMN IF EXISTS supersession_signature_hex,
      DROP COLUMN IF EXISTS supersession_key_fingerprint,
      DROP COLUMN IF EXISTS supersession_operator_id,
      DROP COLUMN IF EXISTS supersedes_intent_id,
      DROP COLUMN IF EXISTS hold_entered_version,
      DROP COLUMN IF EXISTS provenance_held_at_seconds,
      DROP COLUMN IF EXISTS provenance_hold_from_status,
      DROP COLUMN IF EXISTS provenance_hold_reason,
      DROP COLUMN IF EXISTS approver_expires_at_seconds;

    ALTER TABLE witness_etcd_recovery_intents
      DROP CONSTRAINT IF EXISTS chk_reseed_status,
      ADD CONSTRAINT chk_reseed_status CHECK (
        status IN (
          'PROPOSED',
          'APPROVED',
          'ETCD_SEEDED',
          'PG_PROJECTED',
          'CHECKPOINT_ADVANCED',
          'COMPLETED',
          'ABORTED'
        )
      ),
      DROP CONSTRAINT IF EXISTS chk_reseed_approval_state,
      ADD CONSTRAINT chk_reseed_approval_state CHECK (
        (status IN ('PROPOSED', 'ABORTED') AND
          approver_operator_id IS NULL AND approver_key_fingerprint IS NULL AND
          approver_signature_hex IS NULL AND approval_digest IS NULL AND approved_at_seconds IS NULL)
        OR
        (status IN ('APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'COMPLETED', 'ABORTED') AND
          approver_operator_id IS NOT NULL AND length(trim(approver_operator_id)) > 0 AND
          approver_key_fingerprint ~ '^[0-9a-f]{64}$' AND
          approver_signature_hex ~ '^[0-9a-f]{128}$' AND
          approval_digest ~ '^[0-9a-f]{64}$' AND
          approved_at_seconds IS NOT NULL AND approved_at_seconds >= proposed_at_seconds)
      ),
      DROP CONSTRAINT IF EXISTS chk_reseed_etcd_seeded_evidence,
      ADD CONSTRAINT chk_reseed_etcd_seeded_evidence CHECK (
        (status IN ('PROPOSED', 'APPROVED', 'ABORTED') AND etcd_seeded_evidence IS NULL AND etcd_seeded_at_seconds IS NULL)
        OR
        (status IN ('ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'COMPLETED') AND
          etcd_seeded_evidence IS NOT NULL AND etcd_seeded_at_seconds IS NOT NULL)
      ),
      DROP CONSTRAINT IF EXISTS chk_reseed_pg_projected_evidence,
      ADD CONSTRAINT chk_reseed_pg_projected_evidence CHECK (
        (status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'ABORTED') AND pg_projected_evidence IS NULL AND pg_projected_at_seconds IS NULL)
        OR
        (status IN ('PG_PROJECTED', 'CHECKPOINT_ADVANCED', 'COMPLETED') AND
          pg_projected_evidence IS NOT NULL AND pg_projected_at_seconds IS NOT NULL)
      ),
      DROP CONSTRAINT IF EXISTS chk_reseed_checkpoint_evidence,
      ADD CONSTRAINT chk_reseed_checkpoint_evidence CHECK (
        (status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'ABORTED') AND checkpoint_advanced_evidence IS NULL AND checkpoint_advanced_at_seconds IS NULL)
        OR
        (status IN ('CHECKPOINT_ADVANCED', 'COMPLETED') AND
          checkpoint_advanced_evidence IS NOT NULL AND checkpoint_advanced_at_seconds IS NOT NULL)
      );

    CREATE UNIQUE INDEX uq_witness_etcd_recovery_active_cluster
      ON witness_etcd_recovery_intents (cluster_id)
      WHERE status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED', 'CHECKPOINT_ADVANCED');

    -- Restore Migration 011 transition trigger verbatim (014's z_evidence_immutable stays intact)
    CREATE OR REPLACE FUNCTION trg_witness_etcd_recovery_intents_transition_func()
    RETURNS TRIGGER AS $fn$
    BEGIN
      IF OLD.status IN ('COMPLETED', 'ABORTED') THEN
        RAISE EXCEPTION 'Terminal recovery intent % (%) cannot be modified or reopened', OLD.intent_id, OLD.status;
      END IF;

      IF NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'Recovery intent % version conflict: expected %, got %', OLD.intent_id, OLD.version + 1, NEW.version;
      END IF;

      IF NEW.intent_id <> OLD.intent_id OR
         NEW.cluster_id <> OLD.cluster_id OR
         NEW.expected_etcd_cluster_id <> OLD.expected_etcd_cluster_id OR
         NEW.source_epoch_id <> OLD.source_epoch_id OR
         NEW.target_epoch_id <> OLD.target_epoch_id OR
         NEW.source_epoch_height <> OLD.source_epoch_height OR
         NEW.target_epoch_height <> OLD.target_epoch_height OR
         NEW.operation_type <> OLD.operation_type OR
         NEW.recovery_checkpoint_digest <> OLD.recovery_checkpoint_digest OR
         NEW.recovery_manifest_digest IS DISTINCT FROM OLD.recovery_manifest_digest OR
         NEW.proposed_app_log_index <> OLD.proposed_app_log_index OR
         NEW.proposed_chain_head_hash <> OLD.proposed_chain_head_hash OR
         NEW.proposal_digest <> OLD.proposal_digest OR
         NEW.proposer_operator_id <> OLD.proposer_operator_id OR
         NEW.proposer_key_fingerprint <> OLD.proposer_key_fingerprint OR
         NEW.proposer_signature_hex <> OLD.proposer_signature_hex OR
         NEW.proposed_at_seconds <> OLD.proposed_at_seconds OR
         NEW.expires_at_seconds <> OLD.expires_at_seconds THEN
        RAISE EXCEPTION 'Immutable proposal fields on recovery intent % cannot be modified', OLD.intent_id;
      END IF;

      IF NOT (
        (OLD.status = 'PROPOSED' AND NEW.status IN ('APPROVED', 'ABORTED')) OR
        (OLD.status = 'APPROVED' AND NEW.status IN ('ETCD_SEEDED', 'ABORTED')) OR
        (OLD.status = 'ETCD_SEEDED' AND NEW.status = 'PG_PROJECTED') OR
        (OLD.status = 'PG_PROJECTED' AND NEW.status = 'CHECKPOINT_ADVANCED') OR
        (OLD.status = 'CHECKPOINT_ADVANCED' AND NEW.status = 'COMPLETED')
      ) THEN
        RAISE EXCEPTION 'Invalid recovery intent transition: % -> %', OLD.status, NEW.status;
      END IF;

      IF OLD.approver_operator_id IS NOT NULL AND (
         NEW.approver_operator_id IS DISTINCT FROM OLD.approver_operator_id OR
         NEW.approver_key_fingerprint IS DISTINCT FROM OLD.approver_key_fingerprint OR
         NEW.approver_signature_hex IS DISTINCT FROM OLD.approver_signature_hex OR
         NEW.approval_digest IS DISTINCT FROM OLD.approval_digest OR
         NEW.approved_at_seconds IS DISTINCT FROM OLD.approved_at_seconds
      ) THEN
        RAISE EXCEPTION 'Approval metadata on recovery intent % is immutable once recorded', OLD.intent_id;
      END IF;

      RETURN NEW;
    END;
    $fn$ LANGUAGE plpgsql;

    DROP TRIGGER IF EXISTS trg_witness_etcd_recovery_intents_transition ON witness_etcd_recovery_intents;
    CREATE TRIGGER trg_witness_etcd_recovery_intents_transition
    BEFORE UPDATE ON witness_etcd_recovery_intents
    FOR EACH ROW EXECUTE FUNCTION trg_witness_etcd_recovery_intents_transition_func();
  END IF;

  -- 5. Roll back witness_recovery_op_auth_consumptions 015 additions
  IF to_regclass(format('%I.witness_recovery_op_auth_consumptions', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_op_auth_cons_stage2_dormant ON witness_recovery_op_auth_consumptions;
    ALTER TABLE witness_recovery_op_auth_consumptions
      DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_stage2_bundle,
      DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_exec_deadline,
      DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_rev_nonneg,
      DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_verifier_nonempty,
      DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_sig_hex,
      DROP CONSTRAINT IF EXISTS chk_op_auth_cons_015_lease_nonempty,
      DROP COLUMN IF EXISTS max_execution_deadline_seconds,
      DROP COLUMN IF EXISTS revocation_revision_checked,
      DROP COLUMN IF EXISTS verifier_session_user,
      DROP COLUMN IF EXISTS op_auth_signature_hex,
      DROP COLUMN IF EXISTS etcd_lease_id;
  END IF;
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_op_auth_cons_stage2_dormant_func()', v_schema);

  -- 6. Roll back witness_recovery_execution_locks 015 additions
  IF to_regclass(format('%I.witness_recovery_execution_locks', v_schema)) IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_zz_stage2_dormant ON witness_recovery_execution_locks;
    DROP TRIGGER IF EXISTS trg_witness_recovery_execution_locks_insert_z_stage2_dormant ON witness_recovery_execution_locks;
    ALTER TABLE witness_recovery_execution_locks
      DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_bundle,
      DROP CONSTRAINT IF EXISTS chk_rec_lock_015_pg_window_pos,
      DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_granted_nonneg,
      DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_ttl_pos,
      DROP CONSTRAINT IF EXISTS chk_rec_lock_015_lease_id_nonempty,
      DROP COLUMN IF EXISTS pg_lease_window_seconds,
      DROP COLUMN IF EXISTS etcd_lease_granted_at_seconds,
      DROP COLUMN IF EXISTS etcd_lease_ttl_seconds,
      DROP COLUMN IF EXISTS etcd_lease_id;
  END IF;
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_recovery_execution_locks_zz_stage2_dormant_func()', v_schema);
  EXECUTE format('DROP FUNCTION IF EXISTS %I.trg_witness_recovery_execution_locks_insert_z_stage2_dormant_func()', v_schema);

  -- 7. Roll back witness_epochs 015 addition
  IF to_regclass(format('%I.witness_epochs', v_schema)) IS NOT NULL THEN
    ALTER TABLE witness_epochs
      DROP CONSTRAINT IF EXISTS chk_epochs_cluster_id_nonempty,
      DROP COLUMN IF EXISTS cluster_id;
  END IF;

  -- 8. Drop canonical hex64 CSV helper function last (no dependents remain)
  EXECUTE format('DROP FUNCTION IF EXISTS %I.witness_is_canonical_hex64_csv(TEXT)', v_schema);
END $$;

COMMIT;
