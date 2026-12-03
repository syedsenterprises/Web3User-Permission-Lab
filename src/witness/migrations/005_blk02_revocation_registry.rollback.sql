-- Web3User Permission Lab - BLK-02: Rollback Migration 005
-- Reverts witness_revoked_certificates and witness_revocation_state.
-- Protected against accidental destructive rollback when revocation records exist.

BEGIN TRANSACTION;

DO $$
DECLARE
    v_count BIGINT := 0;
    v_allow TEXT := current_setting('blk02.allow_destructive_rollback', true);
BEGIN
    IF to_regclass('public.witness_revoked_certificates') IS NOT NULL THEN
        SELECT COUNT(*) INTO v_count FROM witness_revoked_certificates;
        IF v_count > 0 AND COALESCE(v_allow, 'false') <> 'true' THEN
            RAISE EXCEPTION 'Rollback 005 aborted: witness_revoked_certificates contains % record(s). Set blk02.allow_destructive_rollback = true to force.', v_count;
        END IF;
    END IF;
END $$;

DROP TRIGGER IF EXISTS trg_witness_revoked_certs_no_truncate ON witness_revoked_certificates;
DROP TRIGGER IF EXISTS trg_witness_revoked_certs_immutable ON witness_revoked_certificates;
DROP FUNCTION IF EXISTS trg_witness_revoked_certs_immutable_func();
DROP TABLE IF EXISTS witness_revoked_certificates;

DROP TRIGGER IF EXISTS trg_witness_revocation_state_no_truncate ON witness_revocation_state;
DROP TRIGGER IF EXISTS trg_witness_revocation_state_no_delete ON witness_revocation_state;
DROP FUNCTION IF EXISTS trg_witness_revocation_state_no_delete_func();
DROP FUNCTION IF EXISTS trg_witness_revocation_block_truncate_func();
DROP TABLE IF EXISTS witness_revocation_state;

COMMIT;
