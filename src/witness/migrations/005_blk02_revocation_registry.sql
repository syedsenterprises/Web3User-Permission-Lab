-- Web3User Permission Lab - BLK-02: Durable Certificate Revocation Registry
-- Migration 005: Authoritative Revocation State, Serialized Revision Counter & Append-Only Revocations
-- Idempotent, reversible, fail-closed schema migration.

BEGIN TRANSACTION;

-- ============================================================================
-- 1. Singleton Authoritative Revision Counter (witness_revocation_state)
-- ============================================================================
-- Guarantees gap-free, commit-ordered monotonic revision allocation via
-- SELECT ... FOR UPDATE on id = 1 before inserting into witness_revoked_certificates.

CREATE TABLE IF NOT EXISTS witness_revocation_state (
    id SMALLINT PRIMARY KEY DEFAULT 1,
    current_revision BIGINT NOT NULL DEFAULT 0,
    updated_at_seconds BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT,
    CONSTRAINT chk_revocation_state_singleton CHECK (id = 1),
    CONSTRAINT chk_revocation_state_non_negative CHECK (current_revision >= 0)
);

INSERT INTO witness_revocation_state (id, current_revision)
VALUES (1, 0)
ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION trg_witness_revocation_state_no_delete_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'witness_revocation_state singleton row cannot be deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_revocation_state_no_delete ON witness_revocation_state;
CREATE TRIGGER trg_witness_revocation_state_no_delete
BEFORE DELETE ON witness_revocation_state
FOR EACH ROW EXECUTE FUNCTION trg_witness_revocation_state_no_delete_func();

CREATE OR REPLACE FUNCTION trg_witness_revocation_block_truncate_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'TRUNCATE is strictly prohibited on witness revocation tables';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_revocation_state_no_truncate ON witness_revocation_state;
CREATE TRIGGER trg_witness_revocation_state_no_truncate
BEFORE TRUNCATE ON witness_revocation_state
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_revocation_block_truncate_func();

-- ============================================================================
-- 2. Append-Only Revoked Certificates Registry (witness_revoked_certificates)
-- ============================================================================
-- Conservative non-destructive retention: expired certificate revocation
-- records are retained permanently so serial reuse or clock skew can never
-- restore authorization for a revoked or expired certificate.

CREATE TABLE IF NOT EXISTS witness_revoked_certificates (
    serial_hex VARCHAR(64) PRIMARY KEY,
    revocation_revision BIGINT NOT NULL,
    reason VARCHAR(128) NOT NULL,
    revoked_by VARCHAR(128) NOT NULL,
    revoked_at_seconds BIGINT NOT NULL,
    expires_at_seconds BIGINT NULL,
    metadata JSONB NULL,
    CONSTRAINT uq_revoked_certs_revision UNIQUE (revocation_revision),
    CONSTRAINT chk_revoked_certs_revision_pos CHECK (revocation_revision >= 1),
    CONSTRAINT chk_revoked_certs_serial_nonempty CHECK (LENGTH(TRIM(serial_hex)) > 0),
    CONSTRAINT chk_revoked_certs_serial_canonical CHECK (serial_hex ~ '^(0|[1-9a-f][0-9a-f]{0,63})$'),
    CONSTRAINT chk_revoked_certs_revoked_at_nonneg CHECK (revoked_at_seconds >= 0),
    CONSTRAINT chk_revoked_certs_expires_nonneg CHECK (expires_at_seconds IS NULL OR expires_at_seconds >= 0)
);

CREATE INDEX IF NOT EXISTS idx_revoked_certs_revision
ON witness_revoked_certificates (revocation_revision ASC);

CREATE INDEX IF NOT EXISTS idx_revoked_certs_revoked_at
ON witness_revoked_certificates (revoked_at_seconds DESC);

-- Immutability triggers: revocations cannot be updated, deleted, or truncated.
CREATE OR REPLACE FUNCTION trg_witness_revoked_certs_immutable_func()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'witness_revoked_certificates is append-only and cannot be updated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_witness_revoked_certs_immutable ON witness_revoked_certificates;
CREATE TRIGGER trg_witness_revoked_certs_immutable
BEFORE UPDATE OR DELETE ON witness_revoked_certificates
FOR EACH ROW EXECUTE FUNCTION trg_witness_revoked_certs_immutable_func();

DROP TRIGGER IF EXISTS trg_witness_revoked_certs_no_truncate ON witness_revoked_certificates;
CREATE TRIGGER trg_witness_revoked_certs_no_truncate
BEFORE TRUNCATE ON witness_revoked_certificates
FOR EACH STATEMENT EXECUTE FUNCTION trg_witness_revocation_block_truncate_func();

-- ============================================================================
-- 3. Runtime Grants Reference for web3user_app
-- ============================================================================
-- GRANT SELECT, INSERT, UPDATE ON witness_revocation_state TO web3user_app;
-- GRANT SELECT, INSERT ON witness_revoked_certificates TO web3user_app;

COMMIT;
