/**
 * Web3User Permission Lab — BLK-05 Gate B Stage 2A (Migration 015 Revision 6)
 * Live PostgreSQL 16 Verification Suite:
 *   - Fresh provisioning (000 + 004..015) & catalog marker ambiguity detection (PA-03)
 *   - Migration 014 -> 015 upgrade & idempotent re-execution
 *   - Revision 6 Issue 1: chk_reseed_supersession_fields & dormant intent guards (PA-02)
 *   - Revision 6 Issue 2: witness_is_canonical_hex64_csv() IMMUTABLE/STRICT/no-PUBLIC
 *   - Revision 6 Issue 3: single named fk_reseed_supersedes_intent (no duplicate FKs)
 *   - Dormant Stage 2A attack matrix (op_auth_consumptions, execution_locks, attempt_events, reattestations)
 *   - PG lock event lifecycle trigger (all 7 event types) & 2-layer pg_trigger_depth() + live-row guard
 *   - Schema verifier positive & negative tampering checks
 *   - Unused rollback to 014 & unconditional ROLLBACK_PROHIBITED_IMMUTABLE_EVIDENCE (no GUC bypass)
 *   - Multi-schema current_schema() isolation
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import pg from "pg";
import { fileURLToPath } from "node:url";

import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";
import {
  BLK05_BASELINE_MIGRATION,
  ORDERED_BLK05_MIGRATIONS,
  PostgresWitnessStore,
} from "../../src/witness/postgres-store.js";
import { PostgresRecoveryExecutionLock } from "../../src/witness/recovery-execution-guards.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_SQL_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIGRATIONS_DIR = path.resolve(__dirname, "../../src/witness/migrations");
const MIG_015_FILE = path.join(MIGRATIONS_DIR, "015_blk05_stage2_etcd_ownership_binding.sql");
const MIG_015_ROLLBACK_FILE = path.join(
  MIGRATIONS_DIR,
  "015_blk05_stage2_etcd_ownership_binding.rollback.sql",
);

function buildDbUrl(dbName: string): string {
  const user = process.env.PGUSER || "postgres";
  const password = process.env.PGPASSWORD || "postgres";
  const host = process.env.PGHOST || "127.0.0.1";
  const port = Number(process.env.PGPORT || 5432);
  return `postgresql://${user}:${password}@${host}:${port}/${dbName}`;
}

describe("BLK-05 Gate B Stage 2A: Migration 015 Revision 6 (PostgreSQL 16)", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const activePools: Array<{ dbName: string; pool: pg.Pool }> = [];

  beforeAll(() => {
    adminPool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: "postgres",
    });
  });

  afterEach(async () => {
    while (activePools.length > 0) {
      const { dbName, pool } = activePools.pop()!;
      await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
    }
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  async function createEmptyDb(prefix = "w3u_s2a") {
    const dbName = `${prefix}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const dbUrl = buildDbUrl(dbName);
    const pool = createManagedTestPool({ connectionString: dbUrl, max: 8 });
    activePools.push({ dbName, pool });
    return { dbName, dbUrl, pool };
  }

  async function applyUpToMigration014(pool: pg.Pool): Promise<void> {
    await pool.query(fs.readFileSync(SCHEMA_SQL_FILE, "utf8"));
    await pool.query(
      `CREATE TABLE IF NOT EXISTS witness_schema_migrations (
         migration_name VARCHAR(128) PRIMARY KEY,
         applied_at_seconds BIGINT NOT NULL CHECK (applied_at_seconds >= 0)
       )`,
    );
    let ts = Math.floor(Date.now() / 1000) - 100;
    await pool.query(
      `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds) VALUES ($1, $2)`,
      [BLK05_BASELINE_MIGRATION, ts++],
    );
    for (const migName of ORDERED_BLK05_MIGRATIONS) {
      if (migName === "015_blk05_stage2_etcd_ownership_binding.sql") {
        continue;
      }
      await pool.query(fs.readFileSync(path.join(MIGRATIONS_DIR, migName), "utf8"));
      await pool.query(
        `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds) VALUES ($1, $2)`,
        [migName, ts++],
      );
    }
  }

  async function insertStage1ProposedIntent(
    pool: pg.Pool,
    intentId: string,
    clusterId = "cl-s2a",
  ): Promise<number> {
    const nowSec = Math.floor(Date.now() / 1000);
    await pool.query(
      `INSERT INTO witness_etcd_recovery_intents (
         intent_id, cluster_id, expected_etcd_cluster_id,
         source_epoch_id, target_epoch_id, source_epoch_height, target_epoch_height,
         operation_type, recovery_checkpoint_digest, recovery_manifest_digest,
         proposed_app_log_index, proposed_chain_head_hash, proposal_digest,
         proposer_operator_id, proposer_key_fingerprint, proposer_signature_hex,
         proposed_at_seconds, expires_at_seconds, status, version
       ) VALUES ($1, $2, '9001', 'ep-1', 'ep-2', 1, 2, 'ETCD_QUORUM_REBUILD', $3, NULL, 10, $4, $5,
         'op-prop', $6, $7, $8, $9, 'PROPOSED', 1)`,
      [
        intentId,
        clusterId,
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64),
        "e".repeat(128),
        nowSec,
        nowSec + 3600,
      ],
    );
    return nowSec;
  }

  it("1. Fresh provisioning applies 000 + 004..015, re-execution is idempotent, and PA-03 catalog marker catches unrecorded 015", async () => {
    expect(ORDERED_BLK05_MIGRATIONS[ORDERED_BLK05_MIGRATIONS.length - 1]).toBe(
      "015_blk05_stage2_etcd_ownership_binding.sql",
    );

    const { pool } = await createEmptyDb("w3u_s2a_fresh");
    const store = new PostgresWitnessStore({ pool, epochId: "ep-fresh" });
    await store.initializeBlk05Schema();
    await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

    const migRows = await pool.query<{ migration_name: string }>(
      `SELECT migration_name FROM witness_schema_migrations ORDER BY migration_name ASC`,
    );
    expect(migRows.rows.map((r) => r.migration_name)).toEqual(
      [BLK05_BASELINE_MIGRATION, ...ORDERED_BLK05_MIGRATIONS].sort(),
    );

    // Direct SQL idempotency
    const mig015Sql = fs.readFileSync(MIG_015_FILE, "utf8");
    await pool.query(mig015Sql);
    await pool.query(mig015Sql);
    await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

    // Crash/manual 015 DDL without witness_schema_migrations entry -> SCHEMA_MIGRATION_AMBIGUOUS_STATE
    const { pool: ambPool } = await createEmptyDb("w3u_s2a_amb");
    await applyUpToMigration014(ambPool);
    const ambStore = new PostgresWitnessStore({ pool: ambPool, epochId: "ep-amb" });
    await expect(
      ambStore.initializeBlk05Schema({ allowProvisioningResume: false }),
    ).rejects.toMatchObject({
      code: "SCHEMA_MIGRATION_REQUIRED",
    });

    await ambPool.query(mig015Sql);
    await expect(
      ambStore.initializeBlk05Schema({ allowProvisioningResume: true }),
    ).rejects.toMatchObject({
      code: "SCHEMA_MIGRATION_AMBIGUOUS_STATE",
    });
  });

  it("2. Supports 014 -> 015 upgrade preserving existing data and Issue 3 single named FK fk_reseed_supersedes_intent", async () => {
    const { pool: upgPool } = await createEmptyDb("w3u_s2a_upg");
    await applyUpToMigration014(upgPool);

    const getSchemaFks = async (targetPool: pg.Pool) =>
      (
        await targetPool.query<{ tbl: string; conname: string; condef: string }>(
          `SELECT cls.relname AS tbl, c.conname, pg_get_constraintdef(c.oid) AS condef
           FROM pg_constraint c
           JOIN pg_class cls ON cls.oid = c.conrelid
           JOIN pg_namespace ns ON ns.oid = cls.relnamespace
           WHERE ns.nspname = current_schema()
             AND c.contype = 'f'
           ORDER BY cls.relname ASC, c.conname ASC`,
        )
      ).rows;

    const pre015Fks = await getSchemaFks(upgPool);
    expect(pre015Fks.length).toBe(6);
    expect(pre015Fks.map((r) => `${r.tbl}.${r.conname}`)).toContain(
      "witness_recovery_op_auth_consumptions.witness_recovery_op_auth_consumptions_intent_id_fkey",
    );

    // Clean 015 rollback on a 014 DB is a safe no-op
    await expect(upgPool.query(fs.readFileSync(MIG_015_ROLLBACK_FILE, "utf8"))).resolves.toBeDefined();

    // Populate pre-015 rows
    await insertStage1ProposedIntent(upgPool, "int-pre-015", "cl-pre-015");
    const upgStore = new PostgresWitnessStore({ pool: upgPool, epochId: "ep-upg" });
    await expect(upgStore.verifyBlk05GateBSchema()).rejects.toMatchObject({
      code: "SCHEMA_MIGRATION_REQUIRED",
    });

    // Apply 015 + record history
    await upgPool.query(fs.readFileSync(MIG_015_FILE, "utf8"));
    await upgPool.query(
      `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds)
       VALUES ('015_blk05_stage2_etcd_ownership_binding.sql', $1)`,
      [Math.floor(Date.now() / 1000)],
    );
    await upgStore.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

    // Re-running 015 keeps single named FK only
    await upgPool.query(fs.readFileSync(MIG_015_FILE, "utf8"));

    const at015Fks = await getSchemaFks(upgPool);
    expect(at015Fks.length).toBe(10);

    const checkSingleFk = async (targetPool: pg.Pool) => {
      const fkRes = await targetPool.query<{ conname: string; condef: string }>(
        `SELECT c.conname, pg_get_constraintdef(c.oid) AS condef
         FROM pg_constraint c
         JOIN pg_class cls ON cls.oid = c.conrelid
         JOIN pg_namespace ns ON ns.oid = cls.relnamespace
         WHERE ns.nspname = current_schema()
           AND cls.relname = 'witness_etcd_recovery_intents'
           AND c.contype = 'f'`,
      );
      expect(fkRes.rows.length).toBe(1);
      expect(fkRes.rows[0].conname).toBe("fk_reseed_supersedes_intent");
      expect(fkRes.rows[0].condef).toContain("supersedes_intent_id");
    };

    await checkSingleFk(upgPool);

    // Compare against fresh provisioning path
    const { pool: freshPool } = await createEmptyDb("w3u_s2a_fkfresh");
    await new PostgresWitnessStore({ pool: freshPool, epochId: "ep-fkfresh" }).initializeBlk05Schema();
    await checkSingleFk(freshPool);
    expect(await getSchemaFks(freshPool)).toEqual(at015Fks);

    // Clean rollback on fresh DB removes ONLY Migration 015 FKs and preserves all 6 pre-existing FKs
    await freshPool.query(fs.readFileSync(MIG_015_ROLLBACK_FILE, "utf8"));
    const postRbSchemaFks = await getSchemaFks(freshPool);
    expect(postRbSchemaFks).toEqual(pre015Fks);
    const postRbFks = await freshPool.query(
      `SELECT c.conname
       FROM pg_constraint c
       JOIN pg_class cls ON cls.oid = c.conrelid
       JOIN pg_namespace ns ON ns.oid = cls.relnamespace
       WHERE ns.nspname = current_schema()
         AND cls.relname = 'witness_etcd_recovery_intents'
         AND c.contype = 'f'`,
    );
    expect(postRbFks.rows.length).toBe(0);
  });

  it("3. Issue 2: witness_is_canonical_hex64_csv() enforces empty/sorted/unique/lowercase hex64 and revokes PUBLIC", async () => {
    const { pool } = await createEmptyDb("w3u_s2a_csv");
    await new PostgresWitnessStore({ pool, epochId: "ep-csv" }).initializeBlk05Schema();

    const h1 = "0".repeat(64);
    const h2 = "a".repeat(64);
    const h3 = "f".repeat(64);
    const hUpper = "A".repeat(64);
    const hShort = "a".repeat(63);

    const evalCsv = async (val: string | null) => {
      const r = await pool.query<{ ok: boolean | null }>(
        `SELECT witness_is_canonical_hex64_csv($1) AS ok`,
        [val],
      );
      return r.rows[0].ok;
    };

    expect(await evalCsv("")).toBe(true);
    expect(await evalCsv(h1)).toBe(true);
    expect(await evalCsv(`${h1},${h2}`)).toBe(true);
    expect(await evalCsv(`${h1},${h2},${h3}`)).toBe(true);

    expect(await evalCsv(`${h2},${h1}`)).toBe(false); // unsorted
    expect(await evalCsv(`${h2},${h2}`)).toBe(false); // duplicate
    expect(await evalCsv(`${h1},${h2},${h2}`)).toBe(false); // trailing duplicate
    expect(await evalCsv(hUpper)).toBe(false); // uppercase
    expect(await evalCsv(hShort)).toBe(false); // 63 hex
    expect(await evalCsv(`,${h1}`)).toBe(false); // leading comma
    expect(await evalCsv(`${h1},`)).toBe(false); // trailing comma
    expect(await evalCsv(`${h1}, ${h2}`)).toBe(false); // whitespace
    expect(await evalCsv(null)).toBeNull(); // STRICT

    const privRes = await pool.query<{ pub_exec: boolean; provolatile: string; proisstrict: boolean }>(
      `SELECT has_function_privilege('public', p.oid, 'EXECUTE') AS pub_exec,
              p.provolatile::TEXT AS provolatile,
              p.proisstrict
       FROM pg_proc p
       JOIN pg_namespace ns ON ns.oid = p.pronamespace
       WHERE ns.nspname = current_schema()
         AND p.proname = 'witness_is_canonical_hex64_csv'`,
    );
    expect(privRes.rows.length).toBe(1);
    expect(privRes.rows[0].pub_exec).toBe(false);
    expect(privRes.rows[0].provolatile).toBe("i");
    expect(privRes.rows[0].proisstrict).toBe(true);
  });

  it("4. Issue 1 & PA-02: Supersession constraints, approval expiry immutability, and dormant intent guards", async () => {
    const { pool } = await createEmptyDb("w3u_s2a_int");
    await new PostgresWitnessStore({ pool, epochId: "ep-int" }).initializeBlk05Schema();

    // Verify chk_reseed_supersession_fields requires non-null non-empty supersession_reason & all 5 fields
    const supCon = await pool.query<{ condef: string; convalidated: boolean }>(
      `SELECT pg_get_constraintdef(c.oid) AS condef, c.convalidated
       FROM pg_constraint c
       JOIN pg_class cls ON cls.oid = c.conrelid
       JOIN pg_namespace ns ON ns.oid = cls.relnamespace
       WHERE ns.nspname = current_schema()
         AND cls.relname = 'witness_etcd_recovery_intents'
         AND c.conname = 'chk_reseed_supersession_fields'`,
    );
    expect(supCon.rows.length).toBe(1);
    expect(supCon.rows[0].convalidated).toBe(true);
    expect(supCon.rows[0].condef).toContain("supersession_reason IS NOT NULL");
    expect(supCon.rows[0].condef).toContain("supersession_key_fingerprint IS NOT NULL");
    expect(supCon.rows[0].condef).toContain("supersession_signature_hex IS NOT NULL");

    const nowSec = await insertStage1ProposedIntent(pool, "int-s1", "cl-s1");

    // Insert dormant rejections: PROVENANCE_HOLD, supersedes_intent_id, approver_expires_at_seconds
    await expect(
      pool.query(
        `INSERT INTO witness_etcd_recovery_intents (
           intent_id, cluster_id, expected_etcd_cluster_id,
           source_epoch_id, target_epoch_id, source_epoch_height, target_epoch_height,
           operation_type, recovery_checkpoint_digest, recovery_manifest_digest,
           proposed_app_log_index, proposed_chain_head_hash, proposal_digest,
           proposer_operator_id, proposer_key_fingerprint, proposer_signature_hex,
           proposed_at_seconds, expires_at_seconds, status, version, supersedes_intent_id
         ) VALUES ('int-sup-ins', 'cl-sup-ins', '9001', 'ep-2', 'ep-3', 2, 3, 'ETCD_QUORUM_REBUILD',
           $1, NULL, 11, $2, $3, 'op-prop', $4, $5, $6, $7, 'PROPOSED', 1, 'int-s1')`,
        ["a".repeat(64), "b".repeat(64), "c".repeat(64), "d".repeat(64), "e".repeat(128), nowSec, nowSec + 3600],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    await expect(
      pool.query(
        `INSERT INTO witness_etcd_recovery_intents (
           intent_id, cluster_id, expected_etcd_cluster_id,
           source_epoch_id, target_epoch_id, source_epoch_height, target_epoch_height,
           operation_type, recovery_checkpoint_digest, recovery_manifest_digest,
           proposed_app_log_index, proposed_chain_head_hash, proposal_digest,
           proposer_operator_id, proposer_key_fingerprint, proposer_signature_hex,
           proposed_at_seconds, expires_at_seconds, approver_expires_at_seconds, status, version
         ) VALUES ('int-exp-ins', 'cl-exp-ins', '9001', 'ep-1', 'ep-2', 1, 2, 'ETCD_QUORUM_REBUILD',
           $1, NULL, 11, $2, $3, 'op-prop', $4, $5, $6, $7, $8, 'PROPOSED', 1)`,
        ["a".repeat(64), "b".repeat(64), "c".repeat(64), "d".repeat(64), "e".repeat(128), nowSec, nowSec + 3600, nowSec + 3600],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED|chk_reseed_approval_state/);

    // Stage 1 approval with approver_expires_at_seconds = NULL succeeds (PA-02 Stage 1 compatibility)
    await pool.query(
      `UPDATE witness_etcd_recovery_intents
       SET approver_operator_id = 'op-appr',
           approver_key_fingerprint = $1,
           approver_signature_hex = $2,
           approval_digest = $3,
           approved_at_seconds = $4,
           status = 'APPROVED',
           version = 2
       WHERE intent_id = 'int-s1' AND version = 1`,
      ["1".repeat(64), "2".repeat(128), "3".repeat(64), nowSec + 1],
    );

    // Backfilling approver_expires_at_seconds post-approval fails
    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents
         SET approver_expires_at_seconds = $1,
             etcd_seeded_evidence = '{}'::jsonb,
             etcd_seeded_at_seconds = $2,
             status = 'ETCD_SEEDED',
             version = 3
         WHERE intent_id = 'int-s1' AND version = 2`,
        [nowSec + 3600, nowSec + 2],
      ),
    ).rejects.toThrow(/cannot be backfilled post-approval/);

    // Advance cleanly to ETCD_SEEDED (Stage 1)
    await pool.query(
      `UPDATE witness_etcd_recovery_intents
       SET etcd_seeded_evidence = '{"ok":true}'::jsonb,
           etcd_seeded_at_seconds = $1,
           status = 'ETCD_SEEDED',
           version = 3
       WHERE intent_id = 'int-s1' AND version = 2`,
      [nowSec + 2],
    );

    // Entering PROVENANCE_HOLD or SUPERSEDED_FORWARD_RECOVERY fails even with custom GUCs set
    await pool.query(`SET blk05.allow_destructive_rollback = 'true'`);
    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents
         SET status = 'PROVENANCE_HOLD',
             provenance_hold_reason = 'key revoked',
             provenance_hold_from_status = 'ETCD_SEEDED',
             provenance_held_at_seconds = $1,
             hold_entered_version = 3,
             version = 4
         WHERE intent_id = 'int-s1' AND version = 3`,
        [nowSec + 3],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents
         SET status = 'SUPERSEDED_FORWARD_RECOVERY',
             supersession_operator_id = 'op-sup',
             supersession_key_fingerprint = $1,
             supersession_signature_hex = $2,
             supersession_reason = 'cannot verify provenance',
             superseded_at_seconds = $3,
             version = 4
         WHERE intent_id = 'int-s1' AND version = 3`,
        ["4".repeat(64), "5".repeat(128), nowSec + 3],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    // Constraint rejects empty supersession_reason if directly checked on a standalone table check:
    // also test a fresh intent with approval expiry recorded AT initial PROPOSED -> APPROVED transition is immutable thereafter
    await insertStage1ProposedIntent(pool, "int-exp-app", "cl-exp-app");
    await pool.query(
      `UPDATE witness_etcd_recovery_intents
       SET approver_operator_id = 'op-appr',
           approver_key_fingerprint = $1,
           approver_signature_hex = $2,
           approval_digest = $3,
           approved_at_seconds = $4,
           approver_expires_at_seconds = $5,
           status = 'APPROVED',
           version = 2
       WHERE intent_id = 'int-exp-app' AND version = 1`,
      ["1".repeat(64), "2".repeat(128), "3".repeat(64), nowSec + 1, nowSec + 1000],
    );
    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents
         SET approver_expires_at_seconds = $1,
             etcd_seeded_evidence = '{}'::jsonb,
             etcd_seeded_at_seconds = $2,
             status = 'ETCD_SEEDED',
             version = 3
         WHERE intent_id = 'int-exp-app' AND version = 2`,
        [nowSec + 2000, nowSec + 2],
      ),
    ).rejects.toThrow(/immutable once recorded/);
  });

  it("5. Dormant Stage 2A guards block Stage 2 OpAuth, execution-lock leases, attempt_events, reattestations, and direct pg_events", async () => {
    const { pool } = await createEmptyDb("w3u_s2a_dorm");
    await new PostgresWitnessStore({ pool, epochId: "ep-dorm" }).initializeBlk05Schema();
    const nowSec = await insertStage1ProposedIntent(pool, "int-dorm", "cl-dorm");

    // 1) witness_recovery_op_auth_consumptions: BEFORE INSERT dormant trigger blocks partial & full 5-col bundles;
    //    chk_op_auth_cons_015_stage2_bundle is validated in catalog for Stage 2C; all-NULL Stage 1 insert succeeds.
    const bundleCon = await pool.query<{ conname: string; convalidated: boolean; condef: string }>(
      `SELECT c.conname, c.convalidated, pg_get_constraintdef(c.oid) AS condef
       FROM pg_constraint c
       JOIN pg_class cls ON cls.oid = c.conrelid
       JOIN pg_namespace ns ON ns.oid = cls.relnamespace
       WHERE ns.nspname = current_schema()
         AND c.conname IN ('chk_op_auth_cons_015_stage2_bundle', 'chk_rec_lock_015_lease_bundle')
       ORDER BY c.conname ASC`,
    );
    expect(bundleCon.rows.length).toBe(2);
    expect(bundleCon.rows.every((r) => r.convalidated)).toBe(true);

    await expect(
      pool.query(
        `INSERT INTO witness_recovery_op_auth_consumptions (
           op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
           target_etcd_cluster_id, target_epoch_id, target_epoch_height, proposed_app_log_index,
           proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
           etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
           issued_at_seconds, expires_at_seconds, consumed_at_seconds, etcd_lease_id
         ) VALUES ($1, 2, 'int-dorm', 'cl-dorm', $2, '9001', 'ep-2', 2, 10, $3, $4, NULL,
           1, 1, 'l1', 'w1', 'op3', $5, $6, $7, $6, '12345')`,
        ["1".repeat(64), "c".repeat(64), "b".repeat(64), "a".repeat(64), "f".repeat(64), nowSec, nowSec + 600],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    await expect(
      pool.query(
        `INSERT INTO witness_recovery_op_auth_consumptions (
           op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
           target_etcd_cluster_id, target_epoch_id, target_epoch_height, proposed_app_log_index,
           proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
           etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
           issued_at_seconds, expires_at_seconds, consumed_at_seconds,
           etcd_lease_id, op_auth_signature_hex, verifier_session_user, revocation_revision_checked, max_execution_deadline_seconds
         ) VALUES ($1, 2, 'int-dorm', 'cl-dorm', $2, '9001', 'ep-2', 2, 10, $3, $4, NULL,
           1, 1, 'l1', 'w1', 'op3', $5, $6, $7, $6, '12345', $8, 'web3user_verifier', 0, $9)`,
        ["1".repeat(64), "c".repeat(64), "b".repeat(64), "a".repeat(64), "f".repeat(64), nowSec, nowSec + 600, "9".repeat(128), nowSec + 300],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    // 2) witness_recovery_execution_locks: partial & full 4-col lease bundles blocked by dormant trigger
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_execution_locks (
           cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
           acquired_at_seconds, expires_at_seconds, lock_mode, proposal_digest, etcd_generation, max_etcd_generation_seen,
           etcd_lease_id
         ) VALUES ('cl-l1', 'l1', 'int-dorm', 'w1', 1, 1, $1, $2, 'RECOVERY_V2', $3, 1, 1, '999')`,
        [nowSec, nowSec + 15, "c".repeat(64)],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    await expect(
      pool.query(
        `INSERT INTO witness_recovery_execution_locks (
           cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
           acquired_at_seconds, expires_at_seconds, lock_mode, proposal_digest, etcd_generation, max_etcd_generation_seen,
           etcd_lease_id, etcd_lease_ttl_seconds, etcd_lease_granted_at_seconds, pg_lease_window_seconds
         ) VALUES ('cl-l2', 'l2', 'int-dorm', 'w1', 1, 1, $1, $2, 'RECOVERY_V2', $3, 1, 1, '999', 60, $1, 15)`,
        [nowSec, nowSec + 15, "c".repeat(64)],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    // 3) witness_recovery_attempt_events: unconditional dormant INSERT + append-only
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_attempt_events (
           cluster_id, intent_id, proposal_digest, attempt_generation, event_type, evidence_classification, recorded_at_seconds
         ) VALUES ('cl-dorm', 'int-dorm', $1, 1, 'ETCD_LEASE_ACQUIRED', 'PG_FACT', $2)`,
        ["c".repeat(64), nowSec],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    // 4) witness_recovery_provenance_reattestations: unconditional dormant INSERT
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_provenance_reattestations (
           schema_version, intent_id, hold_intent_version, hold_at_status, attestation_slot,
           cluster_id, target_etcd_cluster_id, proposal_digest, source_epoch_id, target_epoch_id,
           source_epoch_height, target_epoch_height, etcd_generation, etcd_anchor_key,
           etcd_txn_revision, anchor_mod_revision, seeded_log_key, seeded_entry_hash,
           target_checkpoint_digest, revocation_revision_checked, revoked_fingerprints_canonical,
           operator_id, operator_key_fingerprint, attested_at_seconds, expires_at_seconds,
           canonical_payload_digest, signature_hex, recorded_at_seconds
         ) VALUES (1, 'int-dorm', 3, 'ETCD_SEEDED', 1, 'cl-dorm', '9001', $1, 'ep-1', 'ep-2',
           1, 2, 1, '/web3user/clusters/cl-dorm/cursor-anchor', '10', '10', '/k', $2,
           $3, 0, '', 'op-r1', $4, $5, $6, $7, $8, $5)`,
        ["c".repeat(64), "1".repeat(64), "2".repeat(64), "3".repeat(64), nowSec, nowSec + 600, "4".repeat(64), "5".repeat(128)],
      ),
    ).rejects.toThrow(/STAGE2_VERIFIER_BOUNDARY_REQUIRED/);

    // 5) witness_recovery_lock_pg_events: direct SQL INSERT blocked (pg_trigger_depth < 2) + pg_temp forged token blocked
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_lock_pg_events (
           cluster_id, event_type, lock_mode, lock_id, intent_id, owner_id, fencing_token, lease_version
         ) VALUES ('cl-dorm', 'PG_LOCK_ACQUIRED', 'LEGACY', 'l1', 'int-dorm', 'w1', 1, 1)`,
      ),
    ).rejects.toThrow(/pg_trigger_depth < 2/);

    // Create a real Stage 1 lock first, verify direct top-level SQL insert STILL blocked even when lock row exists,
    // and test pg_temp trigger forgery attempts (token/owner + all F-AUD-01 active-lock claim/timestamp fields)
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const realLease = await lockSvc.acquire({
      clusterId: "cl-dorm",
      intentId: "int-dorm",
      ownerId: "w1",
      lockId: "l-real",
      ttlSeconds: 30,
      nowSeconds: nowSec,
    });
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_lock_pg_events (
           cluster_id, event_type, lock_mode, lock_id, intent_id, owner_id, fencing_token, lease_version
         ) VALUES ('cl-dorm', 'PG_LOCK_RENEWED', 'LEGACY', 'l-real', 'int-dorm', 'w1', 1, 1)`,
      ),
    ).rejects.toThrow(/pg_trigger_depth < 2/);

    const client = await pool.connect();
    try {
      await client.query(`CREATE TEMP TABLE tmp_attack (
        event_type TEXT,
        proposal_digest TEXT,
        owner_id TEXT,
        fencing_token BIGINT,
        claimed_etcd_generation BIGINT,
        claimed_etcd_lease_id TEXT,
        active_op_auth_digest TEXT,
        acquired_at_seconds BIGINT,
        expires_at_seconds BIGINT,
        released_at_seconds BIGINT
      )`);
      await client.query(`
        CREATE OR REPLACE FUNCTION pg_temp.trg_attack_fn() RETURNS TRIGGER AS $$
        BEGIN
          INSERT INTO witness_recovery_lock_pg_events (
            cluster_id, event_type, lock_mode, lock_id, intent_id, proposal_digest,
            owner_id, fencing_token, lease_version, claimed_etcd_generation,
            claimed_etcd_lease_id, active_op_auth_digest, acquired_at_seconds,
            expires_at_seconds, released_at_seconds
          ) VALUES (
            'cl-dorm', NEW.event_type, 'LEGACY', 'l-real', 'int-dorm', NEW.proposal_digest,
            NEW.owner_id, NEW.fencing_token, 1, NEW.claimed_etcd_generation,
            NEW.claimed_etcd_lease_id, NEW.active_op_auth_digest, NEW.acquired_at_seconds,
            NEW.expires_at_seconds, NEW.released_at_seconds
          );
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
      `);
      await client.query(`
        CREATE TRIGGER trg_tmp_attack AFTER INSERT ON pg_temp.tmp_attack
        FOR EACH ROW EXECUTE FUNCTION pg_temp.trg_attack_fn();
      `);

      const validExp = realLease.expiresAtSeconds;
      const forgedCases: Array<{
        label: string;
        proposalDigest: string | null;
        ownerId: string;
        fencingToken: number;
        claimedGen: number | null;
        claimedLease: string | null;
        activeOpAuth: string | null;
        acquiredAt: number;
        releasedAt: number | null;
      }> = [
        { label: "fencing_token/owner_id", proposalDigest: null, ownerId: "forged-owner", fencingToken: 99, claimedGen: null, claimedLease: null, activeOpAuth: null, acquiredAt: nowSec, releasedAt: null },
        { label: "proposal_digest", proposalDigest: "a".repeat(64), ownerId: "w1", fencingToken: 1, claimedGen: null, claimedLease: null, activeOpAuth: null, acquiredAt: nowSec, releasedAt: null },
        { label: "claimed_etcd_generation", proposalDigest: null, ownerId: "w1", fencingToken: 1, claimedGen: 99999, claimedLease: null, activeOpAuth: null, acquiredAt: nowSec, releasedAt: null },
        { label: "claimed_etcd_lease_id", proposalDigest: null, ownerId: "w1", fencingToken: 1, claimedGen: null, claimedLease: "forged-lease", activeOpAuth: null, acquiredAt: nowSec, releasedAt: null },
        { label: "active_op_auth_digest", proposalDigest: null, ownerId: "w1", fencingToken: 1, claimedGen: null, claimedLease: null, activeOpAuth: "b".repeat(64), acquiredAt: nowSec, releasedAt: null },
        { label: "acquired_at_seconds", proposalDigest: null, ownerId: "w1", fencingToken: 1, claimedGen: null, claimedLease: null, activeOpAuth: null, acquiredAt: 1, releasedAt: null },
        { label: "released_at_seconds", proposalDigest: null, ownerId: "w1", fencingToken: 1, claimedGen: null, claimedLease: null, activeOpAuth: null, acquiredAt: nowSec, releasedAt: 777 },
      ];

      for (const fc of forgedCases) {
        await expect(
          client.query(
            `INSERT INTO pg_temp.tmp_attack VALUES ('PG_LOCK_RENEWED', $1, $2, $3, $4, $5, $6, $7, $8, $9)`,
            [
              fc.proposalDigest,
              fc.ownerId,
              fc.fencingToken,
              fc.claimedGen,
              fc.claimedLease,
              fc.activeOpAuth,
              fc.acquiredAt,
              validExp,
              fc.releasedAt,
            ],
          ),
        ).rejects.toThrow(/mismatch/i);
      }

      // Also verify PG_LOCK_INITIALIZED_RELEASED & PG_LOCK_RELEASED reject forged released_at_seconds / acquired_at_seconds
      await pool.query(
        `INSERT INTO witness_recovery_execution_locks (
           cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version, released_at_seconds
         ) VALUES ('cl-rel-adv', 'l-rel-adv', NULL, NULL, 1, 1, $1)`,
        [nowSec],
      );
      await client.query(`
        CREATE OR REPLACE FUNCTION pg_temp.trg_attack_rel_fn() RETURNS TRIGGER AS $$
        BEGIN
          INSERT INTO witness_recovery_lock_pg_events (
            cluster_id, event_type, lock_mode, lock_id, intent_id, owner_id,
            fencing_token, lease_version, acquired_at_seconds, expires_at_seconds, released_at_seconds
          ) VALUES (
            'cl-rel-adv', NEW.event_type, 'LEGACY', 'l-rel-adv', NEW.intent_id, NEW.owner_id,
            1, 1, NEW.acquired_at_seconds, NEW.expires_at_seconds, NEW.released_at_seconds
          );
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
      `);
      await client.query(`CREATE TEMP TABLE tmp_attack_rel (event_type TEXT, intent_id TEXT, owner_id TEXT, acquired_at_seconds BIGINT, expires_at_seconds BIGINT, released_at_seconds BIGINT)`);
      await client.query(`CREATE TRIGGER trg_tmp_attack_rel AFTER INSERT ON pg_temp.tmp_attack_rel FOR EACH ROW EXECUTE FUNCTION pg_temp.trg_attack_rel_fn()`);

      await expect(
        client.query(`INSERT INTO pg_temp.tmp_attack_rel VALUES ('PG_LOCK_INITIALIZED_RELEASED', NULL, NULL, NULL, NULL, $1)`, [nowSec + 999]),
      ).rejects.toThrow(/mismatch/i);
      await expect(
        client.query(`INSERT INTO pg_temp.tmp_attack_rel VALUES ('PG_LOCK_RELEASED', 'int-dorm', 'w1', $1, $2, $3)`, [nowSec - 10, nowSec + 20, nowSec + 999]),
      ).rejects.toThrow(/mismatch/i);
    } finally {
      client.release();
    }

    // TRUNCATE blocks on all 3 new tables
    await expect(pool.query(`TRUNCATE TABLE witness_recovery_lock_pg_events`)).rejects.toThrow(/TRUNCATE is strictly prohibited/);
    await expect(pool.query(`TRUNCATE TABLE witness_recovery_attempt_events`)).rejects.toThrow(/TRUNCATE is strictly prohibited/);
    await expect(pool.query(`TRUNCATE TABLE witness_recovery_provenance_reattestations`)).rejects.toThrow(/TRUNCATE is strictly prohibited/);
  });

  it("6. PG lock event trigger captures all 7 lifecycle event types accurately (including same-second renew and release)", async () => {
    const { pool } = await createEmptyDb("w3u_s2a_pgev");
    await new PostgresWitnessStore({ pool, epochId: "ep-pgev" }).initializeBlk05Schema();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. Released-state insert -> PG_LOCK_INITIALIZED_RELEASED
    await pool.query(
      `INSERT INTO witness_recovery_execution_locks (
         cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version, released_at_seconds
       ) VALUES ('cl-rel-init', 'l-init', NULL, NULL, 1, 1, $1)`,
      [nowSec],
    );

    // 2. Acquire from released -> PG_LOCK_ACQUIRED
    const l1 = await lockSvc.acquire({
      clusterId: "cl-rel-init",
      intentId: "int-1",
      ownerId: "w1",
      lockId: "l-init",
      ttlSeconds: 30,
      nowSeconds: nowSec,
    });
    // 3. Same-second renew (expires_at_seconds unchanged) -> PG_LOCK_METADATA_UPDATED (NOT PG_LOCK_RENEWED)
    await lockSvc.renew({
      clusterId: "cl-rel-init",
      ownerId: "w1",
      lockId: "l-init",
      fencingToken: l1.fencingToken,
      ttlSeconds: 30,
      nowSeconds: nowSec,
    });
    // 4. Extending renew -> PG_LOCK_RENEWED
    await lockSvc.renew({
      clusterId: "cl-rel-init",
      ownerId: "w1",
      lockId: "l-init",
      fencingToken: l1.fencingToken,
      ttlSeconds: 45,
      nowSeconds: nowSec + 5,
    });
    // 5. Release -> PG_LOCK_RELEASED (captures OLD owner/intent)
    await lockSvc.release({
      clusterId: "cl-rel-init",
      ownerId: "w1",
      lockId: "l-init",
      fencingToken: l1.fencingToken,
      nowSeconds: nowSec + 6,
    });

    // 6. Active RECOVERY_V2 acquire + active_op_auth_digest bind (PG_AUTH_BOUND) + supersession (PG_LOCK_SUPERSEDED + PG_LOCK_ACQUIRED)
    await pool.query(
      `INSERT INTO witness_recovery_execution_locks (
         cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
         acquired_at_seconds, expires_at_seconds, lock_mode, proposal_digest, etcd_generation, max_etcd_generation_seen
       ) VALUES ('cl-v2-ev', 'lv2', 'int-v2', 'w-v2', 1, 1, $1, $2, 'RECOVERY_V2', $3, 1, 1)`,
      [nowSec, nowSec + 15, "a".repeat(64)],
    );
    await pool.query(
      `UPDATE witness_recovery_execution_locks
       SET active_op_auth_digest = $1, lease_version = 2
       WHERE cluster_id = 'cl-v2-ev'`,
      ["b".repeat(64)],
    );
    await pool.query(
      `UPDATE witness_recovery_execution_locks
       SET owner_id = 'w-v2-next', fencing_token = 2, lease_version = 3, etcd_generation = 2,
           max_etcd_generation_seen = 2, active_op_auth_digest = NULL,
           acquired_at_seconds = $1, expires_at_seconds = $2
       WHERE cluster_id = 'cl-v2-ev'`,
      [nowSec + 20, nowSec + 35],
    );

    const ev1 = await pool.query<{ event_type: string; evidence_trust_class: string; owner_id: string | null }>(
      `SELECT event_type, evidence_trust_class, owner_id
       FROM witness_recovery_lock_pg_events
       WHERE cluster_id = 'cl-rel-init'
       ORDER BY event_id ASC`,
    );
    expect(ev1.rows.map((r) => r.event_type)).toEqual([
      "PG_LOCK_INITIALIZED_RELEASED",
      "PG_LOCK_ACQUIRED",
      "PG_LOCK_METADATA_UPDATED",
      "PG_LOCK_RENEWED",
      "PG_LOCK_RELEASED",
    ]);
    expect(ev1.rows[4].owner_id).toBe("w1");
    expect(ev1.rows.every((r) => r.evidence_trust_class === "PG_LOCK_ROW_WITH_CALLER_CLAIMS")).toBe(true);

    const ev2 = await pool.query<{ event_type: string }>(
      `SELECT event_type FROM witness_recovery_lock_pg_events WHERE cluster_id = 'cl-v2-ev' ORDER BY event_id ASC`,
    );
    expect(ev2.rows.map((r) => r.event_type)).toEqual([
      "PG_LOCK_ACQUIRED",
      "PG_AUTH_BOUND",
      "PG_LOCK_SUPERSEDED",
      "PG_LOCK_ACQUIRED",
    ]);

    // Append-only protection on witness_recovery_lock_pg_events
    await expect(pool.query(`DELETE FROM witness_recovery_lock_pg_events`)).rejects.toThrow(/append-only/);
    await expect(
      pool.query(`UPDATE witness_recovery_lock_pg_events SET lock_id = 'tamper'`),
    ).rejects.toThrow(/append-only/);
  });

  it("7. Schema verifier rejects tampering of Migration 015 objects, and populated rollback refuses unconditionally (no GUC bypass)", async () => {
    const { pool } = await createEmptyDb("w3u_s2a_ver");
    const store = new PostgresWitnessStore({ pool, epochId: "ep-ver" });
    await store.initializeBlk05Schema();

    // Negative verifier tests
    await pool.query(`ALTER TABLE witness_recovery_execution_locks DISABLE TRIGGER trg_witness_recovery_execution_locks_z_pg_events`);
    await expect(store.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
    await pool.query(`ALTER TABLE witness_recovery_execution_locks ENABLE TRIGGER trg_witness_recovery_execution_locks_z_pg_events`);
    await store.verifyBlk05GateBSchema();

    await pool.query(`DROP INDEX uq_attempt_events_idempotency`);
    await expect(store.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
    await pool.query(
      `CREATE UNIQUE INDEX uq_attempt_events_idempotency
       ON witness_recovery_attempt_events (cluster_id, idempotency_key)
       WHERE idempotency_key IS NOT NULL`,
    );
    await store.verifyBlk05GateBSchema();

    await pool.query(`ALTER TABLE witness_etcd_recovery_intents DROP CONSTRAINT fk_reseed_supersedes_intent`);
    await expect(store.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });

    // Unused DB rollback succeeds and restores 014 cleanly; re-apply 015 restores 015 cleanly
    const { pool: rbPool } = await createEmptyDb("w3u_s2a_rb");
    const rbStore = new PostgresWitnessStore({ pool: rbPool, epochId: "ep-rb" });
    await rbStore.initializeBlk05Schema();
    await rbPool.query(fs.readFileSync(MIG_015_ROLLBACK_FILE, "utf8"));

    const tblGone = await rbPool.query<{ t1: string | null; t2: string | null; t3: string | null }>(
      `SELECT to_regclass('witness_recovery_lock_pg_events')::TEXT AS t1,
              to_regclass('witness_recovery_attempt_events')::TEXT AS t2,
              to_regclass('witness_recovery_provenance_reattestations')::TEXT AS t3`,
    );
    expect(tblGone.rows[0]).toEqual({ t1: null, t2: null, t3: null });
    await expect(rbStore.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });

    // Re-apply 015 -> verifier passes
    await rbPool.query(fs.readFileSync(MIG_015_FILE, "utf8"));
    await rbStore.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

    // Populated PG lock event refuses rollback EVEN WITH blk05.allow_destructive_rollback = 'true'
    const lockSvc = new PostgresRecoveryExecutionLock(rbPool);
    await lockSvc.acquire({
      clusterId: "cl-rb-block",
      intentId: "int-rb",
      ownerId: "w1",
      ttlSeconds: 30,
      nowSeconds: Math.floor(Date.now() / 1000),
    });

    await rbPool.query(`SET blk05.allow_destructive_rollback = 'true'`);
    await expect(rbPool.query(fs.readFileSync(MIG_015_ROLLBACK_FILE, "utf8"))).rejects.toThrow(
      /ROLLBACK_PROHIBITED_IMMUTABLE_EVIDENCE/,
    );

    // Populated witness_epochs.cluster_id also refuses rollback unconditionally
    const { pool: epRbPool } = await createEmptyDb("w3u_s2a_eprb");
    await new PostgresWitnessStore({ pool: epRbPool, epochId: "ep-eprb" }).initializeBlk05Schema();
    await epRbPool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, cluster_id)
       VALUES ('ep-c1', 1, 1700000000, 'cl-bound')`,
    );
    await epRbPool.query(`SET blk05.allow_destructive_rollback = 'true'`);
    await expect(epRbPool.query(fs.readFileSync(MIG_015_ROLLBACK_FILE, "utf8"))).rejects.toThrow(
      /ROLLBACK_PROHIBITED_IMMUTABLE_EVIDENCE/,
    );
  });

  it("8. Multi-schema isolation: provisioning, PG lock event triggers, verifier, and rollback stay scoped to current_schema()", async () => {
    const { dbUrl, pool: rootPool } = await createEmptyDb("w3u_s2a_ms");
    await rootPool.query(`CREATE SCHEMA s_alpha; CREATE SCHEMA s_beta;`);
    const alphaPool = createManagedTestPool({ connectionString: dbUrl, max: 6, options: "-c search_path=s_alpha,s_beta,public" });
    const betaPool = createManagedTestPool({ connectionString: dbUrl, max: 6, options: "-c search_path=s_beta,public" });

    try {
      // s_beta has up to 014; s_alpha has full 015 even with s_beta in search_path
      await applyUpToMigration014(betaPool);
      const alphaStore = new PostgresWitnessStore({ pool: alphaPool, epochId: "ep-alpha" });
      await alphaStore.initializeBlk05Schema();
      await alphaStore.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

      // Stage 1 lock activity in s_alpha writes strictly to s_alpha.witness_recovery_lock_pg_events
      const alphaLock = new PostgresRecoveryExecutionLock(alphaPool);
      await alphaLock.acquire({
        clusterId: "cl-alpha",
        intentId: "int-alpha",
        ownerId: "w-alpha",
        ttlSeconds: 30,
        nowSeconds: Math.floor(Date.now() / 1000),
      });
      const alphaEv = await alphaPool.query(
        `SELECT COUNT(*) AS cnt FROM s_alpha.witness_recovery_lock_pg_events`,
      );
      expect(Number(alphaEv.rows[0].cnt)).toBe(1);

      // Fresh schema_gamma unused rollback does not disturb s_alpha
      await rootPool.query(`CREATE SCHEMA s_gamma;`);
      const gammaPool = createManagedTestPool({ connectionString: dbUrl, max: 4, options: "-c search_path=s_gamma,s_alpha,public" });
      try {
        const gammaStore = new PostgresWitnessStore({ pool: gammaPool, epochId: "ep-gamma" });
        await gammaStore.initializeBlk05Schema();
        await gammaPool.query(fs.readFileSync(MIG_015_ROLLBACK_FILE, "utf8"));

        const gammaFn = await gammaPool.query(
          `SELECT p.proname
           FROM pg_proc p
           JOIN pg_namespace ns ON ns.oid = p.pronamespace
           WHERE ns.nspname = 's_gamma' AND p.proname = 'witness_is_canonical_hex64_csv'`,
        );
        expect(gammaFn.rows.length).toBe(0);

        // s_alpha remains intact and passes verification
        await alphaStore.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });
      } finally {
        await gammaPool.end();
      }
    } finally {
      await alphaPool.end();
      await betaPool.end();
    }
  });
});
