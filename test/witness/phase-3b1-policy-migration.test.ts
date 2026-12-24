/**
 * Web3User Permission Lab — BLK-05 Phase 3B-1
 * Migration 007, Canonical Accumulator Identity, Snapshot v3 & Option A Policy Semantics Tests
 *
 * Runs against isolated disposable PostgreSQL 16 databases.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createHash } from "node:crypto";
import pg from "pg";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import {
  SnapshotIntegrityError,
  SNAPSHOT_FORMAT_VERSION,
  serializeApplicationStateSnapshot,
  verifyAndDeserializeSnapshot,
} from "../../src/witness/snapshot-manager.js";
import {
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
  createInitialState,
  getCanonicalAccumulatorKey,
  parseAndValidatePolicyDefinition,
  ConsensusStateMachine,
} from "../../src/witness/state-machine.js";
import {
  type CommittedConsensusEntry,
  type EpochInitializePayload,
  type PolicyUpdatePayload,
  type TicketCommitPayload,
  StateMachineError,
} from "../../src/witness/state-machine-types.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { RevocationRegistry, WitnessRole } from "../../src/witness/auth.js";
import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIG_004_FILE = path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql");
const MIG_005_FILE = path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql");
const MIG_006_FILE = path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql");
const MIG_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql");
const ROLLBACK_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.rollback.sql");

async function applyBaselineUpTo006(pool: pg.Pool): Promise<void> {
  await pool.query(fs.readFileSync(SCHEMA_FILE, "utf8"));
  await pool.query(fs.readFileSync(MIG_004_FILE, "utf8"));
  await pool.query(fs.readFileSync(MIG_005_FILE, "utf8"));
  await pool.query(fs.readFileSync(MIG_006_FILE, "utf8"));
}

function makePolicyDef(policyId: string, revision: number, dailyLimit: string): string {
  return JSON.stringify({
    schemaVersion: 1,
    policyId,
    revision,
    windowLimits: {
      DAILY: dailyLimit,
    },
  });
}

function makePolicyHash(defJson: string): string {
  return computeCanonicalPayloadHash(JSON.parse(defJson), 2);
}

function buildEntry<T extends CommittedConsensusEntry["commandType"]>(params: {
  epochId: string;
  appLogIndex: bigint;
  etcdRevision: bigint;
  commandType: T;
  payload: CommittedConsensusEntry<T>["payload"];
  proposalId: string;
  committedAtSeconds?: number;
}): CommittedConsensusEntry<T> {
  return {
    epochId: params.epochId,
    appLogIndex: params.appLogIndex,
    raftTerm: 1n,
    physicalCursor: {
      etcdRevision: params.etcdRevision,
      subIndex: 0,
    },
    commandType: params.commandType,
    payload: params.payload,
    payloadHash: computeCanonicalPayloadHash(params.payload, 2),
    proposalId: params.proposalId,
    committedAtSeconds: params.committedAtSeconds ?? 1_700_000_000,
    canonicalizationVersion: 2,
  };
}

describe("BLK-05 Phase 3B-1: Migration 007, Canonical Accumulators, Policy Updates & Snapshot v3", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];

  beforeAll(() => {
    adminPool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: "postgres",
    });
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  async function createDisposableDb(prefix: string): Promise<{ dbName: string; pool: pg.Pool }> {
    const dbName = `web3user_test_p3b1_${prefix}_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const pool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: dbName,
    });
    return { dbName, pool };
  }

  async function destroyDb(dbName: string, pool: pg.Pool): Promise<void> {
    await destroyDisposableTestDb({
      adminPool,
      dbName,
      pool,
      trackedDatabases: createdDatabases,
    });
  }

  it("1. Migration 007 forward deterministic backfill, rollback guard, safe rollback & re-apply", async () => {
    const { pool, dbName } = await createDisposableDb("mig007");
    try {
      await applyBaselineUpTo006(pool);

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
         VALUES ('ep-mig-1', 1, 1700000000)`,
      );
      await pool.query(
        `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_consecutive_persisted_index, last_applied_hash)
         VALUES ('cl-mig-1', 'ep-mig-1', 0, 0, '')`,
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds, policy_id, policy_revision, requested_amount, window_id)
         VALUES ('tkt-mig-1', 'auth-1', 'ep-mig-1', 'COMMITTED', 'bind-1', 1700086400, 1700000000, 1700000000, 'pol-mig-1', 2, 500, 'win-mig-1')`,
      );
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ('win-mig-1', 'DAILY', 1700000000, 500, 200, 1000)`,
      );
      await pool.query(`
        CREATE TABLE IF NOT EXISTS witness_policies (
          cluster_id VARCHAR(128) NOT NULL,
          policy_id VARCHAR(64) NOT NULL,
          revision BIGINT NOT NULL CHECK (revision >= 1),
          policy_hash VARCHAR(64) NOT NULL,
          definition_json JSONB NOT NULL,
          updated_at_seconds BIGINT NOT NULL,
          PRIMARY KEY (cluster_id, policy_id, revision)
        )
      `);
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('cl-mig-1', 'pol-mig-1', 2, 'hash-2', '{}'::jsonb, 1700000000)`,
      );

      await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));

      const accRes = await pool.query(
        `SELECT window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit
         FROM witness_accumulators WHERE window_id = 'win-mig-1'`,
      );
      expect(accRes.rowCount).toBe(1);
      expect(accRes.rows[0].cluster_id).toBe("cl-mig-1");
      expect(accRes.rows[0].policy_id).toBe("pol-mig-1");
      expect(Number(accRes.rows[0].policy_revision)).toBe(2);
      expect(String(accRes.rows[0].current_amount)).toBe("500");
      expect(String(accRes.rows[0].held_amount)).toBe("200");
      expect(String(accRes.rows[0].max_limit)).toBe("1000");

      // Rollback guard 1: without blk05.allow_destructive_rollback = 'true' when witness_policies has rows -> aborts
      await expect(pool.query(fs.readFileSync(ROLLBACK_007_FILE, "utf8"))).rejects.toThrow(
        /witness_policies/i,
      );

      // Authorized forced rollback with SET LOCAL blk05.allow_destructive_rollback = 'true'
      const client = await pool.connect();
      try {
        await client.query(`BEGIN`);
        await client.query(`SET LOCAL blk05.allow_destructive_rollback = 'true'`);
        await client.query(fs.readFileSync(ROLLBACK_007_FILE, "utf8"));
        await client.query(`COMMIT`);
      } finally {
        client.release();
      }

      const colRes = await pool.query(
        `SELECT column_name FROM information_schema.columns
         WHERE table_name = 'witness_accumulators' AND column_name IN ('cluster_id', 'policy_id', 'policy_revision')`,
      );
      expect(colRes.rowCount).toBe(0);

      // Re-seed witness_policies and re-apply Migration 007 cleanly
      await pool.query(`
        CREATE TABLE IF NOT EXISTS witness_policies (
          cluster_id VARCHAR(128) NOT NULL,
          policy_id VARCHAR(64) NOT NULL,
          revision BIGINT NOT NULL CHECK (revision >= 1),
          policy_hash VARCHAR(64) NOT NULL,
          definition_json JSONB NOT NULL,
          updated_at_seconds BIGINT NOT NULL,
          PRIMARY KEY (cluster_id, policy_id, revision)
        )
      `);
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('cl-mig-1', 'pol-mig-1', 2, 'hash-2', '{}'::jsonb, 1700000000)`,
      );
      await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
      const reAcc = await pool.query(
        `SELECT cluster_id, policy_id, policy_revision FROM witness_accumulators WHERE window_id = 'win-mig-1'`,
      );
      expect(reAcc.rows[0].cluster_id).toBe("cl-mig-1");
      expect(reAcc.rows[0].policy_id).toBe("pol-mig-1");
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("2. Migration 007 aborts on unmapped zero-ticket accumulator and multi-policy collision", async () => {
    const { pool: poolA, dbName: dbA } = await createDisposableDb("unmapped");
    try {
      await applyBaselineUpTo006(poolA);
      await poolA.query(
        `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ('win-orphan', 'DAILY', 1700000000, 100, 0, 1000)`,
      );
      await expect(poolA.query(fs.readFileSync(MIG_007_FILE, "utf8"))).rejects.toThrow(
        /lacks unambiguous policy lineage|witness_accumulator_migration_map/i,
      );
    } finally {
      await destroyDb(dbA, poolA);
    }

    const { pool: poolB, dbName: dbB } = await createDisposableDb("multipol");
    try {
      await applyBaselineUpTo006(poolB);
      await poolB.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
         VALUES ('ep-col', 1, 1700000000)`,
      );
      await poolB.query(
        `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_consecutive_persisted_index, last_applied_hash)
         VALUES ('cl-col', 'ep-col', 0, 0, '')`,
      );
      await poolB.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds, policy_id, policy_revision, requested_amount, window_id)
         VALUES
           ('tkt-c1', 'auth-1', 'ep-col', 'COMMITTED', 'bind-1', 1700086400, 1700000000, 1700000000, 'pol-A', 1, 100, 'win-shared'),
           ('tkt-c2', 'auth-2', 'ep-col', 'COMMITTED', 'bind-2', 1700086400, 1700000000, 1700000000, 'pol-B', 1, 200, 'win-shared')`,
      );
      await poolB.query(
        `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ('win-shared', 'DAILY', 1700000000, 300, 0, 1000)`,
      );
      await expect(poolB.query(fs.readFileSync(MIG_007_FILE, "utf8"))).rejects.toThrow(
        /distinct policy_ids|witness_accumulator_migration_map/i,
      );
    } finally {
      await destroyDb(dbB, poolB);
    }
  });

  it("3. Authoritative policy validation, Option A decrease rejection/equality, and multi-policy isolation", async () => {
    const validDef = makePolicyDef("pol-val", 1, "5000");
    const validHash = makePolicyHash(validDef);
    const parsed = parseAndValidatePolicyDefinition("pol-val", 1, validDef, validHash);
    expect(parsed.windowLimits.get("DAILY")).toBe(5000n);

    expect(() => parseAndValidatePolicyDefinition("pol-val", 1, "{bad-json")).toThrow(StateMachineError);
    expect(() =>
      parseAndValidatePolicyDefinition("pol-val", 1, validDef, "wrong-hash"),
    ).toThrow(StateMachineError);
    expect(() =>
      parseAndValidatePolicyDefinition(
        "pol-val",
        1,
        JSON.stringify({ schemaVersion: 1, policyId: "pol-val", revision: 1, windowLimits: { WEEKLY: "5000" } }),
      ),
    ).toThrow(StateMachineError);

    const { pool, dbName } = await createDisposableDb("policy");
    try {
      await applyBaselineUpTo006(pool);
      await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));

      const clusterId = "cl-opt-a";
      const epochId = "ep-opt-a";
      const store = new PostgresConsensusStore({ pool, clusterId });

      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 1n,
          etcdRevision: 10n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "prop-init",
          payload: {
            epochId,
            epochHeight: 1,
            sequenceFloor: 0n,
            leaderNodeId: "node-1",
            epochRootHash: "root-opt-a",
            previousEpochId: null,
          } as unknown as EpochInitializePayload,
        }),
      );

      const defA1 = makePolicyDef("pol-A", 1, "1000");
      const defB1 = makePolicyDef("pol-B", 1, "2000");
      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 2n,
          etcdRevision: 11n,
          commandType: "POLICY_UPDATE",
          proposalId: "prop-polA-1",
          payload: {
            policyId: "pol-A",
            revision: 1,
            policyHash: makePolicyHash(defA1),
            definitionJson: defA1,
          } satisfies PolicyUpdatePayload,
        }),
      );
      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 3n,
          etcdRevision: 12n,
          commandType: "POLICY_UPDATE",
          proposalId: "prop-polB-1",
          payload: {
            policyId: "pol-B",
            revision: 1,
            policyHash: makePolicyHash(defB1),
            definitionJson: defB1,
          } satisfies PolicyUpdatePayload,
        }),
      );

      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 4n,
          etcdRevision: 13n,
          commandType: "TICKET_COMMIT",
          proposalId: "prop-tkt-A",
          payload: {
            ticketId: "tkt-A-1",
            epochId,
            authorizationId: "auth-A-1",
            bindingDigest: "bind-A-1",
            policyId: "pol-A",
            policyRevision: 1,
            debitedAmount: 600n,
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 600n, maxLimit: 1000n }],
          } satisfies TicketCommitPayload,
        }),
      );
      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 5n,
          etcdRevision: 14n,
          commandType: "TICKET_COMMIT",
          proposalId: "prop-tkt-B",
          payload: {
            ticketId: "tkt-B-1",
            epochId,
            authorizationId: "auth-B-1",
            bindingDigest: "bind-B-1",
            policyId: "pol-B",
            policyRevision: 1,
            debitedAmount: 1200n,
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 1200n, maxLimit: 2000n }],
          } satisfies TicketCommitPayload,
        }),
      );

      const keyA = computeCanonicalWindowId(clusterId, "pol-A", "DAILY", 1700000000);
      const updHeld = await pool.query(
        `UPDATE witness_accumulators SET held_amount = 300 WHERE window_id = $1`,
        [keyA],
      );
      expect(updHeld.rowCount).toBe(1);

      const defA2Bad = makePolicyDef("pol-A", 2, "899");
      await expect(
        store.applyEntry(
          buildEntry({
            epochId,
            appLogIndex: 6n,
            etcdRevision: 15n,
            commandType: "POLICY_UPDATE",
            proposalId: "prop-polA-2-bad",
            payload: {
              policyId: "pol-A",
              revision: 2,
              policyHash: makePolicyHash(defA2Bad),
              definitionJson: defA2Bad,
            } satisfies PolicyUpdatePayload,
          }),
        ),
      ).rejects.toThrow(/POLICY_LIMIT_BELOW_COMMITTED_OR_HELD/);

      const defA2Ok = makePolicyDef("pol-A", 2, "900");
      const appliedOk = await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 6n,
          etcdRevision: 15n,
          commandType: "POLICY_UPDATE",
          proposalId: "prop-polA-2-ok",
          payload: {
            policyId: "pol-A",
            revision: 2,
            policyHash: makePolicyHash(defA2Ok),
            definitionJson: defA2Ok,
          } satisfies PolicyUpdatePayload,
        }),
      );
      expect(appliedOk.committedToDatabase).toBe(true);

      const accRows = await pool.query(
        `SELECT window_id, policy_id, policy_revision, current_amount, held_amount, max_limit
         FROM witness_accumulators ORDER BY policy_id ASC`,
      );
      expect(accRows.rowCount).toBe(2);
      expect(accRows.rows[0].policy_id).toBe("pol-A");
      expect(Number(accRows.rows[0].policy_revision)).toBe(2);
      expect(String(accRows.rows[0].max_limit)).toBe("900");
      expect(accRows.rows[1].policy_id).toBe("pol-B");
      expect(Number(accRows.rows[1].policy_revision)).toBe(1);
      expect(String(accRows.rows[1].max_limit)).toBe("2000");
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("4. Snapshot v3 round-trip, tamper rejection, and v2 explicit/cutover guards", async () => {
    expect(SNAPSHOT_FORMAT_VERSION).toBe(3);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "w3u-p3b1-snap-"));
    try {
      const state0 = createInitialState("cl-snap-3");
      const initRes = ConsensusStateMachine.apply(
        state0,
        buildEntry({
          epochId: "ep-snap-3",
          appLogIndex: 1n,
          etcdRevision: 1n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "prop-s-init",
          payload: {
            epochId: "ep-snap-3",
            epochHeight: 1,
            sequenceFloor: 0n,
            leaderNodeId: "node-1",
            epochRootHash: "root-snap-3",
            previousEpochId: null,
          } as unknown as EpochInitializePayload,
        }),
      );
      const res = ConsensusStateMachine.apply(
        initRes.state,
        buildEntry({
          epochId: "ep-snap-3",
          appLogIndex: 2n,
          etcdRevision: 2n,
          commandType: "TICKET_COMMIT",
          proposalId: "prop-s-1",
          payload: {
            ticketId: "tkt-s-1",
            epochId: "ep-snap-3",
            authorizationId: "auth-s-1",
            bindingDigest: "bind-s-1",
            policyId: "pol-snap",
            policyRevision: 3,
            debitedAmount: 750n,
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 750n, maxLimit: 5000n }],
          },
        }),
      );

      const { bytes, snapshotHash, byteSize } = serializeApplicationStateSnapshot(res.state, 2);
      const clusterId = res.state.clusterId;
      const metadata = {
        snapshotId: "snap-3-test",
        clusterId,
        epochId: "ep-snap-3",
        epochHeight: 1,
        snapshotIndex: 2n,
        etcdRevision: res.state.lastPhysicalCursor.etcdRevision,
        subIndex: res.state.lastPhysicalCursor.subIndex,
        chainHeadHash: res.state.chainHeadHash,
        snapshotHash,
        byteSize: BigInt(byteSize),
        formatVersion: 3,
        canonicalizationVersion: 2 as const,
        createdAtSeconds: 1700000000,
        storageBackend: "posix_fs" as const,
        storageUri: path.join(tmpDir, "snap.json"),
      };
      expect(metadata.formatVersion).toBe(3);

      const verified = verifyAndDeserializeSnapshot(bytes, metadata);
      const canonicalKey = getCanonicalAccumulatorKey(clusterId, "pol-snap", "DAILY", 1700000000);
      const rec = verified.budgetAccumulators.get(canonicalKey);
      expect(rec).toBeDefined();
      expect(rec!.clusterId).toBe(clusterId);
      expect(rec!.policyId).toBe("pol-snap");
      expect(rec!.policyRevision).toBe(3);
      expect(rec!.cumulativeSpent).toBe(750n);
      expect(rec!.maxLimit).toBe(5000n);

      const v2Env = JSON.parse(bytes.toString("utf8"));
      v2Env.manifest.formatVersion = 2;
      v2Env.manifest.budgetAccumulators = [
        [
          "DAILY:1700000000",
          {
            windowType: "DAILY",
            windowStart: 1700000000,
            cumulativeSpent: "750",
            maxLimit: "5000",
          },
        ],
      ];
      v2Env.integrityHash = computeCanonicalPayloadHash(v2Env.manifest, v2Env.manifest.canonicalizationVersion);
      const v2Buf = Buffer.from(JSON.stringify(v2Env), "utf8");
      const v2Hash = createHash("sha256").update(v2Buf).digest("hex");
      const v2Meta = {
        ...metadata,
        formatVersion: 2,
        byteSize: BigInt(v2Buf.byteLength),
        snapshotHash: v2Hash,
      };

      expect(() => verifyAndDeserializeSnapshot(v2Buf, v2Meta)).toThrow(
        /Legacy v2 snapshot lacks policyId|LEGACY_V2_SNAPSHOT_MISSING_POLICY_IDENTITY/,
      );

      expect(() =>
        verifyAndDeserializeSnapshot(v2Buf, v2Meta, {
          singlePolicyCutoverContext: {
            expectedClusterId: "cl-other",
            policyId: "pol-snap",
            policyRevision: 3,
          },
        }),
      ).toThrow(/does not match expected cutover clusterId|SNAPSHOT_CLUSTER_MISMATCH/);

      expect(() =>
        verifyAndDeserializeSnapshot(v2Buf, v2Meta, {
          singlePolicyCutoverContext: {
            expectedClusterId: clusterId,
            policyId: "",
            policyRevision: 3,
          },
        }),
      ).toThrow(/requires non-empty policyId|LEGACY_V2_SNAPSHOT_AMBIGUOUS_MAPPING/);

      const upgraded = verifyAndDeserializeSnapshot(v2Buf, v2Meta, {
        singlePolicyCutoverContext: {
          expectedClusterId: clusterId,
          policyId: "pol-snap",
          policyRevision: 3,
        },
      });
      expect(upgraded.budgetAccumulators.get(canonicalKey)?.policyId).toBe("pol-snap");
      expect(upgraded.budgetAccumulators.get(canonicalKey)?.policyRevision).toBe(3);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("5. reserveTicket() preserves pg-only default and enforces witness_policies + Rank 1->2->4 under enableStrictAuthoritativePolicyInPgOnly", async () => {
    const { pool, dbName } = await createDisposableDb("grpc");
    try {
      await applyBaselineUpTo006(pool);
      await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
         VALUES ('ep-grpc-1', 1, 1700000000)`,
      );
      await pool.query(
        `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_consecutive_persisted_index, last_applied_hash)
         VALUES ('cl-grpc-1', 'ep-grpc-1', 0, 0, '')`,
      );
      const defStrict = makePolicyDef("pol-strict", 1, "500");
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('cl-grpc-1', 'pol-strict', 1, $1, $2::jsonb, 1700000000)`,
        [makePolicyHash(defStrict), defStrict],
      );

      const signer = new LocalEd25519WitnessSigner("ep-grpc-1");

      const peer = {
        role: WitnessRole.ENGINE_POD,
        identity: "test-engine",
        fingerprintSha256: "test-fp",
        commonName: "test-engine",
        serialNumber: "1",
        sanUris: [],
      };

      const invokeReserve = async (svc: GrpcWitnessServiceImpl, req: Record<string, unknown>) => {
        try {
          const res = await svc.reserveTicket({ request: req }, peer);
          return { err: null, res };
        } catch (err) {
          return { err, res: null };
        }
      };

      const defaultSvc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId: "cl-grpc-1",
      });
      const rDefault = await invokeReserve(defaultSvc, {
        idempotency_key: "idem-def-1",
        authorization_id: "auth-def-1",
        binding_digest: "bind-def-1",
        policy_id: "pol-unregistered",
        policy_revision: 1,
        lease_ttl_seconds: 300,
        budget_windows: [
          {
            window_type: "DAILY",
            window_start_seconds: 1700000000,
            requested_amount: "400",
            max_cumulative_amount: "1000",
          },
        ],
      });
      expect(rDefault.err).toBeNull();
      expect(rDefault.res?.ticket_id).toBeTruthy();

      const strictSvc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId: "cl-grpc-1",
        enableStrictAuthoritativePolicyInPgOnly: true,
      });

      const rStrictOk = await invokeReserve(strictSvc, {
        idempotency_key: "idem-str-1",
        authorization_id: "auth-str-1",
        binding_digest: "bind-str-1",
        policy_id: "pol-strict",
        policy_revision: 1,
        lease_ttl_seconds: 300,
        budget_windows: [
          {
            window_type: "DAILY",
            window_start_seconds: 1700000000,
            requested_amount: "400",
            max_cumulative_amount: "10000",
          },
        ],
      });
      expect(rStrictOk.err).toBeNull();
      expect(rStrictOk.res?.ticket_id).toBeTruthy();

      const rStrictOver = await invokeReserve(strictSvc, {
        idempotency_key: "idem-str-2",
        authorization_id: "auth-str-2",
        binding_digest: "bind-str-2",
        policy_id: "pol-strict",
        policy_revision: 1,
        lease_ttl_seconds: 300,
        budget_windows: [
          {
            window_type: "DAILY",
            window_start_seconds: 1700000000,
            requested_amount: "200",
            max_cumulative_amount: "10000",
          },
        ],
      });
      expect(rStrictOver.err).toBeNull();
      expect(rStrictOver.res?.decision).toBe("DECISION_DENY");
      const tktCheck = await pool.query(
        `SELECT ticket_id FROM witness_tickets WHERE authorization_id = 'auth-str-2'`,
      );
      expect(tktCheck.rowCount).toBe(0);

      const store = new PostgresConsensusStore({ pool, clusterId: "cl-grpc-1" });
      await store.applyEntry(
        buildEntry({
          epochId: "ep-grpc-1",
          appLogIndex: 1n,
          etcdRevision: 1n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "prop-conc-init",
          payload: {
            epochId: "ep-grpc-1",
            epochHeight: 1,
            sequenceFloor: 0n,
            leaderNodeId: "node-1",
            epochRootHash: "root-grpc",
            previousEpochId: null,
          } as unknown as EpochInitializePayload,
        }),
      );
      const def2 = makePolicyDef("pol-strict", 2, "600");
      const [updRes, rsvRes] = await Promise.all([
        store.applyEntry(
          buildEntry({
            epochId: "ep-grpc-1",
            appLogIndex: 2n,
            etcdRevision: 2n,
            commandType: "POLICY_UPDATE",
            proposalId: "prop-conc-upd",
            payload: {
              policyId: "pol-strict",
              revision: 2,
              policyHash: makePolicyHash(def2),
              definitionJson: def2,
            },
          }),
        ),
        invokeReserve(strictSvc, {
          idempotency_key: "idem-conc-1",
          authorization_id: "auth-conc-1",
          binding_digest: "bind-conc-1",
          policy_id: "pol-strict",
          policy_revision: 1,
          lease_ttl_seconds: 300,
          budget_windows: [
            {
              window_type: "DAILY",
              window_start_seconds: 1700000000,
              requested_amount: "50",
              max_cumulative_amount: "10000",
            },
          ],
        }),
      ]);
      expect(updRes.committedToDatabase).toBe(true);
      // Concurrent reservation either committed under rev 1 before POLICY_UPDATE or rejected with revision mismatch after rev 2
      if (rsvRes.err) {
        expect(String(rsvRes.err)).toMatch(/revision mismatch/i);
      } else {
        expect(rsvRes.res?.decision).toBe("DECISION_ALLOW");
      }
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("6. A-1: shared computeCanonicalWindowId handles long IDs, shared prefixes, and matches across gRPC & consensus store", async () => {
    const longClusterA = `cluster-${"a".repeat(80)}-alpha`;
    const longClusterB = `cluster-${"a".repeat(80)}-beta`;
    const longPolA = `policy-${"p".repeat(50)}-one`;
    const longPolB = `policy-${"p".repeat(50)}-two`;

    const idA1 = computeCanonicalWindowId(longClusterA, longPolA, "BUDGET_WINDOW_TYPE_DAILY", 1700000000);
    const idA1Upper = computeCanonicalWindowId(longClusterA, longPolA, "DAILY", 1700000000);
    const idA2 = computeCanonicalWindowId(longClusterA, longPolB, "DAILY", 1700000000);
    const idB1 = computeCanonicalWindowId(longClusterB, longPolA, "DAILY", 1700000000);

    expect(idA1).toMatch(/^[0-9a-f]{64}$/);
    expect(idA1).toBe(idA1Upper);
    expect(idA1).not.toBe(idA2);
    expect(idA1).not.toBe(idB1);
    expect(idA2).not.toBe(idB1);

    const { pool, dbName } = await createDisposableDb("a1_canon");
    try {
      await applyBaselineUpTo006(pool);
      await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
      await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-a1', 1, 1700000000)`);

      // Both clusterId and policyId near VARCHAR(64) limit; combined canonical key > 130 chars
      const p1 = `pol-${"x".repeat(56)}-1`;
      const p2 = `pol-${"x".repeat(56)}-2`;
      const clusterId = `cl-${"c".repeat(58)}`;

      const store = new PostgresConsensusStore({ pool, clusterId });
      await store.applyEntry(
        buildEntry({
          epochId: "ep-a1",
          appLogIndex: 1n,
          etcdRevision: 1n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "prop-a1-init",
          payload: {
            epochId: "ep-a1",
            epochHeight: 1,
            sequenceFloor: 0n,
            leaderNodeId: "node-1",
            epochRootHash: "root-a1",
            previousEpochId: null,
          } as unknown as EpochInitializePayload,
        }),
      );

      const def1 = makePolicyDef(p1, 1, "1000");
      const def2 = makePolicyDef(p2, 1, "2000");
      await store.applyEntry(
        buildEntry({
          epochId: "ep-a1",
          appLogIndex: 2n,
          etcdRevision: 2n,
          commandType: "POLICY_UPDATE",
          proposalId: "prop-a1-p1",
          payload: { policyId: p1, revision: 1, policyHash: makePolicyHash(def1), definitionJson: def1 },
        }),
      );
      await store.applyEntry(
        buildEntry({
          epochId: "ep-a1",
          appLogIndex: 3n,
          etcdRevision: 3n,
          commandType: "POLICY_UPDATE",
          proposalId: "prop-a1-p2",
          payload: { policyId: p2, revision: 1, policyHash: makePolicyHash(def2), definitionJson: def2 },
        }),
      );

      // Reserve via gRPC for p1 and commit via consensus store for p2 on same DAILY window
      const signer = new LocalEd25519WitnessSigner("ep-a1");
      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId,
        enableStrictAuthoritativePolicyInPgOnly: true,
      });
      const peer = {
        role: WitnessRole.ENGINE_POD,
        identity: "test-engine",
        fingerprintSha256: "test-fp",
        commonName: "test-engine",
        serialNumber: "1",
        sanUris: [],
      };
      const resP1 = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-a1-1",
            authorization_id: "auth-a1-1",
            binding_digest: "bind-a1-1",
            policy_id: p1,
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [
              { window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "1000" },
            ],
          },
        },
        peer,
      );
      expect(resP1.decision).toBe("DECISION_ALLOW");

      await store.applyEntry(
        buildEntry({
          epochId: "ep-a1",
          appLogIndex: 4n,
          etcdRevision: 4n,
          commandType: "TICKET_COMMIT",
          proposalId: "prop-a1-t2",
          payload: {
            ticketId: "tkt-a1-2",
            epochId: "ep-a1",
            authorizationId: "auth-a1-2",
            bindingDigest: "bind-a1-2",
            policyId: p2,
            policyRevision: 1,
            debitedAmount: 250n,
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 250n, maxLimit: 2000n }],
          } satisfies TicketCommitPayload,
        }),
      );

      const expectedWin1 = computeCanonicalWindowId(clusterId, p1, "DAILY", 1700000000);
      const expectedWin2 = computeCanonicalWindowId(clusterId, p2, "DAILY", 1700000000);
      expect(expectedWin1).not.toBe(expectedWin2);

      const rows = await pool.query(`SELECT window_id, policy_id, current_amount, held_amount FROM witness_accumulators ORDER BY policy_id`);
      expect(rows.rowCount).toBe(2);
      expect(rows.rows.map((r) => r.window_id).sort()).toEqual([expectedWin1, expectedWin2].sort());
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("7. B-1: multi-policy PG-only safety, revision/missing/malformed fail-closed, and single-policy compatibility", async () => {
    const { pool, dbName } = await createDisposableDb("b1_multi");
    try {
      await applyBaselineUpTo006(pool);
      await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
      await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-b1', 1, 1700000000)`);
      await pool.query(
        `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_consecutive_persisted_index, last_applied_hash)
         VALUES ('cl-b1', 'ep-b1', 0, 0, '')`,
      );

      const defA = makePolicyDef("pol-m-A", 2, "500");
      const defB = makePolicyDef("pol-m-B", 1, "800");
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES
           ('cl-b1', 'pol-m-A', 2, $1, $2::jsonb, 1700000000),
           ('cl-b1', 'pol-m-B', 1, $3, $4::jsonb, 1700000000),
           ('cl-b1', 'pol-bad-hash', 1, 'wrong-hash', $5::jsonb, 1700000000)`,
        [makePolicyHash(defA), defA, makePolicyHash(defB), defB, makePolicyDef("pol-bad-hash", 1, "500")],
      );

      const signer = new LocalEd25519WitnessSigner("ep-b1");
      const peer = {
        role: WitnessRole.ENGINE_POD,
        identity: "test-engine",
        fingerprintSha256: "test-fp",
        commonName: "test-engine",
        serialNumber: "1",
        sanUris: [],
      };
      const strictSvc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId: "cl-b1",
        enableStrictAuthoritativePolicyInPgOnly: true,
      });

      // 1 & 3: Two distinct policies on same DAILY window get separate accumulators
      const rA1 = await strictSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-b1-a1",
            authorization_id: "auth-b1-a1",
            binding_digest: "bind-b1-a1",
            policy_id: "pol-m-A",
            policy_revision: 2,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "300", max_cumulative_amount: "999999" }],
          },
        },
        peer,
      );
      expect(rA1.decision).toBe("DECISION_ALLOW");

      const rB1 = await strictSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-b1-b1",
            authorization_id: "auth-b1-b1",
            binding_digest: "bind-b1-b1",
            policy_id: "pol-m-B",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "700", max_cumulative_amount: "999999" }],
          },
        },
        peer,
      );
      expect(rB1.decision).toBe("DECISION_ALLOW");

      // 2: Same policy & same window reuses same accumulator (300 + 150 = 450 <= 500)
      const rA2 = await strictSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-b1-a2",
            authorization_id: "auth-b1-a2",
            binding_digest: "bind-b1-a2",
            policy_id: "pol-m-A",
            policy_revision: 2,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "150", max_cumulative_amount: "999999" }],
          },
        },
        peer,
      );
      expect(rA2.decision).toBe("DECISION_ALLOW");

      // 6: Client-supplied max_cumulative_amount=999999 does NOT override authoritative 500 (450 + 100 = 550 > 500)
      const rA3 = await strictSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-b1-a3",
            authorization_id: "auth-b1-a3",
            binding_digest: "bind-b1-a3",
            policy_id: "pol-m-A",
            policy_revision: 2,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "999999" }],
          },
        },
        peer,
      );
      expect(rA3.decision).toBe("DECISION_DENY");

      // 4: Missing authoritative policy fails closed
      await expect(
        strictSvc.reserveTicket(
          {
            request: {
              idempotency_key: "idem-b1-missing",
              authorization_id: "auth-b1-missing",
              binding_digest: "bind-b1-missing",
              policy_id: "pol-does-not-exist",
              policy_revision: 1,
              lease_ttl_seconds: 300,
              budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "10", max_cumulative_amount: "100" }],
            },
          },
          peer,
        ),
      ).rejects.toThrow(/not found in witness_policies/i);

      // 5: Mismatched policy revision fails closed
      await expect(
        strictSvc.reserveTicket(
          {
            request: {
              idempotency_key: "idem-b1-rev",
              authorization_id: "auth-b1-rev",
              binding_digest: "bind-b1-rev",
              policy_id: "pol-m-A",
              policy_revision: 1, // active is 2
              lease_ttl_seconds: 300,
              budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "10", max_cumulative_amount: "100" }],
            },
          },
          peer,
        ),
      ).rejects.toThrow(/revision mismatch/i);

      // Malformed / hash-mismatched authoritative policy fails closed
      await expect(
        strictSvc.reserveTicket(
          {
            request: {
              idempotency_key: "idem-b1-badhash",
              authorization_id: "auth-b1-badhash",
              binding_digest: "bind-b1-badhash",
              policy_id: "pol-bad-hash",
              policy_revision: 1,
              lease_ttl_seconds: 300,
              budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "10", max_cumulative_amount: "100" }],
            },
          },
          peer,
        ),
      ).rejects.toThrow(/Malformed authoritative policy/i);

      // 7: Non-strict pg-only mode rejects multi-policy traffic on 007 DB
      const nonStrictSvc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId: "cl-b1",
      });
      await expect(
        nonStrictSvc.reserveTicket(
          {
            request: {
              idempotency_key: "idem-b1-nonstrict",
              authorization_id: "auth-b1-nonstrict",
              binding_digest: "bind-b1-nonstrict",
              policy_id: "pol-m-C",
              policy_revision: 1,
              lease_ttl_seconds: 300,
              budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "10", max_cumulative_amount: "100" }],
            },
          },
          peer,
        ),
      ).rejects.toThrow(/MULTI_POLICY_REQUIRES_STRICT_AUTHORITATIVE_POLICY/);
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("8. Phase 3B-1.2 (B-1.1): reconciles ticket.window_id with legacy migrated accumulator, settles Commit/Release, and fails closed on missing accumulator", async () => {
    const { pool, dbName } = await createDisposableDb("p3b12_legacy");
    try {
      await applyBaselineUpTo006(pool);
      await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
      await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-12', 1, 1700000000)`);
      await pool.query(
        `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_consecutive_persisted_index, last_applied_hash)
         VALUES ('cl-12', 'ep-12', 0, 0, '')`,
      );

      // Seed a legacy migrated accumulator with noncanonical window_id 'win-legacy-mig'
      const def1 = makePolicyDef("pol-leg", 1, "1000");
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('cl-12', 'pol-leg', 1, $1, $2::jsonb, 1700000000)`,
        [makePolicyHash(def1), def1],
      );
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ('win-legacy-mig', 'cl-12', 'pol-leg', 1, 'DAILY', 1700000000, 200, 0, 1000)`,
      );

      // Also seed a policy that will create a new canonical SHA-256 accumulator
      const defNew = makePolicyDef("pol-new", 1, "1000");
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('cl-12', 'pol-new', 1, $1, $2::jsonb, 1700000000)`,
        [makePolicyHash(defNew), defNew],
      );

      const signer = new LocalEd25519WitnessSigner("ep-12");
      const peer = {
        role: WitnessRole.ENGINE_POD,
        identity: "test-engine",
        fingerprintSha256: "test-fp",
        commonName: "test-engine",
        serialNumber: "1",
        sanUris: [],
      };
      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId: "cl-12",
        enableStrictAuthoritativePolicyInPgOnly: true,
      });

      const bindLeg1 = `sha256:${createHash("sha256").update("bind-leg-1").digest("hex")}`;
      const bindLeg2 = `sha256:${createHash("sha256").update("bind-leg-2").digest("hex")}`;
      const bindNew1 = `sha256:${createHash("sha256").update("bind-new-1").digest("hex")}`;
      const bindMissRel = `sha256:${createHash("sha256").update("bind-miss-rel").digest("hex")}`;

      // 1 & 2: Reserve against legacy migrated accumulator -> ticket.window_id reconciled to 'win-legacy-mig'
      const r1 = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-leg-1",
            authorization_id: "auth-leg-1",
            binding_digest: bindLeg1,
            policy_id: "pol-leg",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "150", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      expect(r1.decision).toBe("DECISION_ALLOW");

      const t1Row = await pool.query(`SELECT window_id FROM witness_tickets WHERE ticket_id = $1`, [r1.ticket_id]);
      expect(t1Row.rows[0].window_id).toBe("win-legacy-mig");

      // 9: Insert a newer policy revision (rev 2) while r1 (rev 1) is pending
      const def2 = makePolicyDef("pol-leg", 2, "1200");
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('cl-12', 'pol-leg', 2, $1, $2::jsonb, 1700000100)`,
        [makePolicyHash(def2), def2],
      );

      // 3 & 9: CommitTicket settles r1 against 'win-legacy-mig' even after rev 2 is published
      const c1 = await svc.commitTicket(
        {
          request: {
            ticket_id: r1.ticket_id,
            authorization_id: "auth-leg-1",
            binding_digest: bindLeg1,
            idempotency_key: "idem-leg-commit-1",
          },
        },
        peer,
      );
      expect(c1.decision).toBe("DECISION_ALLOW");
      expect(c1.receipt?.ticket_id).toBe(r1.ticket_id);

      const accAfterCommit = await pool.query(
        `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = 'win-legacy-mig'`,
      );
      expect(String(accAfterCommit.rows[0].current_amount)).toBe("350");
      expect(String(accAfterCommit.rows[0].held_amount)).toBe("0");

      // 4: Reserve another ticket under rev 2 and ReleaseTicket -> releases held_amount on 'win-legacy-mig'
      const r2 = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-leg-2",
            authorization_id: "auth-leg-2",
            binding_digest: bindLeg2,
            policy_id: "pol-leg",
            policy_revision: 2,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "1200" }],
          },
        },
        peer,
      );
      expect(r2.decision).toBe("DECISION_ALLOW");

      const rel2 = await svc.releaseTicket(
        {
          request: {
            ticket_id: r2.ticket_id,
            idempotency_key: "idem-leg-rel-2",
          },
        },
        peer,
      );
      expect(rel2.success).toBe(true);
      const accAfterRel = await pool.query(
        `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = 'win-legacy-mig'`,
      );
      expect(String(accAfterRel.rows[0].current_amount)).toBe("350");
      expect(String(accAfterRel.rows[0].held_amount)).toBe("0");

      // 6: New canonical accumulator still works end-to-end
      const rNew = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-new-1",
            authorization_id: "auth-new-1",
            binding_digest: bindNew1,
            policy_id: "pol-new",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "250", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      expect(rNew.decision).toBe("DECISION_ALLOW");
      const expectedNewWin = computeCanonicalWindowId("cl-12", "pol-new", "DAILY", 1700000000);
      const tNewRow = await pool.query(`SELECT window_id FROM witness_tickets WHERE ticket_id = $1`, [rNew.ticket_id]);
      expect(tNewRow.rows[0].window_id).toBe(expectedNewWin);

      // 5: Missing accumulator fails closed during ReleaseTicket & CommitTicket
      const rMissingRel = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-miss-rel",
            authorization_id: "auth-miss-rel",
            binding_digest: bindMissRel,
            policy_id: "pol-new",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "50", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      await pool.query(`DELETE FROM witness_accumulators WHERE window_id = $1`, [expectedNewWin]);
      await expect(
        svc.releaseTicket({ request: { ticket_id: rMissingRel.ticket_id, idempotency_key: "idem-miss-rel-go" } }, peer),
      ).rejects.toThrow(/missing during ReleaseTicket/i);
      await expect(
        svc.commitTicket(
          {
            request: {
              ticket_id: rNew.ticket_id,
              authorization_id: "auth-new-1",
              binding_digest: bindNew1,
              idempotency_key: "idem-miss-com-go",
            },
          },
          peer,
        ),
      ).rejects.toThrow(/missing during CommitTicket/i);
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("9. Phase 3B-1.2 (A-1.1): rejects invalid clusterId, policyId, and windowStart while preserving deterministic output", () => {
    const valid = computeCanonicalWindowId("cl-valid", "pol-valid", "DAILY", 1700000000);
    expect(valid).toMatch(/^[0-9a-f]{64}$/);
    expect(computeCanonicalWindowId("cl-valid", "pol-valid", "BUDGET_WINDOW_TYPE_DAILY", 1700000000)).toBe(valid);
    expect(getCanonicalAccumulatorKey("cl-valid", "pol-valid", "DAILY", 1700000000)).toBe(
      "cl-valid:pol-valid:DAILY:1700000000",
    );

    const invalidCases: Array<[any, any, any, any]> = [
      ["", "pol", "DAILY", 1700000000],
      ["   ", "pol", "DAILY", 1700000000],
      ["cl", "", "DAILY", 1700000000],
      ["cl", "   ", "DAILY", 1700000000],
      ["cl", "pol", "DAILY", -1],
      ["cl", "pol", "DAILY", 1.5],
      ["cl", "pol", "DAILY", Number.NaN],
      ["cl", "pol", "DAILY", Number.POSITIVE_INFINITY],
      ["cl", "pol", "DAILY", Number.NEGATIVE_INFINITY],
      ["cl", "pol", "DAILY", Number.MAX_SAFE_INTEGER + 1],
      ["cl", "pol", "DAILY", "1700000000"],
    ];

    for (const [c, p, wt, ws] of invalidCases) {
      expect(() => computeCanonicalWindowId(c, p, wt, ws)).toThrow(StateMachineError);
      expect(() => getCanonicalAccumulatorKey(c, p, wt, ws)).toThrow(StateMachineError);
    }
  });
});
