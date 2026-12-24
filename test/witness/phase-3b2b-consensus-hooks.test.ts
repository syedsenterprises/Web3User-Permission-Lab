/**
 * Web3User Permission Lab — BLK-05 Phase 3B-2B
 * PostgreSQL Consensus-Store Application Hooks (`onBeforePgCommit`), Strict Duplicate Receipt
 * Verification, Non-Reentrant Mutex Recovery Refresh & Failure-Injection Tests
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createHash } from "node:crypto";
import pg from "pg";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PostgresConsensusStore, ConsensusStoreError } from "../../src/witness/consensus-store.js";
import {
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
} from "../../src/witness/state-machine.js";
import {
  type CommittedConsensusEntry,
  type EpochInitializePayload,
  type PolicyUpdatePayload,
  type TicketCommitPayload,
  HistoricalIndexConflictError,
  PayloadHashMismatchError,
} from "../../src/witness/state-machine-types.js";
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

async function applyAllMigrations(pool: pg.Pool): Promise<void> {
  await pool.query(fs.readFileSync(SCHEMA_FILE, "utf8"));
  await pool.query(fs.readFileSync(MIG_004_FILE, "utf8"));
  await pool.query(fs.readFileSync(MIG_005_FILE, "utf8"));
  await pool.query(fs.readFileSync(MIG_006_FILE, "utf8"));
  await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
}

function makePolicyDef(policyId: string, revision: number, dailyLimit: string): string {
  return JSON.stringify({
    schemaVersion: 1,
    policyId,
    revision,
    windowLimits: { DAILY: dailyLimit },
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
}): CommittedConsensusEntry<T> {
  return {
    epochId: params.epochId,
    appLogIndex: params.appLogIndex,
    raftTerm: 1n,
    physicalCursor: { etcdRevision: params.etcdRevision, subIndex: 0 },
    commandType: params.commandType,
    payload: params.payload,
    payloadHash: computeCanonicalPayloadHash(params.payload, 2),
    proposalId: params.proposalId,
    committedAtSeconds: 1_700_000_000,
    canonicalizationVersion: 2,
  };
}

describe("BLK-05 Phase 3B-2B: PostgresConsensusStore Application Hooks & Receipt Verification", () => {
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

  async function createDb(prefix: string): Promise<{ dbName: string; pool: pg.Pool }> {
    const dbName = `web3user_test_p3b2b_${prefix}_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const pool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: dbName,
    });
    await applyAllMigrations(pool);
    return { dbName, pool };
  }

  async function destroyDb(dbName: string, pool: pg.Pool): Promise<void> {
    await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
  }

  it("1. Atomically commits all 7 tables via onBeforePgCommit, verifies duplicate receipt, and rejects conflicts & missing receipts", async () => {
    const { dbName, pool } = await createDb("atomic");
    try {
      const clusterId = "cl-3b2b";
      const epochId = "ep-3b2b";
      const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000)`,
        [epochId],
      );

      // Initialize epoch + policy
      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 1n,
          etcdRevision: 1n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "prop-init",
          payload: {
            epochId,
            epochHeight: 1,
            sequenceFloor: 0n,
            createdSeconds: 1700000000,
          } satisfies EpochInitializePayload,
        }),
      );

      const polDef = makePolicyDef("pol-2b", 1, "1000");
      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 2n,
          etcdRevision: 2n,
          commandType: "POLICY_UPDATE",
          proposalId: "prop-pol",
          payload: {
            policyId: "pol-2b",
            revision: 1,
            policyHash: makePolicyHash(polDef),
            definitionJson: polDef,
          } satisfies PolicyUpdatePayload,
        }),
      );

      // Seed reserved ticket + outbox + accumulator hold (250)
      const winId = computeCanonicalWindowId(clusterId, "pol-2b", "DAILY", 1700000000);
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ($1, $2, 'pol-2b', 1, 'DAILY', 1700000000, 0, 250, 1000)`,
        [winId, clusterId],
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds, policy_id, policy_revision, window_id, requested_amount)
         VALUES ('tkt-2b-1', 'auth-2b-1', $1, 'COMMITTING_SIGNING_PENDING', 'sha256:${"a".repeat(64)}', 1700086400, 1700000000, 1700000000, 'pol-2b', 1, $2, 250)`,
        [epochId, winId],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, created_at_seconds, updated_at_seconds)
         VALUES ('intent-2b-1', 'tkt-2b-1', $1, 1, 'preimage', 'SIGNING', 1, 1700000000, 1700000000)`,
        [epochId],
      );

      const ticketEntry = buildEntry({
        epochId,
        appLogIndex: 3n,
        etcdRevision: 3n,
        commandType: "TICKET_COMMIT",
        proposalId: "prop-tkt-1",
        payload: {
          ticketId: "tkt-2b-1",
          epochId,
          authorizationId: "auth-2b-1",
          bindingDigest: `sha256:${"a".repeat(64)}`,
          policyId: "pol-2b",
          policyRevision: 1,
          debitedAmount: 250n,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 250n, maxLimit: 1000n }],
        } satisfies TicketCommitPayload,
      });

      const res = await store.applyEntry(ticketEntry, {
        onBeforePgCommit: async (client, ctx) => {
          await client.query(`UPDATE witness_accumulators SET held_amount = held_amount - 250 WHERE window_id = $1`, [winId]);
          await client.query(`UPDATE witness_tickets SET state = 'COMMITTED', sequence_number = 1 WHERE ticket_id = 'tkt-2b-1'`);
          await client.query(`UPDATE witness_signing_outbox SET status = 'COMPLETED' WHERE epoch_id = $1 AND sequence_number = 1`, [ctx.entry.epochId]);
          await client.query(
            `INSERT INTO witness_receipts (ticket_id, authorization_id, epoch_id, sequence_number, witness_timestamp_seconds, binding_digest, signature, receipt_json, receipt_chain_hash)
             VALUES ('tkt-2b-1', 'auth-2b-1', $1, 1, 1700000000, $2, $3, '{}', 'chain-1')`,
            [ctx.entry.epochId, `sha256:${"a".repeat(64)}`, Buffer.from("sig")],
          );
        },
      });
      expect(res.committedToDatabase).toBe(true);

      // Verify all 7 tables
      const tkt = await pool.query(`SELECT state, sequence_number FROM witness_tickets WHERE ticket_id = 'tkt-2b-1'`);
      const acc = await pool.query(`SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      const outbox = await pool.query(`SELECT status FROM witness_signing_outbox WHERE ticket_id = 'tkt-2b-1'`);
      const rec = await pool.query(`SELECT receipt_chain_hash FROM witness_receipts WHERE ticket_id = 'tkt-2b-1'`);
      expect(tkt.rows[0].state).toBe("COMMITTED");
      expect(String(acc.rows[0].current_amount)).toBe("250");
      expect(String(acc.rows[0].held_amount)).toBe("0");
      expect(outbox.rows[0].status).toBe("COMPLETED");
      expect(rec.rows[0].receipt_chain_hash).toBe("chain-1");

      // Duplicate exact entry with expectedReceipt + refreshAuthoritativeStateOnDuplicate (no deadlock!)
      const dupRes = await store.applyEntry(ticketEntry, {
        requireReceiptOnDuplicateCommit: true,
        refreshAuthoritativeStateOnDuplicate: true,
        expectedReceipt: {
          ticketId: "tkt-2b-1",
          authorizationId: "auth-2b-1",
          bindingDigest: `sha256:${"a".repeat(64)}`,
          epochId,
          sequenceNumber: "1",
          receiptChainHash: "chain-1",
        },
      });
      expect(dupRes.status).toBe("ALREADY_APPLIED");
      expect(dupRes.committedToDatabase).toBe(false);

      // Conflicting receipt (wrong receiptChainHash) -> RECEIPT_CONFLICT
      await expect(
        store.applyEntry(ticketEntry, {
          requireReceiptOnDuplicateCommit: true,
          expectedReceipt: {
            ticketId: "tkt-2b-1",
            authorizationId: "auth-2b-1",
            bindingDigest: `sha256:${"a".repeat(64)}`,
            epochId,
            sequenceNumber: "1",
            receiptChainHash: "wrong-chain",
          },
        }),
      ).rejects.toMatchObject({ code: "RECEIPT_CONFLICT" });

      // Missing receipt -> RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT
      const noReceiptEntry = buildEntry({
        epochId,
        appLogIndex: 4n,
        etcdRevision: 4n,
        commandType: "TICKET_COMMIT",
        proposalId: "prop-tkt-missing-rec",
        payload: {
          ticketId: "tkt-2b-missing-rec",
          epochId,
          authorizationId: "auth-2b-missing-rec",
          bindingDigest: `sha256:${"e".repeat(64)}`,
          policyId: "pol-2b",
          policyRevision: 1,
          debitedAmount: 50n,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 300n, maxLimit: 1000n }],
        } satisfies TicketCommitPayload,
      });
      await store.applyEntry(noReceiptEntry);
      await expect(
        store.applyEntry(noReceiptEntry, {
          requireReceiptOnDuplicateCommit: true,
        }),
      ).rejects.toMatchObject({ code: "RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT" });

      // Same index with conflicting proposalId -> HistoricalIndexConflictError
      await expect(
        store.applyEntry(
          buildEntry({
            epochId,
            appLogIndex: 3n,
            etcdRevision: 4n,
            commandType: "TICKET_COMMIT",
            proposalId: "prop-conflict-idx",
            payload: ticketEntry.payload,
          }),
        ),
      ).rejects.toThrow(HistoricalIndexConflictError);

      // Same proposalId with conflicting payloadHash -> fails closed
      await expect(
        store.applyEntry(
          buildEntry({
            epochId,
            appLogIndex: 3n,
            etcdRevision: 5n,
            commandType: "TICKET_COMMIT",
            proposalId: "prop-tkt-1",
            payload: {
              ...ticketEntry.payload,
              ticketId: "tkt-different",
            },
          }),
        ),
      ).rejects.toThrow(HistoricalIndexConflictError);
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("2. Rolls back all projections on onBeforePgCommit / accumulator / outbox failures and serializes concurrent applies", async () => {
    const { dbName, pool } = await createDb("rollback");
    try {
      const clusterId = "cl-rb";
      const epochId = "ep-rb";
      const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000)`,
        [epochId],
      );
      await store.applyEntry(
        buildEntry({
          epochId,
          appLogIndex: 1n,
          etcdRevision: 1n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "prop-rb-init",
          payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
        }),
      );

      const failEntry = buildEntry({
        epochId,
        appLogIndex: 2n,
        etcdRevision: 2n,
        commandType: "TICKET_COMMIT",
        proposalId: "prop-rb-fail",
        payload: {
          ticketId: "tkt-rb-1",
          epochId,
          authorizationId: "auth-rb-1",
          bindingDigest: `sha256:${"b".repeat(64)}`,
          policyId: "pol-rb",
          policyRevision: 1,
          debitedAmount: 100n,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 100n, maxLimit: 500n }],
        },
      });

      // Failure inside onBeforePgCommit (e.g., ticket or outbox finalization error)
      await expect(
        store.applyEntry(failEntry, {
          onBeforePgCommit: async () => {
            throw new Error("Simulated ticket/outbox finalization failure");
          },
        }),
      ).rejects.toThrow(/Simulated ticket\/outbox finalization failure/);

      // Verify ZERO partial projections in DB and in-memory cursor unchanged
      const logCheck = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_consensus_log WHERE epoch_id = $1`, [epochId]);
      const accCheck = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_accumulators`);
      const raftCheck = await pool.query(`SELECT last_applied_index FROM witness_raft_state WHERE cluster_id = $1 AND epoch_id = $2`, [clusterId, epochId]);
      expect(logCheck.rows[0].cnt).toBe(1);
      expect(accCheck.rows[0].cnt).toBe(0);
      expect(String(raftCheck.rows[0].last_applied_index)).toBe("1");
      expect(store.getAuthoritativeState().lastAppliedAppIndex).toBe(1n);

      // Failure during accumulator projection (cumulativeSpent > maxLimit) -> rolls back consensus_log too
      const badAccEntry = buildEntry({
        epochId,
        appLogIndex: 2n,
        etcdRevision: 2n,
        commandType: "TICKET_COMMIT",
        proposalId: "prop-rb-bad-acc",
        payload: {
          ticketId: "tkt-rb-bad",
          epochId,
          authorizationId: "auth-rb-bad",
          bindingDigest: `sha256:${"c".repeat(64)}`,
          policyId: "pol-rb",
          policyRevision: 1,
          debitedAmount: 600n,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 600n, maxLimit: 500n }],
        },
      });
      await expect(store.applyEntry(badAccEntry)).rejects.toThrow();
      const logAfterBadAcc = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_consensus_log WHERE epoch_id = $1`, [epochId]);
      expect(logAfterBadAcc.rows[0].cnt).toBe(1);

      // Concurrent applyEntry + duplicate refresh without mutex deadlock
      const okEntry = buildEntry({
        epochId,
        appLogIndex: 2n,
        etcdRevision: 2n,
        commandType: "TICKET_COMMIT",
        proposalId: "prop-rb-ok",
        payload: {
          ticketId: "tkt-rb-ok",
          epochId,
          authorizationId: "auth-rb-ok",
          bindingDigest: `sha256:${"d".repeat(64)}`,
          policyId: "pol-rb",
          policyRevision: 1,
          debitedAmount: 100n,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 100n, maxLimit: 500n }],
        },
      });
      const [c1, c2] = await Promise.all([
        store.applyEntry(okEntry, { refreshAuthoritativeStateOnDuplicate: true }),
        store.applyEntry(okEntry, { refreshAuthoritativeStateOnDuplicate: true }),
      ]);
      expect(c1.committedToDatabase || c2.committedToDatabase).toBe(true);
      expect(store.getAuthoritativeState().lastAppliedAppIndex).toBe(2n);
    } finally {
      await destroyDb(dbName, pool);
    }
  });
});
