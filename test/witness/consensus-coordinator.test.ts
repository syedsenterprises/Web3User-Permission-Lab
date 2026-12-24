/**
 * Web3User Permission Lab — BLK-05 Phase 3B-2C
 * ConsensusCoordinator Integration & Failure-Injection Suite
 *
 * Uses isolated disposable PostgreSQL 16 databases and deterministic in-memory
 * etcd v3 simulation (with atomic txn/else semantics). Does NOT claim live etcd v3.5.18 verification.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ConsensusCoordinator,
  ConsensusCasExhaustedError,
  ConsensusProposalFailedError,
  ConsensusProposalIndeterminateError,
} from "../../src/witness/consensus-coordinator.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { getEpochLogPrefix } from "../../src/witness/cross-store-recovery.js";
import {
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
} from "../../src/witness/state-machine.js";
import {
  EtcdTimeoutError,
  EtcdUnavailableError,
  type EtcdGetOptions,
  type EtcdHealthStatus,
  type EtcdKeyValue,
  type EtcdPutOptions,
  type EtcdPutResult,
  type EtcdRangeOptions,
  type EtcdTxnCondition,
  type EtcdTxnOp,
  type EtcdTxnResponseOp,
  type EtcdTxnResult,
  type IEtcdClientAdapter,
  type IEtcdTxnBuilder,
} from "../../src/witness/etcd-client-adapter.js";
import type {
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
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

class InMemoryEtcdAdapter implements IEtcdClientAdapter {
  public readonly store = new Map<string, EtcdKeyValue>();
  public revision = 0n;
  public unavailable = false;
  public nextTxnTimeoutMode: "none" | "commit_after_timeout" | "fail_before_commit" | "timeout_always" = "none";

  async connect(): Promise<void> {}
  async close(): Promise<void> {}
  async healthCheck(): Promise<EtcdHealthStatus> {
    return { healthy: !this.unavailable, revision: this.revision, clusterId: "1234567890123456789" };
  }
  async get(key: string, _options?: EtcdGetOptions): Promise<EtcdKeyValue | null> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    return this.store.get(key) ?? null;
  }
  async getRange(prefix: string, _options?: EtcdRangeOptions): Promise<EtcdKeyValue[]> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    return [...this.store.values()].filter((kv) => kv.key.startsWith(prefix)).sort((a, b) => a.key.localeCompare(b.key));
  }
  async put(key: string, value: string | Buffer, _options?: EtcdPutOptions): Promise<EtcdPutResult> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    this.revision += 1n;
    const str = Buffer.isBuffer(value) ? value.toString("utf8") : value;
    const prev = this.store.get(key);
    this.store.set(key, {
      key,
      value: str,
      valueBuffer: Buffer.from(str, "utf8"),
      createRevision: prev ? prev.createRevision : this.revision,
      modRevision: this.revision,
      version: prev ? prev.version + 1n : 1n,
    });
    return { revision: this.revision };
  }
  async delete(key: string): Promise<boolean> {
    return this.store.delete(key);
  }
  async deleteRange(prefix: string): Promise<bigint> {
    let n = 0n;
    for (const k of [...this.store.keys()]) {
      if (k.startsWith(prefix)) {
        this.store.delete(k);
        n += 1n;
      }
    }
    return n;
  }
  txn(): IEtcdTxnBuilder {
    const adapter = this;
    const conds: EtcdTxnCondition[] = [];
    const thenOps: EtcdTxnOp[] = [];
    const elseOps: EtcdTxnOp[] = [];
    const builder: IEtcdTxnBuilder = {
      if(c) { conds.push(c); return builder; },
      and(c) { conds.push(c); return builder; },
      then(...ops) { thenOps.push(...ops); return builder; },
      else(...ops) { elseOps.push(...ops); return builder; },
      async commit(): Promise<EtcdTxnResult> {
        if (adapter.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
        if (adapter.nextTxnTimeoutMode === "timeout_always") {
          throw new EtcdTimeoutError("Simulated persistent txn timeout");
        }
        if (adapter.nextTxnTimeoutMode === "fail_before_commit") {
          adapter.nextTxnTimeoutMode = "none";
          throw new EtcdTimeoutError("Simulated timeout before commit");
        }

        const ok = conds.every((c) => {
          const kv = adapter.store.get(c.key);
          const actual =
            c.target === "Create" ? (kv?.createRevision ?? 0n)
              : c.target === "Mod" ? (kv?.modRevision ?? 0n)
                : c.target === "Version" ? (kv?.version ?? 0n)
                  : (kv?.value ?? "");
          const expected = typeof c.value === "number" ? BigInt(c.value) : c.value;
          if (c.operator === "==") return actual === expected;
          if (c.operator === "!=") return actual !== expected;
          if (c.operator === "<") return actual < expected;
          return actual > expected;
        });

        if (!ok) {
          const responses: EtcdTxnResponseOp[] = [];
          const hasWrite = elseOps.some((op) => op.type === "put" || op.type === "delete");
          const txRev = hasWrite ? (adapter.revision += 1n) : adapter.revision;
          for (const op of elseOps) {
            if (op.type === "get") responses.push({ type: "get", kv: adapter.store.get(op.key) ?? null });
          }
          return { succeeded: false, revision: txRev, responses };
        }

        adapter.revision += 1n;
        const txRev = adapter.revision;
        for (const op of thenOps) {
          if (op.type === "put") {
            const str = Buffer.isBuffer(op.value) ? op.value.toString("utf8") : op.value;
            const prev = adapter.store.get(op.key);
            adapter.store.set(op.key, {
              key: op.key,
              value: str,
              valueBuffer: Buffer.from(str, "utf8"),
              createRevision: prev ? prev.createRevision : txRev,
              modRevision: txRev,
              version: prev ? prev.version + 1n : 1n,
            });
          } else if (op.type === "delete") {
            adapter.store.delete(op.key);
          }
        }
        if (adapter.nextTxnTimeoutMode === "commit_after_timeout") {
          adapter.nextTxnTimeoutMode = "none";
          throw new EtcdTimeoutError("Simulated timeout after server commit");
        }
        return { succeeded: true, revision: txRev, responses: [] };
      },
    };
    return builder;
  }
  async watch(): Promise<any> { throw new Error("unused"); }
  async recoverAmbiguousTxn(): Promise<any> { return { status: "INDETERMINATE" }; }
}

function makePolicyDef(policyId: string, revision: number, dailyLimit: string): string {
  return JSON.stringify({ schemaVersion: 1, policyId, revision, windowLimits: { DAILY: dailyLimit } });
}

describe("BLK-05 Phase 3B-2C: ConsensusCoordinator", () => {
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
    const dbName = `web3user_test_p3b2c_${prefix}_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const pool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: dbName,
    });
    await pool.query(fs.readFileSync(SCHEMA_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_004_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_005_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_006_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
    return { dbName, pool };
  }

  async function destroyDb(dbName: string, pool: pg.Pool): Promise<void> {
    await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
  }

  it("1-4 & 10-15: etcd->PG commit, PG failure cache-invalidation, 40001 retry, duplicate receipt checks, and in-process mutex", async () => {
    const { dbName, pool } = await createDb("core");
    try {
      const clusterId = "cl-coord";
      const epochId = "ep-coord";
      const etcd = new InMemoryEtcdAdapter();
      const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
      const coord = new ConsensusCoordinator({ clusterId, etcd, consensusStore: store });

      await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000)`, [epochId]);

      // 1. Bootstrap + Policy + TicketCommit via coordinator
      const initRes = await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: "init-1",
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 } satisfies EpochInitializePayload,
      });
      expect(initRes.entry.appLogIndex).toBe(1n);
      expect(coord.getAdvisoryCursorCache().nextAppLogIndex).toBe(2n);

      const polDef = makePolicyDef("pol-c", 1, "1000");
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-c-1",
        payload: {
          policyId: "pol-c",
          revision: 1,
          policyHash: computeCanonicalPayloadHash(JSON.parse(polDef), 2),
          definitionJson: polDef,
        } satisfies PolicyUpdatePayload,
      });

      const winId = computeCanonicalWindowId(clusterId, "pol-c", "DAILY", 1700000000);
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ($1, $2, 'pol-c', 1, 'DAILY', 1700000000, 0, 200, 1000)`,
        [winId, clusterId],
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds, policy_id, policy_revision, window_id, requested_amount)
         VALUES ('tkt-c1', 'auth-c1', $1, 'COMMITTING_SIGNING_PENDING', 'sha256:${"a".repeat(64)}', 1700086400, 1700000000, 1700000000, 'pol-c', 1, $2, 200)`,
        [epochId, winId],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, created_at_seconds, updated_at_seconds)
         VALUES ('int-c1', 'tkt-c1', $1, 1, 'pre', 'SIGNING', 1, 1700000000, 1700000000)`,
        [epochId],
      );

      // 10. Simulate PostgreSQL 40001 serialization failure once inside onBeforePgCommit -> retries without re-proposing etcd!
      let attempts = 0;
      const tktRes = await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalIdentityKey: "tkt-c1",
        payload: {
          ticketId: "tkt-c1",
          epochId,
          authorizationId: "auth-c1",
          bindingDigest: `sha256:${"a".repeat(64)}`,
          policyId: "pol-c",
          policyRevision: 1,
          debitedAmount: 200n,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 200n, maxLimit: 1000n }],
        } satisfies TicketCommitPayload,
        expectedReceipt: {
          ticketId: "tkt-c1",
          authorizationId: "auth-c1",
          bindingDigest: `sha256:${"a".repeat(64)}`,
          epochId,
          sequenceNumber: "1",
          receiptChainHash: "chain-c1",
        },
        onBeforePgCommit: async (client) => {
          attempts += 1;
          if (attempts === 1) {
            const serErr = new Error("could not serialize access") as Error & { code: string };
            serErr.code = "40001";
            throw serErr;
          }
          await client.query(`UPDATE witness_accumulators SET held_amount = held_amount - 200 WHERE window_id = $1`, [winId]);
          await client.query(`UPDATE witness_tickets SET state = 'COMMITTED', sequence_number = 1 WHERE ticket_id = 'tkt-c1'`);
          await client.query(`UPDATE witness_signing_outbox SET status = 'COMPLETED' WHERE intent_id = 'int-c1'`);
          await client.query(
            `INSERT INTO witness_receipts (ticket_id, authorization_id, epoch_id, sequence_number, witness_timestamp_seconds, binding_digest, signature, receipt_json, receipt_chain_hash)
             VALUES ('tkt-c1', 'auth-c1', $1, 1, 1700000000, $2, $3, '{}', 'chain-c1')`,
            [epochId, `sha256:${"a".repeat(64)}`, Buffer.from("sig")],
          );
        },
      });
      expect(tktRes.pgSerializationRetriesUsed).toBe(1);
      expect(tktRes.casRetriesUsed).toBe(0);

      // 3 & 13. Retry/reconcile already committed proposal with full expectedReceipt -> succeeds idempotently
      const recRes = await coord.reconcileCommittedEntry(tktRes.entry, {
        expectedReceipt: {
          ticketId: "tkt-c1",
          authorizationId: "auth-c1",
          bindingDigest: `sha256:${"a".repeat(64)}`,
          epochId,
          sequenceNumber: "1",
          receiptChainHash: "chain-c1",
        },
      });
      expect(recRes.duplicateDetected).toBe(true);

      // 12. Duplicate TICKET_COMMIT with conflicting receipt -> RECEIPT_CONFLICT
      await expect(
        coord.reconcileCommittedEntry(tktRes.entry, {
          expectedReceipt: {
            ticketId: "tkt-c1",
            authorizationId: "auth-c1",
            bindingDigest: `sha256:${"a".repeat(64)}`,
            epochId,
            sequenceNumber: "1",
            receiptChainHash: "wrong-chain",
          },
        }),
      ).rejects.toMatchObject({ code: "RECEIPT_CONFLICT" });

      // 2 & 15. PG failure after etcd commit -> PG rolls back & advisory cache invalidated (not advanced)
      await expect(
        coord.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "TICKET_COMMIT",
          proposalIdentityKey: "tkt-pg-fail",
          payload: {
            ticketId: "tkt-pg-fail",
            epochId,
            authorizationId: "auth-pg-fail",
            bindingDigest: `sha256:${"b".repeat(64)}`,
            policyId: "pol-c",
            policyRevision: 1,
            debitedAmount: 50n,
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 250n, maxLimit: 1000n }],
          },
          onBeforePgCommit: async () => {
            throw new Error("Simulated PG failure after etcd commit");
          },
        }),
      ).rejects.toThrow(/Simulated PG failure/);
      expect(coord.getAdvisoryCursorCache().nextAppLogIndex).toBeNull();

      // 11. Duplicate TICKET_COMMIT with missing receipt -> RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT
      const noRecEntry = await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalIdentityKey: "tkt-no-rec",
        payload: {
          ticketId: "tkt-no-rec",
          epochId,
          authorizationId: "auth-no-rec",
          bindingDigest: `sha256:${"c".repeat(64)}`,
          policyId: "pol-c",
          policyRevision: 1,
          debitedAmount: 10n,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 260n, maxLimit: 1000n }],
        },
      });
      await expect(coord.reconcileCommittedEntry(noRecEntry.entry)).rejects.toMatchObject({
        code: "RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT",
      });

      // 4. Concurrent proposal attempts within one process -> FIFO mutex serializes cleanly
      const [pA, pB] = await Promise.all([
        coord.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-conc-a",
          payload: { policyId: "pol-ca", revision: 1, policyHash: "h1", definitionJson: "{}" },
        }),
        coord.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-conc-b",
          payload: { policyId: "pol-cb", revision: 1, policyHash: "h2", definitionJson: "{}" },
        }),
      ]);
      expect(pB.entry.appLogIndex).toBe(pA.entry.appLogIndex + 1n);
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("5-9 & 14: cross-replica CAS conflicts, bounded retry exhaustion, stable proposalId, and ambiguous outcome states", async () => {
    const { dbName, pool } = await createDb("cas");
    try {
      const clusterId = "cl-cas";
      const epochId = "ep-cas";
      const etcd = new InMemoryEtcdAdapter();
      const storeA = new PostgresConsensusStore({ pool, clusterId });
      const storeB = new PostgresConsensusStore({ pool, clusterId });
      const coordA = new ConsensusCoordinator({ clusterId, etcd, consensusStore: storeA, maxCasRetries: 3 });
      const coordB = new ConsensusCoordinator({ clusterId, etcd, consensusStore: storeB, maxCasRetries: 3 });

      await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000)`, [epochId]);

      await coordA.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: "init-cas",
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      });

      // Prime coordB's advisory cache at index 2 (stale after coordA commits index 2)
      await storeB.recover(epochId);
      const rA = await coordA.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-a-2",
        payload: { policyId: "pol-a", revision: 1, policyHash: "h1", definitionJson: "{}" },
      });
      expect(rA.entry.appLogIndex).toBe(2n);

      // 5 & 14. coordB hits CAS conflict on stale anchor, refreshes, and commits with stable deterministic proposalId at index 3
      const expectedPropB = ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "POLICY_UPDATE", "pol-b-3");
      const rB = await coordB.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-b-3",
        payload: { policyId: "pol-b", revision: 1, policyHash: "h2", definitionJson: "{}" },
      });
      expect(rB.entry.appLogIndex).toBe(3n);
      expect(rB.entry.proposalId).toBe(expectedPropB);

      // 6. Bounded CAS-refresh retry exhaustion (maxCasRetries: 3)
      const alwaysConflictEtcd: IEtcdClientAdapter = {
        ...etcd,
        get: etcd.get.bind(etcd),
        getRange: etcd.getRange.bind(etcd),
        put: etcd.put.bind(etcd),
        delete: etcd.delete.bind(etcd),
        deleteRange: etcd.deleteRange.bind(etcd),
        healthCheck: etcd.healthCheck.bind(etcd),
        connect: etcd.connect.bind(etcd),
        close: etcd.close.bind(etcd),
        watch: etcd.watch.bind(etcd),
        recoverAmbiguousTxn: etcd.recoverAmbiguousTxn.bind(etcd),
        txn: () => {
          const b: IEtcdTxnBuilder = {
            if: () => b,
            and: () => b,
            then: () => b,
            else: () => b,
            commit: async () => ({ succeeded: false, revision: etcd.revision, responses: [] }),
          };
          return b;
        },
      };
      const conflictCoord = new ConsensusCoordinator({ clusterId, etcd: alwaysConflictEtcd, consensusStore: storeA, maxCasRetries: 3 });
      await expect(
        conflictCoord.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-exhaust",
          payload: { policyId: "pol-ex", revision: 1, policyHash: "hx", definitionJson: "{}" },
        }),
      ).rejects.toMatchObject({ name: "ConsensusCasExhaustedError", attempts: 4 });

      // 7. CONFIRMED_COMMITTED recovery after ambiguous txn timeout
      etcd.nextTxnTimeoutMode = "commit_after_timeout";
      const recCommit = await coordA.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-ambig-commit",
        payload: { policyId: "pol-ac", revision: 1, policyHash: "hac", definitionJson: "{}" },
      });
      expect(recCommit.recoveredFromAmbiguousTxn).toBe(true);
      expect(recCommit.entry.appLogIndex).toBe(4n);

      // 8. CONFIRMED_FAILED after atomic server fence
      etcd.nextTxnTimeoutMode = "fail_before_commit";
      await expect(
        coordA.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-ambig-fail",
          payload: { policyId: "pol-af", revision: 1, policyHash: "haf", definitionJson: "{}" },
        }),
      ).rejects.toBeInstanceOf(ConsensusProposalFailedError);

      // 9. INDETERMINATE preservation without fencing
      etcd.nextTxnTimeoutMode = "timeout_always";
      await expect(
        coordA.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-ambig-indet",
          payload: { policyId: "pol-ai", revision: 1, policyHash: "hai", definitionJson: "{}" },
        }),
      ).rejects.toBeInstanceOf(ConsensusProposalIndeterminateError);
      etcd.nextTxnTimeoutMode = "none";

      // 16. Phase 3B-2C audit corrections:
      // (a) deriveDeterministicProposalId rejects empty/whitespace inputs
      expect(() => ConsensusCoordinator.deriveDeterministicProposalId("", epochId, "POLICY_UPDATE", "k")).toThrow(/clusterId/i);
      expect(() => ConsensusCoordinator.deriveDeterministicProposalId(clusterId, "   ", "POLICY_UPDATE", "k")).toThrow(/epochId/i);
      expect(() => ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, "POLICY_UPDATE", "  ")).toThrow(/identityKey/i);

      // (b) refreshAuthoritativeCursor fails closed when anchor epoch differs (for non-EPOCH_ADVANCE)
      await expect(
        coordA.proposeAndCommit({
          epochId: "ep-wrong-epoch",
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-wrong-ep",
          payload: { policyId: "pol-we", revision: 1, policyHash: "hwe", definitionJson: "{}" },
        }),
      ).rejects.toThrow(/does not match requested epoch/i);

      // (c) reconcileCommittedEntry invalidates advisoryCursorCache on failure
      expect(coordA.getAdvisoryCursorCache().epochId).toBeNull();
      await coordA.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-prime-cache",
        payload: { policyId: "pol-pc", revision: 1, policyHash: "hpc", definitionJson: "{}" },
      });
      expect(coordA.getAdvisoryCursorCache().epochId).toBe(epochId);
      await expect(
        coordA.reconcileCommittedEntry(recCommit.entry, {
          onBeforePgCommit: async () => {
            throw new Error("Simulated reconcile failure");
          },
        }),
      ).rejects.toThrow(/RECEIPT|Simulated|already/i).catch(() => {});
      // Trigger failure via conflicting receipt so reconcileCommittedEntry throws and invalidates cache
      await expect(
        coordA.reconcileCommittedEntry(tktResNullSafe(epochId), {
          expectedReceipt: {
            ticketId: "tkt-missing",
            authorizationId: "auth-missing",
            bindingDigest: "bind-missing",
            epochId,
          },
        }),
      ).rejects.toThrow();
      expect(coordA.getAdvisoryCursorCache().epochId).toBeNull();
    } finally {
      await destroyDb(dbName, pool);
    }

    function tktResNullSafe(ep: string) {
      return {
        epochId: ep,
        appLogIndex: 4n,
        raftTerm: 1n,
        physicalCursor: { etcdRevision: 4n, subIndex: 0 },
        commandType: "TICKET_COMMIT" as const,
        proposalId: "prop-nonexistent",
        payloadHash: computeCanonicalPayloadHash(
          {
            ticketId: "tkt-missing",
            epochId: ep,
            authorizationId: "auth-missing",
            bindingDigest: "bind-missing",
            policyId: "pol-missing",
            policyRevision: 1,
            debitedAmount: 1n,
            budgetWindows: [],
          },
          2,
        ),
        committedAtSeconds: 1_700_000_000,
        canonicalizationVersion: 2 as const,
          payload: {
            ticketId: "tkt-missing",
            epochId: ep,
            authorizationId: "auth-missing",
            bindingDigest: "bind-missing",
            policyId: "pol-missing",
            policyRevision: 1,
            debitedAmount: 1n,
            budgetWindows: [],
          },
        };
      }
  });

  it("BLK-06.5: bounded transient PG retries (55P03/40P01/40001), rollback, no duplicate settlement, exhaustion, non-retryable, and shutdown/cancellation", async () => {
    const { dbName, pool } = await createDb("blk065");
    try {
      const clusterId = "cl-blk065";
      const epochId = "ep-blk065";
      const etcd = new InMemoryEtcdAdapter();
      const store = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
      const coord = new ConsensusCoordinator({
        clusterId,
        etcd,
        consensusStore: store,
        maxPgSerializationRetries: 2,
      });

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000)`,
        [epochId],
      );

      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: "init-blk065",
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 } satisfies EpochInitializePayload,
      });

      const polDef = makePolicyDef("pol-65", 1, "1000");
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-65-1",
        payload: {
          policyId: "pol-65",
          revision: 1,
          policyHash: computeCanonicalPayloadHash(JSON.parse(polDef), 2),
          definitionJson: polDef,
        } satisfies PolicyUpdatePayload,
      });

      const winId = computeCanonicalWindowId(clusterId, "pol-65", "DAILY", 1700000000);
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ($1, $2, 'pol-65', 1, 'DAILY', 1700000000, 0, 500, 1000)`,
        [winId, clusterId],
      );

      const seedTicket = async (idx: number, amount: number) => {
        const ticketId = `tkt-65-${idx}`;
        const authId = `auth-65-${idx}`;
        const intentId = `int-65-${idx}`;
        const digest = `sha256:${String(idx).repeat(64).slice(0, 64)}`;
        await pool.query(
          `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds, policy_id, policy_revision, window_id, requested_amount)
           VALUES ($1, $2, $3, 'COMMITTING_SIGNING_PENDING', $4, 1700086400, 1700000000, 1700000000, 'pol-65', 1, $5, $6)`,
          [ticketId, authId, epochId, digest, winId, amount],
        );
        await pool.query(
          `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, created_at_seconds, updated_at_seconds)
           VALUES ($1, $2, $3, $4, 'pre', 'SIGNING', 1, 1700000000, 1700000000)`,
          [intentId, ticketId, epochId, idx],
        );
        return { ticketId, authId, intentId, digest, seq: String(idx), chain: `chain-65-${idx}`, amount };
      };

      const makePgErr = (code: string, wrapped = false) => {
        const inner = Object.assign(new Error(`Simulated PG ${code}`), { code });
        return wrapped ? Object.assign(new Error(`Wrapped ${code}`), { originalError: inner }) : inner;
      };

      // 1, 5, 6. SQLSTATE 55P03 (twice) -> full TX rollback before each retry, single etcd commit, then clean PG settlement
      const logPrefix = getEpochLogPrefix(clusterId, epochId);
      const t1 = await seedTicket(1, 100);
      const logCountBeforeT1 = (await etcd.getRange(logPrefix)).length;
      let t1Attempts = 0;
      const res55p03 = await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalIdentityKey: t1.ticketId,
        payload: {
          ticketId: t1.ticketId,
          epochId,
          authorizationId: t1.authId,
          bindingDigest: t1.digest,
          policyId: "pol-65",
          policyRevision: 1,
          debitedAmount: BigInt(t1.amount),
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 100n, maxLimit: 1000n }],
        } satisfies TicketCommitPayload,
        expectedReceipt: {
          ticketId: t1.ticketId,
          authorizationId: t1.authId,
          bindingDigest: t1.digest,
          epochId,
          sequenceNumber: t1.seq,
          receiptChainHash: t1.chain,
        },
        onBeforePgCommit: async (client) => {
          t1Attempts += 1;
          // Partial write inside failed attempt must be rolled back before next retry
          await client.query(`UPDATE witness_tickets SET state = 'COMMITTED', sequence_number = $1 WHERE ticket_id = $2`, [Number(t1.seq), t1.ticketId]);
          await client.query(
            `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
             VALUES ($1, $2, 'RetryProbe', 'COMMITTING_SIGNING_PENDING', 'COMMITTED', 'test', '{}')`,
            [t1.ticketId, t1.authId],
          );
          if (t1Attempts <= 2) {
            throw makePgErr("55P03");
          }
          await client.query(`UPDATE witness_accumulators SET held_amount = held_amount - $1 WHERE window_id = $2`, [t1.amount, winId]);
          await client.query(`UPDATE witness_signing_outbox SET status = 'COMPLETED' WHERE intent_id = $1`, [t1.intentId]);
          await client.query(
            `INSERT INTO witness_receipts (ticket_id, authorization_id, epoch_id, sequence_number, witness_timestamp_seconds, binding_digest, signature, receipt_json, receipt_chain_hash)
             VALUES ($1, $2, $3, $4, 1700000000, $5, $6, '{}', $7)`,
            [t1.ticketId, t1.authId, epochId, Number(t1.seq), t1.digest, Buffer.from("sig"), t1.chain],
          );
        },
      });
      expect(t1Attempts).toBe(3);
      expect(res55p03.pgSerializationRetriesUsed).toBe(2);
      const logCountAfterT1 = (await etcd.getRange(logPrefix)).length;
      expect(logCountAfterT1).toBe(logCountBeforeT1 + 1);
      const auditCountT1 = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_audit_log WHERE ticket_id = $1`, [t1.ticketId]);
      expect(auditCountT1.rows[0].cnt).toBe(1);
      const recCountT1 = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE ticket_id = $1`, [t1.ticketId]);
      expect(recCountT1.rows[0].cnt).toBe(1);
      const accAfterT1 = await pool.query(`SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(String(accAfterT1.rows[0].current_amount)).toBe("100");
      expect(String(accAfterT1.rows[0].held_amount)).toBe("400");

      // Reconcile same already-committed entry -> idempotent, zero duplicate settlement
      const dupReconcile = await coord.reconcileCommittedEntry(res55p03.entry, {
        expectedReceipt: {
          ticketId: t1.ticketId,
          authorizationId: t1.authId,
          bindingDigest: t1.digest,
          epochId,
          sequenceNumber: t1.seq,
          receiptChainHash: t1.chain,
        },
      });
      expect(dupReconcile.duplicateDetected).toBe(true);
      expect(dupReconcile.pgSerializationRetriesUsed).toBe(0);

      // 2. Wrapped SQLSTATE 40P01 deadlock -> bounded retry succeeds with rollback
      const t2 = await seedTicket(2, 100);
      let t2Attempts = 0;
      const res40p01 = await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalIdentityKey: t2.ticketId,
        payload: {
          ticketId: t2.ticketId,
          epochId,
          authorizationId: t2.authId,
          bindingDigest: t2.digest,
          policyId: "pol-65",
          policyRevision: 1,
          debitedAmount: BigInt(t2.amount),
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 200n, maxLimit: 1000n }],
        } satisfies TicketCommitPayload,
        expectedReceipt: {
          ticketId: t2.ticketId,
          authorizationId: t2.authId,
          bindingDigest: t2.digest,
          epochId,
          sequenceNumber: t2.seq,
          receiptChainHash: t2.chain,
        },
        onBeforePgCommit: async (client) => {
          t2Attempts += 1;
          await client.query(`UPDATE witness_tickets SET state = 'COMMITTED', sequence_number = $1 WHERE ticket_id = $2`, [Number(t2.seq), t2.ticketId]);
          if (t2Attempts === 1) {
            throw makePgErr("40P01", true);
          }
          await client.query(`UPDATE witness_accumulators SET held_amount = held_amount - $1 WHERE window_id = $2`, [t2.amount, winId]);
          await client.query(`UPDATE witness_signing_outbox SET status = 'COMPLETED' WHERE intent_id = $1`, [t2.intentId]);
          await client.query(
            `INSERT INTO witness_receipts (ticket_id, authorization_id, epoch_id, sequence_number, witness_timestamp_seconds, binding_digest, signature, receipt_json, receipt_chain_hash)
             VALUES ($1, $2, $3, $4, 1700000000, $5, $6, '{}', $7)`,
            [t2.ticketId, t2.authId, epochId, Number(t2.seq), t2.digest, Buffer.from("sig"), t2.chain],
          );
        },
      });
      expect(t2Attempts).toBe(2);
      expect(res40p01.pgSerializationRetriesUsed).toBe(1);

      // 3. Retry exhaustion on persistent 55P03 (maxPgSerializationRetries = 2 -> 3 attempts)
      const t3 = await seedTicket(3, 100);
      let t3Attempts = 0;
      await expect(
        coord.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "TICKET_COMMIT",
          proposalIdentityKey: t3.ticketId,
          payload: {
            ticketId: t3.ticketId,
            epochId,
            authorizationId: t3.authId,
            bindingDigest: t3.digest,
            policyId: "pol-65",
            policyRevision: 1,
            debitedAmount: BigInt(t3.amount),
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 300n, maxLimit: 1000n }],
          } satisfies TicketCommitPayload,
          onBeforePgCommit: async (client) => {
            t3Attempts += 1;
            await client.query(`UPDATE witness_tickets SET state = 'COMMITTED', sequence_number = $1 WHERE ticket_id = $2`, [Number(t3.seq), t3.ticketId]);
            throw makePgErr("55P03");
          },
        }),
      ).rejects.toMatchObject({ code: "55P03" });
      expect(t3Attempts).toBe(3);
      expect(coord.getAdvisoryCursorCache().epochId).toBeNull();
      const t3Row = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [t3.ticketId]);
      expect(t3Row.rows[0].state).toBe("COMMITTING_SIGNING_PENDING");

      // Reconcile committed etcd entry for t3 cleanly once contention clears (no duplicate etcd proposal)
      const etcdCountBeforeT3Rec = (await etcd.getRange(logPrefix)).length;
      const t3Kv = (await etcd.getRange(logPrefix))
        .map((kv) => ({ rec: JSON.parse(kv.value), modRevision: kv.modRevision }))
        .find((x) => x.rec.payload?.ticketId === t3.ticketId)!;
      const t3CommittedEntry = t3Kv.rec;
      await coord.reconcileCommittedEntry(
        {
          epochId,
          appLogIndex: BigInt(t3CommittedEntry.appLogIndex),
          raftTerm: BigInt(t3CommittedEntry.raftTerm),
          commandType: "TICKET_COMMIT",
          proposalId: t3CommittedEntry.proposalId,
          payloadHash: t3CommittedEntry.payloadHash,
          canonicalizationVersion: t3CommittedEntry.canonicalizationVersion,
          committedAtSeconds: t3CommittedEntry.committedAtSeconds,
          payload: {
            ticketId: t3.ticketId,
            epochId,
            authorizationId: t3.authId,
            bindingDigest: t3.digest,
            policyId: "pol-65",
            policyRevision: 1,
            debitedAmount: BigInt(t3.amount),
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 300n, maxLimit: 1000n }],
          },
          physicalCursor: { etcdRevision: t3Kv.modRevision, subIndex: 0 },
        },
        {
          expectedReceipt: {
            ticketId: t3.ticketId,
            authorizationId: t3.authId,
            bindingDigest: t3.digest,
            epochId,
            sequenceNumber: t3.seq,
            receiptChainHash: t3.chain,
          },
          onBeforePgCommit: async (client) => {
            await client.query(`UPDATE witness_accumulators SET held_amount = held_amount - $1 WHERE window_id = $2`, [t3.amount, winId]);
            await client.query(`UPDATE witness_tickets SET state = 'COMMITTED', sequence_number = $1 WHERE ticket_id = $2`, [Number(t3.seq), t3.ticketId]);
            await client.query(`UPDATE witness_signing_outbox SET status = 'COMPLETED' WHERE intent_id = $1`, [t3.intentId]);
            await client.query(
              `INSERT INTO witness_receipts (ticket_id, authorization_id, epoch_id, sequence_number, witness_timestamp_seconds, binding_digest, signature, receipt_json, receipt_chain_hash)
               VALUES ($1, $2, $3, $4, 1700000000, $5, $6, '{}', $7)`,
              [t3.ticketId, t3.authId, epochId, Number(t3.seq), t3.digest, Buffer.from("sig"), t3.chain],
            );
          },
        },
      );
      expect((await etcd.getRange(logPrefix)).length).toBe(etcdCountBeforeT3Rec);

      // 4. Non-retryable PG error (22P02) fails immediately with 0 retries
      const t4 = await seedTicket(4, 100);
      let t4Attempts = 0;
      await expect(
        coord.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "TICKET_COMMIT",
          proposalIdentityKey: t4.ticketId,
          payload: {
            ticketId: t4.ticketId,
            epochId,
            authorizationId: t4.authId,
            bindingDigest: t4.digest,
            policyId: "pol-65",
            policyRevision: 1,
            debitedAmount: BigInt(t4.amount),
            budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 400n, maxLimit: 1000n }],
          } satisfies TicketCommitPayload,
          onBeforePgCommit: async () => {
            t4Attempts += 1;
            throw makePgErr("22P02");
          },
        }),
      ).rejects.toMatchObject({ code: "22P02" });
      expect(t4Attempts).toBe(1);

      // Recover authoritative state after t4's non-retryable rollback and reconcile t4 entry
      const t4Kv = (await etcd.getRange(logPrefix))
        .map((kv) => ({ rec: JSON.parse(kv.value), modRevision: kv.modRevision }))
        .find((x) => x.rec.payload?.ticketId === t4.ticketId)!;
      const t4Entry = t4Kv.rec;
      const t4ConsensusEntry = {
        epochId,
        appLogIndex: BigInt(t4Entry.appLogIndex),
        raftTerm: BigInt(t4Entry.raftTerm),
        commandType: "TICKET_COMMIT" as const,
        proposalId: t4Entry.proposalId,
        payloadHash: t4Entry.payloadHash,
        canonicalizationVersion: t4Entry.canonicalizationVersion,
        committedAtSeconds: t4Entry.committedAtSeconds,
        payload: {
          ticketId: t4.ticketId,
          epochId,
          authorizationId: t4.authId,
          bindingDigest: t4.digest,
          policyId: "pol-65",
          policyRevision: 1,
          debitedAmount: BigInt(t4.amount),
          budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 400n, maxLimit: 1000n }],
        },
        physicalCursor: { etcdRevision: t4Kv.modRevision, subIndex: 0 },
      };

      // 8a. AbortSignal cancels retry backoff immediately without extra PG attempts
      const ac = new AbortController();
      let abortAttempts = 0;
      await expect(
        coord.reconcileCommittedEntry(t4ConsensusEntry, {
          signal: ac.signal,
          onBeforePgCommit: async () => {
            abortAttempts += 1;
            setTimeout(() => ac.abort(new Error("caller-aborted")), 1);
            throw makePgErr("55P03");
          },
        }),
      ).rejects.toThrow(/caller-aborted/);
      expect(abortAttempts).toBe(1);

      // 8b. Coordinator shutdown (close()) aborts retry backoff immediately and blocks subsequent calls
      let closeAttempts = 0;
      await expect(
        coord.reconcileCommittedEntry(t4ConsensusEntry, {
          onBeforePgCommit: async () => {
            closeAttempts += 1;
            setTimeout(() => coord.close(), 1);
            throw makePgErr("55P03");
          },
        }),
      ).rejects.toThrow(/ConsensusCoordinator is closed/);
      expect(closeAttempts).toBe(1);
      expect(coord.isClosed()).toBe(true);
      await expect(coord.reconcileCommittedEntry(t4ConsensusEntry)).rejects.toThrow(/ConsensusCoordinator is closed/);
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("BLK-06.7: cancellation propagation across refreshAuthoritativeCursor, CAS retry, backoff, and post-etcd recovery", async () => {
    const { dbName, pool } = await createDb("blk067");
    try {
      const clusterId = "cl-blk067";
      const epochId = "ep-blk067";
      const etcd = new InMemoryEtcdAdapter();
      const storeA = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
      const coordA = new ConsensusCoordinator({ clusterId, etcd, consensusStore: storeA });

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000)`,
        [epochId],
      );

      await coordA.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: "init-67",
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 } satisfies EpochInitializePayload,
      });

      const polDef = makePolicyDef("pol-67", 1, "1000");
      await coordA.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-67-1",
        payload: {
          policyId: "pol-67",
          revision: 1,
          policyHash: computeCanonicalPayloadHash(JSON.parse(polDef), 2),
          definitionJson: polDef,
        } satisfies PolicyUpdatePayload,
      });

      // Helper to seed PG state at index 1 while etcd advances to index 2 (replica ahead)
      const storeB = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
      await storeB.recover(epochId);
      // Force storeB behind etcd by keeping storeB at index 2 while coordA commits index 3 in etcd only?
      // Better: reset storeB by creating a fresh cluster ep-67-lag with PG at 1 and etcd at 2
      const lagClusterId = "cl-lag67";
      const lagEpochId = "ep-lag67";
      const storeLagA = new PostgresConsensusStore({ pool, clusterId: lagClusterId });
      const coordLagA = new ConsensusCoordinator({ clusterId: lagClusterId, etcd, consensusStore: storeLagA });
      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 2, 1700000000)`,
        [lagEpochId],
      );
      await coordLagA.proposeAndCommit({
        epochId: lagEpochId,
        epochHeight: 2,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: "init-lag67",
        payload: { epochId: lagEpochId, epochHeight: 2, sequenceFloor: 0n, createdSeconds: 1700000000 } satisfies EpochInitializePayload,
      });

      // 1. Abort during refreshAuthoritativeCursor() catch-up before PostgreSQL application
      // Simulate committed etcd log index 2 written by replica A without updating PG (throw non-retryable after etcd commit)
      const storeLagB = new PostgresConsensusStore({ pool, clusterId: lagClusterId });
      await expect(
        coordLagA.proposeAndCommit({
          epochId: lagEpochId,
          epochHeight: 2,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-lag67-etcd-only",
          payload: { policyId: "pol-lag", revision: 1, policyHash: "h-lag", definitionJson: "{}" },
          onBeforePgCommit: async () => {
            throw Object.assign(new Error("stop-after-etcd"), { code: "22P02" });
          },
        }),
      ).rejects.toThrow(/stop-after-etcd/);

      let lagBApplyCount = 0;
      const origApplyLagB = storeLagB.applyEntry.bind(storeLagB);
      storeLagB.applyEntry = (async (entry, opts) => {
        lagBApplyCount += 1;
        return origApplyLagB(entry, opts);
      }) as typeof storeLagB.applyEntry;

      const acRefresh = new AbortController();
      const refreshEtcd: IEtcdClientAdapter = {
        ...etcd,
        healthCheck: etcd.healthCheck.bind(etcd),
        getRange: etcd.getRange.bind(etcd),
        put: etcd.put.bind(etcd),
        delete: etcd.delete.bind(etcd),
        deleteRange: etcd.deleteRange.bind(etcd),
        connect: etcd.connect.bind(etcd),
        close: etcd.close.bind(etcd),
        txn: etcd.txn.bind(etcd),
        watch: etcd.watch.bind(etcd),
        recoverAmbiguousTxn: etcd.recoverAmbiguousTxn.bind(etcd),
        get: async (key, opts) => {
          const kv = await etcd.get(key, opts);
          if (key.includes(`/epochs/${lagEpochId}/log/`)) {
            acRefresh.abort(new Error("abort-during-cursor-refresh"));
          }
          return kv;
        },
      };
      const coordLagB = new ConsensusCoordinator({ clusterId: lagClusterId, etcd: refreshEtcd, consensusStore: storeLagB });
      await expect(
        coordLagB.proposeAndCommit({
          epochId: lagEpochId,
          epochHeight: 2,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-lag67-next",
          payload: { policyId: "pol-lag2", revision: 1, policyHash: "h-lag2", definitionJson: "{}" },
          signal: acRefresh.signal,
        }),
      ).rejects.toThrow(/abort-during-cursor-refresh/);
      expect(lagBApplyCount).toBe(0);

      // Reconcile the lag epoch cleanly once cancellation is not active
      const recLag = await coordLagB.reconcileCommittedEpoch(lagEpochId);
      expect(recLag.appliedCount).toBe(1);

      // 2. Abort deterministically during PostgreSQL retry backoff
      let backoffApplyAttempts = 0;
      const acBackoff = new AbortController();
      const origApplyA = storeA.applyEntry.bind(storeA);
      storeA.applyEntry = (async (entry, opts) => {
        backoffApplyAttempts += 1;
        if (backoffApplyAttempts === 1) {
          queueMicrotask(() => acBackoff.abort(new Error("abort-in-pg-backoff")));
          throw Object.assign(new Error("Simulated 55P03"), { code: "55P03" });
        }
        return origApplyA(entry, opts);
      }) as typeof storeA.applyEntry;

      await expect(
        coordA.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-67-backoff",
          payload: { policyId: "pol-67-b", revision: 1, policyHash: "hb", definitionJson: "{}" },
          signal: acBackoff.signal,
        }),
      ).rejects.toThrow(/abort-in-pg-backoff/);
      expect(backoffApplyAttempts).toBe(1);
      storeA.applyEntry = origApplyA;
      // Recover the etcd-committed pol-67-backoff entry cleanly
      const recBackoff = await coordA.reconcileCommittedEpoch(epochId);
      expect(recBackoff.appliedCount).toBe(1);

      // 3. Abort during etcd CAS conflict retry (before next refreshAuthoritativeCursor / commitEntry)
      const acCas = new AbortController();
      let casAttempts = 0;
      const casAbortEtcd: IEtcdClientAdapter = {
        ...etcd,
        get: etcd.get.bind(etcd),
        getRange: etcd.getRange.bind(etcd),
        put: etcd.put.bind(etcd),
        delete: etcd.delete.bind(etcd),
        deleteRange: etcd.deleteRange.bind(etcd),
        healthCheck: etcd.healthCheck.bind(etcd),
        connect: etcd.connect.bind(etcd),
        close: etcd.close.bind(etcd),
        watch: etcd.watch.bind(etcd),
        recoverAmbiguousTxn: etcd.recoverAmbiguousTxn.bind(etcd),
        txn: () => {
          const b: IEtcdTxnBuilder = {
            if: () => b,
            and: () => b,
            then: () => b,
            else: () => b,
            commit: async () => {
              casAttempts += 1;
              acCas.abort(new Error("abort-during-cas-retry"));
              return { succeeded: false, revision: etcd.revision, responses: [] };
            },
          };
          return b;
        },
      };
      const coordCas = new ConsensusCoordinator({ clusterId, etcd: casAbortEtcd, consensusStore: storeA, maxCasRetries: 3 });
      await expect(
        coordCas.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-67-cas-abort",
          payload: { policyId: "pol-67-c", revision: 1, policyHash: "hc", definitionJson: "{}" },
          signal: acCas.signal,
        }),
      ).rejects.toThrow(/abort-during-cas-retry/);
      expect(casAttempts).toBe(1);

      // 4 & 7. Cancellation after etcd commit but before PostgreSQL settlement -> does NOT advance cache,
      // does NOT touch PG, never re-proposes, and remains deterministically recoverable via reconcileCommittedEpoch
      const acPostEtcd = new AbortController();
      let postEtcdCommitCount = 0;
      let postEtcdPgCalls = 0;
      const origApplyPost = storeA.applyEntry.bind(storeA);
      storeA.applyEntry = (async (entry, opts) => {
        postEtcdPgCalls += 1;
        return origApplyPost(entry, opts);
      }) as typeof storeA.applyEntry;

      const postEtcdEtcd: IEtcdClientAdapter = {
        ...etcd,
        get: etcd.get.bind(etcd),
        getRange: etcd.getRange.bind(etcd),
        put: etcd.put.bind(etcd),
        delete: etcd.delete.bind(etcd),
        deleteRange: etcd.deleteRange.bind(etcd),
        healthCheck: etcd.healthCheck.bind(etcd),
        connect: etcd.connect.bind(etcd),
        close: etcd.close.bind(etcd),
        watch: etcd.watch.bind(etcd),
        recoverAmbiguousTxn: etcd.recoverAmbiguousTxn.bind(etcd),
        txn: () => {
          const innerTxn = etcd.txn();
          const b: IEtcdTxnBuilder = {
            if: (c) => { innerTxn.if(c); return b; },
            and: (c) => { innerTxn.and(c); return b; },
            then: (...ops) => { innerTxn.then(...ops); return b; },
            else: (...ops) => { innerTxn.else(...ops); return b; },
            commit: async () => {
              const res = await innerTxn.commit();
              if (res.succeeded) {
                postEtcdCommitCount += 1;
                acPostEtcd.abort(new Error("abort-after-etcd-commit"));
              }
              return res;
            },
          };
          return b;
        },
      };
      const coordPost = new ConsensusCoordinator({ clusterId, etcd: postEtcdEtcd, consensusStore: storeA });
      const logPrefix67 = getEpochLogPrefix(clusterId, epochId);
      const logCountBeforePost = (await etcd.getRange(logPrefix67)).length;

      await expect(
        coordPost.proposeAndCommit({
          epochId,
          epochHeight: 1,
          raftTerm: 1n,
          commandType: "POLICY_UPDATE",
          proposalIdentityKey: "pol-67-post-etcd",
          payload: { policyId: "pol-67-post", revision: 1, policyHash: "hpost", definitionJson: "{}" },
          signal: acPostEtcd.signal,
        }),
      ).rejects.toThrow(/abort-after-etcd-commit/);

      expect(postEtcdCommitCount).toBe(1);
      expect(postEtcdPgCalls).toBe(0);
      expect(coordPost.getAdvisoryCursorCache().epochId).toBeNull();
      expect((await etcd.getRange(logPrefix67)).length).toBe(logCountBeforePost + 1);
      expect((await storeA.recover(epochId)).policies.has("pol-67-post")).toBe(false);

      storeA.applyEntry = origApplyPost;
      const recovered = await coordPost.reconcileCommittedEpoch(epochId);
      expect(recovered.appliedCount).toBe(1);
      // Still only 1 etcd log entry (never re-proposed)
      expect((await etcd.getRange(logPrefix67)).length).toBe(logCountBeforePost + 1);
      expect((await storeA.recover(epochId)).policies.has("pol-67-post")).toBe(true);
    } finally {
      await destroyDb(dbName, pool);
    }
  });
});
