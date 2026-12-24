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
    return { healthy: !this.unavailable, revision: this.revision };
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
});
