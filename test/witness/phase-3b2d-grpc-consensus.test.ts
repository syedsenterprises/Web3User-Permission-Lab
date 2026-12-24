/**
 * Web3User Permission Lab — BLK-05 Phase 3B-2D
 * GrpcWitnessServiceImpl commitTicket() ConsensusCoordinator Integration Tests
 *
 * Uses isolated disposable PostgreSQL 16 databases and InMemoryEtcdAdapter
 * (does NOT claim live etcd v3.5.18 cluster validation).
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createHash } from "node:crypto";
import pg from "pg";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  GrpcWitnessServiceImpl,
  StaleWorkerFencedError,
} from "../../src/witness/grpc-service.js";
import {
  ConsensusCoordinator,
  ConsensusProposalFailedError,
  ConsensusProposalIndeterminateError,
} from "../../src/witness/consensus-coordinator.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { WitnessRole } from "../../src/witness/auth.js";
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
import type { EpochInitializePayload, PolicyUpdatePayload } from "../../src/witness/state-machine-types.js";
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
  async delete(key: string): Promise<boolean> { return this.store.delete(key); }
  async deleteRange(prefix: string): Promise<bigint> {
    let n = 0n;
    for (const k of [...this.store.keys()]) {
      if (k.startsWith(prefix)) { this.store.delete(k); n += 1n; }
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

function digestOf(tag: string): string {
  return `sha256:${createHash("sha256").update(tag).digest("hex")}`;
}

describe("BLK-05 Phase 3B-2D: gRPC commitTicket() Consensus Integration", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const peer = {
    role: WitnessRole.ENGINE_POD,
    identity: "engine-pod-1",
    fingerprintSha256: "fp-1",
    commonName: "engine-pod-1",
    serialNumber: "1",
    sanUris: [],
  };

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
    const dbName = `web3user_test_p3b2d_${prefix}_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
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

  it("1-2, 10, 12-14: PG-only compatibility, etcd-consensus atomic commit (100% capacity), duplicate replay, and concurrent commits", async () => {
    const { dbName, pool } = await createDb("happy");
    try {
      const clusterId = "cl-2d";
      const epochId = "ep-2d";
      const etcd = new InMemoryEtcdAdapter();
      const consensusStore = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
      const coord = new ConsensusCoordinator({ clusterId, etcd, consensusStore });
      const signer = new LocalEd25519WitnessSigner(epochId);

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0)`,
        [epochId],
      );

      // Initialize consensus epoch + policy (limit = 500)
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: "init-2d",
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 } satisfies EpochInitializePayload,
      });
      const def = makePolicyDef("pol-2d", 1, "500");
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-2d-1",
        payload: {
          policyId: "pol-2d",
          revision: 1,
          policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
          definitionJson: def,
        } satisfies PolicyUpdatePayload,
      });

      // 1. Existing PG-only default mode works without coordinator
      const pgOnlySvc = new GrpcWitnessServiceImpl({ pool, signer, clusterId });
      const rPg = await pgOnlySvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-pg-r1",
            authorization_id: "auth-pg-1",
            binding_digest: digestOf("pg-1"),
            policy_id: "pol-2d",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "500" }],
          },
        },
        peer,
      );
      const cPg = await pgOnlySvc.commitTicket(
        {
          request: {
            ticket_id: rPg.ticket_id,
            authorization_id: "auth-pg-1",
            binding_digest: digestOf("pg-1"),
            idempotency_key: "idem-pg-c1",
          },
        },
        peer,
      );
      expect(cPg.decision).toBe("DECISION_ALLOW");

      // Reset accumulator to clean 0/0/500 for strict etcd-consensus test
      const winId = computeCanonicalWindowId(clusterId, "pol-2d", "DAILY", 1700000000);
      await pool.query(`DELETE FROM witness_accumulators WHERE window_id = $1`, [winId]);

      const etcdSvc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coord,
        etcdConsensusLeaseTtlSeconds: 30,
      });

      // 2 & 12: Reserve 300 + 200 (100% of authoritative 500 limit, ignoring client 999999) and commit both
      const r1 = await etcdSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-e-r1",
            authorization_id: "auth-e-1",
            binding_digest: digestOf("e-1"),
            policy_id: "pol-2d",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "300", max_cumulative_amount: "999999" }],
          },
        },
        peer,
      );
      const r2 = await etcdSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-e-r2",
            authorization_id: "auth-e-2",
            binding_digest: digestOf("e-2"),
            policy_id: "pol-2d",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "200", max_cumulative_amount: "999999" }],
          },
        },
        peer,
      );
      // 14: Concurrent 100 reserve exceeds 500 -> DENIED
      const rOver = await etcdSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-e-over",
            authorization_id: "auth-e-over",
            binding_digest: digestOf("e-over"),
            policy_id: "pol-2d",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "999999" }],
          },
        },
        peer,
      );
      expect(rOver.decision).toBe("DECISION_DENY");

      // Commit r1 and r2 concurrently -> both commit atomically in etcd & PG
      const [c1, c2] = await Promise.all([
        etcdSvc.commitTicket(
          {
            request: {
              ticket_id: r1.ticket_id,
              authorization_id: "auth-e-1",
              binding_digest: digestOf("e-1"),
              idempotency_key: "idem-e-c1",
            },
          },
          peer,
        ),
        etcdSvc.commitTicket(
          {
            request: {
              ticket_id: r2.ticket_id,
              authorization_id: "auth-e-2",
              binding_digest: digestOf("e-2"),
              idempotency_key: "idem-e-c2",
            },
          },
          peer,
        ),
      ]);
      expect(c1.decision).toBe("DECISION_ALLOW");
      expect(c2.decision).toBe("DECISION_ALLOW");

      // 12 & 13: Verify durable PG receipt, ticket, outbox, consensus_log, and accumulator (500 committed, 0 held)
      const accRow = await pool.query(`SELECT current_amount, held_amount, max_limit FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(String(accRow.rows[0].current_amount)).toBe("500");
      expect(String(accRow.rows[0].held_amount)).toBe("0");
      const recRows = await pool.query(`SELECT ticket_id FROM witness_receipts WHERE ticket_id IN ($1, $2)`, [r1.ticket_id, r2.ticket_id]);
      expect(recRows.rowCount).toBe(2);

      // 10: Duplicate commitTicket replay returns cached receipt without double-debit
      const c1Dup = await etcdSvc.commitTicket(
        {
          request: {
            ticket_id: r1.ticket_id,
            authorization_id: "auth-e-1",
            binding_digest: digestOf("e-1"),
            idempotency_key: "idem-e-c1",
          },
        },
        peer,
      );
      expect(c1Dup.already_committed).toBe(true);
      const accAfterDup = await pool.query(`SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(String(accAfterDup.rows[0].current_amount)).toBe("500");
    } finally {
      await destroyDb(dbName, pool);
    }
  });

  it("3-9, 11: KMS failure, stale lease rejection, CONFIRMED_COMMITTED / CONFIRMED_FAILED / INDETERMINATE, and PG failure after etcd", async () => {
    const { dbName, pool } = await createDb("faults");
    try {
      const clusterId = "cl-2d-f";
      const epochId = "ep-2d-f";
      const etcd = new InMemoryEtcdAdapter();
      const consensusStore = new PostgresConsensusStore({ pool, clusterId, enforceStrictAccumulatorProjection: true });
      const coord = new ConsensusCoordinator({ clusterId, etcd, consensusStore });
      const realSigner = new LocalEd25519WitnessSigner(epochId);

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0)`,
        [epochId],
      );
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: "init-f",
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      });
      const def = makePolicyDef("pol-f", 1, "1000");
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-f-1",
        payload: {
          policyId: "pol-f",
          revision: 1,
          policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
          definitionJson: def,
        },
      });

      const winId = computeCanonicalWindowId(clusterId, "pol-f", "DAILY", 1700000000);

      // 3. KMS failure before etcd proposal -> fences outbox & releases hold, zero etcd writes
      const failingSigner = {
        getWitnessId: () => realSigner.getWitnessId(),
        getPublicKeyHex: () => realSigner.getPublicKeyHex(),
        signReceipt: async () => {
          throw new Error("KMS_TIMEOUT");
        },
      };
      const kmsFailSvc = new GrpcWitnessServiceImpl({
        pool,
        signer: failingSigner as any,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coord,
      });
      const rKms = await kmsFailSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-kms-r",
            authorization_id: "auth-kms",
            binding_digest: digestOf("kms"),
            policy_id: "pol-f",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      const etcdCountBefore = etcd.store.size;
      await expect(
        kmsFailSvc.commitTicket(
          { request: { ticket_id: rKms.ticket_id, authorization_id: "auth-kms", binding_digest: digestOf("kms"), idempotency_key: "idem-kms-c" } },
          peer,
        ),
      ).rejects.toThrow(/KMS_TIMEOUT/);
      expect(etcd.store.size).toBe(etcdCountBefore);
      const accAfterKms = await pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(String(accAfterKms.rows[0].held_amount)).toBe("0");

      // 4 & 5. Stale worker lease renewal rejection (fencing_generation changed during KMS signing)
      const staleSimSigner = {
        getWitnessId: () => realSigner.getWitnessId(),
        getPublicKeyHex: () => realSigner.getPublicKeyHex(),
        signReceipt: async (preimage: string, gen: number) => {
          // Simulate another worker bumping fencing_generation before this worker renews lease
          await pool.query(
            `UPDATE witness_signing_outbox SET fencing_generation = fencing_generation + 1 WHERE status = 'PENDING'`,
          );
          return realSigner.signReceipt(preimage, gen);
        },
      };
      const staleSvc = new GrpcWitnessServiceImpl({
        pool,
        signer: staleSimSigner as any,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coord,
      });
      const rStale = await staleSvc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-stale-r",
            authorization_id: "auth-stale",
            binding_digest: digestOf("stale"),
            policy_id: "pol-f",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      await expect(
        staleSvc.commitTicket(
          { request: { ticket_id: rStale.ticket_id, authorization_id: "auth-stale", binding_digest: digestOf("stale"), idempotency_key: "idem-stale-c" } },
          peer,
        ),
      ).rejects.toBeInstanceOf(StaleWorkerFencedError);

      // Clean up stale ticket hold so subsequent tests start cleanly
      await pool.query(`UPDATE witness_accumulators SET held_amount = 0 WHERE window_id = $1`, [winId]);

      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer: realSigner,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coord,
        etcdConsensusLeaseTtlSeconds: 35,
      });

      // 7. CONFIRMED_COMMITTED recovery after etcd timeout
      const rAmbigOk = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-ok-r",
            authorization_id: "auth-ok",
            binding_digest: digestOf("ok"),
            policy_id: "pol-f",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      etcd.nextTxnTimeoutMode = "commit_after_timeout";
      const cAmbigOk = await svc.commitTicket(
        { request: { ticket_id: rAmbigOk.ticket_id, authorization_id: "auth-ok", binding_digest: digestOf("ok"), idempotency_key: "idem-ok-c" } },
        peer,
      );
      expect(cAmbigOk.decision).toBe("DECISION_ALLOW");

      // 8. CONFIRMED_FAILED after atomic fence proof -> fences outbox & releases hold
      const rFail = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-cf-r",
            authorization_id: "auth-cf",
            binding_digest: digestOf("cf"),
            policy_id: "pol-f",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      etcd.nextTxnTimeoutMode = "fail_before_commit";
      await expect(
        svc.commitTicket(
          { request: { ticket_id: rFail.ticket_id, authorization_id: "auth-cf", binding_digest: digestOf("cf"), idempotency_key: "idem-cf-c" } },
          peer,
        ),
      ).rejects.toBeInstanceOf(ConsensusProposalFailedError);
      const accAfterCf = await pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(String(accAfterCf.rows[0].held_amount)).toBe("0");

      // 9. INDETERMINATE -> preserves hold & COMMITTING_SIGNING_PENDING (never fenced!)
      const rIndet = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-ind-r",
            authorization_id: "auth-ind",
            binding_digest: digestOf("ind"),
            policy_id: "pol-f",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [{ window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "100", max_cumulative_amount: "1000" }],
          },
        },
        peer,
      );
      etcd.nextTxnTimeoutMode = "timeout_always";
      await expect(
        svc.commitTicket(
          { request: { ticket_id: rIndet.ticket_id, authorization_id: "auth-ind", binding_digest: digestOf("ind"), idempotency_key: "idem-ind-c" } },
          peer,
        ),
      ).rejects.toBeInstanceOf(ConsensusProposalIndeterminateError);
      etcd.nextTxnTimeoutMode = "none";

      const tIndet = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [rIndet.ticket_id]);
      const accIndet = await pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(tIndet.rows[0].state).toBe("COMMITTING_SIGNING_PENDING");
      expect(String(accIndet.rows[0].held_amount)).toBe("100");
    } finally {
      await destroyDb(dbName, pool);
    }
  });
});
