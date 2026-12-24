/**
 * Web3User Permission Lab — BLK-05 Phase 3B-2E
 * Startup Recovery, Daemon Wiring & Consensus-Aware Outbox Reconciliation Tests.
 *
 * Uses isolated disposable PostgreSQL 16 databases and InMemoryEtcdAdapter
 * (does NOT claim live etcd v3.5.18 cluster validation).
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { createHash } from "node:crypto";
import * as http from "node:http";
import pg from "pg";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  GrpcWitnessServiceImpl,
} from "../../src/witness/grpc-service.js";
import {
  ConsensusCoordinator,
} from "../../src/witness/consensus-coordinator.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import {
  EtcdConsensusLogWriter,
  getClusterAnchorPath,
  getConsensusLogKey,
  getProposalFenceKey,
} from "../../src/witness/cross-store-recovery.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import {
  loadWitnessDaemonConfigFromEnv,
  startWitnessDaemon,
} from "../../src/witness/daemon.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { RevocationRegistry, WitnessRole } from "../../src/witness/auth.js";
import { computeCanonicalPayloadHash, computeCanonicalWindowId } from "../../src/witness/state-machine.js";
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
  type IEtcdWatcher,
  type AmbiguousRecoveryOptions,
  type AmbiguousRecoveryResult,
  type EtcdWatchEvent,
} from "../../src/witness/etcd-client-adapter.js";
import type {
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
} from "../../src/witness/state-machine-types.js";
import {
  createManagedTestPool,
  endManagedTestPool,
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
  public closed = false;
  public healthy = true;

  async connect(): Promise<void> {}
  async close(): Promise<void> {
    this.closed = true;
  }
  async healthCheck(): Promise<EtcdHealthStatus> {
    if (this.unavailable) {
      return { healthy: false, error: "Simulated etcd unavailable" };
    }
    return { healthy: this.healthy, revision: this.revision, clusterId: "1234567890123456789" };
  }
  async get(key: string, _options?: EtcdGetOptions): Promise<EtcdKeyValue | null> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    return this.store.get(key) ?? null;
  }
  async getRange(prefix: string, _options?: EtcdRangeOptions): Promise<EtcdKeyValue[]> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    return [...this.store.values()]
      .filter((kv) => kv.key.startsWith(prefix))
      .sort((a, b) => a.key.localeCompare(b.key));
  }
  async put(key: string, value: string | Buffer, _options?: EtcdPutOptions): Promise<EtcdPutResult> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    this.revision += 1n;
    const str = Buffer.isBuffer(value) ? value.toString("utf8") : value;
    const buf = Buffer.isBuffer(value) ? value : Buffer.from(value, "utf8");
    const prev = this.store.get(key);
    this.store.set(key, {
      key,
      value: str,
      valueBuffer: buf,
      createRevision: prev ? prev.createRevision : this.revision,
      modRevision: this.revision,
      version: prev ? prev.version + 1n : 1n,
    });
    return { revision: this.revision, prevKv: prev };
  }
  async delete(key: string): Promise<boolean> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    this.revision += 1n;
    return this.store.delete(key);
  }
  async deleteRange(prefix: string): Promise<bigint> {
    let count = 0n;
    for (const k of [...this.store.keys()]) {
      if (k.startsWith(prefix)) {
        this.store.delete(k);
        count += 1n;
      }
    }
    return count;
  }
  async leaseGrant(ttlSeconds: number): Promise<bigint> {
    return BigInt(ttlSeconds);
  }
  async leaseRevoke(_leaseId: bigint): Promise<void> {}
  async compact(_revision: bigint, _physical?: boolean): Promise<void> {}
  async watch(
    _target: string | { prefix: string },
    _options: { startRevision?: bigint; timeoutMs?: number },
    _onEvent: (event: EtcdWatchEvent) => void,
    _onError?: (err: Error) => void,
  ): Promise<IEtcdWatcher> {
    return { close: async () => {}, isWatching: () => false };
  }
  async recoverAmbiguousTxn(
    _probeKey: string,
    _expectedPayloadOrFingerprint: string | Buffer,
    _options?: AmbiguousRecoveryOptions,
  ): Promise<AmbiguousRecoveryResult> {
    return { status: "INDETERMINATE", details: "Not implemented in test mock" };
  }

  txn(): IEtcdTxnBuilder {
    const adapter = this;
    const conditions: EtcdTxnCondition[] = [];
    const thenOps: EtcdTxnOp[] = [];
    const elseOps: EtcdTxnOp[] = [];

    const checkCondition = (cond: EtcdTxnCondition): boolean => {
      const kv = adapter.store.get(cond.key);
      let actual: bigint;
      if (cond.target === "Create") actual = kv ? kv.createRevision : 0n;
      else if (cond.target === "Mod") actual = kv ? kv.modRevision : 0n;
      else if (cond.target === "Version") actual = kv ? kv.version : 0n;
      else {
        const expectedBuf = Buffer.isBuffer(cond.value)
          ? cond.value
          : Buffer.from(String(cond.value), "utf8");
        const actualBuf = kv ? kv.valueBuffer : Buffer.alloc(0);
        if (cond.operator === "==") return actualBuf.equals(expectedBuf);
        if (cond.operator === "!=") return !actualBuf.equals(expectedBuf);
        return false;
      }
      const expected = Buffer.isBuffer(cond.value) ? 0n : BigInt(cond.value);
      if (cond.operator === "==") return actual === expected;
      if (cond.operator === "!=") return actual !== expected;
      if (cond.operator === "<") return actual < expected;
      if (cond.operator === ">") return actual > expected;
      return false;
    };

    const execOps = (ops: EtcdTxnOp[]): EtcdTxnResponseOp[] => {
      const responses: EtcdTxnResponseOp[] = [];
      let bumped = false;
      for (const op of ops) {
        if (op.type === "put") {
          if (!bumped) {
            adapter.revision += 1n;
            bumped = true;
          }
          const str = Buffer.isBuffer(op.value) ? op.value.toString("utf8") : op.value;
          const buf = Buffer.isBuffer(op.value) ? op.value : Buffer.from(op.value, "utf8");
          const prev = adapter.store.get(op.key);
          adapter.store.set(op.key, {
            key: op.key,
            value: str,
            valueBuffer: buf,
            createRevision: prev ? prev.createRevision : adapter.revision,
            modRevision: adapter.revision,
            version: prev ? prev.version + 1n : 1n,
          });
          responses.push({ type: "put", putResult: { revision: adapter.revision } });
        } else if (op.type === "delete") {
          if (!bumped) {
            adapter.revision += 1n;
            bumped = true;
          }
          adapter.store.delete(op.key);
          responses.push({ type: "delete", deletedCount: 1n });
        } else if (op.type === "get") {
          const kv = adapter.store.get(op.key);
          responses.push({ type: "get", kv: kv ?? null });
        }
      }
      return responses;
    };

    const builder: IEtcdTxnBuilder = {
      if(cond: EtcdTxnCondition) {
        conditions.push(cond);
        return builder;
      },
      and(cond: EtcdTxnCondition) {
        conditions.push(cond);
        return builder;
      },
      then(...ops: EtcdTxnOp[]) {
        thenOps.push(...ops);
        return builder;
      },
      else(...ops: EtcdTxnOp[]) {
        elseOps.push(...ops);
        return builder;
      },
      async commit(): Promise<EtcdTxnResult> {
        if (adapter.unavailable) {
          throw new EtcdUnavailableError("Simulated etcd unavailable");
        }
        const succeeded = conditions.every(checkCondition);
        const responses = execOps(succeeded ? thenOps : elseOps);
        return {
          succeeded,
          revision: adapter.revision,
          responses,
        };
      },
    };
    return builder;
  }
}

async function applyFullSchema(pool: pg.Pool): Promise<void> {
  await new PostgresWitnessStore({ pool, epochId: "p3b2e-boot" }).initializeBlk05Schema();
}

function httpGetRaw(
  port: number,
  urlPath: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get(`http://127.0.0.1:${port}${urlPath}`, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: data }));
    });
    req.on("error", reject);
  });
}

function makeFreshRevocationRegistry(): RevocationRegistry {
  const reg = new RevocationRegistry();
  reg.applyAuthoritativeSnapshot([], 0n);
  return reg;
}

function baseDaemonEnv(dbUrl: string): NodeJS.ProcessEnv {
  return {
    NODE_ENV: "test",
    DATABASE_URL: dbUrl,
    WITNESS_SIGNER_PROVIDER: "local",
    WITNESS_ID: "witness-3b2e-test",
    WITNESS_ALLOW_INSECURE_GRPC: "true",
  };
}

describe("BLK-05 Phase 3B-2E: Startup Recovery, Daemon Wiring & Consensus-Aware Sweeper", () => {
  let adminPool: pg.Pool;
  const createdDbs: string[] = [];
  const activeDbPools: Array<{ dbName: string; pool: pg.Pool }> = [];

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
    while (activeDbPools.length > 0) {
      const { dbName, pool } = activeDbPools.pop()!;
      await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDbs });
    }
  });

  async function createFreshDb(): Promise<{ pool: pg.Pool; dbUrl: string; dbName: string }> {
    const dbName = `web3user_test_p3b2e_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDbs.push(dbName);
    const host = process.env.PGHOST || "127.0.0.1";
    const port = Number(process.env.PGPORT || 5432);
    const user = process.env.PGUSER || "postgres";
    const password = process.env.PGPASSWORD || "postgres";
    const pool = createManagedTestPool({ host, port, user, password, database: dbName });
    activeDbPools.push({ dbName, pool });
    await applyFullSchema(pool);
    const dbUrl = `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${dbName}`;
    return { pool, dbUrl, dbName };
  }

  async function seedEpochAndPolicy(
    pool: pg.Pool,
    coordinator: ConsensusCoordinator,
    epochId: string,
    _signerPubHex: string,
    policyId = "pol-1",
    maxLimit = "1000",
  ): Promise<void> {
    await pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ($1, 1, 1700000000, '', 0)
       ON CONFLICT (epoch_id) DO NOTHING`,
      [epochId],
    );
    const initPayload: EpochInitializePayload = {
      epochId,
      epochHeight: 1,
      sequenceFloor: 0n,
      createdSeconds: 1700000000,
    };
    await coordinator.proposeAndCommit({
      epochId,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: initPayload,
      proposalId: `prop-init-${epochId}`,
    });

    const def = JSON.stringify({
      schemaVersion: 1,
      policyId,
      revision: 1,
      windowLimits: { DAILY: maxLimit },
    });
    const polPayload: PolicyUpdatePayload = {
      policyId,
      revision: 1,
      policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
      definitionJson: def,
    };
    await coordinator.proposeAndCommit({
      epochId,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: polPayload,
      proposalId: `prop-pol-${epochId}-${policyId}`,
    });
  }

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDbs);
  });

  it("1. loadWitnessDaemonConfigFromEnv defaults consensusMode to pg-only and validates etcd-consensus env vars", () => {
    const pgCfg = loadWitnessDaemonConfigFromEnv(baseDaemonEnv("postgres://postgres:postgres@127.0.0.1:5432/postgres"));
    expect(pgCfg.consensusMode).toBe("pg-only");
    expect(pgCfg.clusterId).toBe("default-cluster");
    expect(pgCfg.epochId).toBe("epoch-1");
    expect(pgCfg.etcdConsensusLeaseTtlSeconds).toBe(30);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv("postgres://postgres:postgres@127.0.0.1:5432/postgres"),
        WITNESS_CONSENSUS_MODE: "invalid-mode",
      }),
    ).toThrow(/WITNESS_CONSENSUS_MODE/);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv("postgres://postgres:postgres@127.0.0.1:5432/postgres"),
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
      }),
    ).toThrow(/WITNESS_ETCD_ENDPOINTS/);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv("postgres://postgres:postgres@127.0.0.1:5432/postgres"),
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
        WITNESS_ETCD_CONSENSUS_LEASE_TTL_SECONDS: "0",
      }),
    ).toThrow(/WITNESS_ETCD_CONSENSUS_LEASE_TTL_SECONDS/);

    const etcdCfg = loadWitnessDaemonConfigFromEnv({
      ...baseDaemonEnv("postgres://postgres:postgres@127.0.0.1:5432/postgres"),
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_CLUSTER_ID: "cluster-alpha",
      WITNESS_EPOCH_ID: "epoch-alpha",
      WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379, http://127.0.0.1:22379",
      WITNESS_ETCD_CONSENSUS_LEASE_TTL_SECONDS: "45",
    });
    expect(etcdCfg.consensusMode).toBe("etcd-consensus");
    expect(etcdCfg.clusterId).toBe("cluster-alpha");
    expect(etcdCfg.epochId).toBe("epoch-alpha");
    expect(etcdCfg.etcdEndpoints).toEqual(["http://127.0.0.1:2379", "http://127.0.0.1:22379"]);
    expect(etcdCfg.etcdConsensusLeaseTtlSeconds).toBe(45);
  });

  it("2. GrpcWitnessServiceImpl rejects deferActiveLeaseSuccessorFencing=true in etcd-consensus mode", async () => {
    const { pool } = await createFreshDb();
    try {
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      const etcd = new InMemoryEtcdAdapter();
      const consensusStore = new PostgresConsensusStore({ pool, clusterId: "c1" });
      const coordinator = new ConsensusCoordinator({ clusterId: "c1", etcd, consensusStore });

      expect(
        () =>
          new GrpcWitnessServiceImpl({
            pool,
            signer,
            clusterId: "c1",
            consensusMode: "etcd-consensus",
            consensusCoordinator: coordinator,
            deferActiveLeaseSuccessorFencing: true,
          }),
      ).toThrow(/deferActiveLeaseSuccessorFencing/);
    } finally {
      await endManagedTestPool(pool);
    }
  });

  it("3. GrpcWitnessServiceImpl in pg-only mode preserves deferActiveLeaseSuccessorFencing and fences expired outbox rows without etcd", async () => {
    const { pool } = await createFreshDb();
    try {
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        consensusMode: "pg-only",
        deferActiveLeaseSuccessorFencing: true,
      });

      const epochId = "epoch-pg-only";
      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0)`,
        [epochId],
      );
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('default-cluster', 'pol-1', 1, $1, '{"schemaVersion":1,"policyId":"pol-1","revision":1,"windowLimits":{"DAILY":"1000"}}'::jsonb, $2)`,
        ["1".repeat(64), Math.floor(Date.now() / 1000)],
      );

      const nowSec = Math.floor(Date.now() / 1000);
      const windowStart = Math.floor(nowSec / 86400) * 86400;
      const windowId = computeCanonicalWindowId(
        "default-cluster",
        "pol-1",
        "DAILY",
        windowStart,
      );
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ($1, 'default-cluster', 'pol-1', 1, 'DAILY', $2, 0, 100, 1000)`,
        [windowId, windowStart],
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, sequence_number, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-pg-1', 'auth-1', $1, 'pol-1', 1, $2, 100, 'COMMITTING_SIGNING_PENDING', 1, $3, $4, $5, $5)`,
        [epochId, windowId, "a".repeat(64), nowSec + 300, nowSec],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-pg-1', 't-pg-1', $1, 1, 1, '{}', 'PENDING', $2, $3, 100, $4, $4)`,
        [epochId, nowSec - 60, windowId, nowSec],
      );

      const sweep = await svc.startupOutboxReconciliationSweep();
      expect(sweep.fencedCount).toBe(1);

      const tRes = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = 't-pg-1'`);
      expect(tRes.rows[0].state).toBe("QUARANTINED_BLOCKED");
    } finally {
      await endManagedTestPool(pool);
    }
  });

  it("4-7. startupOutboxReconciliationSweep and sweepExpiredOutboxLeases in etcd-consensus mode preserve CONFIRMED_COMMITTED and INDETERMINATE, and fence only CONFIRMED_FAILED", async () => {
    const { pool } = await createFreshDb();
    try {
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "c-sweep";
      const epochId = "epoch-sweep";
      const consensusStore = new PostgresConsensusStore({ pool, clusterId });
      const coordinator = new ConsensusCoordinator({ clusterId, etcd, consensusStore });

      await seedEpochAndPolicy(pool, coordinator, epochId, signer.getPublicKeyHex(), "pol-1", "1000");
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ($1, $2, $3, $4, $5, $6, 1700000000, 1)`,
        [
          clusterId,
          epochId,
          signer.getWitnessId(),
          signer.getPublicKeyHex(),
          createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex"),
          "a".repeat(64),
        ],
      );

      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coordinator,
      });

      const nowSec = Math.floor(Date.now() / 1000);
      const windowStart = Math.floor(nowSec / 86400) * 86400;
      const windowId = computeCanonicalWindowId(
        clusterId,
        "pol-1",
        "DAILY",
        windowStart,
      );

      // Seed accumulator with 300 held across 3 tickets (100 each)
      await pool.query(
        `UPDATE witness_accumulators SET held_amount = 300 WHERE window_id = $1`,
        [windowId],
      ).then(async (r) => {
        if ((r.rowCount ?? 0) === 0) {
          await pool.query(
            `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
             VALUES ($1, $2, 'pol-1', 1, 'DAILY', $3, 0, 300, 1000)`,
            [windowId, clusterId, windowStart],
          );
        }
      });

      const insertExpiredTicketAndOutbox = async (ticketId: string, seq: number) => {
        await pool.query(
          `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, sequence_number, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
           VALUES ($1, $2, $3, 'pol-1', 1, $4, 100, 'COMMITTING_SIGNING_PENDING', $5, $6, $7, $8, $8)`,
          [ticketId, `auth-${ticketId}`, epochId, windowId, seq, "b".repeat(64), nowSec + 600, nowSec],
        );
        await pool.query(
          `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
           VALUES ($1, $2, $3, $4, 1, '{}', 'SIGNING', $5, $6, 100, $7, $7)`,
          [`int-${ticketId}`, ticketId, epochId, seq, nowSec - 60, windowId, nowSec],
        );
      };

      // Ticket A: committed in etcd (not yet finalized in PG)
      await insertExpiredTicketAndOutbox("t-committed", 1);
      const committedPayload: TicketCommitPayload = {
        ticketId: "t-committed",
        epochId,
        authorizationId: "auth-t-committed",
        bindingDigest: "b".repeat(64),
        policyId: "pol-1",
        policyRevision: 1,
        debitedAmount: 100n,
        budgetWindows: [
          {
            windowType: "DAILY",
            windowStart,
            cumulativeSpentAfter: 100n,
            maxLimit: 1000n,
          },
        ],
      };
      const committedPropId = ConsensusCoordinator.deriveDeterministicProposalId(
        clusterId,
        epochId,
        "TICKET_COMMIT",
        `t-committed:${epochId}:1`,
      );
      const logWriter = new EtcdConsensusLogWriter(etcd, clusterId);
      const anchorKv = await etcd.get(getClusterAnchorPath(clusterId));
      await logWriter.commitEntry({
        epochId,
        epochHeight: 1,
        appLogIndex: 3n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: committedPropId,
        payload: committedPayload,
        expectedPriorAnchorModRevision: anchorKv?.modRevision ?? 0n,
      });

      // Ticket B: absent from etcd -> CONFIRMED_FAILED (and fenced in etcd)
      await insertExpiredTicketAndOutbox("t-failed", 2);

      // Run startup sweep while etcd is available
      const startupRes = await svc.startupOutboxReconciliationSweep();
      expect(startupRes.fencedCount).toBe(1);

      const tCommitted = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = 't-committed'`);
      expect(tCommitted.rows[0].state).toBe("QUARANTINED_UNCONFIRMED");

      const tFailed = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = 't-failed'`);
      expect(tFailed.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // Held amount: 100 settled to quarantined_amount (t-committed), 100 fenced (t-failed), 100 still held (t-indet) -> 100
      const accRes = await pool.query(`SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [windowId]);
      expect(Number(accRes.rows[0].current_amount)).toBe(100);
      expect(Number(accRes.rows[0].held_amount)).toBe(100);
      expect(Number(accRes.rows[0].quarantined_amount)).toBe(100);

      // Ticket C: etcd is unavailable -> INDETERMINATE -> periodic sweeper MUST NOT fence
      await insertExpiredTicketAndOutbox("t-indet", 3);
      etcd.unavailable = true;
      const periodicRes = await svc.sweepExpiredOutboxLeases(100);
      expect(periodicRes.fencedCount).toBe(0);

      const tIndet = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = 't-indet'`);
      expect(tIndet.rows[0].state).toBe("COMMITTING_SIGNING_PENDING");

      const accRes2 = await pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [windowId]);
      expect(Number(accRes2.rows[0].held_amount)).toBe(100);

      // Restore etcd -> now t-indet is absent and CONFIRMED_FAILED -> periodic sweeper fences it
      etcd.unavailable = false;
      const periodicRes2 = await svc.sweepExpiredOutboxLeases(100);
      expect(periodicRes2.fencedCount).toBe(1);

      const tIndet2 = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = 't-indet'`);
      expect(tIndet2.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // 8. Verify delayed original proposal for t-failed cannot commit in etcd after fence key was written
      const failedPropId = ConsensusCoordinator.deriveDeterministicProposalId(
        clusterId,
        epochId,
        "TICKET_COMMIT",
        `t-failed:${epochId}:2`,
      );
      const latestAnchor = await etcd.get(getClusterAnchorPath(clusterId));
      await expect(
        logWriter.commitEntry({
          epochId,
          epochHeight: 1,
          appLogIndex: 4n,
          raftTerm: 1n,
          commandType: "TICKET_COMMIT",
          proposalId: failedPropId,
          payload: { ...committedPayload, ticketId: "t-failed", authorizationId: "auth-t-failed" },
          expectedPriorAnchorModRevision: latestAnchor?.modRevision ?? 0n,
        }),
      ).rejects.toThrow();
    } finally {
      await endManagedTestPool(pool);
    }
  });

  it("9-13. startGrpcWitnessServer enforces etcd-consensus recovery ordering, fail-closed readiness, and /readyz etcdHealthCheck", async () => {
    const { pool } = await createFreshDb();
    try {
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      const etcd = new InMemoryEtcdAdapter();
      const consensusStore = new PostgresConsensusStore({ pool, clusterId: "c-srv" });
      const coordinator = new ConsensusCoordinator({ clusterId: "c-srv", etcd, consensusStore });

      const makeSvc = () => {
        const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
        return new GrpcWitnessServiceImpl({
          pool,
          signer,
          clusterId: "c-srv",
          consensusMode: "etcd-consensus",
          consensusCoordinator: coordinator,
        });
      };

      // 9. Missing consensusRecoveryCheck in etcd-consensus mode throws
      await expect(
        startGrpcWitnessServer({
          serviceImpl: makeSvc(),
          port: 0,
          skipDependencyCheck: true,
          disableLeaseSweeper: true,
          revocationRegistry: makeFreshRevocationRegistry(),
          consensusMode: "etcd-consensus",
        }),
      ).rejects.toThrow(/consensusRecoveryCheck is required/);

      // 11. consensusRecoveryCheck returning ready=false fails closed
      await expect(
        startGrpcWitnessServer({
          serviceImpl: makeSvc(),
          port: 0,
          skipDependencyCheck: true,
          disableLeaseSweeper: true,
          revocationRegistry: makeFreshRevocationRegistry(),
          consensusMode: "etcd-consensus",
          consensusRecoveryCheck: async () => ({
            ready: false,
            status: "PG_AHEAD_OF_ETCD",
            reason: "diverged",
          }),
        }),
      ).rejects.toThrow(/PG_AHEAD_OF_ETCD/);

      // 10 & 13. Ordering: consensusRecoveryCheck runs BEFORE startupOutboxReconciliationSweep, and /readyz reflects etcdHealthCheck
      const svc = makeSvc();
      const order: string[] = [];
      const origSweep = svc.startupOutboxReconciliationSweep.bind(svc);
      svc.startupOutboxReconciliationSweep = async () => {
        order.push("startupOutboxReconciliationSweep");
        return origSweep();
      };

      let etcdHealthy = true;
      const started = await startGrpcWitnessServer({
        serviceImpl: svc,
        port: 0,
        healthPort: 0,
        skipDependencyCheck: true,
        disableLeaseSweeper: true,
        revocationRegistry: makeFreshRevocationRegistry(),
        consensusMode: "etcd-consensus",
        consensusRecoveryCheck: async () => {
          order.push("consensusRecoveryCheck");
          return { ready: true, status: "CONSISTENT" };
        },
        etcdHealthCheck: async () => etcdHealthy,
      });

      try {
        expect(order).toEqual(["consensusRecoveryCheck", "startupOutboxReconciliationSweep"]);

        const r1 = await httpGetRaw(started.healthPort!, "/readyz");
        expect(r1.status).toBe(200);
        expect(JSON.parse(r1.body).etcdAvailable).toBe(true);

        etcdHealthy = false;
        const r2 = await httpGetRaw(started.healthPort!, "/readyz");
        expect(r2.status).toBe(503);
        const body2 = JSON.parse(r2.body);
        expect(body2.ready).toBe(false);
        expect(body2.etcdAvailable).toBe(false);
      } finally {
        await started.stop();
      }
    } finally {
      await endManagedTestPool(pool);
    }
  });

  it("14-17. startWitnessDaemon wires pg-only without etcd, wires etcd-consensus end-to-end with crash recovery, and cleans up on failure", async () => {
    // 14. pg-only mode does not call createEtcdClient
    {
      const { pool, dbUrl } = await createFreshDb();
      await endManagedTestPool(pool);
      let etcdCreated = false;
      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
      });
      const daemon = await startWitnessDaemon(cfg, {
        createEtcdClient: () => {
          etcdCreated = true;
          return new InMemoryEtcdAdapter();
        },
      });
      expect(etcdCreated).toBe(false);
      const h = await httpGetRaw(daemon.server.healthPort!, "/healthz");
      expect(h.status).toBe(200);
      await daemon.shutdown("TEST");
    }

    // 15 & 17. etcd-consensus mode: crash recovery projects committed etcd entry before outbox sweep, and shutdown closes etcdClient
    {
      const { pool, dbUrl } = await createFreshDb();
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "c-daemon";
      const epochId = "epoch-daemon";
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");

      // Pre-seed etcd with EPOCH_INITIALIZE + POLICY_UPDATE + TICKET_COMMIT while PG only has the expired outbox + reserved ticket
      const consensusStore = new PostgresConsensusStore({ pool, clusterId });
      const coordinator = new ConsensusCoordinator({ clusterId, etcd, consensusStore });
      await seedEpochAndPolicy(pool, coordinator, epochId, signer.getPublicKeyHex(), "pol-1", "1000");
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ($1, $2, $3, $4, $5, $6, 1700000000, 1)`,
        [
          clusterId,
          epochId,
          signer.getWitnessId(),
          signer.getPublicKeyHex(),
          createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex"),
          "a".repeat(64),
        ],
      );

      const nowSec = Math.floor(Date.now() / 1000);
      const windowStart = Math.floor(nowSec / 86400) * 86400;
      const windowId = computeCanonicalWindowId(
        clusterId,
        "pol-1",
        "DAILY",
        windowStart,
      );

      // Simulate PG crash before finalization: PG has reserved ticket + expired outbox, while etcd already committed TICKET_COMMIT
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ($1, $2, 'pol-1', 1, 'DAILY', $3, 0, 150, 1000)
         ON CONFLICT (window_id) DO UPDATE SET held_amount = 150`,
        [windowId, clusterId, windowStart],
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, sequence_number, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-crash-1', 'auth-crash-1', $1, 'pol-1', 1, $2, 150, 'COMMITTING_SIGNING_PENDING', 1, $3, $4, $5, $5)`,
        [epochId, windowId, "e".repeat(64), nowSec + 600, nowSec],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-crash-1', 't-crash-1', $1, 1, 1, '{}', 'SIGNING', $2, $3, 150, $4, $4)`,
        [epochId, nowSec - 120, windowId, nowSec],
      );

      const logWriter = new EtcdConsensusLogWriter(etcd, clusterId);
      const anchorKv = await etcd.get(getClusterAnchorPath(clusterId));
      const crashCommitPayload: TicketCommitPayload = {
        ticketId: "t-crash-1",
        epochId,
        authorizationId: "auth-crash-1",
        bindingDigest: "e".repeat(64),
        policyId: "pol-1",
        policyRevision: 1,
        debitedAmount: 150n,
        budgetWindows: [
          {
            windowType: "DAILY",
            windowStart,
            cumulativeSpentAfter: 150n,
            maxLimit: 1000n,
          },
        ],
      };
      await logWriter.commitEntry({
        epochId,
        epochHeight: 1,
        appLogIndex: 3n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `t-crash-1:${epochId}:1`,
        ),
        payload: crashCommitPayload,
        expectedPriorAnchorModRevision: anchorKv?.modRevision ?? 0n,
      });
      await endManagedTestPool(pool);

      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: clusterId,
        WITNESS_EPOCH_ID: epochId,
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      });

      const daemon = await startWitnessDaemon(cfg, {
        createEtcdClient: () => etcd,
      });

      // Verify /readyz is 200 and etcdAvailable is true
      const r = await httpGetRaw(daemon.server.healthPort!, "/readyz");
      expect(r.status).toBe(200);
      expect(JSON.parse(r.body).etcdAvailable).toBe(true);

      // Verify CrossStoreRecoveryCoordinator replayed entry 3 into PG and startup sweep did NOT fence t-crash-1
      const verifyPool = createManagedTestPool({ connectionString: dbUrl, max: 2 });
      try {
        const logRow = await verifyPool.query(
          `SELECT log_index, payload_type FROM witness_consensus_log WHERE epoch_id = $1 AND log_index = 3`,
          [epochId],
        );
        expect(logRow.rowCount).toBe(1);
        expect(logRow.rows[0].payload_type).toBe("TICKET_COMMIT");

        const tRow = await verifyPool.query(`SELECT state FROM witness_tickets WHERE ticket_id = 't-crash-1'`);
        expect(tRow.rows[0].state).not.toBe("QUARANTINED_BLOCKED");

        const accRow = await verifyPool.query(
          `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`,
          [windowId],
        );
        expect(Number(accRow.rows[0].current_amount)).toBe(150);
      } finally {
        await endManagedTestPool(verifyPool);
      }

      await daemon.shutdown("TEST");
      expect(etcd.closed).toBe(true);
    }

    // 16. Startup failure cleans up owned etcdClient
    {
      const { pool, dbUrl } = await createFreshDb();
      await endManagedTestPool(pool);
      const failingEtcd = new InMemoryEtcdAdapter();
      failingEtcd.unavailable = true;

      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: "c-fail",
        WITNESS_EPOCH_ID: "epoch-fail",
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      });

      await expect(
        startWitnessDaemon(cfg, {
          createEtcdClient: () => failingEtcd,
        }),
      ).rejects.toThrow();
      expect(failingEtcd.closed).toBe(true);
    }
  });

  it("18-24. inspectOrFencePendingTicketProposal validates tombstones & log entries, handles concurrent commit/anchor races, and preserves idempotency", async () => {
    const { pool } = await createFreshDb();
    try {
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "c-hard";
      const epochId = "epoch-hard";
      const consensusStore = new PostgresConsensusStore({ pool, clusterId });
      const coordinator = new ConsensusCoordinator({ clusterId, etcd, consensusStore });

      // 18. Correct existing fencing tombstone -> CONFIRMED_FAILED
      {
        const ticketId = "t-tomb-ok";
        const seq = "1";
        const propId = ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `${ticketId}:${epochId}:${seq}`,
        );
        const fenceKey = getProposalFenceKey(clusterId, epochId, propId);
        await etcd.put(
          fenceKey,
          JSON.stringify({
            clusterId,
            epochId,
            proposalId: propId,
            ticketId,
            allocatedSeq: seq,
          }),
        );
        const res = await coordinator.inspectOrFencePendingTicketProposal({
          epochId,
          ticketId,
          allocatedSeq: seq,
        });
        expect(res).toBe("CONFIRMED_FAILED");

        // Repeated idempotent sweep on same fenced proposal
        const resAgain = await coordinator.inspectOrFencePendingTicketProposal({
          epochId,
          ticketId,
          allocatedSeq: seq,
        });
        expect(resAgain).toBe("CONFIRMED_FAILED");
      }

      // 19. Malformed tombstone -> INDETERMINATE
      {
        const ticketId = "t-tomb-bad-json";
        const seq = "2";
        const propId = ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `${ticketId}:${epochId}:${seq}`,
        );
        await etcd.put(getProposalFenceKey(clusterId, epochId, propId), "{not-valid-json");
        const res = await coordinator.inspectOrFencePendingTicketProposal({
          epochId,
          ticketId,
          allocatedSeq: seq,
        });
        expect(res).toBe("INDETERMINATE");
      }

      // 20. Tombstone belonging to another ticket or epoch -> INDETERMINATE
      {
        const ticketId = "t-tomb-wrong-ticket";
        const seq = "3";
        const propId = ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `${ticketId}:${epochId}:${seq}`,
        );
        await etcd.put(
          getProposalFenceKey(clusterId, epochId, propId),
          JSON.stringify({
            clusterId,
            epochId,
            proposalId: propId,
            ticketId: "other-ticket",
            allocatedSeq: seq,
          }),
        );
        expect(
          await coordinator.inspectOrFencePendingTicketProposal({
            epochId,
            ticketId,
            allocatedSeq: seq,
          }),
        ).toBe("INDETERMINATE");

        const ticketId2 = "t-tomb-wrong-epoch";
        const propId2 = ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `${ticketId2}:${epochId}:${seq}`,
        );
        await etcd.put(
          getProposalFenceKey(clusterId, epochId, propId2),
          JSON.stringify({
            clusterId,
            epochId: "other-epoch",
            proposalId: propId2,
            ticketId: ticketId2,
            allocatedSeq: seq,
          }),
        );
        expect(
          await coordinator.inspectOrFencePendingTicketProposal({
            epochId,
            ticketId: ticketId2,
            allocatedSeq: seq,
          }),
        ).toBe("INDETERMINATE");
      }

      // 21. Log entry with mismatched commandType or ticketId -> INDETERMINATE
      {
        const ticketId = "t-log-mismatch";
        const seq = "4";
        const propId = ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `${ticketId}:${epochId}:${seq}`,
        );
        await etcd.put(
          getConsensusLogKey(clusterId, epochId, 99n),
          JSON.stringify({
            clusterId,
            epochId,
            appLogIndex: "99",
            commandType: "POLICY_UPDATE",
            proposalId: propId,
            payloadHash: "a".repeat(64),
            payload: { ticketId: "wrong-ticket", epochId },
          }),
        );
        expect(
          await coordinator.inspectOrFencePendingTicketProposal({
            epochId,
            ticketId,
            allocatedSeq: seq,
          }),
        ).toBe("INDETERMINATE");
        await etcd.delete(getConsensusLogKey(clusterId, epochId, 99n));
      }

      // 22 & 23. Concurrent proposal commit or anchor advancement between getRange and fence txn -> INDETERMINATE
      {
        const origGetRange = etcd.getRange.bind(etcd);
        let injectOnce: (() => Promise<void>) | null = async () => {
          await etcd.put(getClusterAnchorPath(clusterId), JSON.stringify({ clusterId, epochId, lastAppliedAppIndex: "1" }));
        };
        etcd.getRange = async (prefix, opts) => {
          const rows = await origGetRange(prefix, opts);
          if (injectOnce) {
            const fn = injectOnce;
            injectOnce = null;
            await fn();
          }
          return rows;
        };

        // Anchor advanced by another ticket between getRange and txn -> INDETERMINATE
        expect(
          await coordinator.inspectOrFencePendingTicketProposal({
            epochId,
            ticketId: "t-race-anchor",
            allocatedSeq: "5",
          }),
        ).toBe("INDETERMINATE");

        // Concurrent proposal commit between getRange and txn -> INDETERMINATE (anchor moved)
        injectOnce = async () => {
          const racePropId = ConsensusCoordinator.deriveDeterministicProposalId(
            clusterId,
            epochId,
            "TICKET_COMMIT",
            `t-race-commit:${epochId}:6`,
          );
          await etcd.put(
            getConsensusLogKey(clusterId, epochId, 2n),
            JSON.stringify({
              clusterId,
              epochId,
              appLogIndex: "2",
              commandType: "TICKET_COMMIT",
              proposalId: racePropId,
              payloadHash: "b".repeat(64),
              payload: { ticketId: "t-race-commit", epochId },
            }),
          );
          await etcd.put(getClusterAnchorPath(clusterId), JSON.stringify({ clusterId, epochId, lastAppliedAppIndex: "2" }));
        };
        expect(
          await coordinator.inspectOrFencePendingTicketProposal({
            epochId,
            ticketId: "t-race-commit",
            allocatedSeq: "6",
          }),
        ).toBe("INDETERMINATE");

        etcd.getRange = origGetRange;
      }
    } finally {
      await endManagedTestPool(pool);
    }
  });

  it("25-27. Runtime CONFIRMED_COMMITTED catch-up, recovery failure preservation, and inspection error telemetry", async () => {
    const { pool } = await createFreshDb();
    try {
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "c-rt";
      const epochId = "epoch-rt";
      const consensusStore = new PostgresConsensusStore({ pool, clusterId });
      const coordinator = new ConsensusCoordinator({ clusterId, etcd, consensusStore });

      await seedEpochAndPolicy(pool, coordinator, epochId, signer.getPublicKeyHex(), "pol-1", "1000");
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ($1, $2, $3, $4, $5, $6, 1700000000, 1)`,
        [
          clusterId,
          epochId,
          signer.getWitnessId(),
          signer.getPublicKeyHex(),
          createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex"),
          "a".repeat(64),
        ],
      );

      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coordinator,
      });

      const nowSec = Math.floor(Date.now() / 1000);
      const windowStart = Math.floor(nowSec / 86400) * 86400;
      const windowId = computeCanonicalWindowId(clusterId, "pol-1", "DAILY", windowStart);
      await pool.query(
        `UPDATE witness_accumulators SET held_amount = 120 WHERE window_id = $1`,
        [windowId],
      ).then(async (r) => {
        if ((r.rowCount ?? 0) === 0) {
          await pool.query(
            `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
             VALUES ($1, $2, 'pol-1', 1, 'DAILY', $3, 0, 120, 1000)`,
            [windowId, clusterId, windowStart],
          );
        }
      });

      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, sequence_number, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-rt-1', 'auth-rt-1', $1, 'pol-1', 1, $2, 120, 'COMMITTING_SIGNING_PENDING', 1, $3, $4, $5, $5)`,
        [epochId, windowId, "e".repeat(64), nowSec + 600, nowSec],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-rt-1', 't-rt-1', $1, 1, 1, '{}', 'SIGNING', $2, $3, 120, $4, $4)`,
        [epochId, nowSec - 60, windowId, nowSec],
      );

      // Commit TICKET_COMMIT directly to etcd (simulating runtime crash before PG apply)
      const logWriter = new EtcdConsensusLogWriter(etcd, clusterId);
      const anchorKv = await etcd.get(getClusterAnchorPath(clusterId));
      await logWriter.commitEntry({
        epochId,
        epochHeight: 1,
        appLogIndex: 3n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `t-rt-1:${epochId}:1`,
        ),
        payload: {
          ticketId: "t-rt-1",
          epochId,
          authorizationId: "auth-rt-1",
          bindingDigest: "e".repeat(64),
          policyId: "pol-1",
          policyRevision: 1,
          debitedAmount: 120n,
          budgetWindows: [
            {
              windowType: "DAILY",
              windowStart,
              cumulativeSpentAfter: 120n,
              maxLimit: 1000n,
            },
          ],
        },
        expectedPriorAnchorModRevision: anchorKv?.modRevision ?? 0n,
      });

      // 26. Runtime recovery failure preserves held_amount & outbox state and increments sweeper.failed
      const origReconcile = coordinator.reconcileCommittedEpoch.bind(coordinator);
      coordinator.reconcileCommittedEpoch = async () => {
        throw new Error("Simulated PG catch-up failure");
      };
      const failSweep = await svc.sweepExpiredOutboxLeases(10);
      expect(failSweep.fencedCount).toBe(0);
      expect(svc.getMetricsSnapshot().sweeper.failed).toBeGreaterThanOrEqual(1);
      const accBefore = await pool.query(`SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`, [windowId]);
      expect(Number(accBefore.rows[0].current_amount)).toBe(0);
      expect(Number(accBefore.rows[0].held_amount)).toBe(120);

      // 25. Restore reconcileCommittedEpoch -> runtime sweep catches up PG consensus state without fencing
      coordinator.reconcileCommittedEpoch = origReconcile;
      const okSweep = await svc.sweepExpiredOutboxLeases(10);
      expect(okSweep.fencedCount).toBe(0);
      const accAfter = await pool.query(`SELECT current_amount FROM witness_accumulators WHERE window_id = $1`, [windowId]);
      expect(Number(accAfter.rows[0].current_amount)).toBe(120);
      const logAfter = await pool.query(`SELECT log_index FROM witness_consensus_log WHERE epoch_id = $1 AND log_index = 3`, [epochId]);
      expect(logAfter.rowCount).toBe(1);

      // Repeated runtime sweep is idempotent
      const okSweep2 = await svc.sweepExpiredOutboxLeases(10);
      expect(okSweep2.fencedCount).toBe(0);

      // 27. Inspection throwing on a PENDING expired row records sweeper.failed and preserves state
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, sequence_number, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-rt-err', 'auth-rt-err', $1, 'pol-1', 1, $2, 10, 'COMMITTING_SIGNING_PENDING', 2, $3, $4, $5, $5)`,
        [epochId, windowId, "d".repeat(64), nowSec + 600, nowSec],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-rt-err', 't-rt-err', $1, 2, 1, '{}', 'PENDING', $2, $3, 10, $4, $4)`,
        [epochId, nowSec - 60, windowId, nowSec],
      );
      const prevFailed = svc.getMetricsSnapshot().sweeper.failed;
      coordinator.inspectOrFencePendingTicketProposal = async () => {
        throw new Error("Simulated unexpected inspection error");
      };
      await svc.sweepExpiredOutboxLeases(10);
      expect(svc.getMetricsSnapshot().sweeper.failed).toBe(prevFailed + 1);
    } finally {
      await endManagedTestPool(pool);
    }
  });

  it("28-30. Empty cluster/epoch env rejection, external dependency ownership, and prior-epoch pending-row recovery", async () => {
    // 28. Explicit empty WITNESS_CLUSTER_ID / WITNESS_EPOCH_ID rejected
    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv("postgres://postgres:postgres@127.0.0.1:5432/postgres"),
        WITNESS_CLUSTER_ID: "   ",
      }),
    ).toThrow(/WITNESS_CLUSTER_ID/);
    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv("postgres://postgres:postgres@127.0.0.1:5432/postgres"),
        WITNESS_EPOCH_ID: "",
      }),
    ).toThrow(/WITNESS_EPOCH_ID/);

    // 29. Externally injected pool and etcdClient are NOT closed on shutdown when ownership is not transferred
    {
      const { pool, dbUrl } = await createFreshDb();
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "c-ext";
      const epochId = "epoch-ext";
      const consensusStore = new PostgresConsensusStore({ pool, clusterId });
      const coordinator = new ConsensusCoordinator({ clusterId, etcd, consensusStore });
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      await seedEpochAndPolicy(pool, coordinator, epochId, signer.getPublicKeyHex(), "pol-1", "1000");
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ($1, $2, $3, $4, $5, $6, 1700000000, 1)`,
        [
          clusterId,
          epochId,
          signer.getWitnessId(),
          signer.getPublicKeyHex(),
          createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex"),
          "a".repeat(64),
        ],
      );

      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: clusterId,
        WITNESS_EPOCH_ID: epochId,
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      });

      const daemon = await startWitnessDaemon(cfg, {
        pool,
        etcdClient: etcd,
      });
      await daemon.shutdown("TEST");
      expect(etcd.closed).toBe(false);
      // Pool must still be usable after daemon shutdown because caller owns it
      await expect(pool.query("SELECT 1")).resolves.toBeDefined();
      await endManagedTestPool(pool);
    }

    // 30. Prior-epoch pending outbox row is reconciled at startup before outbox sweep even after epoch advance
    {
      const { pool, dbUrl } = await createFreshDb();
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "c-prior";
      const priorEpoch = "epoch-1";
      const activeEpoch = "epoch-2";
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      const consensusStore = new PostgresConsensusStore({ pool, clusterId });
      const coordinator = new ConsensusCoordinator({ clusterId, etcd, consensusStore });

      // Seed prior epoch + policy + committed ticket in etcd only (PG only has reserved ticket + expired outbox)
      await seedEpochAndPolicy(pool, coordinator, priorEpoch, signer.getPublicKeyHex(), "pol-1", "1000");

      const nowSec = Math.floor(Date.now() / 1000);
      const windowStart = Math.floor(nowSec / 86400) * 86400;
      const windowId = computeCanonicalWindowId(clusterId, "pol-1", "DAILY", windowStart);
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ($1, $2, 'pol-1', 1, 'DAILY', $3, 0, 75, 1000)
         ON CONFLICT (window_id) DO UPDATE SET held_amount = 75`,
        [windowId, clusterId, windowStart],
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, sequence_number, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-prior-1', 'auth-prior-1', $1, 'pol-1', 1, $2, 75, 'COMMITTING_SIGNING_PENDING', 1, $3, $4, $5, $5)`,
        [priorEpoch, windowId, "c".repeat(64), nowSec + 600, nowSec],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-prior-1', 't-prior-1', $1, 1, 1, '{}', 'SIGNING', $2, $3, 75, $4, $4)`,
        [priorEpoch, nowSec - 120, windowId, nowSec],
      );

      // Commit prior-epoch TICKET_COMMIT to etcd (not yet applied to PG)
      const logWriter = new EtcdConsensusLogWriter(etcd, clusterId);
      const anchor1 = await etcd.get(getClusterAnchorPath(clusterId));
      await logWriter.commitEntry({
        epochId: priorEpoch,
        epochHeight: 1,
        appLogIndex: 3n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          priorEpoch,
          "TICKET_COMMIT",
          `t-prior-1:${priorEpoch}:1`,
        ),
        payload: {
          ticketId: "t-prior-1",
          epochId: priorEpoch,
          authorizationId: "auth-prior-1",
          bindingDigest: "c".repeat(64),
          policyId: "pol-1",
          policyRevision: 1,
          debitedAmount: 75n,
          budgetWindows: [
            {
              windowType: "DAILY",
              windowStart,
              cumulativeSpentAfter: 75n,
              maxLimit: 1000n,
            },
          ],
        },
        expectedPriorAnchorModRevision: anchor1?.modRevision ?? 0n,
      });

      // Advance active cluster anchor to epoch-2 in etcd & PG
      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 2, 1700000100, '', 0)`,
        [activeEpoch],
      );
      const anchor2 = await etcd.get(getClusterAnchorPath(clusterId));
      await logWriter.commitEntry({
        epochId: activeEpoch,
        epochHeight: 2,
        appLogIndex: 1n,
        raftTerm: 2n,
        commandType: "EPOCH_INITIALIZE",
        proposalId: `prop-init-${activeEpoch}`,
        payload: {
          epochId: activeEpoch,
          epochHeight: 2,
          sequenceFloor: 0n,
          createdSeconds: 1700000100,
        },
        expectedPriorAnchorModRevision: anchor2?.modRevision ?? 0n,
      });

      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: clusterId,
        WITNESS_EPOCH_ID: activeEpoch,
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      });

      const daemon = await startWitnessDaemon(cfg, {
        pool,
        etcdClient: etcd,
      });

      // Prior-epoch entry must be reconciled to PG and NOT fenced
      const priorLog = await pool.query(
        `SELECT payload_type FROM witness_consensus_log WHERE epoch_id = $1 AND log_index = 3`,
        [priorEpoch],
      );
      expect(priorLog.rowCount).toBe(1);
      expect(priorLog.rows[0].payload_type).toBe("TICKET_COMMIT");
      const accPrior = await pool.query(
        `SELECT current_amount FROM witness_accumulators WHERE window_id = $1`,
        [windowId],
      );
      expect(Number(accPrior.rows[0].current_amount)).toBe(75);

      await daemon.shutdown("TEST");
      await endManagedTestPool(pool);
    }
  });

  it("31-38. Committed-ticket finalization: shared recovery, client retry, signing evidence validation, key unavailability, and concurrent sweeper+retry", async () => {
    const { pool } = await createFreshDb();
    try {
      const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");
      const otherSigner = new LocalEd25519WitnessSigner("other-witness");
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "c-fin";
      const epochId = "epoch-fin";
      const consensusStore = new PostgresConsensusStore({ pool, clusterId });
      const coordinator = new ConsensusCoordinator({ clusterId, etcd, consensusStore });

      await seedEpochAndPolicy(pool, coordinator, epochId, signer.getPublicKeyHex(), "pol-1", "1000");
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ($1, $2, $3, $4, $5, $6, 1700000000, 1)`,
        [
          clusterId,
          epochId,
          signer.getWitnessId(),
          signer.getPublicKeyHex(),
          createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex"),
          "a".repeat(64),
        ],
      );

      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coordinator,
      });

      const peer = {
        role: WitnessRole.ENGINE_POD,
        identity: "engine-pod-1",
        fingerprintSha256: "fp-1",
        commonName: "engine-pod-1",
        serialNumber: "1",
        sanUris: [],
      };

      const nowSec = Math.floor(Date.now() / 1000);
      const windowStart = Math.floor(nowSec / 86400) * 86400;
      const windowId = computeCanonicalWindowId(clusterId, "pol-1", "DAILY", windowStart);

      // Reserve ticket 1 via real service so accumulator held_amount and preimage/outbox match production
      const r1 = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-fin-1",
            authorization_id: "auth-fin-1",
            binding_digest: "a".repeat(64),
            policy_id: "pol-1",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [
              {
                window_type: "DAILY",
                window_start_seconds: windowStart,
                requested_amount: "100",
                max_cumulative_amount: "1000",
              },
            ],
          },
        },
        peer,
      );
      expect(r1.decision).toBe("DECISION_ALLOW");
      const t1 = r1.ticket_id;

      // Simulate Phase 1 + Phase 2 + etcd commit WITHOUT PG finalization (crash before onBeforePgCommit)
      const seq1 = "1";
      const preimage1 = JSON.stringify({
        version: 1,
        witness_id: signer.getWitnessId(),
        epoch_id: epochId,
        sequence_number: seq1,
        ticket_id: t1,
        authorization_id: "auth-fin-1",
        binding_digest: "a".repeat(64),
        policy_id: "pol-1",
        policy_revision: 1,
        debited_amount: "100",
        budget_windows: [
          {
            window_type: "DAILY",
            window_start_seconds: windowStart,
            cumulative_spent_after: "100",
          },
        ],
        committed_at_seconds: nowSec,
      });
      await pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = $1 WHERE ticket_id = $2`,
        [seq1, t1],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-fin-1', $1, $2, $3, 1, $4, 'SIGNING', $5, $6, 100, $7, $7)`,
        [t1, epochId, seq1, preimage1, nowSec - 60, windowId, nowSec],
      );

      const logWriter = new EtcdConsensusLogWriter(etcd, clusterId);
      const anchorKv = await etcd.get(getClusterAnchorPath(clusterId));
      await logWriter.commitEntry({
        epochId,
        epochHeight: 1,
        appLogIndex: 3n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `${t1}:${epochId}:${seq1}`,
        ),
        payload: {
          ticketId: t1,
          epochId,
          authorizationId: "auth-fin-1",
          bindingDigest: "a".repeat(64),
          policyId: "pol-1",
          policyRevision: 1,
          debitedAmount: 100n,
          budgetWindows: [
            {
              windowType: "DAILY",
              windowStart,
              cumulativeSpentAfter: 100n,
              maxLimit: 1000n,
            },
          ],
        },
        expectedPriorAnchorModRevision: anchorKv?.modRevision ?? 0n,
      });

      // 31. Missing signing evidence quarantines ticket atomically: current_amount=100, held_amount=0, quarantined_amount=100
      const sweepMissing = await svc.sweepExpiredOutboxLeases(10);
      expect(sweepMissing.fencedCount).toBe(0);
      const accAfterMissing = await pool.query(
        `SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`,
        [windowId],
      );
      expect(Number(accAfterMissing.rows[0].current_amount)).toBe(100);
      expect(Number(accAfterMissing.rows[0].held_amount)).toBe(0);
      expect(Number(accAfterMissing.rows[0].quarantined_amount)).toBe(100);
      const tRowMissing = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [t1]);
      expect(tRowMissing.rows[0].state).toBe("QUARANTINED_UNCONFIRMED");

      // Subsequent reservation on quarantined window is rejected
      await expect(
        svc.reserveTicket(
          {
            request: {
              idempotency_key: "idem-fin-blocked",
              authorization_id: "auth-fin-blocked",
              binding_digest: "b".repeat(64),
              policy_id: "pol-1",
              policy_revision: 1,
              lease_ttl_seconds: 300,
              budget_windows: [
                {
                  window_type: "DAILY",
                  window_start_seconds: windowStart,
                  requested_amount: "50",
                  max_cumulative_amount: "1000",
                },
              ],
            },
          },
          peer,
        ),
      ).rejects.toThrow(/WINDOW_QUARANTINED_LEGACY_COMMITTED_TICKET/);

      // Operator audit settlement (Path B) clears quarantine -> RELEASED_AFTER_AUDIT, quarantined_amount=0
      const auditRes = await svc.reconcileQuarantinedTicketByAudit({
        ticketId: t1,
        epochId,
        reconciliationIdempotencyKey: "audit-fin-1",
        auditReason: "Historical key retired",
        operatorId: "op-1",
      });
      expect(auditRes.status).toBe("RELEASED_AFTER_AUDIT");
      const accAfterAudit = await pool.query(
        `SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`,
        [windowId],
      );
      expect(Number(accAfterAudit.rows[0].current_amount)).toBe(100);
      expect(Number(accAfterAudit.rows[0].held_amount)).toBe(0);
      expect(Number(accAfterAudit.rows[0].quarantined_amount)).toBe(0);

      // Reserve ticket 2 with durable Phase 2.5 signature_hex persisted
      const r2 = await svc.reserveTicket(
        {
          request: {
            idempotency_key: "idem-fin-2",
            authorization_id: "auth-fin-2",
            binding_digest: "c".repeat(64),
            policy_id: "pol-1",
            policy_revision: 1,
            lease_ttl_seconds: 300,
            budget_windows: [
              {
                window_type: "DAILY",
                window_start_seconds: windowStart,
                requested_amount: "100",
                max_cumulative_amount: "1000",
              },
            ],
          },
        },
        peer,
      );
      const t2 = r2.ticket_id;
      const seq2 = "2";
      const preimage2 = JSON.stringify({
        version: 1,
        witness_id: signer.getWitnessId(),
        epoch_id: epochId,
        sequence_number: seq2,
        ticket_id: t2,
        authorization_id: "auth-fin-2",
        binding_digest: "c".repeat(64),
        policy_id: "pol-1",
        policy_revision: 1,
        debited_amount: "100",
        budget_windows: [
          {
            window_type: "DAILY",
            window_start_seconds: windowStart,
            cumulative_spent_after: "200",
          },
        ],
        committed_at_seconds: nowSec,
      });
      const validSig = await signer.signReceipt(preimage2, 1);
      await pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = $1 WHERE ticket_id = $2`,
        [seq2, t2],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, preimage, status, lease_expires_at_seconds, window_id, requested_amount, signature_hex, signer_key_id, signer_public_key_hex, signing_generation, created_at_seconds, updated_at_seconds)
         VALUES ('int-fin-2', $1, $2, $3, 1, $4, 'SIGNING', $5, $6, 100, $7, $8, $9, 1, $10, $10)`,
        [t2, epochId, seq2, preimage2, nowSec - 60, windowId, validSig.signatureHex, signer.getWitnessId(), signer.getPublicKeyHex(), nowSec],
      );
      const anchorKv2 = await etcd.get(getClusterAnchorPath(clusterId));
      await logWriter.commitEntry({
        epochId,
        epochHeight: 1,
        appLogIndex: 4n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: ConsensusCoordinator.deriveDeterministicProposalId(
          clusterId,
          epochId,
          "TICKET_COMMIT",
          `${t2}:${epochId}:${seq2}`,
        ),
        payload: {
          ticketId: t2,
          epochId,
          authorizationId: "auth-fin-2",
          bindingDigest: "c".repeat(64),
          policyId: "pol-1",
          policyRevision: 1,
          debitedAmount: 100n,
          budgetWindows: [
            {
              windowType: "DAILY",
              windowStart,
              cumulativeSpentAfter: 200n,
              maxLimit: 1000n,
            },
          ],
        },
        expectedPriorAnchorModRevision: anchorKv2?.modRevision ?? 0n,
      });

      // 32. Invalid / mismatched signing evidence fails closed
      const wrongSig = await otherSigner.signReceipt(preimage2, 1);
      await expect(
        svc.finalizeCommittedTicketFromRecovery({
          epochId,
          ticketId: t2,
          allocatedSeq: seq2,
          expectedFencingGen: 1,
          peerIdentity: "recovery",
          signingEvidence: { signatureHex: wrongSig.signatureHex, fencingGeneration: 1 },
        }),
      ).rejects.toThrow(/COMMITTED_TICKET_INVALID_SIGNING_EVIDENCE/);

      // 33. KMS key unavailability: etcd-consensus recovery succeeds via witness_trusted_keys even when live signer is unavailable;
      // concurrent recovery + client retry using durable Phase 2.5 evidence finalizes once (held_amount=0, current_amount=200)
      const origGetPub = signer.getPublicKeyHex.bind(signer);
      signer.getPublicKeyHex = () => {
        throw new Error("KMS key version unavailable");
      };
      const [recA, recB] = await Promise.all([
        svc.finalizeCommittedTicketFromRecovery({
          epochId,
          ticketId: t2,
          allocatedSeq: seq2,
          expectedFencingGen: 1,
          peerIdentity: "sweeper",
        }),
        svc.finalizeCommittedTicketFromRecovery({
          epochId,
          ticketId: t2,
          allocatedSeq: seq2,
          expectedFencingGen: 1,
          peerIdentity: "client-retry",
        }),
      ]);
      signer.getPublicKeyHex = origGetPub;
      expect(recA.receipt.signature).toBe(validSig.signatureHex);
      expect(recB.receipt.signature).toBe(validSig.signatureHex);

      // Verify exact DB state: 1 receipt, ticket COMMITTED, outbox COMPLETED, held_amount=0, current_amount=200
      const rCount = await pool.query(`SELECT COUNT(*)::INT AS cnt FROM witness_receipts WHERE ticket_id = $1`, [t2]);
      expect(rCount.rows[0].cnt).toBe(1);
      const tFinal = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [t2]);
      expect(tFinal.rows[0].state).toBe("COMMITTED");
      const oFinal = await pool.query(`SELECT status FROM witness_signing_outbox WHERE ticket_id = $1`, [t2]);
      expect(oFinal.rows[0].status).toBe("COMPLETED");
      const accFinal = await pool.query(
        `SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`,
        [windowId],
      );
      expect(Number(accFinal.rows[0].current_amount)).toBe(200);
      expect(Number(accFinal.rows[0].held_amount)).toBe(0);
      expect(Number(accFinal.rows[0].quarantined_amount)).toBe(0);

      // 35. Repeated sweeps and client retry remain idempotent
      const repeatSweep = await svc.sweepExpiredOutboxLeases(10);
      expect(repeatSweep.fencedCount).toBe(0);
      const retryRes = await svc.commitTicket(
        {
          request: {
            ticket_id: t2,
            authorization_id: "auth-fin-2",
            binding_digest: "c".repeat(64),
            idempotency_key: "idem-commit-fin-2",
          },
        },
        peer,
      );
      expect(retryRes.decision).toBe("DECISION_ALLOW");
      expect(retryRes.already_committed).toBe(true);
      expect(retryRes.receipt.signature).toBe(validSig.signatureHex);
    } finally {
      await endManagedTestPool(pool);
    }
  });

  it("39-40 (BLK-06.7). Daemon shutdown closes consensusCoordinator, interrupts pending backoff, and supports repeated shutdown", async () => {
    const { pool, dbUrl } = await createFreshDb();
    const etcd = new InMemoryEtcdAdapter();
    const clusterId = "c-blk067-daemon";
    const epochId = "epoch-blk067-daemon";
    const signer = new LocalEd25519WitnessSigner("witness-3b2e-test");

    const seedStore = new PostgresConsensusStore({ pool, clusterId });
    const seedCoord = new ConsensusCoordinator({ clusterId, etcd, consensusStore: seedStore });
    await seedEpochAndPolicy(pool, seedCoord, epochId, signer.getPublicKeyHex(), "pol-1", "1000");
    await pool.query(
      `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
       VALUES ($1, $2, $3, $4, $5, $6, 1700000000, 1)`,
      [
        clusterId,
        epochId,
        signer.getWitnessId(),
        signer.getPublicKeyHex(),
        createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex"),
        "a".repeat(64),
      ],
    );

    const cfg = loadWitnessDaemonConfigFromEnv({
      ...baseDaemonEnv(dbUrl),
      WITNESS_GRPC_PORT: "0",
      WITNESS_HEALTH_PORT: "0",
      WITNESS_SKIP_DEPENDENCY_CHECK: "true",
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_CLUSTER_ID: clusterId,
      WITNESS_EPOCH_ID: epochId,
      WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
    });

    const daemon = await startWitnessDaemon(cfg, {
      pool,
      ownsPool: false,
      etcdClient: etcd,
      ownsEtcdClient: true,
    });

    const coord = daemon.consensusCoordinator;
    expect(coord).toBeDefined();
    expect(coord!.isClosed()).toBe(false);

    // Trigger coordinator retry backoff via transient 55P03 and verify daemon.shutdown() interrupts it cleanly
    let enteredRetryAttempt = false;
    let resolveBackoffWait!: () => void;
    const backoffEntered = new Promise<void>((res) => {
      resolveBackoffWait = res;
    });

    const pendingOp = coord!
      .proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: "pol-67-daemon-shutdown",
        payload: { policyId: "pol-daemon-67", revision: 1, policyHash: "hd67", definitionJson: "{}" },
        onBeforePgCommit: async () => {
          enteredRetryAttempt = true;
          queueMicrotask(() => resolveBackoffWait());
          throw Object.assign(new Error("Simulated 55P03 during daemon run"), { code: "55P03" });
        },
      })
      .catch((err) => err);

    await backoffEntered;
    expect(enteredRetryAttempt).toBe(true);

    // Repeated/concurrent shutdown calls succeed cleanly and close the coordinator
    await Promise.all([daemon.shutdown("BLK067_1"), daemon.shutdown("BLK067_2")]);
    await expect(daemon.shutdown("BLK067_3")).resolves.toBeUndefined();

    expect(coord!.isClosed()).toBe(true);
    const pendingOutcome = await pendingOp;
    expect(pendingOutcome).toBeInstanceOf(Error);
    expect((pendingOutcome as Error).message).toMatch(/ConsensusCoordinator is closed/);
    expect(etcd.closed).toBe(true);
  });
});
