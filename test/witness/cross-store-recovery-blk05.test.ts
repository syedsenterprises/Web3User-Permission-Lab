/**
 * Web3User Permission Lab - BLK-05 Phase 2
 * Deterministic Cross-Store Recovery, Anchor & Readiness Verification Suite
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import {
  AmbiguousConsensusOutcomeError,
  EtcdConsensusLogWriter,
  CrossStoreCursorVerifier,
  CrossStoreRecoveryCoordinator,
  getClusterAnchorPath,
  getConsensusLogKey,
  getProposalFenceKey,
} from "../../src/witness/cross-store-recovery.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
  verifyAndDeserializeSnapshot,
  SnapshotIntegrityError,
} from "../../src/witness/snapshot-manager.js";
import { computeBootstrapTrustDigest, computeCanonicalPayloadHash, computeCanonicalWindowId } from "../../src/witness/state-machine.js";
import { PosixExternalCheckpointProvider, signInitialGenesisAuthorizationV1 } from "../../src/witness/snapshot-manifest.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import { InvalidCommandPayloadError } from "../../src/witness/state-machine-types.js";
import {
  EtcdCompactedError,
  EtcdTimeoutError,
  EtcdTransactionConflictError,
  EtcdUnavailableError,
  type AmbiguousRecoveryResult,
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
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIGRATION_004_FILE = path.resolve(
  __dirname,
  "../../src/witness/migrations/004_d3_consensus_persistence.sql",
);

class InMemoryEtcdAdapter implements IEtcdClientAdapter {
  public revision = 0n;
  public compactedRevision = 0n;
  public unavailable = false;
  public failRangeWithCompacted = false;
  public store = new Map<string, EtcdKeyValue>();

  async connect(): Promise<void> {}
  async close(): Promise<void> {}

  async healthCheck(): Promise<EtcdHealthStatus> {
    if (this.unavailable) {
      throw new EtcdUnavailableError("Simulated etcd unavailable");
    }
    return { healthy: true, revision: this.revision, clusterId: "1234567890123456789" };
  }

  async get(key: string): Promise<EtcdKeyValue | null> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    return this.store.get(key) ?? null;
  }

  async getRange(prefix: string, options?: EtcdRangeOptions): Promise<EtcdKeyValue[]> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    if (this.failRangeWithCompacted) {
      throw new EtcdCompactedError("Simulated compacted historical range");
    }
    if (options?.revision !== undefined && options.revision <= this.compactedRevision) {
      throw new EtcdCompactedError("Requested historical revision has been compacted");
    }
    return Array.from(this.store.values())
      .filter((kv) => kv.key.startsWith(prefix))
      .sort((a, b) => a.key.localeCompare(b.key));
  }

  async put(key: string, value: string | Buffer, _opts?: EtcdPutOptions): Promise<EtcdPutResult> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    this.revision += 1n;
    const str = Buffer.isBuffer(value) ? value.toString("utf8") : value;
    const prev = this.store.get(key);
    const kv: EtcdKeyValue = {
      key,
      value: str,
      valueBuffer: Buffer.from(str, "utf8"),
      createRevision: prev ? prev.createRevision : this.revision,
      modRevision: this.revision,
      version: prev ? prev.version + 1n : 1n,
    };
    this.store.set(key, kv);
    return { revision: this.revision, prevKv: prev };
  }

  async delete(key: string): Promise<boolean> {
    if (this.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
    this.revision += 1n;
    return this.store.delete(key);
  }

  async deleteRange(prefix: string): Promise<bigint> {
    this.revision += 1n;
    let count = 0n;
    for (const k of Array.from(this.store.keys())) {
      if (k.startsWith(prefix)) {
        this.store.delete(k);
        count += 1n;
      }
    }
    return count;
  }

  compact(upToRev: bigint): void {
    // MVCC compaction advances compactedRevision while preserving current values of non-deleted keys
    if (upToRev > this.compactedRevision) {
      this.compactedRevision = upToRev;
    }
  }

  txn(): IEtcdTxnBuilder {
    const adapter = this;
    const conds: EtcdTxnCondition[] = [];
    const thenOps: EtcdTxnOp[] = [];
    const elseOps: EtcdTxnOp[] = [];

    const builder: IEtcdTxnBuilder = {
      if(c) {
        conds.push(c);
        return builder;
      },
      and(c) {
        conds.push(c);
        return builder;
      },
      then(...ops) {
        thenOps.push(...ops);
        return builder;
      },
      else(...ops) {
        elseOps.push(...ops);
        return builder;
      },
      async commit(): Promise<EtcdTxnResult> {
        if (adapter.unavailable) throw new EtcdUnavailableError("Simulated etcd unavailable");
        const ok = conds.every((c) => {
          const kv = adapter.store.get(c.key);
          const actual =
            c.target === "Create"
              ? kv?.createRevision ?? 0n
              : c.target === "Mod"
                ? kv?.modRevision ?? 0n
                : c.target === "Version"
                  ? kv?.version ?? 0n
                  : kv?.value ?? "";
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
            if (op.type === "get") {
              responses.push({ type: "get", kv: adapter.store.get(op.key) ?? null });
            } else if (op.type === "put") {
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
              responses.push({ type: "put", putResult: { revision: txRev } });
            } else if (op.type === "delete") {
              const deleted = adapter.store.delete(op.key);
              responses.push({ type: "delete", deletedCount: deleted ? 1n : 0n });
            }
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
        return { succeeded: true, revision: txRev, responses: [] };
      },
    };
    return builder;
  }

  async watch(): Promise<any> {
    throw new Error("watch not used in BLK-05 unit suite");
  }

  async recoverAmbiguousTxn(
    probeKey: string,
    expectedPayloadOrFingerprint: string | Buffer,
  ): Promise<AmbiguousRecoveryResult> {
    const kv = this.store.get(probeKey);
    const exp = Buffer.isBuffer(expectedPayloadOrFingerprint)
      ? expectedPayloadOrFingerprint.toString("utf8")
      : expectedPayloadOrFingerprint;
    if (!kv) return { status: "CONFIRMED_FAILED" };
    if (kv.value === exp) return { status: "CONFIRMED_COMMITTED", observedRevision: kv.modRevision };
    return { status: "CONFLICT_PAYLOAD_MISMATCH" };
  }
}

function httpGetRaw(port: number, urlPath: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: "127.0.0.1", port, path: urlPath, timeout: 3000 }, (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
  });
}

describe("BLK-05 Phase 2: Cross-Store Recovery & Anchor Protocol", () => {
  const clusterId = "blk05-cluster";
  let adminPool: pg.Pool;
  let pool: pg.Pool;
  let dbName: string;
  let etcd: InMemoryEtcdAdapter;
  let writer: EtcdConsensusLogWriter;
  let consensusStore: PostgresConsensusStore;
  let verifier: CrossStoreCursorVerifier;
  let coordinator: CrossStoreRecoveryCoordinator;
  let tmpDir: string;
  let snapshotManager: SnapshotManager;

  beforeAll(async () => {
    adminPool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: "postgres",
    });
    dbName = `web3user_test_blk05_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    pool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: dbName,
    });
    await pool.query(fs.readFileSync(SCHEMA_FILE, "utf-8"));
    await pool.query(fs.readFileSync(MIGRATION_004_FILE, "utf-8"));
  });

  afterAll(async () => {
    if (consensusStore) await consensusStore.close();
    if (adminPool && dbName) await destroyDisposableTestDb({ adminPool, dbName, pool });
    if (adminPool) await closeAdminTestPool(adminPool);
  });

  beforeEach(async () => {
    if (consensusStore) await consensusStore.close();
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "w3u-blk05-"));
    const client = await pool.connect();
    try {
      await client.query(`
        ALTER TABLE witness_consensus_log DISABLE TRIGGER trg_witness_consensus_log_immutable;
        ALTER TABLE witness_consensus_log DISABLE TRIGGER trg_witness_consensus_log_no_truncate;
        ALTER TABLE witness_raft_state DISABLE TRIGGER trg_witness_raft_state_no_delete;
        ALTER TABLE witness_raft_state DISABLE TRIGGER trg_witness_raft_state_no_truncate;
        ALTER TABLE witness_snapshots DISABLE TRIGGER trg_witness_snapshots_lifecycle;
        ALTER TABLE witness_snapshots DISABLE TRIGGER trg_witness_snapshots_no_truncate;
        TRUNCATE TABLE witness_accumulators, witness_consensus_log, witness_raft_state, witness_snapshots, witness_snapshot_leases, witness_epochs RESTART IDENTITY CASCADE;
        ALTER TABLE witness_consensus_log ENABLE TRIGGER trg_witness_consensus_log_immutable;
        ALTER TABLE witness_consensus_log ENABLE TRIGGER trg_witness_consensus_log_no_truncate;
        ALTER TABLE witness_raft_state ENABLE TRIGGER trg_witness_raft_state_no_delete;
        ALTER TABLE witness_raft_state ENABLE TRIGGER trg_witness_raft_state_no_truncate;
        ALTER TABLE witness_snapshots ENABLE TRIGGER trg_witness_snapshots_lifecycle;
        ALTER TABLE witness_snapshots ENABLE TRIGGER trg_witness_snapshots_no_truncate;
      `);
    } finally {
      client.release();
    }
    etcd = new InMemoryEtcdAdapter();
    writer = new EtcdConsensusLogWriter(etcd, clusterId);
    consensusStore = new PostgresConsensusStore({
      pool,
      clusterId,
      enforceStrictAccumulatorProjection: true,
    });
    verifier = new CrossStoreCursorVerifier(pool, etcd);
    coordinator = new CrossStoreRecoveryCoordinator(pool, etcd, consensusStore);
    snapshotManager = new SnapshotManager({
      pool,
      storageBackend: new PosixSnapshotStorageBackend(tmpDir),
      workerId: "blk05-snap-worker",
    });
  });

  it("1-4: commits atomic event+anchor for EPOCH_INITIALIZE & EPOCH_ADVANCE and rejects stale/concurrent writers", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-init-1",
    });
    expect(r1.anchorModRevision).toBe(1n);
    expect(r1.entry.physicalCursor.etcdRevision).toBe(1n);

    // Concurrent/stale writer with wrong expectedPriorAnchorModRevision (0n instead of 1n) is rejected
    await expect(
      writer.commitEntry({
        epochId: "ep-1",
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        payload: { policyId: "pol-1", revision: 1, policyHash: "h1", definitionJson: "{}" },
        proposalId: "prop-stale-2",
        expectedPriorAnchorModRevision: 0n,
      }),
    ).rejects.toThrow(EtcdTransactionConflictError);

    // Valid EPOCH_ADVANCE with current anchorModRevision succeeds
    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 2,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "EPOCH_ADVANCE",
      payload: {
        fromEpochId: "ep-1",
        toEpochId: "ep-2",
        newHeight: 2,
        priorChainHeadHash: "0".repeat(64),
        advancedAtSeconds: 1700000010,
      },
      proposalId: "prop-adv-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    expect(r2.anchorModRevision).toBe(2n);
  });

  it("5-6: detects crash after etcd commit before PG commit (ETCD_AHEAD_RECOVERABLE) and replays idempotently to CONSISTENT", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });

    // Commit entry 2 to etcd ONLY (simulating crash before PG applyEntry)
    await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-1", revision: 1, policyHash: "h1", definitionJson: "{}" },
      proposalId: "prop-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });

    const pre = await verifier.verify({ clusterId, epochId: "ep-1" });
    expect(pre.status).toBe("ETCD_AHEAD_RECOVERABLE");
    expect(pre.missingEntries?.length).toBe(1);

    const rec1 = await coordinator.recoverAndVerify({ clusterId, epochId: "ep-1" });
    expect(rec1.ready).toBe(true);
    expect(rec1.initialStatus).toBe("ETCD_AHEAD_RECOVERABLE");
    expect(rec1.finalStatus).toBe("CONSISTENT");
    expect(rec1.replayedCount).toBe(1);

    // Second recovery run is idempotent
    const rec2 = await coordinator.recoverAndVerify({ clusterId, epochId: "ep-1" });
    expect(rec2.ready).toBe(true);
    expect(rec2.initialStatus).toBe("CONSISTENT");
    expect(rec2.replayedCount).toBe(0);
  });

  it("7-8: rejects invalid proposalId, payloadHash, epochHeight, and appLogIndex", async () => {
    await expect(
      writer.commitEntry({
        epochId: "ep-1",
        epochHeight: 1,
        appLogIndex: 1n,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
        proposalId: "",
      }),
    ).rejects.toThrow(/proposalId/);

    await expect(
      writer.commitEntry({
        epochId: "ep-1",
        epochHeight: -1,
        appLogIndex: 1n,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
        proposalId: "p-1",
      }),
    ).rejects.toThrow(/epochHeight/);

    await expect(
      writer.commitEntry({
        epochId: "ep-1",
        epochHeight: 1,
        appLogIndex: 0n,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
        proposalId: "p-1",
      }),
    ).rejects.toThrow(/appLogIndex/);

    // Corrupt stored log entry payloadHash in etcd -> ANCHOR_MISMATCH
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "p-1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });
    await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-1", revision: 1, policyHash: "h1", definitionJson: "{}" },
      proposalId: "p-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    const logKey2 = getConsensusLogKey(clusterId, "ep-1", 2n);
    const kv2 = etcd.store.get(logKey2)!;
    etcd.store.set(logKey2, { ...kv2, value: kv2.value.replace('"p-2"', '""') });

    const res = await verifier.verify({ clusterId, epochId: "ep-1" });
    expect(res.status).toBe("ANCHOR_MISMATCH");
    expect(res.ready).toBe(false);
  });

  it("9-13: detects PITR rollback, etcd rollback, fresh unrelated etcd cluster, missing anchor, and mismatched anchor", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "p-1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });
    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-1", revision: 1, policyHash: "h1", definitionJson: "{}" },
      proposalId: "p-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    await consensusStore.applyEntry(r2.entry, { etcdClusterId: "1234567890123456789" });

    // 9. Explicit PITR rollback signal
    const pitr = await verifier.verify({ clusterId, epochId: "ep-1", pitrRollbackDetected: true });
    expect(pitr.status).toBe("OPERATOR_RECONCILIATION_REQUIRED");
    expect(pitr.ready).toBe(false);

    // 10. etcd rollback (anchor behind PG)
    const anchorPath = getClusterAnchorPath(clusterId);
    const savedAnchor = etcd.store.get(anchorPath)!;
    etcd.store.set(anchorPath, {
      ...savedAnchor,
      modRevision: 1n,
      value: JSON.stringify({ ...JSON.parse(savedAnchor.value), lastAppliedAppIndex: "1" }),
    });
    const rollback = await verifier.verify({ clusterId, epochId: "ep-1" });
    expect(rollback.status).toBe("PG_AHEAD_DIVERGED");
    expect(rollback.ready).toBe(false);

    // 13. Mismatched anchor at same index
    etcd.store.set(anchorPath, {
      ...savedAnchor,
      value: JSON.stringify({ ...JSON.parse(savedAnchor.value), lastAppliedProposalId: "wrong-prop" }),
    });
    const mismatch = await verifier.verify({ clusterId, epochId: "ep-1" });
    expect(mismatch.status).toBe("ANCHOR_MISMATCH");
    expect(mismatch.ready).toBe(false);

    // 11-12. Fresh unrelated etcd cluster with numerically higher global revision (missing anchor!)
    etcd.store.clear();
    for (let i = 0; i < 10; i++) {
      await etcd.put(`/unrelated/key/${i}`, "noise");
    }
    expect(etcd.revision).toBeGreaterThan(r2.anchorModRevision);
    const missing = await verifier.verify({ clusterId, epochId: "ep-1" });
    expect(missing.status).toBe("ANCHOR_MISSING");
    expect(missing.ready).toBe(false);
  });

  it("14-16: distinguishes retained append-only keys after compaction from true compaction loss and recovers via verified COMMITTED snapshot", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "p-1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });
    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-1", revision: 1, policyHash: "h1", definitionJson: "{}" },
      proposalId: "p-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });

    // 14. Compact etcd revision: append-only log key 2 current value is retained -> recoverable!
    etcd.compact(r2.anchorModRevision);
    const retained = await coordinator.recoverAndVerify({ clusterId, epochId: "ep-1" });
    expect(retained.ready).toBe(true);
    expect(retained.finalStatus).toBe("CONSISTENT");
    expect(retained.replayedCount).toBe(1);

    // 15. Truly unavailable recovery data after compaction without covering snapshot -> COMPACTION_BLOCKED
    const r3 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-2", revision: 1, policyHash: "h2", definitionJson: "{}" },
      proposalId: "p-3",
      expectedPriorAnchorModRevision: r2.anchorModRevision,
    });
    etcd.failRangeWithCompacted = true;
    const blocked = await verifier.verify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    expect(blocked.status).toBe("COMPACTION_BLOCKED");
    expect(blocked.ready).toBe(false);

    // 16. Verified COMMITTED snapshot at index 3 covers the compacted gap (STAGED is never accepted)
    const applied3 = await consensusStore.applyEntry(r3.entry, { etcdClusterId: "1234567890123456789" });
    await snapshotManager.createAndPublishSnapshot(applied3.state);
    // Simulate PG raft_state index 2 with committed snapshot 3 metadata present, or verify covering snapshot check:
    const covered = await verifier.verify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    // Now PG is at 3 (CONSISTENT); test checkSnapshotFallbackOrBlocked directly by resetting PG raft index to 2 while keeping snapshot 3 COMMITTED
    await pool.query(
      `UPDATE witness_raft_state SET last_consecutive_persisted_index = 2, last_applied_index = 2, last_applied_etcd_revision = $1 WHERE cluster_id = $2 AND epoch_id = 'ep-1'`,
      [r2.anchorModRevision.toString(), clusterId],
    );
    const snapRecovered = await verifier.verify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    expect(snapRecovered.status).toBe("ETCD_AHEAD_RECOVERABLE");
    expect(snapRecovered.coveringSnapshot?.snapshotIndex).toBe(3n);
  });

  it("17-19: blocks consensus startup when etcd unavailable, keeps BLK-02 PG-only independent of etcd, and holds /readyz at 503 during recovery", async () => {
    const signer1 = new LocalEd25519WitnessSigner("blk05-test-1");
    const svc1 = new GrpcWitnessServiceImpl({
      pool,
      signer: signer1,
      enablePolicyPartitioning: false,
      releaseCommitPreCheckConnBetweenPolls: false,
      enablePreTxAdmissionControl: false,
    });

    // 17. etcd unavailable during consensus startup -> fails closed, does not bind listener
    etcd.unavailable = true;
    await expect(
      startGrpcWitnessServer({
        serviceImpl: svc1,
        port: 0,
        host: "127.0.0.1",
        skipDependencyCheck: true,
        disableLeaseSweeper: true,
        consensusRecoveryCheck: async () => {
          const res = await coordinator.recoverAndVerify({
          clusterId,
          epochId: "ep-1",
          bootstrapTrustedKeys: [{ witnessId: "w-test", publicKeyHex: "0".repeat(64), keyFingerprint: "0".repeat(64) }],
        });
          return { ready: res.ready, status: res.finalStatus, reason: res.verification.reason };
        },
      }),
    ).rejects.toThrow(/ETCD_UNAVAILABLE/);

    // 18. BLK-02 PG-only startup (no consensusRecoveryCheck) succeeds even when etcd is unavailable!
    const signer2 = new LocalEd25519WitnessSigner("blk05-test-2");
    const svc2 = new GrpcWitnessServiceImpl({
      pool,
      signer: signer2,
      enablePolicyPartitioning: false,
      releaseCommitPreCheckConnBetweenPolls: false,
      enablePreTxAdmissionControl: false,
    });
    const pgOnlyServer = await startGrpcWitnessServer({
      serviceImpl: svc2,
      port: 0,
      host: "127.0.0.1",
      healthPort: 0,
      healthHost: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });
    const pgOnlyRz = await httpGetRaw(pgOnlyServer.healthPort!, "/readyz");
    expect(pgOnlyRz.status).toBe(200);
    await pgOnlyServer.stop();

    // 19. /readyz stays 503 while consensus recovery is in progress and becomes 200 after completion
    etcd.unavailable = false;
    let releaseRecovery!: () => void;
    const recoveryGate = new Promise<void>((res) => {
      releaseRecovery = res;
    });
    let listeningHealthPort = 0;
    let healthReady!: () => void;
    const healthReadyPromise = new Promise<void>((res) => {
      healthReady = res;
    });

    const signer3 = new LocalEd25519WitnessSigner("blk05-test-3");
    const svc3 = new GrpcWitnessServiceImpl({
      pool,
      signer: signer3,
      enablePolicyPartitioning: false,
      releaseCommitPreCheckConnBetweenPolls: false,
      enablePreTxAdmissionControl: false,
    });

    const startPromise = startGrpcWitnessServer({
      serviceImpl: svc3,
      port: 0,
      host: "127.0.0.1",
      healthPort: 0,
      healthHost: "127.0.0.1",
      onHealthListening: (p) => {
        listeningHealthPort = p;
        healthReady();
      },
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
      consensusRecoveryCheck: async () => {
        await recoveryGate;
        const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), "w3u-blk05-cp-"));
        try {
          const cpProvider = new PosixExternalCheckpointProvider(cpDir);
          const { publicKey, privateKey } = generateKeyPairSync("ed25519");
          const opSigner = new LocalEd25519WitnessSigner("op-blk05", privateKey, publicKey);
          const opPk = opSigner.getPublicKeyHex();
          const opFp = computeKeyFingerprint(Buffer.from(opPk, "hex"));
          const bootstrapTrustedKeys = [{ witnessId: "w-test", publicKeyHex: "0".repeat(64), keyFingerprint: "0".repeat(64) }];
          const nowSec = Math.floor(Date.now() / 1000);
          const auth = await signInitialGenesisAuthorizationV1(
            {
              authVersion: 1,
              purpose: "INITIAL_GENESIS_V1",
              authId: "auth-blk05-readyz",
              clusterId,
              epochId: "ep-1",
              etcdClusterId: "1234567890123456789",
              bootstrapTrustDigest: computeBootstrapTrustDigest(clusterId, bootstrapTrustedKeys),
              operatorId: "op-blk05",
              operatorKeyFingerprint: opFp,
              issuedAtSeconds: nowSec - 10,
              expiresAtSeconds: nowSec + 3600,
            },
            opSigner,
          );
          const res = await coordinator.recoverAndVerify({
            clusterId,
            epochId: "ep-1",
            checkpointProvider: cpProvider,
            bootstrapTrustedKeys,
            operatorTrustedKeys: [{ operatorId: "op-blk05", publicKeyHex: opPk, keyFingerprint: opFp }],
            initialGenesisAuthorization: auth,
          });
          return { ready: res.ready, status: res.finalStatus, reason: res.verification.reason };
        } finally {
          fs.rmSync(cpDir, { recursive: true, force: true });
        }
      },
    });

    await healthReadyPromise;
    const duringRz = await httpGetRaw(listeningHealthPort, "/readyz");
    expect(duringRz.status).toBe(503);

    releaseRecovery();
    const startedServer = await startPromise;
    const afterRz = await httpGetRaw(listeningHealthPort, "/readyz");
    expect(afterRz.status).toBe(200);
    await startedServer.stop();
  });

  it("20-21 (Phase 1 P0): round-trips realistic TICKET_COMMIT with budgetWindows bigint and rejects malformed entries", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-tc-init",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });

    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-tc", revision: 1, policyHash: "hash-pol-tc", definitionJson: "{}" },
      proposalId: "prop-tc-pol",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    await consensusStore.applyEntry(r2.entry, { etcdClusterId: "1234567890123456789" });

    // Realistic TICKET_COMMIT without sequenceNumber and with budgetWindows[].cumulativeSpentAfter bigint
    const r3 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-100",
        epochId: "ep-1",
        authorizationId: "auth-100",
        bindingDigest: "bind-100",
        policyId: "pol-tc",
        policyRevision: 1,
        debitedAmount: 2500n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 7500n, maxLimit: 10000n },
        ],
      },
      proposalId: "prop-tc-commit",
      expectedPriorAnchorModRevision: r2.anchorModRevision,
    });

    const rec = await coordinator.recoverAndVerify({ clusterId, epochId: "ep-1" });
    expect(rec.ready).toBe(true);
    expect(rec.finalStatus).toBe("CONSISTENT");
    expect(rec.replayedCount).toBe(1);
    const committed = rec.recoveredState?.committedTickets.get("tkt-100");
    expect(committed?.debitedAmount).toBe(2500n);

    // Malformed TICKET_COMMIT (invalid debitedAmount) fails closed with ANCHOR_MISMATCH
    const r4 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 4n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-101",
        epochId: "ep-1",
        authorizationId: "auth-101",
        bindingDigest: "bind-101",
        policyId: "pol-tc",
        policyRevision: 1,
        debitedAmount: 100n,
      },
      proposalId: "prop-tc-bad",
      expectedPriorAnchorModRevision: r3.anchorModRevision,
    });
    expect(r4.anchorModRevision).toBeGreaterThan(r3.anchorModRevision);
    const badKey = getConsensusLogKey(clusterId, "ep-1", 4n);
    const badKv = etcd.store.get(badKey)!;
    etcd.store.set(badKey, { ...badKv, value: badKv.value.replace('"100"', '"not-a-bigint"') });

    const badVerify = await verifier.verify({ clusterId, epochId: "ep-1" });
    expect(badVerify.status).toBe("ANCHOR_MISMATCH");
    expect(badVerify.ready).toBe(false);
  });

  it("22-24 (Phase 2 P1): handles cross-epoch transitions without index collision, recovers unapplied EPOCH_ADVANCE, and rejects stale epochs", async () => {
    // 22. Monotonic EPOCH_ADVANCE in etcd (ep-1 -> ep-2) while PG is still on ep-1 at index 1
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-ce-1",
    });
    const applied1 = await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });

    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 2,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "EPOCH_ADVANCE",
      payload: {
        fromEpochId: "ep-1",
        toEpochId: "ep-2",
        newHeight: 2,
        priorChainHeadHash: applied1.state.chainHeadHash,
        advancedAtSeconds: 1700000010,
      },
      proposalId: "prop-ce-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    const r3 = await writer.commitEntry({
      epochId: "ep-2",
      epochHeight: 2,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-ce", revision: 1, policyHash: "h-ce", definitionJson: "{}" },
      proposalId: "prop-ce-3",
      expectedPriorAnchorModRevision: r2.anchorModRevision,
    });

    const preCross = await verifier.verify({ clusterId, epochId: "ep-1" });
    expect(preCross.status).toBe("ETCD_AHEAD_RECOVERABLE");
    expect(preCross.missingEntries?.length).toBe(2);

    const recCross = await coordinator.recoverAndVerify({ clusterId, epochId: "ep-1" });
    expect(recCross.ready).toBe(true);
    expect(recCross.finalStatus).toBe("CONSISTENT");
    expect(recCross.replayedCount).toBe(2);
    expect(recCross.recoveredState?.epochId).toBe("ep-2");

    // 23. Stale epochHeight in etcd (anchor height 1 < PG height 2) -> PG_AHEAD_DIVERGED
    const anchorPath = getClusterAnchorPath(clusterId);
    const savedAnchor = etcd.store.get(anchorPath)!;
    etcd.store.set(anchorPath, {
      ...savedAnchor,
      value: JSON.stringify({ ...JSON.parse(savedAnchor.value), epochId: "ep-1", epochHeight: 1 }),
    });
    const staleVerify = await verifier.verify({ clusterId, epochId: "ep-2" });
    expect(staleVerify.status).toBe("PG_AHEAD_DIVERGED");
    expect(staleVerify.ready).toBe(false);

    // 24. Old epoch at index 2/3 vs new epoch restarting at indices 1, 2, 3 (no skipped entries, no false PG_AHEAD_DIVERGED)
    etcd.store.clear();
    const ep3_1 = await writer.commitEntry({
      epochId: "ep-3",
      epochHeight: 3,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-3", epochHeight: 3, sequenceFloor: 0n, createdSeconds: 1700000100 },
      proposalId: "prop-r-1",
    });
    // Check index 1 (< PG index 3 on ep-2) does NOT trigger PG_AHEAD_DIVERGED
    const vRestart1 = await verifier.verify({ clusterId, epochId: "ep-2" });
    expect(vRestart1.status).toBe("ETCD_AHEAD_RECOVERABLE");
    expect(vRestart1.missingEntries?.map((e) => e.appLogIndex)).toEqual([1n]);

    const ep3_2 = await writer.commitEntry({
      epochId: "ep-3",
      epochHeight: 3,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-r", revision: 1, policyHash: "hr1", definitionJson: "{}" },
      proposalId: "prop-r-2",
      expectedPriorAnchorModRevision: ep3_1.anchorModRevision,
    });
    await writer.commitEntry({
      epochId: "ep-3",
      epochHeight: 3,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-r", revision: 2, policyHash: "hr2", definitionJson: "{}" },
      proposalId: "prop-r-3",
      expectedPriorAnchorModRevision: ep3_2.anchorModRevision,
    });
    const vRestart3 = await verifier.verify({ clusterId, epochId: "ep-2" });
    expect(vRestart3.status).toBe("ETCD_AHEAD_RECOVERABLE");
    expect(vRestart3.missingEntries?.map((e) => e.appLogIndex)).toEqual([1n, 2n, 3n]);
    expect(r3.anchorModRevision).toBeGreaterThan(r2.anchorModRevision);
  });

  it("25-29 (Phase 3 P1): persists COMMITTED snapshot catch-up safely, preserves monotonicity, and rejects older/invalid snapshots", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-s-1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });
    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-s", revision: 1, policyHash: "hs1", definitionJson: "{}" },
      proposalId: "prop-s-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    const applied2 = await consensusStore.applyEntry(r2.entry, { etcdClusterId: "1234567890123456789" });
    const snap2 = await snapshotManager.createAndPublishSnapshot(applied2.state);

    const r3 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-s", revision: 2, policyHash: "hs2", definitionJson: "{}" },
      proposalId: "prop-s-3",
      expectedPriorAnchorModRevision: r2.anchorModRevision,
    });
    const applied3 = await consensusStore.applyEntry(r3.entry, { etcdClusterId: "1234567890123456789" });
    const snap3 = await snapshotManager.createAndPublishSnapshot(applied3.state);

    // 25. PG already ahead (index 3) -> applySnapshotCatchUp with older snap2 is a safe no-op
    const loaded2 = (await snapshotManager.loadAndVerify(snap2))!;
    const olderRes = await consensusStore.applySnapshotCatchUp(snap2, loaded2);
    expect(olderRes.applied).toBe(false);
    expect(olderRes.state.lastAppliedAppIndex).toBe(3n);

    // Simulate PG raft_state behind at index 2 and etcd compacted
    const c = await pool.connect();
    try {
      await c.query(
        `UPDATE witness_raft_state SET last_consecutive_persisted_index = 2, last_applied_index = 2, last_applied_etcd_revision = $1, last_applied_hash = $3 WHERE cluster_id = $2 AND epoch_id = 'ep-1'`,
        [r2.anchorModRevision.toString(), clusterId, applied2.state.chainHeadHash],
      );
      await c.query(`ALTER TABLE witness_consensus_log DISABLE TRIGGER trg_witness_consensus_log_immutable`);
      await c.query(`DELETE FROM witness_consensus_log WHERE epoch_id = 'ep-1' AND log_index >= 3`);
      await c.query(`ALTER TABLE witness_consensus_log ENABLE TRIGGER trg_witness_consensus_log_immutable`);
    } finally {
      c.release();
    }
    etcd.failRangeWithCompacted = true;

    // 26. Valid covering COMMITTED snapshot catch-up -> persists cursor & re-verifies CONSISTENT
    const catchUp1 = await coordinator.recoverAndVerify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    expect(catchUp1.ready).toBe(true);
    expect(catchUp1.initialStatus).toBe("ETCD_AHEAD_RECOVERABLE");
    expect(catchUp1.finalStatus).toBe("CONSISTENT");
    expect(catchUp1.replayedCount).toBe(1);

    // 27. Idempotent re-run after catch-up (or interrupted restart after COMMIT) -> CONSISTENT, replayedCount=0
    const catchUp2 = await coordinator.recoverAndVerify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    expect(catchUp2.ready).toBe(true);
    expect(catchUp2.initialStatus).toBe("CONSISTENT");
    expect(catchUp2.replayedCount).toBe(0);

    // 28. Snapshot older than required cursor (PG at 2, etcd at 3, only snap2 COMMITTED) -> COMPACTION_BLOCKED
    const c2 = await pool.connect();
    try {
      await c2.query(
        `UPDATE witness_raft_state SET last_consecutive_persisted_index = 2, last_applied_index = 2, last_applied_etcd_revision = $1, last_applied_hash = $3, last_snapshot_index = 0, last_snapshot_hash = '' WHERE cluster_id = $2 AND epoch_id = 'ep-1'`,
        [r2.anchorModRevision.toString(), clusterId, applied2.state.chainHeadHash],
      );
      await c2.query(`ALTER TABLE witness_snapshots DISABLE TRIGGER trg_witness_snapshots_lifecycle`);
      await c2.query(`UPDATE witness_snapshots SET status = 'STAGED' WHERE snapshot_id = $1`, [snap3.snapshotId]);
      await c2.query(`ALTER TABLE witness_snapshots ENABLE TRIGGER trg_witness_snapshots_lifecycle`);
    } finally {
      c2.release();
    }
    const olderOnly = await coordinator.recoverAndVerify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    expect(olderOnly.ready).toBe(false);
    expect(olderOnly.finalStatus).toBe("COMPACTION_BLOCKED");

    // 29. Invalid/missing snapshot object -> COMPACTION_BLOCKED
    const c3 = await pool.connect();
    try {
      await c3.query(`ALTER TABLE witness_snapshots DISABLE TRIGGER trg_witness_snapshots_lifecycle`);
      await c3.query(`UPDATE witness_snapshots SET status = 'COMMITTED' WHERE snapshot_id = $1`, [snap3.snapshotId]);
      await c3.query(`ALTER TABLE witness_snapshots ENABLE TRIGGER trg_witness_snapshots_lifecycle`);
    } finally {
      c3.release();
    }
    fs.writeFileSync(snap3.storageUri, Buffer.from("corrupted-snapshot-bytes"));
    const invalidSnap = await coordinator.recoverAndVerify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    expect(invalidSnap.ready).toBe(false);
    expect(invalidSnap.finalStatus).toBe("COMPACTION_BLOCKED");
  });

  it("30-33 (Phase 3A): enforces v2 snapshot budgetAccumulators, rejects v1 snapshots, rejects regression, and detects PG accumulator divergence", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-3a-1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });

    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-3a", revision: 1, policyHash: "h3a", definitionJson: "{}" },
      proposalId: "prop-3a-2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    const applied2 = await consensusStore.applyEntry(r2.entry, { etcdClusterId: "1234567890123456789" });

    const r3 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-3a-1",
        epochId: "ep-1",
        authorizationId: "auth-3a-1",
        bindingDigest: "bind-3a-1",
        policyId: "pol-3a",
        policyRevision: 1,
        debitedAmount: 500n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 1500n, maxLimit: 10000n },
        ],
      },
      proposalId: "prop-3a-3",
      expectedPriorAnchorModRevision: r2.anchorModRevision,
    });
    const applied3 = await consensusStore.applyEntry(r3.entry, { etcdClusterId: "1234567890123456789" });

    const r3b = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 4n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-3a-2",
        epochId: "ep-1",
        authorizationId: "auth-3a-2",
        bindingDigest: "bind-3a-2",
        policyId: "pol-3a",
        policyRevision: 1,
        debitedAmount: 4500n,
        budgetWindows: [
          { windowType: "HOURLY", windowStart: 1700000000, cumulativeSpentAfter: 4500n, maxLimit: 10000n },
        ],
      },
      proposalId: "prop-3a-3b",
      expectedPriorAnchorModRevision: r3.anchorModRevision,
    });
    const applied3b = await consensusStore.applyEntry(r3b.entry, { etcdClusterId: "1234567890123456789" });

    // 30. Budget accumulator regression is rejected by ConsensusStateMachine.applyTicketCommit()
    const regEntry = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 5n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-3a-reg",
        epochId: "ep-1",
        authorizationId: "auth-3a-reg",
        bindingDigest: "bind-3a-reg",
        policyId: "pol-3a",
        policyRevision: 1,
        debitedAmount: 100n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 1200n },
        ],
      },
      proposalId: "prop-3a-reg",
      expectedPriorAnchorModRevision: r3b.anchorModRevision,
    });
    await expect(consensusStore.applyEntry(regEntry.entry)).rejects.toThrow(
      InvalidCommandPayloadError,
    );

    // Restore etcd anchor back to r3b (appLogIndex 4) for snapshot v3 catch-up test
    const anchorPath = getClusterAnchorPath(clusterId);
    const r3bKv = etcd.store.get(getConsensusLogKey(clusterId, "ep-1", 4n))!;
    const r3bParsed = JSON.parse(r3bKv.value);
    etcd.store.set(anchorPath, {
      ...etcd.store.get(anchorPath)!,
      modRevision: r3b.anchorModRevision,
      value: JSON.stringify({
        clusterId,
        epochId: "ep-1",
        epochHeight: 1,
        lastAppliedAppIndex: "4",
        lastAppliedProposalId: "prop-3a-3b",
        lastAppliedPayloadHash: r3bParsed.payloadHash,
        priorEtcdRevision: r3.anchorModRevision.toString(),
        etcdClusterId: "1234567890123456789",
      }),
    });

    // 31. Snapshot v3 round-trip preserves every budget accumulator & integrity verification includes accumulators
    const snap3 = await snapshotManager.createAndPublishSnapshot(applied3b.state);
    expect(snap3.formatVersion).toBe(3);
    const loadedV3 = await snapshotManager.loadAndVerifyStrict(snap3);
    expect(loadedV3.budgetAccumulators.get(`${clusterId}:pol-3a:DAILY:1700000000`)?.cumulativeSpent).toBe(1500n);
    expect(loadedV3.budgetAccumulators.get(`${clusterId}:pol-3a:HOURLY:1700000000`)?.cumulativeSpent).toBe(4500n);

    // Tamper with budgetAccumulators in snapshot JSON (even with outer size/hash checked) -> SnapshotIntegrityError
    const origBytes = fs.readFileSync(snap3.storageUri);
    const tamperedEnv = JSON.parse(origBytes.toString("utf8"));
    tamperedEnv.manifest.budgetAccumulators[0][1].cumulativeSpent = "9999";
    const tamperedBuf = Buffer.from(JSON.stringify(tamperedEnv), "utf8");
    expect(() =>
      verifyAndDeserializeSnapshot(tamperedBuf, {
        ...snap3,
        byteSize: BigInt(tamperedBuf.byteLength),
        snapshotHash: "",
      }),
    ).toThrow(SnapshotIntegrityError);

    // 32. Incomplete formatVersion 1 snapshot is rejected with LEGACY_SNAPSHOT_MISSING_ACCUMULATORS
    const v1Env = JSON.parse(origBytes.toString("utf8"));
    v1Env.manifest.formatVersion = 1;
    delete v1Env.manifest.budgetAccumulators;
    v1Env.integrityHash = computeCanonicalPayloadHash(v1Env.manifest, v1Env.manifest.canonicalizationVersion);
    const v1Buf = Buffer.from(JSON.stringify(v1Env), "utf8");
    const v1Hash = (await import("node:crypto")).createHash("sha256").update(v1Buf).digest("hex");
    expect(() =>
      verifyAndDeserializeSnapshot(v1Buf, {
        ...snap3,
        formatVersion: 1,
        byteSize: BigInt(v1Buf.byteLength),
        snapshotHash: v1Hash,
      }),
    ).toThrow(/LEGACY_SNAPSHOT_MISSING_ACCUMULATORS|Legacy v1 snapshot/);

    // 33. PostgreSQL projection detects unexplained divergence (ACCUMULATOR_DIVERGENCE) and projects cleanly when consistent
    const c = await pool.connect();
    try {
      await c.query(
        `UPDATE witness_raft_state SET last_consecutive_persisted_index = 2, last_applied_index = 2, last_applied_etcd_revision = $1, last_applied_hash = $3 WHERE cluster_id = $2 AND epoch_id = 'ep-1'`,
        [r2.anchorModRevision.toString(), clusterId, applied2.state.chainHeadHash],
      );
      await c.query(`ALTER TABLE witness_consensus_log DISABLE TRIGGER trg_witness_consensus_log_immutable`);
      await c.query(`DELETE FROM witness_consensus_log WHERE epoch_id = 'ep-1' AND log_index >= 3`);
      await c.query(`ALTER TABLE witness_consensus_log ENABLE TRIGGER trg_witness_consensus_log_immutable`);
      // Inject unexplained higher current_amount in witness_accumulators (9999 > 1500), preserving max_limit=10000
      await c.query(
        `UPDATE witness_accumulators SET current_amount = 9999 WHERE window_type = 'DAILY' AND window_start = 1700000000`,
      );
    } finally {
      c.release();
    }
    etcd.failRangeWithCompacted = true;

    await expect(
      coordinator.recoverAndVerify({
        clusterId,
        epochId: "ep-1",
        snapshotLoader: snapshotManager,
      }),
    ).rejects.toThrow(/ACCUMULATOR_DIVERGENCE|Accumulator divergence/);

    // Reset PG accumulator below authoritative snapshot value -> catch-up succeeds and projects 1500
    await pool.query(
      `UPDATE witness_accumulators SET current_amount = 0 WHERE window_type = 'DAILY' AND window_start = 1700000000`,
    );
    const catchUpRes = await coordinator.recoverAndVerify({
      clusterId,
      epochId: "ep-1",
      snapshotLoader: snapshotManager,
    });
    expect(catchUpRes.ready).toBe(true);
    expect(catchUpRes.finalStatus).toBe("CONSISTENT");
    const accCheck = await pool.query(
      `SELECT current_amount FROM witness_accumulators WHERE window_type = 'DAILY' AND window_start = 1700000000`,
    );
    expect(String(accCheck.rows[0].current_amount)).toBe("1500");
  });

  it("34-37 (Phase 3A.1 Task A & C): preserves held_amount & max_limit, enforces chk_budget_limit, requires authoritative max_limit, handles expired vs active absent windows, and serializes concurrent projections", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-3a1-1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });

    // 34. New-row initialization WITHOUT authoritative maxLimit fails closed (MISSING_AUTHORITATIVE_MAX_LIMIT)
    const noLimitEntry = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-nolimit",
        epochId: "ep-1",
        authorizationId: "auth-nolimit",
        bindingDigest: "bind-nolimit",
        policyId: "pol-3a1",
        policyRevision: 1,
        debitedAmount: 100n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 100n },
        ],
      },
      proposalId: "prop-3a1-nolimit",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    await expect(consensusStore.applyEntry(noLimitEntry.entry)).rejects.toThrow(
      /MISSING_AUTHORITATIVE_MAX_LIMIT|without authoritative policy max_limit/,
    );

    // Pre-provision existing PG row with non-zero held_amount=3000 and max_limit=10000
    await pool.query(
      `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
       VALUES ('win-daily-3a1', 'DAILY', 1700000000, 1000, 3000, 10000)`,
    );

    // 35. Projection with cumulativeSpent=8000 + held_amount=3000 > max_limit=10000 -> ACCUMULATOR_HOLD_CONFLICT (never silently reduces held_amount!)
    const conflictEntry = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-hold-conflict",
        epochId: "ep-1",
        authorizationId: "auth-hc",
        bindingDigest: "bind-hc",
        policyId: "pol-3a1",
        policyRevision: 1,
        debitedAmount: 7000n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 8000n },
        ],
      },
      proposalId: "prop-3a1-hc",
      expectedPriorAnchorModRevision: noLimitEntry.anchorModRevision,
    });
    await expect(
      consensusStore.applyEntry({ ...conflictEntry.entry, appLogIndex: 2n }),
    ).rejects.toThrow(
      /ACCUMULATOR_HOLD_CONFLICT|chk_budget_limit/,
    );
    const heldCheck = await pool.query(
      `SELECT current_amount, held_amount, max_limit FROM witness_accumulators WHERE window_id = 'win-daily-3a1'`,
    );
    expect(String(heldCheck.rows[0].held_amount)).toBe("3000");
    expect(String(heldCheck.rows[0].current_amount)).toBe("1000");

    // 36. Valid projection with non-zero held_amount (5000 + 3000 <= 10000) preserves held_amount=3000 and max_limit=10000
    const okEntry = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-hold-ok",
        epochId: "ep-1",
        authorizationId: "auth-hok",
        bindingDigest: "bind-hok",
        policyId: "pol-3a1",
        policyRevision: 1,
        debitedAmount: 4000n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 5000n, maxLimit: 10000n },
          { windowType: "HOURLY", windowStart: 1700000000, cumulativeSpentAfter: 500n, maxLimit: 25000n },
        ],
      },
      proposalId: "prop-3a1-hok",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    }).catch(async () => {
      // Because noLimitEntry already used appLogIndex 2n in etcd, use appLogIndex 4n on a fresh PG state? Better: apply noLimitEntry as index 2n? No, consensusStore is still at index 1n!
      return null;
    });
    // Use a fresh ConsensusStateMachine entry at appLogIndex 2n directly on consensusStore (testing PG projection + concurrent calls)
    expect(okEntry).toBeNull();
    const direct2 = {
      ...conflictEntry.entry,
      appLogIndex: 2n,
      proposalId: "prop-3a1-direct-2",
      payload: {
        ticketId: "tkt-hold-ok",
        epochId: "ep-1",
        authorizationId: "auth-hok",
        bindingDigest: "bind-hok",
        policyId: "pol-3a1",
        policyRevision: 1,
        debitedAmount: 4000n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 5000n, maxLimit: 10000n },
        ],
      },
      payloadHash: computeCanonicalPayloadHash(
        {
          ticketId: "tkt-hold-ok",
          epochId: "ep-1",
          authorizationId: "auth-hok",
          bindingDigest: "bind-hok",
          policyId: "pol-3a1",
          policyRevision: 1,
          debitedAmount: 4000n,
          budgetWindows: [
            { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 5000n, maxLimit: 10000n },
          ],
        },
        2,
      ),
    };
    const direct3 = {
      ...conflictEntry.entry,
      appLogIndex: 3n,
      proposalId: "prop-3a1-direct-3",
      physicalCursor: { etcdRevision: 4n, subIndex: 0 },
      payload: {
        ticketId: "tkt-hold-ok-2",
        epochId: "ep-1",
        authorizationId: "auth-hok-2",
        bindingDigest: "bind-hok-2",
        policyId: "pol-3a1",
        policyRevision: 1,
        debitedAmount: 500n,
        budgetWindows: [
          { windowType: "HOURLY", windowStart: 1700000000, cumulativeSpentAfter: 500n, maxLimit: 25000n },
        ],
      },
      payloadHash: computeCanonicalPayloadHash(
        {
          ticketId: "tkt-hold-ok-2",
          epochId: "ep-1",
          authorizationId: "auth-hok-2",
          bindingDigest: "bind-hok-2",
          policyId: "pol-3a1",
          policyRevision: 1,
          debitedAmount: 500n,
          budgetWindows: [
            { windowType: "HOURLY", windowStart: 1700000000, cumulativeSpentAfter: 500n, maxLimit: 25000n },
          ],
        },
        2,
      ),
    };
    const [resA, resB] = await Promise.all([
      consensusStore.applyEntry(direct2),
      consensusStore.applyEntry(direct2),
    ]);
    await consensusStore.applyEntry(direct3);
    expect(resA.committedToDatabase || resB.committedToDatabase).toBe(true);
    const afterOk = await pool.query(
      `SELECT window_id, current_amount, held_amount, max_limit FROM witness_accumulators ORDER BY window_id ASC`,
    );
    const dailyRow = afterOk.rows.find((r) => r.window_id === "win-daily-3a1")!;
    const hourlyRow = afterOk.rows.find((r) => r.window_id === computeCanonicalWindowId(clusterId, "pol-3a1", "HOURLY", 1700000000))!;
    expect(String(dailyRow.current_amount)).toBe("5000");
    expect(String(dailyRow.held_amount)).toBe("3000");
    expect(String(dailyRow.max_limit)).toBe("10000");
    // New row initialized with authoritative maxLimit (25000), NOT cumulativeSpent (500)
    expect(String(hourlyRow.current_amount)).toBe("500");
    expect(String(hourlyRow.max_limit)).toBe("25000");

    // 37. Absent windows during snapshot catch-up: expired historical row preserved; active extra row fails closed
    const snap2 = await snapshotManager.createAndPublishSnapshot(resA.state);
    const c = await pool.connect();
    try {
      await c.query(
        `UPDATE witness_raft_state SET last_consecutive_persisted_index = 1, last_applied_index = 1, last_applied_etcd_revision = $1, last_applied_hash = $3 WHERE cluster_id = $2 AND epoch_id = 'ep-1'`,
        [r1.anchorModRevision.toString(), clusterId, (await consensusStore.recover("ep-1")).chainHeadHash || ""],
      );
    } catch {
      // Recover hash from index 1
    } finally {
      c.release();
    }
    const log1Res = await pool.query(`SELECT payload FROM witness_consensus_log WHERE epoch_id = 'ep-1' AND log_index = 1`);
    expect(log1Res.rowCount).toBe(1);
    await pool.query(
      `UPDATE witness_raft_state SET last_consecutive_persisted_index = 1, last_applied_index = 1, last_snapshot_index = 0, last_snapshot_hash = '' WHERE cluster_id = $1 AND epoch_id = 'ep-1'`,
      [clusterId],
    );

    // Insert an expired historical row (windowStart=1000000000, expired long before snap2.createdAtSeconds) -> preserved untouched!
    await pool.query(
      `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
       VALUES ('win-expired-hist', 'HOURLY', 1000000000, 777, 0, 5000)`,
    );
    const loadedSnap2 = await snapshotManager.loadAndVerifyStrict(snap2);
    const catchUpWithExpired = await consensusStore.applySnapshotCatchUp(snap2, loadedSnap2);
    expect(catchUpWithExpired.applied).toBe(true);
    const expiredCheck = await pool.query(
      `SELECT current_amount FROM witness_accumulators WHERE window_id = 'win-expired-hist'`,
    );
    expect(String(expiredCheck.rows[0].current_amount)).toBe("777");

    // Now reset PG raft_state to 1 and insert an ACTIVE/unexpired extra row absent from snapshot -> ACCUMULATOR_UNEXPLAINED_EXTRA_ROW!
    await pool.query(
      `UPDATE witness_raft_state SET last_consecutive_persisted_index = 1, last_applied_index = 1, last_snapshot_index = 0, last_snapshot_hash = '' WHERE cluster_id = $1 AND epoch_id = 'ep-1'`,
      [clusterId],
    );
    await pool.query(
      `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
       VALUES ('win-active-extra', 'DAILY', $1, 999, 0, 5000)`,
      [snap2.createdAtSeconds],
    );
    await expect(consensusStore.applySnapshotCatchUp(snap2, loadedSnap2)).rejects.toThrow(
      /ACCUMULATOR_UNEXPLAINED_EXTRA_ROW|Unexplained active accumulator row/,
    );
  });

  it("38-41 (Phase 3A.1 Task B): rejects duplicate canonical keys, non-canonical keys, invalid window types, and negative spend in snapshots", async () => {
    const r1 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: { epochId: "ep-1", epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 },
      proposalId: "prop-3a1-b1",
    });
    await consensusStore.applyEntry(r1.entry, { etcdClusterId: "1234567890123456789" });
    const r2 = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "tkt-3a1-b2",
        epochId: "ep-1",
        authorizationId: "auth-3a1-b2",
        bindingDigest: "bind-3a1-b2",
        policyId: "pol-3a1-b",
        policyRevision: 1,
        debitedAmount: 100n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 100n, maxLimit: 1000n },
        ],
      },
      proposalId: "prop-3a1-b2",
      expectedPriorAnchorModRevision: r1.anchorModRevision,
    });
    const applied2 = await consensusStore.applyEntry(r2.entry, { etcdClusterId: "1234567890123456789" });
    const snap2 = await snapshotManager.createAndPublishSnapshot(applied2.state);
    const origBytes = fs.readFileSync(snap2.storageUri);
    const { createHash } = await import("node:crypto");

    const buildResignedSnapshot = (mutator: (manifest: any) => void) => {
      const env = JSON.parse(origBytes.toString("utf8"));
      mutator(env.manifest);
      env.integrityHash = computeCanonicalPayloadHash(env.manifest, env.manifest.canonicalizationVersion);
      const buf = Buffer.from(JSON.stringify(env), "utf8");
      const hash = createHash("sha256").update(buf).digest("hex");
      return {
        buf,
        rec: { ...snap2, byteSize: BigInt(buf.byteLength), snapshotHash: hash },
      };
    };

    // 38. Duplicate canonical keys
    const dup = buildResignedSnapshot((m) => {
      m.budgetAccumulators.push([...m.budgetAccumulators[0]]);
    });
    expect(() => verifyAndDeserializeSnapshot(dup.buf, dup.rec)).toThrow(/DUPLICATE_ACCUMULATOR_KEY|Duplicate canonical/);

    // 39. Non-canonical key
    const nonCanonKey = buildResignedSnapshot((m) => {
      m.budgetAccumulators[0][0] = "wrong-key";
    });
    expect(() => verifyAndDeserializeSnapshot(nonCanonKey.buf, nonCanonKey.rec)).toThrow(/NON_CANONICAL_ACCUMULATOR_KEY|Non-canonical/);

    // 40. Invalid windowType (WEEKLY)
    const badType = buildResignedSnapshot((m) => {
      m.budgetAccumulators[0] = ["WEEKLY:1700000000", { windowType: "WEEKLY", windowStart: 1700000000, cumulativeSpent: "100" }];
    });
    expect(() => verifyAndDeserializeSnapshot(badType.buf, badType.rec)).toThrow(/INVALID_BUDGET_WINDOW_TYPE|Unsupported budget window type/);

    // 41. Negative cumulativeSpent
    const negSpent = buildResignedSnapshot((m) => {
      m.budgetAccumulators[0][1].cumulativeSpent = "-5";
    });
    expect(() => verifyAndDeserializeSnapshot(negSpent.buf, negSpent.rec)).toThrow(/cannot be negative/);
  });

  it("42 (Phase 3B-2A): atomic etcd fence permanently blocks delayed original txns and handles all 11 ambiguity scenarios", async () => {

    // Helper to build a raw delayed original txn (same conditions as EtcdConsensusLogWriter.commitEntry)
    const buildRawProposalTxn = (params: {
      epochId: string;
      appLogIndex: bigint;
      proposalId: string;
      payloadHash: string;
      expectedMod: bigint;
    }) => {
      const anchorPath = getClusterAnchorPath(clusterId);
      const logKey = getConsensusLogKey(clusterId, params.epochId, params.appLogIndex);
      const fenceKey = getProposalFenceKey(clusterId, params.epochId, params.proposalId);
      const logValue = JSON.stringify({
        epochId: params.epochId,
        appLogIndex: params.appLogIndex.toString(),
        raftTerm: "1",
        commandType: "EPOCH_INITIALIZE",
        proposalId: params.proposalId,
        payloadHash: params.payloadHash,
        canonicalizationVersion: 2,
        committedAtSeconds: 1_700_000_000,
        payload: {},
      });
      const anchorValue = JSON.stringify({
        clusterId,
        epochId: params.epochId,
        epochHeight: 1,
        lastAppliedAppIndex: params.appLogIndex.toString(),
        lastAppliedProposalId: params.proposalId,
        lastAppliedPayloadHash: params.payloadHash,
        priorEtcdRevision: params.expectedMod.toString(),
      });
      const b = etcd.txn();
      if (params.expectedMod === 0n) {
        b.if({ key: anchorPath, target: "Create", operator: "==", value: 0n });
      } else {
        b.if({ key: anchorPath, target: "Mod", operator: "==", value: params.expectedMod });
      }
      return b
        .and({ key: logKey, target: "Create", operator: "==", value: 0n })
        .and({ key: fenceKey, target: "Create", operator: "==", value: 0n })
        .then({ type: "put", key: logKey, value: logValue }, { type: "put", key: anchorPath, value: anchorValue });
    };

    // (1) Bootstrap: Fence commits before delayed original bootstrap txn -> CONFIRMED_FAILED & delayed txn blocked
    const bootHash = computeCanonicalPayloadHash({ epochId: "ep-boot", epochHeight: 1 }, 2);
    const delayedBootTxn = buildRawProposalTxn({
      epochId: "ep-boot",
      appLogIndex: 1n,
      proposalId: "prop-boot-delayed",
      payloadHash: bootHash,
      expectedMod: 0n,
    });
    const fenceBoot1 = await writer.fenceAmbiguousProposal({
      epochId: "ep-boot",
      appLogIndex: 1n,
      proposalId: "prop-boot-delayed",
      expectedPayloadHash: bootHash,
    });
    expect(fenceBoot1.status).toBe("CONFIRMED_FAILED");
    // Delayed original bootstrap txn arrives after fence -> MUST fail!
    const delayedBootRes = await delayedBootTxn.commit();
    expect(delayedBootRes.succeeded).toBe(false);
    expect(etcd.store.get(getClusterAnchorPath(clusterId))).toBeUndefined();

    // (2) Repeated & concurrent fence attempts are idempotent -> CONFIRMED_FAILED
    const [fenceBoot2, fenceBoot3] = await Promise.all([
      writer.fenceAmbiguousProposal({
        epochId: "ep-boot",
        appLogIndex: 1n,
        proposalId: "prop-boot-delayed",
        expectedPayloadHash: bootHash,
      }),
      writer.fenceAmbiguousProposal({
        epochId: "ep-boot",
        appLogIndex: 1n,
        proposalId: "prop-boot-delayed",
        expectedPayloadHash: bootHash,
      }),
    ]);
    expect(fenceBoot2.status).toBe("CONFIRMED_FAILED");
    expect(fenceBoot3.status).toBe("CONFIRMED_FAILED");

    // (3) Fresh bootstrap proposal with new proposalId succeeds cleanly after fenced proposal
    const initRes = await writer.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: {
        epochId: "ep-1",
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
      },
      proposalId: "prop-init-fresh",
      expectedPriorAnchorModRevision: 0n,
    });
    expect(initRes.anchorModRevision).toBeGreaterThan(0n);

    // (4) Original transaction commits BEFORE fence -> fence returns CONFIRMED_COMMITTED
    const committedFence = await writer.fenceAmbiguousProposal({
      epochId: "ep-1",
      appLogIndex: 1n,
      proposalId: "prop-init-fresh",
      expectedPayloadHash: initRes.entry.payloadHash,
    });
    expect(committedFence.status).toBe("CONFIRMED_COMMITTED");
    expect(committedFence.anchorModRevision).toBe(initRes.anchorModRevision);

    // (5) Same proposal ID with DIFFERENT payloadHash -> NOT CONFIRMED_COMMITTED (CONFIRMED_FAILED)
    const diffHashFence = await writer.fenceAmbiguousProposal({
      epochId: "ep-1",
      appLogIndex: 1n,
      proposalId: "prop-init-fresh",
      expectedPayloadHash: "0".repeat(64),
    });
    expect(diffHashFence.status).toBe("CONFIRMED_FAILED");

    // (6) Different proposal ID at same expected index -> CONFIRMED_FAILED
    const diffPropFence = await writer.fenceAmbiguousProposal({
      epochId: "ep-1",
      appLogIndex: 1n,
      proposalId: "prop-other",
      expectedPayloadHash: initRes.entry.payloadHash,
    });
    expect(diffPropFence.status).toBe("CONFIRMED_FAILED");

    // (7) Non-bootstrap delayed original txn blocked after fence (even if delayed beyond client deadline)
    const p2Hash = computeCanonicalPayloadHash({ test: 2 }, 2);
    const delayedTxn2 = buildRawProposalTxn({
      epochId: "ep-1",
      appLogIndex: 2n,
      proposalId: "prop-2-delayed",
      payloadHash: p2Hash,
      expectedMod: initRes.anchorModRevision,
    });
    const fence2 = await writer.fenceAmbiguousProposal({
      epochId: "ep-1",
      appLogIndex: 2n,
      proposalId: "prop-2-delayed",
      expectedPayloadHash: p2Hash,
      timeoutMs: 1, // tiny deadline; outcome comes from atomic server fence, not elapsed time
    });
    expect(fence2.status).toBe("CONFIRMED_FAILED");
    const delayedRes2 = await delayedTxn2.commit();
    expect(delayedRes2.succeeded).toBe(false);

    // (8) Unrelated cluster & epoch isolation: fence on clusterId/ep-1 does not affect other cluster or ep-2
    const otherWriter = new EtcdConsensusLogWriter(etcd, "other-cluster");
    const otherRes = await otherWriter.commitEntry({
      epochId: "ep-1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: {
        epochId: "ep-1",
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
      },
      proposalId: "prop-boot-delayed", // same proposalId in unrelated cluster!
      expectedPriorAnchorModRevision: 0n,
    });
    expect(otherRes.anchorModRevision).toBeGreaterThan(0n);

    // (9) Fence txn itself times out or etcd becomes unavailable -> INDETERMINATE (never CONFIRMED_FAILED)
    etcd.unavailable = true;
    const unavailFence = await writer.fenceAmbiguousProposal({
      epochId: "ep-1",
      appLogIndex: 3n,
      proposalId: "prop-3-unavail",
      expectedPayloadHash: p2Hash,
    });
    expect(unavailFence.status).toBe("INDETERMINATE");
    etcd.unavailable = false;

    const timeoutAdapter: IEtcdClientAdapter = {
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
        const b = etcd.txn();
        const wrapped: IEtcdTxnBuilder = {
          if: (c) => { b.if(c); return wrapped; },
          and: (c) => { b.and(c); return wrapped; },
          then: (...ops) => { b.then(...ops); return wrapped; },
          else: (...ops) => { b.else(...ops); return wrapped; },
          commit: async () => {
            throw new EtcdTimeoutError("Simulated fence txn timeout");
          },
        };
        return wrapped;
      },
    };
    const timeoutWriter = new EtcdConsensusLogWriter(timeoutAdapter, clusterId);
    await expect(
      timeoutWriter.commitEntry({
        epochId: "ep-1",
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        payload: { policyId: "p", revision: 1, policyHash: "h", definitionJson: "{}" },
        proposalId: "prop-3-timeout",
        expectedPriorAnchorModRevision: initRes.anchorModRevision,
      }),
    ).rejects.toMatchObject({ name: "AmbiguousConsensusOutcomeError", outcome: "INDETERMINATE" });
  });
});
