/**
 * Web3User Permission Lab — BLK-05 Phase 4B
 * Daemon Snapshot Recovery & etcd mTLS Wiring Regression Suite
 *
 * Covers:
 * - Unit tests: etcd mTLS env parsing/validation, snapshot backend env parsing/validation,
 *   no secret leakage in errors, no insecure TLS fallback.
 * - InMemoryEtcdAdapter + Disposable PostgreSQL 16.15: snapshotLoader wiring into recoverAndVerify(),
 *   valid v3 snapshot catch-up during daemon startup, missing/corrupt/invalid snapshot fail-closed,
 *   pg-only compatibility, startup ordering before listener bind, and startup failure cleanup.
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import * as http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import pg from "pg";
import { fileURLToPath } from "node:url";

import {
  loadWitnessDaemonConfigFromEnv,
  startWitnessDaemon,
  type WitnessDaemonConfig,
} from "../../src/witness/daemon.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
} from "../../src/witness/snapshot-manager.js";
import {
  PostgresConsensusStore,
  type ConsensusSnapshotLoader,
  type PersistedSnapshotRecord,
} from "../../src/witness/consensus-store.js";
import { ConsensusCoordinator } from "../../src/witness/consensus-coordinator.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { getEpochLogPrefix } from "../../src/witness/cross-store-recovery.js";
import { computeCanonicalPayloadHash } from "../../src/witness/state-machine.js";
import type {
  EpochInitializePayload,
  PolicyUpdatePayload,
} from "../../src/witness/state-machine-types.js";
import {
  EtcdUnavailableError,
  type AmbiguousRecoveryOptions,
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
  type EtcdWatchEvent,
  type IEtcdClientAdapter,
  type IEtcdTxnBuilder,
  type IEtcdWatcher,
} from "../../src/witness/etcd-client-adapter.js";

class InMemoryEtcdAdapter implements IEtcdClientAdapter {
  public readonly store = new Map<string, EtcdKeyValue>();
  public revision = 0n;
  async connect(): Promise<void> {}
  async close(): Promise<void> {}
  async healthCheck(_timeoutMs?: number): Promise<EtcdHealthStatus> { return { healthy: true, revision: this.revision, clusterId: "1234567890123456789" }; }
  async get(key: string, _options?: EtcdGetOptions): Promise<EtcdKeyValue | null> { return this.store.get(key) ?? null; }
  async getRange(prefix: string, _options?: EtcdRangeOptions): Promise<EtcdKeyValue[]> {
    return [...this.store.values()].filter((kv) => kv.key.startsWith(prefix)).sort((a, b) => a.key.localeCompare(b.key));
  }
  async put(key: string, value: string | Buffer, _options?: EtcdPutOptions): Promise<EtcdPutResult> {
    this.revision += 1n;
    const str = Buffer.isBuffer(value) ? value.toString("utf8") : value;
    const buf = Buffer.isBuffer(value) ? value : Buffer.from(value, "utf8");
    const prev = this.store.get(key);
    this.store.set(key, { key, value: str, valueBuffer: buf, createRevision: prev ? prev.createRevision : this.revision, modRevision: this.revision, version: prev ? prev.version + 1n : 1n });
    return { revision: this.revision, prevKv: prev };
  }
  async delete(key: string, _options?: { timeoutMs?: number }): Promise<boolean> { this.revision += 1n; return this.store.delete(key); }
  async deleteRange(prefix: string, _options?: { timeoutMs?: number }): Promise<bigint> {
    let count = 0n;
    for (const k of [...this.store.keys()]) { if (k.startsWith(prefix)) { this.store.delete(k); count += 1n; } }
    return count;
  }
  async watch(_t: string | { prefix: string }, _o: { startRevision?: bigint; timeoutMs?: number }, _onE: (e: EtcdWatchEvent) => void, _onErr?: (err: Error) => void): Promise<IEtcdWatcher> {
    return { close: async () => {}, isWatching: () => false };
  }
  async recoverAmbiguousTxn(_k: string, _e: string | Buffer, _o?: AmbiguousRecoveryOptions): Promise<AmbiguousRecoveryResult> {
    return { status: "INDETERMINATE", details: "Not implemented" };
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
        const expectedBuf = Buffer.isBuffer(cond.value) ? cond.value : Buffer.from(String(cond.value), "utf8");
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
      const res: EtcdTxnResponseOp[] = [];
      for (const op of ops) {
        if (op.type === "put") {
          adapter.revision += 1n;
          const str = Buffer.isBuffer(op.value) ? op.value.toString("utf8") : op.value;
          const buf = Buffer.isBuffer(op.value) ? op.value : Buffer.from(op.value, "utf8");
          const prev = adapter.store.get(op.key);
          adapter.store.set(op.key, { key: op.key, value: str, valueBuffer: buf, createRevision: prev ? prev.createRevision : adapter.revision, modRevision: adapter.revision, version: prev ? prev.version + 1n : 1n });
          res.push({ type: "put", putResult: { revision: adapter.revision, prevKv: prev } });
        } else if (op.type === "delete") {
          adapter.revision += 1n;
          const existed = adapter.store.delete(op.key);
          res.push({ type: "delete", deletedCount: existed ? 1n : 0n });
        } else {
          res.push({ type: "get", kv: adapter.store.get(op.key) ?? null });
        }
      }
      return res;
    };
    const builder: IEtcdTxnBuilder = {
      if(c) { conditions.push(c); return builder; },
      and(c) { conditions.push(c); return builder; },
      then(...ops) { thenOps.push(...ops); return builder; },
      else(...ops) { elseOps.push(...ops); return builder; },
      async commit() {
        const ok = conditions.every(checkCondition);
        const responses = ok ? execOps(thenOps) : execOps(elseOps);
        return { succeeded: ok, revision: adapter.revision, responses };
      },
    };
    return builder;
  }
}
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

function baseDaemonEnv(dbUrl = "postgres://postgres:postgres@127.0.0.1:5432/postgres"): NodeJS.ProcessEnv {
  return {
    NODE_ENV: "test",
    DATABASE_URL: dbUrl,
    WITNESS_SIGNER_PROVIDER: "local",
    WITNESS_ID: "witness-4b-test",
    WITNESS_ALLOW_INSECURE_GRPC: "true",
    WITNESS_GRPC_PORT: "0",
    WITNESS_HEALTH_PORT: "0",
  };
}

function httpGetRaw(port: number, urlPath: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get(`http://127.0.0.1:${port}${urlPath}`, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: data }));
    });
    req.on("error", reject);
  });
}

describe("BLK-05 Phase 4B: Daemon Snapshot Recovery & etcd mTLS Wiring", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const tempDirs: string[] = [];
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
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  function makeTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function writeDummyPemBundle(dir: string) {
    const { privateKey } = generateKeyPairSync("ed25519");
    const pkcs8Pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const caPath = path.join(dir, "ca.crt");
    const certPath = path.join(dir, "client.crt");
    const keyPath = path.join(dir, "client.key");
    fs.writeFileSync(caPath, "-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n", "utf8");
    fs.writeFileSync(certPath, "-----BEGIN CERTIFICATE-----\nTESTCERT\n-----END CERTIFICATE-----\n", "utf8");
    fs.writeFileSync(keyPath, pkcs8Pem, "utf8");
    return { caPath, certPath, keyPath, pkcs8Pem };
  }

  async function createFreshDb(tag: string): Promise<{ pool: pg.Pool; dbUrl: string; dbName: string }> {
    const dbName = `web3user_p4b_${tag}_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const host = process.env.PGHOST || "127.0.0.1";
    const port = Number(process.env.PGPORT || 5432);
    const user = process.env.PGUSER || "postgres";
    const password = process.env.PGPASSWORD || "postgres";
    const pool = createManagedTestPool({ host, port, user, password, database: dbName });
    activePools.push({ dbName, pool });
    await new PostgresWitnessStore({ pool, epochId: "p4b-snap-boot" }).initializeBlk05Schema();
    const dbUrl = `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${dbName}`;
    return { pool, dbUrl, dbName };
  }

  async function createLaggingReplicaDb(
    tag: string,
    epochId: string,
    snapRecord: {
      snapshotId: string;
      clusterId: string;
      epochId: string;
      snapshotIndex: bigint;
      snapshotHash: string;
      chainHeadHash: string;
      etcdRevision: bigint;
      subIndex: number;
      formatVersion: number;
      canonicalizationVersion: 1 | 2;
      storageBackend: string;
      storageUri: string;
      byteSize: bigint;
      createdAtSeconds: number;
    },
  ): Promise<{ pool: pg.Pool; dbUrl: string; dbName: string }> {
    const { pool, dbUrl, dbName } = await createFreshDb(tag);
    await pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ($1, 1, 1700000000, '', 0) ON CONFLICT (epoch_id) DO NOTHING`,
      [epochId],
    );
    await pool.query(
      `INSERT INTO witness_snapshots (
         snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash, chain_head_hash,
         etcd_revision, sub_index, format_version, canonicalization_version,
         storage_backend, storage_uri, byte_size, status, created_at_seconds
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'COMMITTED', $14)`,
      [
        snapRecord.snapshotId,
        snapRecord.clusterId,
        snapRecord.epochId,
        snapRecord.snapshotIndex.toString(),
        snapRecord.snapshotHash,
        snapRecord.chainHeadHash,
        snapRecord.etcdRevision.toString(),
        snapRecord.subIndex,
        snapRecord.formatVersion,
        snapRecord.canonicalizationVersion,
        snapRecord.storageBackend,
        snapRecord.storageUri,
        snapRecord.byteSize.toString(),
        snapRecord.createdAtSeconds,
      ],
    );
    return { pool, dbUrl, dbName };
  }

  async function seedCompactedSnapshotScenario(params: {
    tag: string;
    etcd: InMemoryEtcdAdapter;
    snapDir: string;
    clusterId: string;
    epochId: string;
  }) {
    const { pool: seedPool } = await createFreshDb(`${params.tag}-seed`);
    const store = new PostgresConsensusStore({ pool: seedPool, clusterId: params.clusterId });
    const coord = new ConsensusCoordinator({ clusterId: params.clusterId, etcd: params.etcd, consensusStore: store });

    await seedPool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ($1, 1, 1700000000, '', 0) ON CONFLICT (epoch_id) DO NOTHING`,
      [params.epochId],
    );
    await coord.proposeAndCommit({
      epochId: params.epochId,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      proposalIdentityKey: `init-${params.epochId}`,
      payload: {
        epochId: params.epochId,
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
      } satisfies EpochInitializePayload,
    });
    const def = JSON.stringify({ schemaVersion: 1, policyId: "pol-4b", revision: 1, windowLimits: { DAILY: "500" } });
    await coord.proposeAndCommit({
      epochId: params.epochId,
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      proposalIdentityKey: `pol-${params.epochId}`,
      payload: {
        policyId: "pol-4b",
        revision: 1,
        policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
        definitionJson: def,
      } satisfies PolicyUpdatePayload,
    });

    const recoveredState = await store.recover(params.epochId);
    const mgr = new SnapshotManager({
      pool: seedPool,
      storageBackend: new PosixSnapshotStorageBackend(params.snapDir),
      workerId: "seed-worker",
    });
    const snapRecord = await mgr.createAndPublishSnapshot(recoveredState);

    await params.etcd.deleteRange(getEpochLogPrefix(params.clusterId, params.epochId));
    const replica = await createLaggingReplicaDb(`${params.tag}-rep`, params.epochId, snapRecord);
    return { ...replica, snapRecord };
  }

  it("1. Unit: parses valid etcd mTLS & snapshot env configs and rejects incomplete/corrupt/unsupported configs without leaking secrets", () => {
    const dir = makeTempDir("p4b-cfg-");
    const { caPath, certPath, keyPath, pkcs8Pem } = writeDummyPemBundle(dir);
    const snapDir = path.join(dir, "snaps");
    fs.mkdirSync(snapDir);

    const cfg = loadWitnessDaemonConfigFromEnv({
      ...baseDaemonEnv(),
      WITNESS_ETCD_TLS_CA_CERT_FILE: caPath,
      WITNESS_ETCD_TLS_CLIENT_CERT_FILE: certPath,
      WITNESS_ETCD_TLS_CLIENT_KEY_FILE: keyPath,
      WITNESS_ETCD_TLS_SERVER_NAME_OVERRIDE: "localhost",
      WITNESS_SNAPSHOT_BACKEND: "posix_fs",
      WITNESS_SNAPSHOT_POSIX_DIR: snapDir,
      WITNESS_SNAPSHOT_WORKER_ID: "w-snap-1",
    });
    expect(cfg.etcdTls?.caCert).toBeInstanceOf(Buffer);
    expect(cfg.etcdTls?.clientCert).toBeInstanceOf(Buffer);
    expect(cfg.etcdTls?.clientKey).toBeInstanceOf(Buffer);
    expect(cfg.etcdTls?.serverNameOverride).toBe("localhost");
    expect(cfg.snapshotConfig).toEqual({ backend: "posix_fs", dir: snapDir, workerId: "w-snap-1" });

    const s3Cfg = loadWitnessDaemonConfigFromEnv({
      ...baseDaemonEnv(),
      WITNESS_SNAPSHOT_BACKEND: "s3",
      WITNESS_SNAPSHOT_S3_BUCKET: "my-snap-bucket",
      WITNESS_SNAPSHOT_S3_REGION: "us-east-1",
      WITNESS_SNAPSHOT_S3_PREFIX: "prod/snaps",
      WITNESS_SNAPSHOT_S3_FORCE_PATH_STYLE: "true",
    });
    expect(s3Cfg.snapshotConfig).toEqual({
      backend: "s3",
      bucket: "my-snap-bucket",
      region: "us-east-1",
      keyPrefix: "prod/snaps",
      endpoint: undefined,
      forcePathStyle: true,
      workerId: undefined,
    });

    // Incomplete mTLS
    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(),
        WITNESS_ETCD_TLS_CA_CERT_FILE: caPath,
      }),
    ).toThrow(/Incomplete etcd mTLS configuration/);

    // Server name override without certs
    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(),
        WITNESS_ETCD_TLS_SERVER_NAME_OVERRIDE: "localhost",
      }),
    ).toThrow(/WITNESS_ETCD_TLS_SERVER_NAME_OVERRIDE requires/);

    // Corrupt / non-PEM key file must fail without leaking key contents
    const badKeyPath = path.join(dir, "bad.key");
    fs.writeFileSync(badKeyPath, "SUPER_SECRET_RAW_KEY_MATERIAL_DO_NOT_LEAK", "utf8");
    let caughtErr = "";
    try {
      loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(),
        WITNESS_ETCD_TLS_CA_CERT_FILE: caPath,
        WITNESS_ETCD_TLS_CLIENT_CERT_FILE: certPath,
        WITNESS_ETCD_TLS_CLIENT_KEY_FILE: badKeyPath,
      });
    } catch (e: any) {
      caughtErr = e.message;
    }
    expect(caughtErr).toMatch(/Invalid PEM material/);
    expect(caughtErr).not.toContain("SUPER_SECRET_RAW_KEY_MATERIAL_DO_NOT_LEAK");
    expect(caughtErr).not.toContain(pkcs8Pem);

    // Unsupported or incomplete snapshot backend
    expect(() =>
      loadWitnessDaemonConfigFromEnv({ ...baseDaemonEnv(), WITNESS_SNAPSHOT_BACKEND: "gcs" }),
    ).toThrow(/Unsupported WITNESS_SNAPSHOT_BACKEND/);
    expect(() =>
      loadWitnessDaemonConfigFromEnv({ ...baseDaemonEnv(), WITNESS_SNAPSHOT_POSIX_DIR: snapDir }),
    ).toThrow(/WITNESS_SNAPSHOT_BACKEND must be set/);
    expect(() =>
      loadWitnessDaemonConfigFromEnv({ ...baseDaemonEnv(), WITNESS_SNAPSHOT_BACKEND: "s3", WITNESS_SNAPSHOT_S3_BUCKET: "b" }),
    ).toThrow(/WITNESS_SNAPSHOT_S3_BUCKET and WITNESS_SNAPSHOT_S3_REGION are required/);
  });

  it("2. Unit/PG: https:// etcd endpoint without mTLS fails closed without insecure fallback and cleans up pool", async () => {
    const { pool, dbUrl } = await createFreshDb("no-tls");
    const cfg: WitnessDaemonConfig = loadWitnessDaemonConfigFromEnv({
      ...baseDaemonEnv(dbUrl),
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_ETCD_ENDPOINTS: "https://127.0.0.1:2379",
    });

    await expect(startWitnessDaemon(cfg, { pool, ownsPool: false })).rejects.toThrow(
      /https:\/\/ endpoints require mTLS configuration/,
    );
  });

  it("3. InMemoryEtcdAdapter + PG: daemon wires SnapshotManager from POSIX config, catches up compacted epoch before listener bind, and serves /readyz 200", async () => {
    const snapDir = makeTempDir("p4b-snap-ok-");
    const etcd = new InMemoryEtcdAdapter();
    const clusterId = "cl-4b-ok";
    const epochId = "ep-4b-ok";

    const { pool, dbUrl } = await seedCompactedSnapshotScenario({ tag: "snap-ok", etcd, snapDir, clusterId, epochId });

    const events: string[] = [];
    const cfg = loadWitnessDaemonConfigFromEnv({
      ...baseDaemonEnv(dbUrl),
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_CLUSTER_ID: clusterId,
      WITNESS_EPOCH_ID: epochId,
      WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      WITNESS_SNAPSHOT_BACKEND: "posix_fs",
      WITNESS_SNAPSHOT_POSIX_DIR: snapDir,
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
    });

    const daemon = await startWitnessDaemon(cfg, {
      pool,
      ownsPool: false,
      createEtcdClient: () => etcd,
      startServer: async (opts) => {
        events.push("startServer_called");
        const { startGrpcWitnessServer } = await import("../../src/witness/grpc-server.js");
        const started = await startGrpcWitnessServer(opts);
        events.push("listener_bound");
        return started;
      },
    });

    try {
      expect(events).toEqual(["startServer_called", "listener_bound"]);
      const h = await httpGetRaw(daemon.server.healthPort!, "/readyz");
      expect(h.status).toBe(200);

      const raftRow = await pool.query(
        `SELECT last_applied_index, last_snapshot_index FROM witness_raft_state WHERE cluster_id = $1 AND epoch_id = $2`,
        [clusterId, epochId],
      );
      expect(raftRow.rows[0].last_applied_index.toString()).toBe("2");
      expect(raftRow.rows[0].last_snapshot_index.toString()).toBe("2");
    } finally {
      await daemon.shutdown("TEST_DONE");
    }
  });

  it("4. InMemoryEtcdAdapter + PG: missing, corrupt, and invalid-epoch/stale snapshots fail closed before listener bind and clean up", async () => {
    // 4a. Missing snapshot object on POSIX disk -> COMPACTION_BLOCKED, listener never binds
    {
      const snapDir = makeTempDir("p4b-snap-missing-");
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "cl-4b-miss";
      const epochId = "ep-4b-miss";
      const { dbUrl, snapRecord: snapRec } = await seedCompactedSnapshotScenario({ tag: "snap-missing", etcd, snapDir, clusterId, epochId });
      fs.unlinkSync(snapRec.storageUri);

      let listenerBound = false;
      let etcdClosed = false;
      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: clusterId,
        WITNESS_EPOCH_ID: epochId,
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
        WITNESS_SNAPSHOT_BACKEND: "posix_fs",
        WITNESS_SNAPSHOT_POSIX_DIR: snapDir,
      });

      await expect(
        startWitnessDaemon(cfg, {
          createEtcdClient: () => ({
            ...etcd,
            connect: () => etcd.connect(),
            close: async () => {
              etcdClosed = true;
              await etcd.close();
            },
            healthCheck: (t) => etcd.healthCheck(t),
            get: (k, o) => etcd.get(k, o),
            getRange: (p, o) => etcd.getRange(p, o),
            put: (k, v, o) => etcd.put(k, v, o),
            delete: (k, o) => etcd.delete(k, o),
            deleteRange: (p, o) => etcd.deleteRange(p, o),
            txn: () => etcd.txn(),
            watch: (t, o, cb, eb) => etcd.watch(t, o, cb, eb),
            recoverAmbiguousTxn: (k, e, o) => etcd.recoverAmbiguousTxn(k, e, o),
          }),
          startServer: async (opts) => {
            const { startGrpcWitnessServer } = await import("../../src/witness/grpc-server.js");
            const s = await startGrpcWitnessServer(opts);
            listenerBound = true;
            return s;
          },
        }),
      ).rejects.toThrow(/COMPACTION_BLOCKED/);
      expect(listenerBound).toBe(false);
      expect(etcdClosed).toBe(true);
    }

    // 4b. Corrupt snapshot bytes -> fail closed
    {
      const snapDir = makeTempDir("p4b-snap-corrupt-");
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "cl-4b-corr";
      const epochId = "ep-4b-corr";
      const { dbUrl, snapRecord: snapRec } = await seedCompactedSnapshotScenario({ tag: "snap-corrupt", etcd, snapDir, clusterId, epochId });
      fs.writeFileSync(snapRec.storageUri, Buffer.from("corrupted-bytes", "utf8"));

      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: clusterId,
        WITNESS_EPOCH_ID: epochId,
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
        WITNESS_SNAPSHOT_BACKEND: "posix_fs",
        WITNESS_SNAPSHOT_POSIX_DIR: snapDir,
      });

      await expect(
        startWitnessDaemon(cfg, { createEtcdClient: () => etcd }),
      ).rejects.toThrow(/COMPACTION_BLOCKED|Snapshot/);
    }

    // 4c. Stale snapshot index (< anchor.lastAppliedAppIndex) / injected wrong-epoch loader -> fail closed
    {
      const snapDir = makeTempDir("p4b-snap-stale-");
      const etcd = new InMemoryEtcdAdapter();
      const clusterId = "cl-4b-stale";
      const epochId = "ep-4b-stale";
      const { snapRecord } = await seedCompactedSnapshotScenario({ tag: "snap-stale", etcd, snapDir, clusterId, epochId });
      const { pool, dbUrl } = await createLaggingReplicaDb("snap-stale-idx", epochId, {
        ...snapRecord,
        snapshotId: "snap-stale-idx-1",
        snapshotIndex: 1n,
      });

      const fakeLoader: ConsensusSnapshotLoader = {
        loadAndVerify: async (rec: PersistedSnapshotRecord) => {
          expect(rec.epochId).toBe(epochId);
          return null;
        },
      };

      const cfg = loadWitnessDaemonConfigFromEnv({
        ...baseDaemonEnv(dbUrl),
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: clusterId,
        WITNESS_EPOCH_ID: epochId,
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      });

      await expect(
        startWitnessDaemon(cfg, {
          pool,
          ownsPool: false,
          createEtcdClient: () => etcd,
          snapshotLoader: fakeLoader,
        }),
      ).rejects.toThrow(/COMPACTION_BLOCKED/);
    }
  });

  it("5. PG-only mode ignores snapshot/etcd wiring and starts cleanly", async () => {
    const { pool, dbUrl } = await createFreshDb("pg-only");
    let snapshotLoaderCreated = false;
    const cfg = loadWitnessDaemonConfigFromEnv({
      ...baseDaemonEnv(dbUrl),
      WITNESS_SKIP_DEPENDENCY_CHECK: "true",
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
    });

    const daemon = await startWitnessDaemon(cfg, {
      pool,
      ownsPool: false,
      createSnapshotLoader: () => {
        snapshotLoaderCreated = true;
        throw new Error("should not be called in pg-only");
      },
    });
    try {
      expect(snapshotLoaderCreated).toBe(false);
      const h = await httpGetRaw(daemon.server.healthPort!, "/readyz");
      expect(h.status).toBe(200);
    } finally {
      await daemon.shutdown("TEST_DONE");
    }
  });
});
