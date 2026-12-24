/**
 * Web3User Permission Lab — BLK-05 Phase 4C
 * Post-Audit Corrections Verification Suite (12 Mandatory Scenarios)
 *
 * Clearly distinguishes:
 * - Disposable PostgreSQL 16.15 (real PG)
 * - InMemoryEtcdAdapter (in-memory simulation)
 * - PosixExternalCheckpointProvider (real durable POSIX fs)
 * - S3SnapshotStorageBackend / S3ExternalCheckpointProvider (mocked S3 adapter)
 * - LocalEd25519WitnessSigner (local Ed25519)
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import * as http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import pg from "pg";
import { fileURLToPath } from "node:url";

import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";
import {
  startWitnessDaemon,
  type WitnessDaemonConfig,
} from "../../src/witness/daemon.js";
import {
  LocalEd25519WitnessSigner,
  formatCanonicalPreimage,
} from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
  S3SnapshotStorageBackend,
  type S3ObjectStorageAdapter,
} from "../../src/witness/snapshot-manager.js";
import {
  InMemoryExternalCheckpointProvider,
  PosixExternalCheckpointProvider,
  S3ExternalCheckpointProvider,
  SnapshotManifestError,
  serializeUnsignedBridgeAttestation,
  signExternalCheckpointV1,
  signSnapshotManifestV1,
  verifyCheckpointDescendantBridge,
  verifyEpochTrustBundle,
  type EpochTrustBundle,
  type S3ConditionalCheckpointAdapter,
} from "../../src/witness/snapshot-manifest.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import {
  CrossStoreRecoveryCoordinator,
  EtcdConsensusLogWriter,
  getClusterAnchorPath,
  getEpochLogPrefix,
} from "../../src/witness/cross-store-recovery.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { computeCanonicalWindowId } from "../../src/witness/state-machine.js";
import {
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  computeConsensusEntryHash,
  ConsensusStateMachine,
  createInitialState,
  formatEpochAdvanceRotationMessage,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import type {
  CommittedConsensusEntry,
  EpochAdvancePayload,
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
} from "../../src/witness/state-machine-types.js";
import type {
  AmbiguousRecoveryOptions,
  AmbiguousRecoveryResult,
  EtcdGetOptions,
  EtcdHealthStatus,
  EtcdKeyValue,
  EtcdPutOptions,
  EtcdPutResult,
  EtcdRangeOptions,
  EtcdTxnCondition,
  EtcdTxnOp,
  EtcdTxnResponseOp,
  EtcdWatchEvent,
  IEtcdClientAdapter,
  IEtcdTxnBuilder,
  IEtcdWatcher,
} from "../../src/witness/etcd-client-adapter.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIG_004_FILE = path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql");
const MIG_005_FILE = path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql");
const MIG_006_FILE = path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql");
const MIG_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql");
const MIG_008_FILE = path.resolve(__dirname, "../../src/witness/migrations/008_blk05_durable_signing_evidence.sql");
const MIG_009_FILE = path.resolve(
  __dirname,
  "../../src/witness/migrations/009_blk05_recovery_fences_and_quarantine.sql",
);

class InMemoryEtcdAdapter implements IEtcdClientAdapter {
  public readonly store = new Map<string, EtcdKeyValue>();
  public revision = 0n;
  async connect(): Promise<void> {}
  async close(): Promise<void> {}
  async healthCheck(): Promise<EtcdHealthStatus> {
    return { healthy: true, revision: this.revision, clusterId: "1234567890123456789" };
  }
  async get(key: string, _options?: EtcdGetOptions): Promise<EtcdKeyValue | null> {
    return this.store.get(key) ?? null;
  }
  async getRange(prefix: string, _options?: EtcdRangeOptions): Promise<EtcdKeyValue[]> {
    return [...this.store.values()]
      .filter((kv) => kv.key.startsWith(prefix))
      .sort((a, b) => a.key.localeCompare(b.key));
  }
  async put(key: string, value: string | Buffer, _options?: EtcdPutOptions): Promise<EtcdPutResult> {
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
  async watch(
    _t: string | { prefix: string },
    _o: { startRevision?: bigint; timeoutMs?: number },
    _onE: (e: EtcdWatchEvent) => void,
    _onErr?: (err: Error) => void,
  ): Promise<IEtcdWatcher> {
    return { close: async () => {}, isWatching: () => false };
  }
  async recoverAmbiguousTxn(
    _k: string,
    _e: string | Buffer,
    _o?: AmbiguousRecoveryOptions,
  ): Promise<AmbiguousRecoveryResult> {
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
      else actual = kv ? BigInt(Buffer.byteLength(kv.value, "utf8")) : 0n;
      const expected = typeof cond.value === "bigint" ? cond.value : BigInt(String(cond.value));
      if (cond.operator === "==") return actual === expected;
      if (cond.operator === "!=") return actual !== expected;
      if (cond.operator === ">") return actual > expected;
      return actual < expected;
    };
    const execOps = (ops: EtcdTxnOp[]): EtcdTxnResponseOp[] => {
      const responses: EtcdTxnResponseOp[] = [];
      const hasMutation = ops.some((op) => op.type !== "get");
      if (hasMutation) adapter.revision += 1n;
      for (const op of ops) {
        if (op.type === "put") {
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
          responses.push({ type: "put" } as EtcdTxnResponseOp);
        } else if (op.type === "get") {
          const kv = adapter.store.get(op.key);
          responses.push({ type: "get", kvs: kv ? [kv] : [] } as EtcdTxnResponseOp);
        } else if (op.type === "delete") {
          adapter.store.delete(op.key);
          responses.push({ type: "delete" } as EtcdTxnResponseOp);
        }
      }
      return responses;
    };
    const builder: IEtcdTxnBuilder = {
      if(...conds: EtcdTxnCondition[]) {
        conditions.push(...conds);
        return builder;
      },
      and(...conds: EtcdTxnCondition[]) {
        conditions.push(...conds);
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
      async commit() {
        const succeeded = conditions.every(checkCondition);
        const ops = succeeded ? thenOps : elseOps;
        const responses = execOps(ops);
        return { succeeded, responses, revision: adapter.revision };
      },
    };
    return builder;
  }
}

class MockS3StorageAndCheckpointAdapter implements S3ObjectStorageAdapter, S3ConditionalCheckpointAdapter {
  public readonly objects = new Map<string, { body: Buffer; eTag: string; sha256Base64: string }>();
  private eTagSeq = 0;

  async putObject(params: {
    key: string;
    body: Buffer;
    checksumSha256Base64: string;
    ifNoneMatch: "*";
  }): Promise<{ statusCode: number; checksumSha256Base64?: string; eTag?: string }> {
    if (this.objects.has(params.key)) {
      return { statusCode: 412 };
    }
    const eTag = `"etag-${++this.eTagSeq}"`;
    this.objects.set(params.key, {
      body: Buffer.from(params.body),
      eTag,
      sha256Base64: params.checksumSha256Base64,
    });
    return { statusCode: 200, checksumSha256Base64: params.checksumSha256Base64, eTag };
  }

  async getObject(key: string): Promise<Buffer> {
    const obj = this.objects.get(key);
    if (!obj) throw new Error(`NoSuchKey: ${key}`);
    return Buffer.from(obj.body);
  }

  async deleteObject(key: string): Promise<void> {
    this.objects.delete(key);
  }

  async listObjects(prefix: string): Promise<ReadonlyArray<{ key: string; modifiedAtMs: number }>> {
    return [...this.objects.keys()]
      .filter((k) => k.startsWith(prefix))
      .sort()
      .map((k) => ({ key: k, modifiedAtMs: Date.now() }));
  }

  async getObjectWithETag(key: string): Promise<{ body: Buffer; eTag: string } | null> {
    const obj = this.objects.get(key);
    return obj ? { body: Buffer.from(obj.body), eTag: obj.eTag } : null;
  }

  async putObjectConditional(params: {
    key: string;
    body: Buffer;
    ifMatch?: string;
    ifNoneMatch?: "*";
  }): Promise<{ statusCode: number; eTag?: string }> {
    const existing = this.objects.get(params.key);
    if (params.ifNoneMatch === "*" && existing) return { statusCode: 412 };
    if (params.ifMatch !== undefined && (!existing || existing.eTag !== params.ifMatch)) {
      return { statusCode: 412 };
    }
    const eTag = `"etag-${++this.eTagSeq}"`;
    this.objects.set(params.key, { body: Buffer.from(params.body), eTag, sha256Base64: "" });
    return { statusCode: 200, eTag };
  }
}

function makeSigner(witnessId = "witness-4c-audit"): {
  signer: LocalEd25519WitnessSigner;
  publicKeyHex: string;
  fingerprint: string;
} {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalEd25519WitnessSigner(witnessId, privateKey, publicKey);
  const publicKeyHex = signer.getPublicKeyHex();
  const fingerprint = computeKeyFingerprint(Buffer.from(publicKeyHex, "hex"));
  return { signer, publicKeyHex, fingerprint };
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

describe("BLK-05 Phase 4C Post-Audit Corrections (12 Mandatory Scenarios)", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const activePools: Array<{ dbName: string; pool: pg.Pool }> = [];
  const tempDirs: string[] = [];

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
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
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

  async function createDisposableDb(): Promise<{ pool: pg.Pool; databaseUrl: string }> {
    const dbName = `w3u_p4c_aud_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const host = process.env.PGHOST || "127.0.0.1";
    const port = Number(process.env.PGPORT || 5432);
    const user = process.env.PGUSER || "postgres";
    const password = process.env.PGPASSWORD || "postgres";
    const pool = createManagedTestPool({ host, port, user, password, database: dbName });
    activePools.push({ dbName, pool });
    await new PostgresWitnessStore({ pool, epochId: "p4c-boot" }).initializeBlk05Schema();
    return {
      pool,
      databaseUrl: `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${dbName}`,
    };
  }

  async function buildInitializedEpoch(clusterId: string, epochId: string, s: ReturnType<typeof makeSigner>) {
    const trustDigest = computeBootstrapTrustDigest(clusterId, [
      { witnessId: s.signer.getWitnessId(), publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint },
    ]);
    const sig = await s.signer.signManifest(
      formatEpochInitializeBootstrapMessage(clusterId, {
        epochId,
        epochHeight: 1,
        sequenceFloor: 1n,
        issuerWitnessId: s.signer.getWitnessId(),
        issuerPublicKey: s.publicKeyHex,
        issuerKeyFingerprint: s.fingerprint,
        bootstrapTrustDigest: trustDigest,
      }),
    );
    const payload: EpochInitializePayload = {
      epochId,
      epochHeight: 1,
      sequenceFloor: 1n,
      createdSeconds: 1700000000,
      issuerWitnessId: s.signer.getWitnessId(),
      issuerPublicKey: s.publicKeyHex,
      issuerKeyFingerprint: s.fingerprint,
      bootstrapTrustDigest: trustDigest,
      bootstrapSignatureHex: sig.signatureHex,
    };
    const initEntry: CommittedConsensusEntry<"EPOCH_INITIALIZE"> = {
      epochId,
      appLogIndex: 1n,
      raftTerm: 1n,
      proposalId: `init-${epochId}`,
      commandType: "EPOCH_INITIALIZE",
      payload,
      payloadHash: computeCanonicalPayloadHash(payload),
      physicalCursor: { etcdRevision: 1n, subIndex: 1 },
      committedAtSeconds: 1700000000,
    };
    const state = ConsensusStateMachine.apply(createInitialState(clusterId), initEntry, {
      lastConsecutivePersistedAppIndex: 1n,
    }).state;
    const trustBundle: EpochTrustBundle = {
      clusterId,
      bootstrapTrustDigest: trustDigest,
      epochInitializes: [{ appLogIndex: "1", payload }],
      epochAdvances: [],
    };
    return { payload, initEntry, state, trustDigest, trustBundle };
  }

  it("1-2. Daemon startup wires Phase 4C dependencies & recovers empty PG DB via signed manifest discovery", async () => {
    const s = makeSigner("w-daemon-4c");
    const snapDir = makeTempDir("w3u-p4c-d1-");
    const cpDir = makeTempDir("w3u-p4c-cp1-");
    const clusterId = "cl-d4c";
    const epochId = "ep-d4c";
    const { payload: initPayload, state: s1, trustDigest, trustBundle } = await buildInitializedEpoch(clusterId, epochId, s);

    const adapter = new InMemoryEtcdAdapter();
    const writer = new EtcdConsensusLogWriter(adapter, clusterId);
    const c1 = await writer.commitEntry({
      epochId,
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      proposalId: `init-${epochId}`,
      commandType: "EPOCH_INITIALIZE",
      payload: initPayload,
    });

    const defJson = JSON.stringify({ schemaVersion: 1, policyId: "pol-d4c", revision: 1, windowLimits: { DAILY: "500" } });
    const p2: PolicyUpdatePayload = {
      policyId: "pol-d4c",
      revision: 1,
      policyHash: computeCanonicalPayloadHash(JSON.parse(defJson), 2),
      definitionJson: defJson,
    };
    const e2: CommittedConsensusEntry<"POLICY_UPDATE"> = {
      epochId,
      appLogIndex: 2n,
      raftTerm: 1n,
      proposalId: "pol-d4c-2",
      commandType: "POLICY_UPDATE",
      payload: p2,
      payloadHash: computeCanonicalPayloadHash(p2),
      physicalCursor: { etcdRevision: 2n, subIndex: 2 },
      committedAtSeconds: 1700000000,
    };
    const s2 = ConsensusStateMachine.apply(s1, e2, { lastConsecutivePersistedAppIndex: 2n }).state;
    const c2 = await writer.commitEntry({
      epochId,
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      proposalId: e2.proposalId,
      commandType: "POLICY_UPDATE",
      payload: p2,
      expectedPriorAnchorModRevision: c1.anchorModRevision,
    });

    // Seed pool1 to create signed snapshot + durable PosixExternalCheckpointProvider
    const { pool: seedPool } = await createDisposableDb();
    await seedPool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000)`, [epochId]);
    await seedPool.query(
      `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash, last_consecutive_persisted_index)
       VALUES ($1, $2, 2, 1, $3, 2)`,
      [clusterId, epochId, s2.chainHeadHash],
    );
    const seedMgr = new SnapshotManager({ pool: seedPool, storageBackend: new PosixSnapshotStorageBackend(snapDir) });
    const cpProvider1 = new PosixExternalCheckpointProvider(cpDir);
    const snapHash2 = computeConsensusEntryHash({
      clusterId,
      epochId,
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      proposalId: e2.proposalId,
      canonicalizationVersion: 1,
      payloadHash: e2.payloadHash,
      committedAtSeconds: 1700000000,
    });
    await seedMgr.createAndPublishSignedSnapshot({
      state: s2,
      signer: s.signer,
      consensusEntryHash: snapHash2,
      epochTrustChainDigest: trustDigest,
      checkpointProvider: cpProvider1,
      expectedPriorCheckpoint: null,
    });

    // Append post-snapshot TICKET_COMMIT & delete pre-snapshot etcd keys
    const dayStart = Math.floor(Date.now() / 1000 / 86400) * 86400;
    await writer.commitEntry({
      epochId,
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      proposalId: "t-d4c-3",
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "t-d4c-3",
        epochId,
        authorizationId: "auth-d4c-3",
        bindingDigest: "a".repeat(64),
        policyId: "pol-d4c",
        policyRevision: 1,
        debitedAmount: 60n,
        budgetWindows: [{ windowType: "DAILY", windowStart: dayStart, cumulativeSpentAfter: 60n, maxLimit: 500n }],
      } satisfies TicketCommitPayload,
      expectedPriorAnchorModRevision: c2.anchorModRevision,
    });
    await adapter.delete(getEpochLogPrefix(clusterId, epochId) + "00000000000000000001");
    await adapter.delete(getEpochLogPrefix(clusterId, epochId) + "00000000000000000002");

    // Brand-new empty PostgreSQL DB started via startWitnessDaemon()
    const { pool: emptyPool, databaseUrl } = await createDisposableDb();
    const daemon = await startWitnessDaemon(
      {
        databaseUrl,
        pgPoolMax: 5,
        grpcHost: "127.0.0.1",
        grpcPort: 0,
        healthHost: "127.0.0.1",
        healthPort: 0,
        healthCheckTimeoutMs: 1500,
        drainGraceMs: 500,
        enablePolicyPartitioning: false,
        releaseCommitPreCheckConnBetweenPolls: false,
        enablePreTxAdmissionControl: false,
        skipDependencyCheck: true,
        disableLeaseSweeper: true,
        allowInsecureGrpc: true,
        signerConfig: { provider: "local", witnessId: "w-daemon-4c" },
        consensusMode: "etcd-consensus",
        clusterId,
        epochId,
        bootstrapTrustedKeys: [{ witnessId: "w-daemon-4c", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
        epochTrustBundle: trustBundle,
        checkpointFileDir: cpDir,
        strictExternalMonotonicity: true,
        installRecoveryFences: true,
        snapshotConfig: { backend: "posix_fs", dir: snapDir, workerId: "daemon-4c" },
      },
      { pool: emptyPool, ownsPool: false, etcdClient: adapter, ownsEtcdClient: false },
    );
    try {
      const r = await httpGetRaw(daemon.server.healthPort!, "/readyz");
      expect(r.status).toBe(200);
      const body = JSON.parse(r.body);
      expect(body.ready).toBe(true);
      expect(body.reservationStateReconciled).toBe(false);

      const acc = await emptyPool.query(`SELECT current_amount, recovery_fenced FROM witness_accumulators WHERE policy_id = 'pol-d4c'`);
      expect(Number(acc.rows[0].current_amount)).toBe(60);
      expect(acc.rows[0].recovery_fenced).toBe(true);
    } finally {
      await daemon.shutdown("TEST_DONE");
    }
  });

  it("3. Rejects missing or in-memory checkpoint provider when strictExternalMonotonicity is enabled", async () => {
    const { pool, databaseUrl } = await createDisposableDb();
    const baseCfg: WitnessDaemonConfig = {
      databaseUrl,
      pgPoolMax: 5,
      grpcHost: "127.0.0.1",
      grpcPort: 0,
      healthHost: "127.0.0.1",
      healthPort: 0,
      healthCheckTimeoutMs: 1500,
      drainGraceMs: 500,
      enablePolicyPartitioning: false,
      releaseCommitPreCheckConnBetweenPolls: false,
      enablePreTxAdmissionControl: false,
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
      allowInsecureGrpc: true,
      signerConfig: { provider: "local", witnessId: "w-strict" },
      consensusMode: "etcd-consensus",
      clusterId: "cl-strict",
      epochId: "ep-strict",
      strictExternalMonotonicity: true,
    };
    const adapter = new InMemoryEtcdAdapter();
    await expect(
      startWitnessDaemon(baseCfg, { pool, ownsPool: false, etcdClient: adapter, ownsEtcdClient: false }),
    ).rejects.toThrow(/STRICT_EXTERNAL_MONOTONICITY_REQUIRES_DURABLE_CHECKPOINT_PROVIDER/i);

    await expect(
      startWitnessDaemon(baseCfg, {
        pool,
        ownsPool: false,
        etcdClient: adapter,
        ownsEtcdClient: false,
        checkpointProvider: new InMemoryExternalCheckpointProvider(),
      }),
    ).rejects.toThrow(/STRICT_EXTERNAL_MONOTONICITY_REQUIRES_DURABLE_CHECKPOINT_PROVIDER/i);
  });

  it("4. PosixExternalCheckpointProvider & S3ExternalCheckpointProvider persist across restart and enforce CAS", async () => {
    const cpDir = makeTempDir("w3u-p4c-cp4-");
    const s = makeSigner("w-cp4");
    const p1 = new PosixExternalCheckpointProvider(cpDir);
    const cp1 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-cp4",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "5",
        minChainHeadHash: "a".repeat(64),
        minConsensusEntryHash: "b".repeat(64),
        manifestDigest: "c".repeat(64),
        signerWitnessId: "w-cp4",
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000000,
      },
      s.signer,
    );
    await p1.advanceCheckpoint({ nextCheckpoint: cp1, expectedPrior: null });

    // Simulated process restart: brand-new PosixExternalCheckpointProvider instance reads persisted checkpoint
    const p2 = new PosixExternalCheckpointProvider(cpDir);
    expect(await p2.getCheckpoint("cl-cp4")).toEqual(cp1);
    await expect(p2.advanceCheckpoint({ nextCheckpoint: cp1, expectedPrior: null })).resolves.toEqual({
      advanced: false,
      checkpoint: cp1,
    });

    // S3ExternalCheckpointProvider CAS with MockS3Adapter
    const mockS3 = new MockS3StorageAndCheckpointAdapter();
    const s3Cp = new S3ExternalCheckpointProvider(mockS3);
    await s3Cp.advanceCheckpoint({ nextCheckpoint: cp1, expectedPrior: null });
    expect(await s3Cp.getCheckpoint("cl-cp4")).toEqual(cp1);
    const cpRollback = await signExternalCheckpointV1(
      { ...cp1, minAppLogIndex: "4", manifestDigest: "d".repeat(64) },
      s.signer,
    );
    await expect(
      s3Cp.advanceCheckpoint({
        nextCheckpoint: cpRollback,
        expectedPrior: {
          minEpochId: cp1.minEpochId,
          minEpochHeight: cp1.minEpochHeight,
          minAppLogIndex: cp1.minAppLogIndex,
          minChainHeadHash: cp1.minChainHeadHash,
        },
      }),
    ).rejects.toThrow(/rollback/i);
  });

  it("5-6. Rejects missing Phase 4C consensusEntryHash by default while preserving explicit legacy opt-in", async () => {
    const { pool } = await createDisposableDb();
    const s = makeSigner("w-hash56");
    const snapDir = makeTempDir("w3u-p4c-h56-");
    const backend = new PosixSnapshotStorageBackend(snapDir);
    const { payload: initPayload, state: s1, trustDigest, trustBundle } = await buildInitializedEpoch("cl-h56", "ep-h56", s);

    await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-h56', 1, 1700000000)`);
    await pool.query(
      `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash, last_consecutive_persisted_index)
       VALUES ('cl-h56', 'ep-h56', 1, 1, $1, 1)`,
      [s1.chainHeadHash],
    );
    const mgr = new SnapshotManager({ pool, storageBackend: backend });
    await mgr.createAndPublishSignedSnapshot({
      state: s1,
      signer: s.signer,
      consensusEntryHash: "a".repeat(64),
      epochTrustChainDigest: trustDigest,
    });

    const adapter = new InMemoryEtcdAdapter();
    await adapter.put("/web3user/test-bump", "1"); // ensure etcdRevision > 1 for index 2
    // Put a log record WITHOUT consensusEntryHash (simulating stripped hash or legacy record)
    const legacyPayload: PolicyUpdatePayload = {
      policyId: "pol-h56",
      revision: 1,
      policyHash: computeCanonicalPayloadHash({ schemaVersion: 1, policyId: "pol-h56", revision: 1, windowLimits: { DAILY: "100" } }, 2),
      definitionJson: JSON.stringify({ schemaVersion: 1, policyId: "pol-h56", revision: 1, windowLimits: { DAILY: "100" } }),
    };
    const logRes = await adapter.txn()
      .then(
        {
          type: "put",
          key: getEpochLogPrefix("cl-h56", "ep-h56") + "00000000000000000002",
          value: JSON.stringify({
            clusterId: "cl-h56",
            epochId: "ep-h56",
            appLogIndex: "2",
            raftTerm: "1",
            commandType: "POLICY_UPDATE",
            proposalId: "prop-h56-2",
            payloadHash: computeCanonicalPayloadHash(legacyPayload, 2),
            canonicalizationVersion: 2,
            payload: legacyPayload,
          }),
        },
        {
          type: "put",
          key: getClusterAnchorPath("cl-h56"),
          value: JSON.stringify({
            clusterId: "cl-h56",
            epochId: "ep-h56",
            epochHeight: 1,
            lastAppliedAppIndex: "2",
            lastAppliedProposalId: "prop-h56-2",
            lastAppliedPayloadHash: computeCanonicalPayloadHash(legacyPayload, 2),
            priorEtcdRevision: "0",
            etcdClusterId: "1234567890123456789",
          }),
        },
      )
      .commit();

    const { pool: emptyPool } = await createDisposableDb();
    const coord = new CrossStoreRecoveryCoordinator(
      emptyPool,
      adapter,
      new PostgresConsensusStore({ pool: emptyPool, clusterId: "cl-h56" }),
    );

    // 5: Fails closed when allowLegacyPrePhase4CRecords is not set
    const strictRes = await coord.recoverAndVerify({
      clusterId: "cl-h56",
      epochId: "ep-h56",
      snapshotManager: mgr,
      epochTrustBundle: trustBundle,
      bootstrapTrustedKeys: [{ witnessId: "w-hash56", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
    });
    expect(strictRes.ready).toBe(false);
    expect(strictRes.finalStatus).toBe("COMPACTION_BLOCKED");

    // 6: Explicit legacy compatibility opt-in succeeds
    const legacyRes = await coord.recoverAndVerify({
      clusterId: "cl-h56",
      epochId: "ep-h56",
      snapshotManager: mgr,
      epochTrustBundle: trustBundle,
      bootstrapTrustedKeys: [{ witnessId: "w-hash56", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
      allowLegacyPrePhase4CRecords: true,
    });
    expect(legacyRes.ready).toBe(true);
    expect(logRes.revision).toBeGreaterThan(0n);
    expect(initPayload.epochId).toBe("ep-h56");
  });

  it("7-8. Cross-epoch checkpoint recovery via EPOCH_ADVANCE / attestation and rejects incomplete rotation", async () => {
    const s1 = makeSigner("w-ep1");
    const s2 = makeSigner("w-ep2");
    const { trustDigest, trustBundle: b1 } = await buildInitializedEpoch("cl-x", "ep-1", s1);

    // Test 8: Partial rotation fields must fail closed with INCOMPLETE_ROTATION_FIELDS
    const badBundle: EpochTrustBundle = {
      ...b1,
      epochAdvances: [
        {
          appLogIndex: "2",
          payload: {
            fromEpochId: "ep-1",
            toEpochId: "ep-2",
            newHeight: 2,
            priorChainHeadHash: "a".repeat(64),
            advancedAtSeconds: 1700000100,
            issuerPublicKey: s2.publicKeyHex,
            // missing rotationSignatureHex, issuerWitnessId, issuerKeyFingerprint
          },
        },
      ],
    };
    expect(() =>
      verifyEpochTrustBundle({
        bundle: badBundle,
        bootstrapTrustedKeys: [{ witnessId: "w-ep1", publicKeyHex: s1.publicKeyHex, keyFingerprint: s1.fingerprint }],
      }),
    ).toThrow(/Incomplete EPOCH_ADVANCE key rotation/i);

    // Test 7: Valid cross-epoch bridge via EpochAdvance + CheckpointBridgeAttestationV1
    const rotMsg = formatEpochAdvanceRotationMessage("cl-x", {
      fromEpochId: "ep-1",
      toEpochId: "ep-2",
      newHeight: 2,
      issuerWitnessId: s2.signer.getWitnessId(),
      issuerPublicKey: s2.publicKeyHex,
      issuerKeyFingerprint: s2.fingerprint,
    });
    const rotSig = await s1.signer.signManifest(rotMsg);
    const advPayload: EpochAdvancePayload = {
      fromEpochId: "ep-1",
      toEpochId: "ep-2",
      newHeight: 2,
      priorChainHeadHash: "a".repeat(64),
      advancedAtSeconds: 1700000100,
      issuerWitnessId: s2.signer.getWitnessId(),
      issuerPublicKey: s2.publicKeyHex,
      issuerKeyFingerprint: s2.fingerprint,
      rotationSignatureHex: rotSig.signatureHex,
    };
    const goodBundle: EpochTrustBundle = {
      ...b1,
      epochAdvances: [{ appLogIndex: "2", payload: advPayload }],
    };
    const authKeys = verifyEpochTrustBundle({
      bundle: goodBundle,
      bootstrapTrustedKeys: [{ witnessId: "w-ep1", publicKeyHex: s1.publicKeyHex, keyFingerprint: s1.fingerprint }],
    });

    const cp = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-x",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "1",
        minChainHeadHash: "a".repeat(64),
        minConsensusEntryHash: "b".repeat(64),
        manifestDigest: "c".repeat(64),
        signerWitnessId: "w-ep1",
        signerKeyFingerprint: s1.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000001,
      },
      s1.signer,
    );
    const targetManifest = await signSnapshotManifestV1(
      {
        manifestVersion: 1,
        clusterId: "cl-x",
        epochId: "ep-2",
        epochHeight: 2,
        snapshotId: "snap-ep2-1",
        snapshotIndex: "1",
        etcdRevision: "3",
        subIndex: 1,
        consensusEntryHash: "d".repeat(64),
        snapshotStateChainHeadHash: "e".repeat(64),
        snapshotObjectKey: "cl-x/ep-2/snap-ep2-1.snap",
        storageBackend: "posix_fs",
        snapshotEnvelopeVersion: 3,
        canonicalizationVersion: 2,
        snapshotSha256Hex: "f".repeat(64),
        snapshotByteSize: 128,
        epochTrustChainDigest: trustDigest,
        previousManifestSha256Hex: "",
        quarantinedTickets: [],
        signerWitnessId: "w-ep2",
        signerKeyFingerprint: s2.fingerprint,
        signingGeneration: 1,
        createdAtSeconds: 1700000200,
      },
      s2.signer,
    );
    const attUnsigned = {
      attestationVersion: 1 as const,
      clusterId: "cl-x",
      epochId: "ep-1",
      epochHeight: 1,
      toEpochId: "ep-2",
      toEpochHeight: 2,
      fromIndex: "1",
      fromChainHeadHash: "a".repeat(64),
      toIndex: "1",
      toChainHeadHash: "e".repeat(64),
      toManifestDigest: targetManifest.manifestSha256Hex,
      signerWitnessId: "w-ep1",
      signerKeyFingerprint: s1.fingerprint,
      signingGeneration: 1,
    };
    const attSig = await s1.signer.signManifest(serializeUnsignedBridgeAttestation(attUnsigned));
    expect(() =>
      verifyCheckpointDescendantBridge({
        checkpoint: cp,
        targetManifest: { manifest: targetManifest.manifest, manifestSha256Hex: targetManifest.manifestSha256Hex },
        retainedLogEntries: [],
        manifestsByDigest: new Map(),
        bridgeAttestation: { ...attUnsigned, signatureAlgorithm: "ed25519", signatureHex: attSig.signatureHex },
        epochTrustBundle: goodBundle,
        authorizedKeys: authKeys,
        recoveredEpochId: "ep-2",
        recoveredEpochHeight: 2,
        recoveredAppLogIndex: 1n,
        recoveredChainHeadHash: "e".repeat(64),
      }),
    ).not.toThrow();

    // Truncated chain (missing ep-2 from bundle/attestation) fails closed
    expect(() =>
      verifyCheckpointDescendantBridge({
        checkpoint: cp,
        targetManifest: { manifest: targetManifest.manifest, manifestSha256Hex: targetManifest.manifestSha256Hex },
        retainedLogEntries: [],
        manifestsByDigest: new Map(),
        authorizedKeys: authKeys,
        recoveredEpochId: "ep-missing",
        recoveredEpochHeight: 2,
        recoveredAppLogIndex: 1n,
        recoveredChainHeadHash: "e".repeat(64),
      }),
    ).toThrow(/No authenticated descendant bridge/i);
  });

  it("9-10. POSIX & S3 manifest.snapshotObjectKey exactly matches backend stored key and loads via manifest", async () => {
    const { pool } = await createDisposableDb();
    const s = makeSigner("w-obj");
    const { state, trustDigest } = await buildInitializedEpoch("cl-obj", "ep-obj", s);
    await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-obj', 1, 1700000000)`);
    await pool.query(
      `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash, last_consecutive_persisted_index)
       VALUES ('cl-obj', 'ep-obj', 1, 1, $1, 1)`,
      [state.chainHeadHash],
    );

    // 9: POSIX
    const dir = makeTempDir("w3u-p4c-posix-");
    const posixBackend = new PosixSnapshotStorageBackend(dir);
    const posixMgr = new SnapshotManager({ pool, storageBackend: posixBackend });
    const posixPub = await posixMgr.createAndPublishSignedSnapshot({
      state,
      signer: s.signer,
      consensusEntryHash: "a".repeat(64),
      epochTrustChainDigest: trustDigest,
    });
    expect(posixPub.manifest.snapshotObjectKey).toBe(`cl-obj/ep-obj/${posixPub.record.snapshotId}.snap`);
    const posixLoaded = await posixMgr.loadAndVerifyFromSignedManifest(posixPub.manifest);
    expect(posixLoaded.state.chainHeadHash).toBe(state.chainHeadHash);

    // 10: S3 (mocked S3 adapter)
    const mockS3 = new MockS3StorageAndCheckpointAdapter();
    const s3Backend = new S3SnapshotStorageBackend("test-bucket", mockS3);
    const s3Mgr = new SnapshotManager({ pool, storageBackend: s3Backend });
    const s3PolPayload: PolicyUpdatePayload = {
      policyId: "pol-obj",
      revision: 1,
      policyHash: computeCanonicalPayloadHash({ schemaVersion: 1, policyId: "pol-obj", revision: 1, windowLimits: { DAILY: "100" } }, 2),
      definitionJson: JSON.stringify({ schemaVersion: 1, policyId: "pol-obj", revision: 1, windowLimits: { DAILY: "100" } }),
    };
    const s3State = ConsensusStateMachine.apply(
      state,
      {
        epochId: "ep-obj",
        appLogIndex: 2n,
        raftTerm: 1n,
        proposalId: "p-obj-2",
        commandType: "POLICY_UPDATE",
        payload: s3PolPayload,
        payloadHash: computeCanonicalPayloadHash(s3PolPayload),
        physicalCursor: { etcdRevision: 2n, subIndex: 2 },
        committedAtSeconds: 1700000000,
      },
      { lastConsecutivePersistedAppIndex: 2n },
    ).state;
    await pool.query(
      `UPDATE witness_raft_state SET last_applied_index = 2, last_consecutive_persisted_index = 2, last_applied_hash = $1 WHERE cluster_id = 'cl-obj' AND epoch_id = 'ep-obj'`,
      [s3State.chainHeadHash],
    );
    const s3Pub = await s3Mgr.createAndPublishSignedSnapshot({
      state: s3State,
      signer: s.signer,
      consensusEntryHash: "c".repeat(64),
      epochTrustChainDigest: trustDigest,
    });
    expect(s3Pub.manifest.snapshotObjectKey).toBe(`snapshots/cl-obj/ep-obj/${s3Pub.record.snapshotId}.snap`);
    expect(mockS3.objects.has(s3Pub.manifest.snapshotObjectKey)).toBe(true);
    const s3Loaded = await s3Mgr.loadAndVerifyFromSignedManifest(s3Pub.manifest);
    expect(s3Loaded.state.chainHeadHash).toBe(s3State.chainHeadHash);
  });

  it("11. Archived-receipt reconciliation falls back on zero outbox amount and rejects inconsistent amounts", async () => {
    const { pool } = await createDisposableDb();
    const s = makeSigner("w-q11");
    const svc = new GrpcWitnessServiceImpl({ pool, signer: s.signer, consensusMode: "pg-only" });

    const winId = computeCanonicalWindowId("default-cluster", "pol-q11", "DAILY", 1700000000);
    await pool.query(
      `INSERT INTO witness_accumulators (
        window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
        current_amount, held_amount, quarantined_amount, max_limit, quarantine_detail_status
      ) VALUES ($1, 'default-cluster', 'pol-q11', 1, 'DAILY', 1700000000, 100, 0, 25, 500, 'COMPLETE')`,
      [winId],
    );
    await pool.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-q11', 1, 1700000000)`);
    await pool.query(
      `INSERT INTO witness_trusted_keys (
        cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index
      ) VALUES ('default-cluster', 'ep-q11', 'w-q11', $1, $2, $3, 1700000000, 1)`,
      [s.publicKeyHex, s.fingerprint, "a".repeat(64)],
    );

    const digest = `sha256:${"d".repeat(64)}`;
    await pool.query(
      `INSERT INTO witness_tickets (
        ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
        requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
      ) VALUES ('t-q11', 'auth-q11', 'ep-q11', 'pol-q11', 1, $1, 'QUARANTINED_UNCONFIRMED', 25, 1, 1700009999, 1700000000, 1700000000, $2)`,
      [winId, digest],
    );
    const receiptData = {
      version: 1 as const,
      witnessId: "w-q11",
      epochId: "ep-q11",
      sequenceNumber: "1",
      ticketId: "t-q11",
      authorizationId: "auth-q11",
      bindingDigest: digest,
      policyId: "pol-q11",
      policyRevision: 1,
      debitedAmount: "25",
      budgetWindows: [],
      committedAtSeconds: 1700000000,
    };
    const preimage = formatCanonicalPreimage(receiptData);
    const sig = await s.signer.signReceipt(preimage, 1);
    await pool.query(
      `INSERT INTO witness_signing_outbox (
        intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
        signer_key_id, signer_public_key_hex, signature_hex, signing_generation,
        created_at_seconds, updated_at_seconds
      ) VALUES ('int-q11', 't-q11', 'ep-q11', 1, $1, 'QUARANTINED', NULL, 0, 'w-q11', $2, $3, 1, 1700000000, 1700000000)`,
      [preimage, s.publicKeyHex, sig.signatureHex],
    );

    // Zero outbox requested_amount falls back to ticket requested_amount=25 and decrements quarantined_amount cleanly
    const res = await svc.reconcileQuarantinedTicketWithArchivedReceipt({
      ticketId: "t-q11",
      epochId: "ep-q11",
      archivedReceipt: { ...receiptData, signature: sig.signatureHex },
      reconciliationIdempotencyKey: "rec-q11",
      operatorId: "op-1",
    });
    expect(res.status).toBe("COMMITTED");
    const acc = await pool.query(`SELECT quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
    expect(Number(acc.rows[0].quarantined_amount)).toBe(0);

    // Inconsistent outbox vs ticket amount rejects
    await pool.query(
      `INSERT INTO witness_tickets (
        ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
        requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
      ) VALUES ('t-q11b', 'auth-q11b', 'ep-q11', 'pol-q11', 1, $1, 'QUARANTINED_UNCONFIRMED', 25, 2, 1700009999, 1700000000, 1700000000, $2)`,
      [winId, digest],
    );
    await pool.query(
      `INSERT INTO witness_signing_outbox (
        intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
        signer_key_id, signer_public_key_hex, signature_hex, signing_generation,
        created_at_seconds, updated_at_seconds
      ) VALUES ('int-q11b', 't-q11b', 'ep-q11', 2, $1, 'QUARANTINED', $2, 10, 'w-q11', $3, $4, 1, 1700000000, 1700000000)`,
      [preimage, winId, s.publicKeyHex, sig.signatureHex],
    );
    await expect(
      svc.reconcileQuarantinedTicketWithArchivedReceipt({
        ticketId: "t-q11b",
        epochId: "ep-q11",
        archivedReceipt: { ...receiptData, ticketId: "t-q11b", authorizationId: "auth-q11b", sequenceNumber: "2", signature: sig.signatureHex },
        reconciliationIdempotencyKey: "rec-q11b",
        operatorId: "op-1",
      }),
    ).rejects.toThrow(/Inconsistent requested_amount/i);
  });

  it("12. PG-only mode regression: starts cleanly without etcd, manifest, or checkpoint provider", async () => {
    const { pool, databaseUrl } = await createDisposableDb();
    const daemon = await startWitnessDaemon(
      {
        databaseUrl,
        pgPoolMax: 5,
        grpcHost: "127.0.0.1",
        grpcPort: 0,
        healthHost: "127.0.0.1",
        healthPort: 0,
        healthCheckTimeoutMs: 1500,
        drainGraceMs: 500,
        enablePolicyPartitioning: false,
        releaseCommitPreCheckConnBetweenPolls: false,
        enablePreTxAdmissionControl: false,
        skipDependencyCheck: true,
        disableLeaseSweeper: true,
        allowInsecureGrpc: true,
        signerConfig: { provider: "local", witnessId: "w-pgonly" },
        consensusMode: "pg-only",
      },
      { pool, ownsPool: false },
    );
    try {
      const r = await httpGetRaw(daemon.server.healthPort!, "/readyz");
      expect(r.status).toBe(200);
      expect(JSON.parse(r.body).ready).toBe(true);
    } finally {
      await daemon.shutdown("TEST_DONE");
    }
  });

  it("13. Bridge 4 rejects duplicate fromEpochId in epochTrustBundle.epochAdvances (DUPLICATE_EPOCH_ADVANCE)", async () => {
    const s1 = makeSigner("w-dup-1");
    const s2 = makeSigner("w-dup-2");
    const { trustBundle: b1 } = await buildInitializedEpoch("cl-dup", "ep-1", s1);
    const authKeys = verifyEpochTrustBundle({
      bundle: b1,
      bootstrapTrustedKeys: [{ witnessId: s1.signer.getWitnessId(), publicKeyHex: s1.publicKeyHex, keyFingerprint: s1.fingerprint }],
    });

    const makeAdv = async (toEpochId: string, appLogIndex: string): Promise<{ appLogIndex: string; payload: EpochAdvancePayload }> => {
      const msg = formatEpochAdvanceRotationMessage("cl-dup", {
        fromEpochId: "ep-1",
        toEpochId,
        newHeight: 2,
        issuerWitnessId: s2.signer.getWitnessId(),
        issuerPublicKey: s2.publicKeyHex,
        issuerKeyFingerprint: s2.fingerprint,
      });
      const rotSig = await s1.signer.signManifest(msg);
      return {
        appLogIndex,
        payload: {
          fromEpochId: "ep-1",
          toEpochId,
          newHeight: 2,
          priorChainHeadHash: "a".repeat(64),
          advancedAtSeconds: 1700000100,
          issuerWitnessId: s2.signer.getWitnessId(),
          issuerPublicKey: s2.publicKeyHex,
          issuerKeyFingerprint: s2.fingerprint,
          rotationSignatureHex: rotSig.signatureHex,
        },
      };
    };

    const adv1 = await makeAdv("ep-2", "2");
    const adv2 = await makeAdv("ep-2b", "3");
    const badBundle: EpochTrustBundle = {
      ...b1,
      epochAdvances: [adv1, adv2],
    };
    const cp = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-dup",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "1",
        minChainHeadHash: "a".repeat(64),
        minConsensusEntryHash: "b".repeat(64),
        manifestDigest: "c".repeat(64),
        signerWitnessId: s1.signer.getWitnessId(),
        signerKeyFingerprint: s1.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000050,
      },
      s1.signer,
    );
    const targetManifest = await signSnapshotManifestV1(
      {
        manifestVersion: 1,
        clusterId: "cl-dup",
        epochId: "ep-2",
        epochHeight: 2,
        snapshotId: "snap-dup",
        snapshotIndex: "1",
        etcdRevision: "4",
        subIndex: 1,
        consensusEntryHash: "d".repeat(64),
        snapshotStateChainHeadHash: "e".repeat(64),
        snapshotObjectKey: "cl-dup/ep-2/snap-dup.snap",
        storageBackend: "posix_fs",
        snapshotEnvelopeVersion: 3,
        canonicalizationVersion: 2,
        snapshotSha256Hex: "f".repeat(64),
        snapshotByteSize: 128,
        epochTrustChainDigest: "c".repeat(64),
        previousManifestSha256Hex: "",
        quarantinedTickets: [],
        signerWitnessId: s2.signer.getWitnessId(),
        signerKeyFingerprint: s2.fingerprint,
        signingGeneration: 1,
        createdAtSeconds: 1700000200,
      },
      s2.signer,
    );

    let caught: unknown;
    try {
      verifyCheckpointDescendantBridge({
        checkpoint: cp,
        targetManifest: { manifest: targetManifest.manifest, manifestSha256Hex: targetManifest.manifestSha256Hex },
        retainedLogEntries: [],
        manifestsByDigest: new Map(),
        epochTrustBundle: badBundle,
        authorizedKeys: authKeys,
        recoveredEpochId: "ep-2",
        recoveredEpochHeight: 2,
        recoveredAppLogIndex: 1n,
        recoveredChainHeadHash: "e".repeat(64),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(SnapshotManifestError);
    expect((caught as SnapshotManifestError).code).toBe("DUPLICATE_EPOCH_ADVANCE");
  });

  it("14-15. Bridge 4 requires contiguous retainedLogEntries from cpIdx+1 to advIdx-1 when priorChainHeadHash != cp.minChainHeadHash", async () => {
    const s1 = makeSigner("w-cont-1");
    const s2 = makeSigner("w-cont-2");
    const { trustBundle: b1, trustDigest } = await buildInitializedEpoch("cl-cont", "ep-1", s1);

    const midPayload: PolicyUpdatePayload = {
      policyId: "pol-cont",
      revision: 2,
      policyHash: "b".repeat(64),
    };
    const midEntry: CommittedConsensusEntry = {
      epochId: "ep-1",
      appLogIndex: 2n,
      raftTerm: 1n,
      physicalCursor: { etcdRevision: 3n, subIndex: 1 },
      proposalId: "p-mid",
      commandType: "POLICY_UPDATE",
      payload: midPayload,
      payloadHash: computeCanonicalPayloadHash(midPayload),
      committedAtSeconds: 1700000050,
    };

    const priorChainHeadHash = "9".repeat(64);
    const rotMsg = formatEpochAdvanceRotationMessage("cl-cont", {
      fromEpochId: "ep-1",
      toEpochId: "ep-2",
      newHeight: 2,
      issuerWitnessId: s2.signer.getWitnessId(),
      issuerPublicKey: s2.publicKeyHex,
      issuerKeyFingerprint: s2.fingerprint,
    });
    const rotSig = await s1.signer.signManifest(rotMsg);
    const advPayload: EpochAdvancePayload = {
      fromEpochId: "ep-1",
      toEpochId: "ep-2",
      newHeight: 2,
      priorChainHeadHash,
      advancedAtSeconds: 1700000100,
      issuerWitnessId: s2.signer.getWitnessId(),
      issuerPublicKey: s2.publicKeyHex,
      issuerKeyFingerprint: s2.fingerprint,
      rotationSignatureHex: rotSig.signatureHex,
    };

    const bundle: EpochTrustBundle = {
      ...b1,
      epochAdvances: [{ appLogIndex: "3", payload: advPayload }],
    };
    const authKeys = verifyEpochTrustBundle({
      bundle,
      bootstrapTrustedKeys: [{ witnessId: s1.signer.getWitnessId(), publicKeyHex: s1.publicKeyHex, keyFingerprint: s1.fingerprint }],
    });
    const cp = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-cont",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "1",
        minChainHeadHash: "1".repeat(64),
        minConsensusEntryHash: "2".repeat(64),
        manifestDigest: "b".repeat(64),
        signerWitnessId: s1.signer.getWitnessId(),
        signerKeyFingerprint: s1.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000025,
      },
      s1.signer,
    );
    const targetManifest = await signSnapshotManifestV1(
      {
        manifestVersion: 1,
        clusterId: "cl-cont",
        epochId: "ep-2",
        epochHeight: 2,
        snapshotId: "snap-cont",
        snapshotIndex: "1",
        etcdRevision: "5",
        subIndex: 1,
        consensusEntryHash: "d".repeat(64),
        snapshotStateChainHeadHash: "e".repeat(64),
        snapshotObjectKey: "cl-cont/ep-2/snap-cont.snap",
        storageBackend: "posix_fs",
        snapshotEnvelopeVersion: 3,
        canonicalizationVersion: 2,
        snapshotSha256Hex: "f".repeat(64),
        snapshotByteSize: 128,
        epochTrustChainDigest: trustDigest,
        previousManifestSha256Hex: "",
        quarantinedTickets: [],
        signerWitnessId: s2.signer.getWitnessId(),
        signerKeyFingerprint: s2.fingerprint,
        signingGeneration: 1,
        createdAtSeconds: 1700000200,
      },
      s2.signer,
    );

    // 14: Missing retainedLogEntries between cpIdx=1 and advIdx=3 -> fails closed
    expect(() =>
      verifyCheckpointDescendantBridge({
        checkpoint: cp,
        targetManifest: { manifest: targetManifest.manifest, manifestSha256Hex: targetManifest.manifestSha256Hex },
        retainedLogEntries: [],
        manifestsByDigest: new Map(),
        epochTrustBundle: bundle,
        authorizedKeys: authKeys,
        recoveredEpochId: "ep-2",
        recoveredEpochHeight: 2,
        recoveredAppLogIndex: 1n,
        recoveredChainHeadHash: "e".repeat(64),
      }),
    ).toThrow(/No authenticated descendant bridge/i);

    // 15: Valid contiguous retainedLogEntries (index 2) -> accepted
    expect(() =>
      verifyCheckpointDescendantBridge({
        checkpoint: cp,
        targetManifest: { manifest: targetManifest.manifest, manifestSha256Hex: targetManifest.manifestSha256Hex },
        retainedLogEntries: [midEntry],
        manifestsByDigest: new Map(),
        epochTrustBundle: bundle,
        authorizedKeys: authKeys,
        recoveredEpochId: "ep-2",
        recoveredEpochHeight: 2,
        recoveredAppLogIndex: 1n,
        recoveredChainHeadHash: "e".repeat(64),
      }),
    ).not.toThrow();
  });

  it("16. Daemon rejects checkpointProvider with isDurable=undefined under strictExternalMonotonicity and Posix under requireMultiWriterCheckpointCas", async () => {
    const { pool, databaseUrl } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    const s = makeSigner("w-strict-prov");
    const baseCfg: WitnessDaemonConfig = {
      databaseUrl,
      pgPoolMax: 5,
      grpcHost: "127.0.0.1",
      grpcPort: 0,
      healthHost: "127.0.0.1",
      healthPort: 0,
      healthCheckTimeoutMs: 1500,
      drainGraceMs: 500,
      enablePolicyPartitioning: false,
      releaseCommitPreCheckConnBetweenPolls: false,
      enablePreTxAdmissionControl: false,
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
      allowInsecureGrpc: true,
      signerConfig: { provider: "local", witnessId: s.signer.getWitnessId() },
      consensusMode: "etcd-consensus",
      clusterId: "cl-strict-prov",
      epochId: "ep-strict-prov",
      etcdEndpoints: ["127.0.0.1:2379"],
      strictExternalMonotonicity: true,
    };

    // Custom provider omitting isDurable (undefined)
    const undefinedDurableProvider = {
      async getCheckpoint() {
        return null;
      },
      async advanceCheckpoint() {
        return {
          advanced: true,
          checkpoint: await signExternalCheckpointV1(
            {
              checkpointVersion: 1,
              clusterId: "cl-strict-prov",
              minEpochId: "ep-strict-prov",
              minEpochHeight: 1,
              minAppLogIndex: "1",
              minChainHeadHash: "a".repeat(64),
              minConsensusEntryHash: "0".repeat(64),
              manifestDigest: "b".repeat(64),
              signerWitnessId: s.signer.getWitnessId(),
              signerKeyFingerprint: s.fingerprint,
              signingGeneration: 1,
              issuedAtSeconds: 1700000000,
            },
            s.signer,
          ),
        };
      },
    };
    await expect(
      startWitnessDaemon(baseCfg, {
        pool,
        ownsPool: false,
        etcdClient: etcd,
        ownsEtcdClient: false,
        checkpointProvider: undefinedDurableProvider,
      }),
    ).rejects.toThrow(/STRICT_EXTERNAL_MONOTONICITY_REQUIRES_DURABLE_CHECKPOINT_PROVIDER/);

    // PosixExternalCheckpointProvider has isDurable=true but supportsMultiWriterCas=false
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), "w3u-strict-mw-"));
    tempDirs.push(cpDir);
    const posixCp = new PosixExternalCheckpointProvider(cpDir);
    await expect(
      startWitnessDaemon(
        { ...baseCfg, requireMultiWriterCheckpointCas: true },
        {
          pool,
          ownsPool: false,
          etcdClient: etcd,
          ownsEtcdClient: false,
          checkpointProvider: posixCp,
        },
      ),
    ).rejects.toThrow(/MULTI_WRITER_CAS_REQUIRED/);
  });

  it("17. PosixExternalCheckpointProvider enforces cross-process CAS across spawned child processes and recovers stale locks", async () => {
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), "w3u-posix-mp-"));
    tempDirs.push(cpDir);
    const s = makeSigner("w-posix-mp");
    const cp0 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-mp",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "1",
        minChainHeadHash: "a".repeat(64),
        minConsensusEntryHash: "0".repeat(64),
        manifestDigest: "b".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000000,
      },
      s.signer,
    );
    const p0 = new PosixExternalCheckpointProvider(cpDir);
    expect((await p0.advanceCheckpoint({ nextCheckpoint: cp0, expectedPrior: null })).advanced).toBe(true);

    const cp1A = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-mp",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "2",
        minChainHeadHash: "c".repeat(64),
        minConsensusEntryHash: "1".repeat(64),
        manifestDigest: "d".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000010,
      },
      s.signer,
    );
    const cp1B = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-mp",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "3",
        minChainHeadHash: "e".repeat(64),
        minConsensusEntryHash: "2".repeat(64),
        manifestDigest: "f".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000011,
      },
      s.signer,
    );

    const distModuleUrl = new URL("../../dist/witness/snapshot-manifest.js", import.meta.url).href;
    const expectedPrior = {
      minEpochId: cp0.minEpochId,
      minEpochHeight: cp0.minEpochHeight,
      minAppLogIndex: cp0.minAppLogIndex,
      minChainHeadHash: cp0.minChainHeadHash,
    };
    const runChild = (nextCp: unknown) =>
      new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
        const script = `
          import { PosixExternalCheckpointProvider } from ${JSON.stringify(distModuleUrl)};
          const p = new PosixExternalCheckpointProvider(${JSON.stringify(cpDir)}, { lockTimeoutMs: 5000 });
          try {
            const res = await p.advanceCheckpoint({ nextCheckpoint: ${JSON.stringify(nextCp)}, expectedPrior: ${JSON.stringify(expectedPrior)} });
            console.log(JSON.stringify({ ok: true, res }));
          } catch (err) {
            console.log(JSON.stringify({ ok: false, code: err?.code ?? null, msg: err?.message ?? String(err) }));
          }
        `;
        const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d.toString()));
        child.stderr.on("data", (d) => (stderr += d.toString()));
        child.on("close", (code) => resolve({ code, stdout, stderr }));
      });

    const [rA, rB] = await Promise.all([runChild(cp1A), runChild(cp1B)]);
    expect(rA.code).toBe(0);
    expect(rB.code).toBe(0);
    const outA = JSON.parse(rA.stdout.trim());
    const outB = JSON.parse(rB.stdout.trim());
    const successes = [outA, outB].filter((o) => o.ok && o.res?.advanced);
    const conflicts = [outA, outB].filter((o) => !o.ok && o.code === "CHECKPOINT_CAS_CONFLICT");
    expect(successes).toHaveLength(1);
    expect(conflicts).toHaveLength(1);

    const persisted = await p0.getCheckpoint("cl-mp");
    expect(persisted?.minAppLogIndex).toBe(successes[0] === outA ? "2" : "3");

    // Stale lock recovery: plant an expired lockfile and verify a new advance recovers it
    const lockPath = path.join(cpDir, "cl-mp.checkpoint.json.lock");
    fs.writeFileSync(lockPath, JSON.stringify({ token: "crashed-proc", pid: 99999, createdAtMs: Date.now() - 60000 }), "utf8");
    const past = new Date(Date.now() - 60000);
    fs.utimesSync(lockPath, past, past);

    const cp2 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-mp",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "4",
        minChainHeadHash: "1".repeat(64),
        minConsensusEntryHash: "3".repeat(64),
        manifestDigest: "2".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000020,
      },
      s.signer,
    );
    const pStale = new PosixExternalCheckpointProvider(cpDir, { staleLockMs: 50, lockTimeoutMs: 2000 });
    const staleRes = await pStale.advanceCheckpoint({
      nextCheckpoint: cp2,
      expectedPrior: persisted
        ? {
            minEpochId: persisted.minEpochId,
            minEpochHeight: persisted.minEpochHeight,
            minAppLogIndex: persisted.minAppLogIndex,
            minChainHeadHash: persisted.minChainHeadHash,
          }
        : null,
    });
    expect(staleRes.advanced).toBe(true);
    expect((await pStale.getCheckpoint("cl-mp"))?.minAppLogIndex).toBe("4");
  });

  it("18. S3ExternalCheckpointProvider rejects missing/empty ETag on existing checkpoint (INVALID_CHECKPOINT_ETAG)", async () => {
    const s = makeSigner("w-s3-etag");
    const cp0 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-s3e",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "1",
        minChainHeadHash: "a".repeat(64),
        minConsensusEntryHash: "0".repeat(64),
        manifestDigest: "b".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000000,
      },
      s.signer,
    );
    const cp1 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-s3e",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "2",
        minChainHeadHash: "c".repeat(64),
        minConsensusEntryHash: "1".repeat(64),
        manifestDigest: "d".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000010,
      },
      s.signer,
    );

    const adapterMissingEtag: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag() {
        return { body: Buffer.from(JSON.stringify(cp0), "utf8"), eTag: "   " };
      },
      async putObjectConditional() {
        return { statusCode: 200, eTag: "e2" };
      },
    };
    const s3Provider = new S3ExternalCheckpointProvider(adapterMissingEtag);
    let caught: unknown;
    try {
      await s3Provider.advanceCheckpoint({
        nextCheckpoint: cp1,
        expectedPrior: {
          minEpochId: cp0.minEpochId,
          minEpochHeight: cp0.minEpochHeight,
          minAppLogIndex: cp0.minAppLogIndex,
          minChainHeadHash: cp0.minChainHeadHash,
        },
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(SnapshotManifestError);
    expect((caught as SnapshotManifestError).code).toBe("INVALID_CHECKPOINT_ETAG");
  });

  it("19. S3ExternalCheckpointProvider rejects concurrent conditional update conflict (412 -> CHECKPOINT_CAS_CONFLICT)", async () => {
    const s = makeSigner("w-s3-cas");
    const cp0 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-s3c",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "1",
        minChainHeadHash: "a".repeat(64),
        minConsensusEntryHash: "0".repeat(64),
        manifestDigest: "b".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000000,
      },
      s.signer,
    );
    const cp1A = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-s3c",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "2",
        minChainHeadHash: "c".repeat(64),
        minConsensusEntryHash: "1".repeat(64),
        manifestDigest: "d".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000010,
      },
      s.signer,
    );
    const cp1B = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-s3c",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "3",
        minChainHeadHash: "e".repeat(64),
        minConsensusEntryHash: "2".repeat(64),
        manifestDigest: "f".repeat(64),
        signerWitnessId: s.signer.getWitnessId(),
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000011,
      },
      s.signer,
    );

    const mockS3 = new MockS3StorageAndCheckpointAdapter();
    const s3Provider = new S3ExternalCheckpointProvider(mockS3);
    expect((await s3Provider.advanceCheckpoint({ nextCheckpoint: cp0, expectedPrior: null })).advanced).toBe(true);

    // Simulate two concurrent readers capturing the same prior ETag before either writes
    let readCount = 0;
    let releaseReads!: () => void;
    const bothRead = new Promise<void>((resolve) => {
      releaseReads = resolve;
    });
    const racingAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag(key: string) {
        const res = await mockS3.getObjectWithETag(key);
        readCount += 1;
        if (readCount === 2) releaseReads();
        await bothRead;
        return res;
      },
      putObjectConditional: (p) => mockS3.putObjectConditional(p),
    };
    const r1 = new S3ExternalCheckpointProvider(racingAdapter);
    const r2 = new S3ExternalCheckpointProvider(racingAdapter);
    const expectedPrior = {
      minEpochId: cp0.minEpochId,
      minEpochHeight: cp0.minEpochHeight,
      minAppLogIndex: cp0.minAppLogIndex,
      minChainHeadHash: cp0.minChainHeadHash,
    };
    const settled = await Promise.allSettled([
      r1.advanceCheckpoint({ nextCheckpoint: cp1A, expectedPrior }),
      r2.advanceCheckpoint({ nextCheckpoint: cp1B, expectedPrior }),
    ]);
    const fulfilled = settled.filter((r) => r.status === "fulfilled");
    const rejected = settled.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0].reason).toBeInstanceOf(SnapshotManifestError);
    expect((rejected[0].reason as SnapshotManifestError).code).toBe("CHECKPOINT_CAS_CONFLICT");
  });
});
