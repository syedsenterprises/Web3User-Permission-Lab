/**
 * Web3User Permission Lab — BLK-05 Phase 4D-1
 * Safety and Identity Guards Verification Suite:
 * - A: Empty-Baseline External Checkpoint Guard
 * - B: Conflicting Signed Manifest Detection
 * - C: etcd Cluster Identity Binding & Migration 010
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { generateKeyPairSync, randomUUID } from "node:crypto";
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
  loadWitnessDaemonConfigFromEnv,
  startWitnessDaemon,
} from "../../src/witness/daemon.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
} from "../../src/witness/snapshot-manager.js";
import {
  InMemoryExternalCheckpointProvider,
  PosixExternalCheckpointProvider,
  S3ExternalCheckpointProvider,
  SnapshotManifestError,
  buildContentAddressedManifestKey,
  signExternalCheckpointV1,
  signInitialGenesisAuthorizationV1,
  signSnapshotManifestV1,
  validateOperatorTrustedKeys,
  verifyInitialGenesisAuthorizationV1,
  type AuthorizedEpochKey,
  type ExternalCheckpointProvider,
  type ExternalMonotonicityCheckpointV1,
  type OperatorTrustedKeyEntry,
  type S3ConditionalCheckpointAdapter,
  type SignedSnapshotManifestV1,
} from "../../src/witness/snapshot-manifest.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { ConsensusCoordinator } from "../../src/witness/consensus-coordinator.js";
import {
  CrossStoreCursorVerifier,
  CrossStoreRecoveryCoordinator,
  EtcdConsensusLogWriter,
  getClusterAnchorPath,
} from "../../src/witness/cross-store-recovery.js";
import {
  EtcdAdapterError,
  normalizeUint64ClusterId,
  type EtcdGetOptions,
  type EtcdHealthStatus,
  type EtcdKeyValue,
  type EtcdPutOptions,
  type EtcdPutResult,
  type EtcdRangeOptions,
  type EtcdTxnCondition,
  type EtcdTxnOp,
  type EtcdTxnResponseOp,
  type IEtcdClientAdapter,
  type IEtcdTxnBuilder,
  type IEtcdWatcher,
} from "../../src/witness/etcd-client-adapter.js";
import {
  computeBootstrapTrustDigest,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import type { EpochInitializePayload } from "../../src/witness/state-machine-types.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIG_004_FILE = path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql");
const MIG_005_FILE = path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql");
const MIG_006_FILE = path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql");
const MIG_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql");
const MIG_008_FILE = path.resolve(__dirname, "../../src/witness/migrations/008_blk05_durable_signing_evidence.sql");
const MIG_009_FILE = path.resolve(__dirname, "../../src/witness/migrations/009_blk05_recovery_fences_and_quarantine.sql");
const MIG_010_FILE = path.resolve(__dirname, "../../src/witness/migrations/010_blk05_etcd_cluster_identity.sql");
const MIG_010_ROLLBACK_FILE = path.resolve(__dirname, "../../src/witness/migrations/010_blk05_etcd_cluster_identity.rollback.sql");

class InMemoryEtcdAdapter implements IEtcdClientAdapter {
  public readonly store = new Map<string, EtcdKeyValue>();
  public revision = 0n;
  public clusterId: string | undefined = "9876543210123456789";

  async connect(): Promise<void> {}
  async close(): Promise<void> {}
  async healthCheck(): Promise<EtcdHealthStatus> {
    return { healthy: true, revision: this.revision, clusterId: this.clusterId };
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
    let n = 0n;
    for (const k of [...this.store.keys()]) {
      if (k.startsWith(prefix)) {
        this.store.delete(k);
        n += 1n;
      }
    }
    return n;
  }
  async leaseGrant(): Promise<bigint> {
    return 1n;
  }
  async leaseKeepAliveOnce(): Promise<void> {}
  async leaseRevoke(): Promise<void> {}
  async watch(): Promise<IEtcdWatcher> {
    return { close: async () => {}, isWatching: () => false };
  }
  async recoverAmbiguousTxn() {
    return { status: "INDETERMINATE" as const, details: "not used" };
  }
  txn(): IEtcdTxnBuilder {
    const adapter = this;
    const conditions: EtcdTxnCondition[] = [];
    const thenOps: EtcdTxnOp[] = [];
    const elseOps: EtcdTxnOp[] = [];
    const checkCondition = (c: EtcdTxnCondition): boolean => {
      const kv = adapter.store.get(c.key);
      const actual =
        c.target === "Create"
          ? kv?.createRevision ?? 0n
          : c.target === "Mod"
            ? kv?.modRevision ?? 0n
            : kv?.version ?? 0n;
      const expected = typeof c.value === "bigint" ? c.value : BigInt(String(c.value));
      if (c.operator === "==") return actual === expected;
      if (c.operator === "!=") return actual !== expected;
      if (c.operator === ">") return actual > expected;
      return actual < expected;
    };
    const execOps = (ops: EtcdTxnOp[]): EtcdTxnResponseOp[] => {
      const responses: EtcdTxnResponseOp[] = [];
      for (const op of ops) {
        if (op.type === "put") {
          adapter.revision += 1n;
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
        } else {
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
        const responses = execOps(succeeded ? thenOps : elseOps);
        return { succeeded, responses, revision: adapter.revision };
      },
    };
    return builder;
  }
}

function makeSigner(witnessId = "w-4d1") {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalEd25519WitnessSigner(witnessId, privateKey, publicKey);
  const publicKeyHex = signer.getPublicKeyHex();
  const fingerprint = computeKeyFingerprint(Buffer.from(publicKeyHex, "hex"));
  return { signer, publicKeyHex, fingerprint };
}

async function applySchemaAndMigrations(pool: pg.Pool): Promise<void> {
  await new PostgresWitnessStore({ pool, epochId: "p4d1-boot" }).initializeBlk05Schema();
}

describe("BLK-05 Phase 4D-1 Safety and Identity Guards", () => {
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

  async function createDisposableDb() {
    const dbName = `w3u_4d1_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const databaseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const pool = createManagedTestPool({ connectionString: databaseUrl, max: 5 });
    activePools.push({ dbName, pool });
    await applySchemaAndMigrations(pool);
    return { pool, databaseUrl, dbName };
  }

  function makeTempDir(prefix: string): string {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(d);
    return d;
  }

  // =========================================================================
  // Section A: Empty-Baseline External Checkpoint Guard
  // =========================================================================

  it("A1. Empty PG + empty etcd + no prior checkpoint + explicit signed genesis auth -> CONSISTENT (bootstrapTrustedKeys alone rejected)", async () => {
    const { pool } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    const cpDir = makeTempDir("w3u-4d1-a1-");
    const cpProvider = new PosixExternalCheckpointProvider(cpDir);
    const s = makeSigner("w-a1");
    const op = makeSigner("op-a1");
    const verifier = new CrossStoreCursorVerifier(pool, etcd);
    const bootstrapTrustedKeys = [{ witnessId: "w-a1", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }];
    const operatorTrustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: "op-a1", publicKeyHex: op.publicKeyHex, keyFingerprint: op.fingerprint },
    ];
    const trustDigest = computeBootstrapTrustDigest("cl-a1", bootstrapTrustedKeys);

    // bootstrapTrustedKeys alone without signed genesis authorization must fail closed
    const withoutAuth = await verifier.verify({
      clusterId: "cl-a1",
      epochId: "ep-a1",
      checkpointProvider: cpProvider,
      strictExternalMonotonicity: true,
      bootstrapTrustedKeys,
    });
    expect(withoutAuth.status).toBe("OPERATOR_RECONCILIATION_REQUIRED");
    expect(withoutAuth.ready).toBe(false);

    const nowSec = Math.floor(Date.now() / 1000);
    const auth = await signInitialGenesisAuthorizationV1(
      {
        authVersion: 1,
        purpose: "INITIAL_GENESIS_V1",
        authId: "auth-a1-1",
        clusterId: "cl-a1",
        epochId: "ep-a1",
        etcdClusterId: etcd.clusterId!,
        bootstrapTrustDigest: trustDigest,
        operatorId: "op-a1",
        operatorKeyFingerprint: op.fingerprint,
        issuedAtSeconds: nowSec - 10,
        expiresAtSeconds: nowSec + 3600,
      },
      op.signer,
    );

    const res = await verifier.verify({
      clusterId: "cl-a1",
      epochId: "ep-a1",
      checkpointProvider: cpProvider,
      strictExternalMonotonicity: true,
      bootstrapTrustedKeys,
      operatorTrustedKeys,
      initialGenesisAuthorization: auth,
    });
    expect(res.status).toBe("CONSISTENT");
    expect(res.ready).toBe(true);
  });

  it("A2. Empty PG + empty etcd + non-zero external checkpoint -> fails closed (ANCHOR_MISSING)", async () => {
    const { pool } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    const cpDir = makeTempDir("w3u-4d1-a2-");
    const cpProvider = new PosixExternalCheckpointProvider(cpDir);
    const s = makeSigner("w-a2");
    const cp = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-a2",
        minEpochId: "ep-a2",
        minEpochHeight: 1,
        minAppLogIndex: "5",
        minChainHeadHash: "a".repeat(64),
        minConsensusEntryHash: "b".repeat(64),
        manifestDigest: "c".repeat(64),
        signerWitnessId: "w-a2",
        signerKeyFingerprint: s.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000000,
      },
      s.signer,
    );
    await cpProvider.advanceCheckpoint({ nextCheckpoint: cp, expectedPrior: null });

    const verifier = new CrossStoreCursorVerifier(pool, etcd);
    const res = await verifier.verify({
      clusterId: "cl-a2",
      epochId: "ep-a2",
      checkpointProvider: cpProvider,
      strictExternalMonotonicity: true,
      bootstrapTrustedKeys: [{ witnessId: "w-a2", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
    });
    expect(res.status).toBe("ANCHOR_MISSING");
    expect(res.ready).toBe(false);
    expect(res.reason).toMatch(/External monotonicity checkpoint exists/i);
  });

  it("A3. Empty PG + empty etcd + checkpoint provider unavailable -> fails closed (OPERATOR_RECONCILIATION_REQUIRED)", async () => {
    const { pool } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    const failingProvider: ExternalCheckpointProvider = {
      isDurable: true,
      supportsMultiWriterCas: true,
      async getCheckpoint() {
        throw new Error("S3 checkpoint bucket unreachable");
      },
      async advanceCheckpoint() {
        throw new Error("unreachable");
      },
      async consumeGenesisAuthorization() {},
    };
    const verifier = new CrossStoreCursorVerifier(pool, etcd);
    const res = await verifier.verify({
      clusterId: "cl-a3",
      epochId: "ep-a3",
      checkpointProvider: failingProvider,
      strictExternalMonotonicity: true,
    });
    expect(res.status).toBe("OPERATOR_RECONCILIATION_REQUIRED");
    expect(res.ready).toBe(false);
    expect(res.reason).toMatch(/unavailable/i);

    // Also fail closed when strictExternalMonotonicity=true and checkpointProvider is omitted
    const resNoProv = await verifier.verify({
      clusterId: "cl-a3",
      epochId: "ep-a3",
      strictExternalMonotonicity: true,
    });
    expect(resNoProv.status).toBe("OPERATOR_RECONCILIATION_REQUIRED");
    expect(resNoProv.ready).toBe(false);
  });

  it("A4. Empty PG + empty etcd + malformed or cluster-mismatched checkpoint -> fails closed (ANCHOR_MISMATCH)", async () => {
    const { pool } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    const malformedProvider: ExternalCheckpointProvider = {
      isDurable: true,
      async getCheckpoint() {
        return {
          checkpointVersion: 1,
          clusterId: "wrong-cluster",
          minEpochId: "ep-a4",
          minEpochHeight: 1,
          minAppLogIndex: "2",
          minChainHeadHash: "a".repeat(64),
          minConsensusEntryHash: "b".repeat(64),
          manifestDigest: "c".repeat(64),
          signerWitnessId: "w-a4",
          signerKeyFingerprint: "d".repeat(64),
          signingGeneration: 1,
          issuedAtSeconds: 1700000000,
          signatureAlgorithm: "ed25519",
          signatureHex: "e".repeat(128),
        } satisfies ExternalMonotonicityCheckpointV1;
      },
      async advanceCheckpoint() {
        throw new Error("unused");
      },
      async consumeGenesisAuthorization() {},
    };
    const verifier = new CrossStoreCursorVerifier(pool, etcd);
    const res = await verifier.verify({
      clusterId: "cl-a4",
      epochId: "ep-a4",
      checkpointProvider: malformedProvider,
      strictExternalMonotonicity: true,
    });
    expect(res.status).toBe("ANCHOR_MISMATCH");
    expect(res.ready).toBe(false);
  });

  it("A5-A6. PG-only default regression & existing populated PG + missing etcd anchor regression", async () => {
    const { pool, databaseUrl } = await createDisposableDb();
    // A5: PG-only starts cleanly without checkpoint provider or etcd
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
        signerConfig: { provider: "local", witnessId: "w-pgonly-4d1" },
        consensusMode: "pg-only",
      },
      { pool, ownsPool: false },
    );
    await daemon.shutdown("TEST_DONE");

    // A6: Populated PG + missing etcd anchor -> ANCHOR_MISSING
    await pool.query(
      `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_consecutive_persisted_index, last_applied_etcd_revision)
       VALUES ('cl-a6', 'ep-a6', 3, 3, 10)`,
    );
    const verifier = new CrossStoreCursorVerifier(pool, new InMemoryEtcdAdapter());
    const res = await verifier.verify({ clusterId: "cl-a6", epochId: "ep-a6" });
    expect(res.status).toBe("ANCHOR_MISSING");
    expect(res.ready).toBe(false);
  });

  // =========================================================================
  // Section B: Conflicting Signed Manifest Detection
  // =========================================================================

  it("B1-B5. Detects conflicting manifests regardless of listing order and preserves equivalent duplicates", async () => {
    const { pool } = await createDisposableDb();
    const s = makeSigner("w-b");
    const authKeys = new Map<string, AuthorizedEpochKey>([
      [
        "ep-b",
        {
          epochId: "ep-b",
          epochHeight: 1,
          witnessId: "w-b",
          publicKeyHex: s.publicKeyHex,
          keyFingerprint: s.fingerprint,
          bootstrapTrustDigest: "4".repeat(64),
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ],
    ]);

    const baseManifest = {
      manifestVersion: 1 as const,
      clusterId: "cl-b",
      epochId: "ep-b",
      epochHeight: 1,
      snapshotId: "snap-b1",
      snapshotIndex: "5",
      etcdRevision: "10",
      subIndex: 0,
      consensusEntryHash: "1".repeat(64),
      snapshotStateChainHeadHash: "2".repeat(64),
      snapshotObjectKey: "cl-b/ep-b/snap-b1.snap",
      storageBackend: "posix_fs" as const,
      snapshotEnvelopeVersion: 3 as const,
      canonicalizationVersion: 2 as const,
      snapshotSha256Hex: "3".repeat(64),
      snapshotByteSize: 256,
      epochTrustChainDigest: "4".repeat(64),
      previousManifestSha256Hex: "",
      quarantinedTickets: [],
      signerWitnessId: "w-b",
      signerKeyFingerprint: s.fingerprint,
      signingGeneration: 1,
      createdAtSeconds: 1700000000,
    };

    const writeManifest = async (dir: string, m: SignedSnapshotManifestV1, digest: string) => {
      const key = buildContentAddressedManifestKey("cl-b", "ep-b", 5n, digest);
      const fullPath = path.join(dir, key);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, JSON.stringify(m), "utf8");
    };

    const mBase = await signSnapshotManifestV1(baseManifest, s.signer);

    // B1: Different snapshotStateChainHeadHash
    const dir1 = makeTempDir("w3u-b1-");
    const mDiffChain = await signSnapshotManifestV1({ ...baseManifest, snapshotStateChainHeadHash: "9".repeat(64) }, s.signer);
    await writeManifest(dir1, mBase.manifest, mBase.manifestSha256Hex);
    await writeManifest(dir1, mDiffChain.manifest, mDiffChain.manifestSha256Hex);
    const mgr1 = new SnapshotManager({ pool, storageBackend: new PosixSnapshotStorageBackend(dir1), workerId: "w-b" });
    await expect(mgr1.discoverAndVerifyManifests({ clusterId: "cl-b", epochId: "ep-b", authorizedKeys: authKeys })).rejects.toThrow(
      /Conflicting valid manifests/i,
    );

    // B2: Same chainHeadHash, different snapshotSha256Hex
    const dir2 = makeTempDir("w3u-b2-");
    const mDiffSnap = await signSnapshotManifestV1({ ...baseManifest, snapshotSha256Hex: "8".repeat(64) }, s.signer);
    await writeManifest(dir2, mBase.manifest, mBase.manifestSha256Hex);
    await writeManifest(dir2, mDiffSnap.manifest, mDiffSnap.manifestSha256Hex);
    const mgr2 = new SnapshotManager({ pool, storageBackend: new PosixSnapshotStorageBackend(dir2), workerId: "w-b" });
    await expect(mgr2.discoverAndVerifyManifests({ clusterId: "cl-b", epochId: "ep-b", authorizedKeys: authKeys })).rejects.toThrow(
      /Conflicting valid manifests/i,
    );

    // B3: Different epochTrustChainDigest
    const dir3 = makeTempDir("w3u-b3-");
    const mDiffTrust = await signSnapshotManifestV1({ ...baseManifest, epochTrustChainDigest: "7".repeat(64) }, s.signer);
    await writeManifest(dir3, mBase.manifest, mBase.manifestSha256Hex);
    await writeManifest(dir3, mDiffTrust.manifest, mDiffTrust.manifestSha256Hex);
    const mgr3 = new SnapshotManager({ pool, storageBackend: new PosixSnapshotStorageBackend(dir3), workerId: "w-b" });
    await expect(mgr3.discoverAndVerifyManifests({ clusterId: "cl-b", epochId: "ep-b", authorizedKeys: authKeys })).rejects.toThrow(
      /Conflicting valid manifests/i,
    );

    // B4: Equivalent authenticated state published twice (different createdAtSeconds) -> preserved
    const dir4 = makeTempDir("w3u-b4-");
    const mDup = await signSnapshotManifestV1({ ...baseManifest, createdAtSeconds: 1700000999 }, s.signer);
    await writeManifest(dir4, mBase.manifest, mBase.manifestSha256Hex);
    await writeManifest(dir4, mDup.manifest, mDup.manifestSha256Hex);
    const mgr4 = new SnapshotManager({ pool, storageBackend: new PosixSnapshotStorageBackend(dir4), workerId: "w-b" });
    const discovered4 = await mgr4.discoverAndVerifyManifests({ clusterId: "cl-b", epochId: "ep-b", authorizedKeys: authKeys });
    expect(discovered4).toHaveLength(1);

    // B5: Reversed listing order still fails closed with CONFLICTING_SNAPSHOT_MANIFESTS
    const dir5 = makeTempDir("w3u-b5-");
    await writeManifest(dir5, mDiffChain.manifest, mDiffChain.manifestSha256Hex);
    await writeManifest(dir5, mBase.manifest, mBase.manifestSha256Hex);
    const backend5 = new PosixSnapshotStorageBackend(dir5);
    const origList = backend5.listObjectsByPrefix.bind(backend5);
    backend5.listObjectsByPrefix = async (prefix: string) => [...(await origList(prefix))].reverse();
    const mgr5 = new SnapshotManager({ pool, storageBackend: backend5, workerId: "w-b" });
    let caught5: unknown;
    try {
      await mgr5.discoverAndVerifyManifests({ clusterId: "cl-b", epochId: "ep-b", authorizedKeys: authKeys });
    } catch (err) {
      caught5 = err;
    }
    expect(caught5).toBeInstanceOf(SnapshotManifestError);
    expect((caught5 as SnapshotManifestError).code).toBe("CONFLICTING_SNAPSHOT_MANIFESTS");
  });

  // =========================================================================
  // Section C: etcd Cluster Identity Binding & Migration 010
  // =========================================================================

  it("C1. normalizeUint64ClusterId preserves full uint64 precision and rejects unsafe/malformed values", () => {
    expect(normalizeUint64ClusterId("18446744073709551615")).toBe("18446744073709551615");
    expect(normalizeUint64ClusterId(18446744073709551615n)).toBe("18446744073709551615");
    expect(normalizeUint64ClusterId(undefined)).toBeUndefined();
    expect(() => normalizeUint64ClusterId("18446744073709551616")).toThrow(EtcdAdapterError);
    expect(() => normalizeUint64ClusterId("0")).toThrow(EtcdAdapterError);
    expect(() => normalizeUint64ClusterId("-1")).toThrow(EtcdAdapterError);
    expect(() => normalizeUint64ClusterId("00123")).toThrow(EtcdAdapterError);
    expect(() => normalizeUint64ClusterId(Number.MAX_SAFE_INTEGER + 1)).toThrow(EtcdAdapterError);
  });

  it("C2-C7. Verifies etcdClusterId across etcd, anchor, PG, daemon startup, and Migration 010 rollback", async () => {
    const { pool, databaseUrl } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    etcd.clusterId = "18446744073709551615"; // max uint64 precision test
    const s = makeSigner("w-c");
    const store = new PostgresConsensusStore({
      pool,
      clusterId: "cl-c",
      bootstrapTrustedKeys: [{ witnessId: "w-c", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
    });
    const writer = new EtcdConsensusLogWriter(etcd, "cl-c");
    const coord = new ConsensusCoordinator({ clusterId: "cl-c", etcd, consensusStore: store, writer });

    const trustDigest = computeBootstrapTrustDigest("cl-c", [
      { witnessId: "w-c", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint },
    ]);
    const initMsg = formatEpochInitializeBootstrapMessage("cl-c", {
      epochId: "ep-c",
      epochHeight: 1,
      sequenceFloor: 1n,
      issuerWitnessId: "w-c",
      issuerPublicKey: s.publicKeyHex,
      issuerKeyFingerprint: s.fingerprint,
      bootstrapTrustDigest: trustDigest,
    });
    const initSig = await s.signer.signManifest(initMsg);
    const initPayload: EpochInitializePayload = {
      epochId: "ep-c",
      epochHeight: 1,
      sequenceFloor: 1n,
      createdSeconds: 1700000000,
      issuerWitnessId: "w-c",
      issuerPublicKey: s.publicKeyHex,
      issuerKeyFingerprint: s.fingerprint,
      bootstrapSignatureHex: initSig.signatureHex,
      bootstrapTrustDigest: trustDigest,
    };
    await coord.proposeAndCommit({
      epochId: "ep-c",
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: initPayload,
      proposalIdentityKey: "init",
    });

    // C2: Correct uint64 cluster ID across etcd, anchor, and PG
    const verifier = new CrossStoreCursorVerifier(pool, etcd);
    const okRes = await verifier.verify({ clusterId: "cl-c", epochId: "ep-c", requireEtcdClusterId: true });
    expect(okRes.status).toBe("CONSISTENT");
    expect(okRes.ready).toBe(true);
    expect((await store.getRaftState("ep-c"))?.etcdClusterId).toBe("18446744073709551615");

    // C3: Different etcd cluster ID -> ANCHOR_MISMATCH
    etcd.clusterId = "1234567890123456789";
    const diffRes = await verifier.verify({ clusterId: "cl-c", epochId: "ep-c", requireEtcdClusterId: true });
    expect(diffRes.status).toBe("ANCHOR_MISMATCH");
    expect(diffRes.ready).toBe(false);

    // C3b: Daemon startup against wrong etcd cluster fails closed before listener bind
    await expect(
      startWitnessDaemon(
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
          signerConfig: { provider: "local", witnessId: "w-c" },
          consensusMode: "etcd-consensus",
          clusterId: "cl-c",
          epochId: "ep-c",
          etcdEndpoints: ["127.0.0.1:2379"],
          requireEtcdClusterId: true,
          bootstrapTrustedKeys: [{ witnessId: "w-c", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
        },
        { pool, ownsPool: false, etcdClient: etcd, ownsEtcdClient: false },
      ),
    ).rejects.toThrow();

    // C4: Missing etcd cluster ID when requireEtcdClusterId=true -> ANCHOR_MISMATCH
    etcd.clusterId = undefined;
    const missingRes = await verifier.verify({ clusterId: "cl-c", epochId: "ep-c", requireEtcdClusterId: true });
    expect(missingRes.status).toBe("ANCHOR_MISMATCH");
    expect(missingRes.ready).toBe(false);

    // C5: Malformed etcd cluster ID -> ANCHOR_MISMATCH
    etcd.clusterId = "not-a-uint64";
    const malRes = await verifier.verify({ clusterId: "cl-c", epochId: "ep-c" });
    expect(malRes.status).toBe("ANCHOR_MISMATCH");
    expect(malRes.ready).toBe(false);

    // C6: Anchor / PG disagreement -> ANCHOR_MISMATCH
    etcd.clusterId = "18446744073709551615";
    const anchorPath = getClusterAnchorPath("cl-c");
    const anchorKv = (await etcd.get(anchorPath))!;
    const parsedAnchor = JSON.parse(anchorKv.value);
    parsedAnchor.etcdClusterId = "5555555555555555555";
    await etcd.put(anchorPath, JSON.stringify(parsedAnchor));
    const disagreeRes = await verifier.verify({ clusterId: "cl-c", epochId: "ep-c" });
    expect(disagreeRes.status).toBe("ANCHOR_MISMATCH");
    expect(disagreeRes.ready).toBe(false);

    // C7: Migration 010 rollback drops column cleanly and forward re-applies cleanly
    await pool.query(fs.readFileSync(MIG_010_ROLLBACK_FILE, "utf8"));
    const colGone = await pool.query(
      `SELECT COUNT(*)::INT AS cnt FROM information_schema.columns WHERE table_name = 'witness_raft_state' AND column_name = 'etcd_cluster_id'`,
    );
    expect(colGone.rows[0].cnt).toBe(0);
    await pool.query(fs.readFileSync(MIG_010_FILE, "utf8"));
    const colBack = await pool.query(
      `SELECT COUNT(*)::INT AS cnt FROM information_schema.columns WHERE table_name = 'witness_raft_state' AND column_name = 'etcd_cluster_id'`,
    );
    expect(colBack.rows[0].cnt).toBe(1);
  });

  it("C8-C10 (F-4D1-01/03). Legacy NULL etcd_cluster_id on populated PG row is rejected by default, never backfilled under opt-in, and bound PG rejects missing anchor identity", async () => {
    const { pool } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    etcd.clusterId = "7777777777777777777";
    const s = makeSigner("w-legacy");
    const store = new PostgresConsensusStore({
      pool,
      clusterId: "cl-leg",
      bootstrapTrustedKeys: [{ witnessId: "w-legacy", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
    });
    const writer = new EtcdConsensusLogWriter(etcd, "cl-leg");
    const coord = new ConsensusCoordinator({ clusterId: "cl-leg", etcd, consensusStore: store, writer });

    const trustDigest = computeBootstrapTrustDigest("cl-leg", [
      { witnessId: "w-legacy", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint },
    ]);
    const initMsg = formatEpochInitializeBootstrapMessage("cl-leg", {
      epochId: "ep-leg",
      epochHeight: 1,
      sequenceFloor: 1n,
      issuerWitnessId: "w-legacy",
      issuerPublicKey: s.publicKeyHex,
      issuerKeyFingerprint: s.fingerprint,
      bootstrapTrustDigest: trustDigest,
    });
    const initSig = await s.signer.signManifest(initMsg);
    await coord.proposeAndCommit({
      epochId: "ep-leg",
      epochHeight: 1,
      raftTerm: 1n,
      commandType: "EPOCH_INITIALIZE",
      payload: {
        epochId: "ep-leg",
        epochHeight: 1,
        sequenceFloor: 1n,
        createdSeconds: 1700000000,
        issuerWitnessId: "w-legacy",
        issuerPublicKey: s.publicKeyHex,
        issuerKeyFingerprint: s.fingerprint,
        bootstrapSignatureHex: initSig.signatureHex,
        bootstrapTrustDigest: trustDigest,
      },
      proposalIdentityKey: "init",
    });

    // Simulate pre-Phase 4D populated legacy PG row with NULL etcd_cluster_id
    await pool.query(
      `UPDATE witness_raft_state SET etcd_cluster_id = NULL WHERE cluster_id = 'cl-leg' AND epoch_id = 'ep-leg'`,
    );
    const verifier = new CrossStoreCursorVerifier(pool, etcd);

    // C8a: Default settings reject populated legacy row across verifier, recovery, coordinator, and store
    const defRes = await verifier.verify({ clusterId: "cl-leg", epochId: "ep-leg" });
    expect(defRes.status).toBe("ANCHOR_MISMATCH");
    expect(defRes.ready).toBe(false);

    const recCoord = new CrossStoreRecoveryCoordinator(pool, etcd, store);
    const recRes = await recCoord.recoverAndVerify({ clusterId: "cl-leg", epochId: "ep-leg" });
    expect(recRes.ready).toBe(false);
    expect(recRes.finalStatus).toBe("ANCHOR_MISMATCH");

    // C8b: Ordinary env var WITNESS_ALLOW_LEGACY_PRE_PHASE4D_RECORDS=true has no effect
    const parsedCfg = loadWitnessDaemonConfigFromEnv({
      DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/postgres",
      WITNESS_SIGNER_PROVIDER: "local",
      WITNESS_ALLOW_INSECURE_GRPC: "true",
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_ETCD_ENDPOINTS: "127.0.0.1:2379",
      WITNESS_ALLOW_LEGACY_PRE_PHASE4D_RECORDS: "true",
    });
    expect((parsedCfg as unknown as Record<string, unknown>).allowLegacyPrePhase4DRecords).toBeUndefined();

    // C8c: Direct applyEntry() and ConsensusCoordinator against populated legacy row fail closed without backfill
    const wr2 = await writer.commitEntry({
      epochId: "ep-leg",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      commandType: "POLICY_UPDATE",
      payload: { policyId: "pol-leg", revision: 1, policyHash: "a".repeat(64) },
      proposalId: "prop-leg-2",
      expectedPriorAnchorModRevision: (await etcd.get(getClusterAnchorPath("cl-leg")))!.modRevision,
      etcdClusterId: etcd.clusterId,
    });
    await expect(store.applyEntry(wr2.entry, { etcdClusterId: etcd.clusterId })).rejects.toThrow(
      /Populated legacy witness_raft_state row/i,
    );
    await expect(
      coord.proposeAndCommit({
        epochId: "ep-leg",
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        payload: { policyId: "pol-leg", revision: 1, policyHash: "a".repeat(64) },
        proposalIdentityKey: "pol-leg-coord",
      }),
    ).rejects.toThrow(/LEGACY_ETCD_CLUSTER_ID_MISSING/);
    expect((await store.getRaftState("ep-leg"))?.etcdClusterId).toBeNull();

    // C9: applySnapshotCatchUp() also rejects populated legacy row with NULL etcd_cluster_id
    const legState = await store.recover("ep-leg");
    await expect(
      store.applySnapshotCatchUp(
        {
          snapshotId: "snap-leg-1",
          clusterId: "cl-leg",
          epochId: "ep-leg",
          snapshotIndex: legState.lastAppliedAppIndex,
          snapshotHash: "1".repeat(64),
          chainHeadHash: legState.chainHeadHash,
          etcdRevision: legState.lastPhysicalCursor.etcdRevision,
          subIndex: legState.lastPhysicalCursor.subIndex,
          formatVersion: 3,
          canonicalizationVersion: 2,
          storageBackend: "posix_fs",
          storageUri: "cl-leg/ep-leg/snap-leg-1.snap",
          byteSize: 100n,
          createdAtSeconds: 1700000000,
        },
        legState,
        { etcdClusterId: etcd.clusterId, persistSnapshotRecord: true },
      ),
    ).rejects.toThrow(/Populated legacy witness_raft_state row/i);

    // C10: Bound PG etcd_cluster_id with missing anchor.etcdClusterId -> rejected even if requireEtcdClusterId=false
    await pool.query(
      `UPDATE witness_raft_state SET etcd_cluster_id = '7777777777777777777' WHERE cluster_id = 'cl-leg' AND epoch_id = 'ep-leg'`,
    );
    const anchorPath = getClusterAnchorPath("cl-leg");
    const anchorKv = (await etcd.get(anchorPath))!;
    const parsedAnchor = JSON.parse(anchorKv.value);
    delete parsedAnchor.etcdClusterId;
    await etcd.put(anchorPath, JSON.stringify(parsedAnchor));
    const missingAnchorId = await verifier.verify({
      clusterId: "cl-leg",
      epochId: "ep-leg",
      requireEtcdClusterId: false,
    });
    expect(missingAnchorId.status).toBe("ANCHOR_MISMATCH");
    expect(missingAnchorId.ready).toBe(false);
  });

  it("C11-C14 (F-4D1-B/C). Enforces signed one-time genesis authorization, atomic CAS consumption, replay/restart prevention, and daemon integration", async () => {
    const { pool, databaseUrl } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    const cpDir = makeTempDir("w3u-4d1-gen-");
    const cpProvider = new PosixExternalCheckpointProvider(cpDir);
    const s = makeSigner("w-gen");
    const op = makeSigner("op-gen");
    const bootstrapTrustedKeys = [{ witnessId: "w-gen", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }];
    const operatorTrustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: "op-gen", publicKeyHex: op.publicKeyHex, keyFingerprint: op.fingerprint },
    ];
    const trustDigest = computeBootstrapTrustDigest("cl-gen", bootstrapTrustedKeys);
    const nowSec = Math.floor(Date.now() / 1000);
    const makeAuth = (overrides: Partial<Parameters<typeof signInitialGenesisAuthorizationV1>[0]> = {}) =>
      signInitialGenesisAuthorizationV1(
        {
          authVersion: 1,
          purpose: "INITIAL_GENESIS_V1",
          authId: `auth-${randomUUID()}`,
          clusterId: "cl-gen",
          epochId: "ep-gen",
          etcdClusterId: etcd.clusterId!,
          bootstrapTrustDigest: trustDigest,
          operatorId: "op-gen",
          operatorKeyFingerprint: op.fingerprint,
          issuedAtSeconds: nowSec - 10,
          expiresAtSeconds: nowSec + 3600,
          ...overrides,
        },
        op.signer,
      );

    const verifier = new CrossStoreCursorVerifier(pool, etcd);

    // Reject missing provider or non-durable InMemoryExternalCheckpointProvider
    const nonDurableRes = await verifier.verify({
      clusterId: "cl-gen",
      epochId: "ep-gen",
      checkpointProvider: new InMemoryExternalCheckpointProvider(),
      bootstrapTrustedKeys,
      operatorTrustedKeys,
      initialGenesisAuthorization: await makeAuth(),
    });
    expect(nonDurableRes.status).toBe("OPERATOR_RECONCILIATION_REQUIRED");
    expect(nonDurableRes.ready).toBe(false);

    // Reject wrong etcdClusterId, wrong clusterId, wrong trustDigest, expired, invalid signature
    for (const badAuth of [
      await makeAuth({ etcdClusterId: "1111111111111111111" }),
      await makeAuth({ clusterId: "other-cluster" }),
      await makeAuth({ bootstrapTrustDigest: "f".repeat(64) }),
      await makeAuth({ issuedAtSeconds: nowSec - 100, expiresAtSeconds: nowSec - 1 }),
    ]) {
      const r = await verifier.verify({
        clusterId: "cl-gen",
        epochId: "ep-gen",
        checkpointProvider: cpProvider,
        bootstrapTrustedKeys,
        operatorTrustedKeys,
        initialGenesisAuthorization: badAuth,
      });
      expect(r.status).toBe("OPERATOR_RECONCILIATION_REQUIRED");
      expect(r.ready).toBe(false);
    }
    const tamperedSig = { ...(await makeAuth()), signatureHex: "0".repeat(128) };
    const badSigRes = await verifier.verify({
      clusterId: "cl-gen",
      epochId: "ep-gen",
      checkpointProvider: cpProvider,
      bootstrapTrustedKeys,
      operatorTrustedKeys,
      initialGenesisAuthorization: tamperedSig,
    });
    expect(badSigRes.status).toBe("OPERATOR_RECONCILIATION_REQUIRED");
    expect(badSigRes.ready).toBe(false);

    // Concurrent attempts with the same authorization: only 1 succeeds, 1 fails closed
    const sharedAuth = await makeAuth({ authId: "auth-race-1" });
    const store1 = new PostgresConsensusStore({ pool, clusterId: "cl-gen", bootstrapTrustedKeys });
    const coord1 = new CrossStoreRecoveryCoordinator(pool, etcd, store1);
    const coord2 = new CrossStoreRecoveryCoordinator(pool, etcd, store1);
    const [r1, r2] = await Promise.all([
      coord1.recoverAndVerify({
        clusterId: "cl-gen",
        epochId: "ep-gen",
        checkpointProvider: cpProvider,
        bootstrapTrustedKeys,
        operatorTrustedKeys,
        initialGenesisAuthorization: sharedAuth,
      }),
      coord2.recoverAndVerify({
        clusterId: "cl-gen",
        epochId: "ep-gen",
        checkpointProvider: cpProvider,
        bootstrapTrustedKeys,
        operatorTrustedKeys,
        initialGenesisAuthorization: sharedAuth,
      }),
    ]);
    expect([r1.ready, r2.ready].filter(Boolean)).toHaveLength(1);
    expect([r1.ready, r2.ready].filter((x) => !x)).toHaveLength(1);

    // Simulated restart with fresh PosixExternalCheckpointProvider cannot replay consumed auth
    const cpProviderRestart = new PosixExternalCheckpointProvider(cpDir);
    await expect(
      startWitnessDaemon(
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
          signerConfig: { provider: "local", witnessId: "w-gen" },
          consensusMode: "etcd-consensus",
          clusterId: "cl-gen",
          epochId: "ep-gen",
          etcdEndpoints: ["127.0.0.1:2379"],
          bootstrapTrustedKeys,
          operatorTrustedKeys,
          initialGenesisAuthorization: sharedAuth,
        },
        { pool, ownsPool: false, etcdClient: etcd, ownsEtcdClient: false, checkpointProvider: cpProviderRestart },
      ),
    ).rejects.toThrow();

    // Fresh cluster daemon startup with valid signed genesis authorization succeeds end-to-end
    const { pool: pool2, databaseUrl: dbUrl2 } = await createDisposableDb();
    const cpDir2 = makeTempDir("w3u-4d1-gen2-");
    const cpProvider2 = new PosixExternalCheckpointProvider(cpDir2);
    const trustDigest2 = computeBootstrapTrustDigest("cl-gen2", bootstrapTrustedKeys);
    const auth2 = await makeAuth({
      authId: "auth-daemon-ok",
      clusterId: "cl-gen2",
      epochId: "ep-gen2",
      bootstrapTrustDigest: trustDigest2,
    });
    const daemon = await startWitnessDaemon(
      {
        databaseUrl: dbUrl2,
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
        signerConfig: { provider: "local", witnessId: "w-gen" },
        consensusMode: "etcd-consensus",
        clusterId: "cl-gen2",
        epochId: "ep-gen2",
        etcdEndpoints: ["127.0.0.1:2379"],
        bootstrapTrustedKeys,
        operatorTrustedKeys,
        initialGenesisAuthorization: auth2,
      },
      { pool: pool2, ownsPool: false, etcdClient: new InMemoryEtcdAdapter(), ownsEtcdClient: false, checkpointProvider: cpProvider2 },
    );
    await daemon.shutdown("TEST_DONE");
  });

  it("C15 (F-4D1-S3-RACE). S3ExternalCheckpointProvider enforces single-object atomic genesis/checkpoint CAS, ETag checks, and timeout reread recovery", async () => {
    const objects = new Map<string, { body: Buffer; eTag: string }>();
    let seq = 0;
    const mockS3: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag(key: string) {
        const obj = objects.get(key);
        return obj ? { body: Buffer.from(obj.body), eTag: obj.eTag } : null;
      },
      async putObjectConditional(params) {
        const existing = objects.get(params.key);
        if (params.ifNoneMatch === "*" && existing) return { statusCode: 412 };
        if (params.ifMatch !== undefined && (!existing || existing.eTag !== params.ifMatch)) return { statusCode: 412 };
        const eTag = `"s3-etag-${++seq}"`;
        objects.set(params.key, { body: Buffer.from(params.body), eTag });
        return { statusCode: 200, eTag };
      },
    };

    const s3A = new S3ExternalCheckpointProvider(mockS3);
    const s3B = new S3ExternalCheckpointProvider(mockS3);
    const baseRecord = (authId: string) => ({
      authId,
      clusterId: "cl-s3-race",
      epochId: "ep-1",
      etcdClusterId: "9876543210123456789",
      bootstrapTrustDigest: "a".repeat(64),
      operatorId: "op-1",
      operatorKeyFingerprint: "b".repeat(64),
      consumedAtSeconds: 1700000000,
    });

    // Concurrent genesis consumption with DIFFERENT authIds -> only 1 succeeds, single S3 key created
    const diffRace = await Promise.allSettled([
      s3A.consumeGenesisAuthorization(baseRecord("auth-diff-1")),
      s3B.consumeGenesisAuthorization(baseRecord("auth-diff-2")),
    ]);
    expect(diffRace.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(diffRace.filter((r) => r.status === "rejected")).toHaveLength(1);
    expect(objects.size).toBe(1);
    expect(await new S3ExternalCheckpointProvider(mockS3).isGenesisAuthorizationConsumed("cl-s3-race")).toBe(true);

    // Subsequent checkpoint advancement preserves genesis state and requires valid ETag
    const signer = makeSigner("w-s3-race");
    const cp1 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-s3-race",
        minEpochId: "ep-1",
        minEpochHeight: 1,
        minAppLogIndex: "1",
        minChainHeadHash: "c".repeat(64),
        minConsensusEntryHash: "d".repeat(64),
        manifestDigest: "e".repeat(64),
        signerWitnessId: "w-s3-race",
        signerKeyFingerprint: signer.fingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000010,
      },
      signer.signer,
    );
    const adv1 = await s3A.advanceCheckpoint({ nextCheckpoint: cp1, expectedPrior: null });
    expect(adv1.advanced).toBe(true);
    expect(objects.size).toBe(1);
    expect((await s3B.getCheckpoint("cl-s3-race"))?.minAppLogIndex).toBe("1");

    // Concurrent race between advanceCheckpoint (reading null before write) and consumeGenesisAuthorization on a fresh cluster
    let releaseAdvRead!: () => void;
    const advReadDone = new Promise<void>((resolve) => {
      releaseAdvRead = resolve;
    });
    let releaseAdvPut!: () => void;
    const genWritten = new Promise<void>((resolve) => {
      releaseAdvPut = resolve;
    });
    const barrierAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag(k) {
        const r = await mockS3.getObjectWithETag(k);
        if (k.includes("cl-s3-cp-race")) releaseAdvRead();
        return r;
      },
      async putObjectConditional(p) {
        if (p.key.includes("cl-s3-cp-race") && p.body.toString("utf8").includes('"CHECKPOINT"')) {
          await genWritten;
        }
        return mockS3.putObjectConditional(p);
      },
    };
    const cpFresh = await signExternalCheckpointV1({ ...cp1, clusterId: "cl-s3-cp-race" }, signer.signer);
    const s3BarrierB = new S3ExternalCheckpointProvider(barrierAdapter);
    const advPromise = s3BarrierB.advanceCheckpoint({ nextCheckpoint: cpFresh, expectedPrior: null });
    await advReadDone;
    const genPromise = s3A
      .consumeGenesisAuthorization({ ...baseRecord("auth-mix-1"), clusterId: "cl-s3-cp-race" })
      .finally(() => releaseAdvPut());
    const mixRace = await Promise.allSettled([genPromise, advPromise]);
    expect(mixRace.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(mixRace.filter((r) => r.status === "rejected")).toHaveLength(1);

    // Timeout after conditional write where object actually committed -> reread reconciles idempotently
    const timeoutCommittedAdapter: S3ConditionalCheckpointAdapter = {
      getObjectWithETag: (k) => mockS3.getObjectWithETag(k),
      async putObjectConditional(p) {
        await mockS3.putObjectConditional(p);
        throw new Error("Simulated socket timeout after S3 commit");
      },
    };
    const s3TimeoutOk = new S3ExternalCheckpointProvider(timeoutCommittedAdapter);
    await expect(
      s3TimeoutOk.consumeGenesisAuthorization({ ...baseRecord("auth-to-1"), clusterId: "cl-s3-to-ok" }),
    ).resolves.toBeUndefined();

    // Timeout after conditional write where object did NOT commit -> fails closed
    const timeoutLostAdapter: S3ConditionalCheckpointAdapter = {
      getObjectWithETag: (k) => mockS3.getObjectWithETag(k),
      async putObjectConditional() {
        throw new Error("Simulated network failure before S3 commit");
      },
    };
    const s3TimeoutLost = new S3ExternalCheckpointProvider(timeoutLostAdapter);
    await expect(
      s3TimeoutLost.consumeGenesisAuthorization({ ...baseRecord("auth-to-2"), clusterId: "cl-s3-to-lost" }),
    ).rejects.toThrow(/Ambiguous S3 genesis authorization write failed/i);

    // Empty ETag on existing GENESIS_CONSUMED state fails closed on advanceCheckpoint
    const emptyEtagAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag(k) {
        const res = await mockS3.getObjectWithETag(k);
        return res ? { body: res.body, eTag: "" } : null;
      },
      putObjectConditional: (p) => mockS3.putObjectConditional(p),
    };
    await expect(
      new S3ExternalCheckpointProvider(emptyEtagAdapter).advanceCheckpoint({
        nextCheckpoint: await signExternalCheckpointV1({ ...cp1, clusterId: "cl-s3-to-ok" }, signer.signer),
        expectedPrior: null,
      }),
    ).rejects.toThrow(/Missing or malformed S3 ETag/i);
  });

  it("C16 (F-4D1-AUTH-VAL). Enforces clock-skew bounds and strict OperatorTrustedKeyEntry validation", async () => {
    const op = makeSigner("op-val");
    const opKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: "op-val", publicKeyHex: op.publicKeyHex, keyFingerprint: op.fingerprint },
    ];
    const nowSec = 1700000000;
    const baseUnsigned = {
      authVersion: 1 as const,
      purpose: "INITIAL_GENESIS_V1" as const,
      authId: "auth-val-1",
      clusterId: "cl-val",
      epochId: "ep-val",
      etcdClusterId: "9876543210123456789",
      bootstrapTrustDigest: "a".repeat(64),
      operatorId: "op-val",
      operatorKeyFingerprint: op.fingerprint,
      issuedAtSeconds: nowSec + 200,
      expiresAtSeconds: nowSec + 3600,
    };

    // Within 300s clock skew -> accepted
    const authWithinSkew = await signInitialGenesisAuthorizationV1(baseUnsigned, op.signer);
    expect(() =>
      verifyInitialGenesisAuthorizationV1({
        authorization: authWithinSkew,
        operatorTrustedKeys: opKeys,
        expectedClusterId: "cl-val",
        expectedEpochId: "ep-val",
        expectedEtcdClusterId: "9876543210123456789",
        expectedBootstrapTrustDigest: "a".repeat(64),
        nowSeconds: nowSec,
      }),
    ).not.toThrow();

    // Beyond 300s clock skew -> rejected (GENESIS_AUTH_FUTURE_ISSUED)
    const authBeyondSkew = await signInitialGenesisAuthorizationV1(
      { ...baseUnsigned, issuedAtSeconds: nowSec + 301 },
      op.signer,
    );
    expect(() =>
      verifyInitialGenesisAuthorizationV1({
        authorization: authBeyondSkew,
        operatorTrustedKeys: opKeys,
        expectedClusterId: "cl-val",
        expectedEpochId: "ep-val",
        expectedEtcdClusterId: "9876543210123456789",
        expectedBootstrapTrustDigest: "a".repeat(64),
        nowSeconds: nowSec,
      }),
    ).toThrow(/clock skew/i);

    // Malformed / wrong-fingerprint / duplicate / bad-key-length operator trust entries rejected
    expect(() => validateOperatorTrustedKeys([])).toThrow(/non-empty array/i);
    expect(() =>
      validateOperatorTrustedKeys([{ operatorId: "op-1", publicKeyHex: "abcd", keyFingerprint: op.fingerprint }]),
    ).toThrow(/64-character hex/i);
    expect(() =>
      validateOperatorTrustedKeys([{ operatorId: "op-1", publicKeyHex: op.publicKeyHex, keyFingerprint: "f".repeat(64) }]),
    ).toThrow(/does not match publicKeyHex/i);
    expect(() =>
      validateOperatorTrustedKeys([
        { operatorId: "op-dup", publicKeyHex: op.publicKeyHex, keyFingerprint: op.fingerprint },
        { operatorId: "op-dup", publicKeyHex: op.publicKeyHex, keyFingerprint: op.fingerprint },
      ]),
    ).toThrow(/Duplicate operatorId/i);
    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/postgres",
        WITNESS_SIGNER_PROVIDER: "local",
        WITNESS_ALLOW_INSECURE_GRPC: "true",
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_ETCD_ENDPOINTS: "127.0.0.1:2379",
        WITNESS_OPERATOR_TRUSTED_KEYS: JSON.stringify([
          { operatorId: "op-bad", publicKeyHex: op.publicKeyHex, keyFingerprint: "0".repeat(64) },
        ]),
      }),
    ).toThrow(/does not match publicKeyHex/i);
  });

  it("C17 (F-4D1-TEST-GAPS). Daemon startup rejects missing genesis auth, invalid operator trust, expired auth, and populated legacy PG row", async () => {
    const { pool, databaseUrl } = await createDisposableDb();
    const etcd = new InMemoryEtcdAdapter();
    const cpDir = makeTempDir("w3u-4d1-c17-");
    const cpProvider = new PosixExternalCheckpointProvider(cpDir);
    const s = makeSigner("w-c17");
    const op = makeSigner("op-c17");
    const bootstrapTrustedKeys = [{ witnessId: "w-c17", publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }];
    const operatorTrustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: "op-c17", publicKeyHex: op.publicKeyHex, keyFingerprint: op.fingerprint },
    ];
    const baseCfg = {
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
      signerConfig: { provider: "local" as const, witnessId: "w-c17" },
      consensusMode: "etcd-consensus" as const,
      clusterId: "cl-c17",
      epochId: "ep-c17",
      etcdEndpoints: ["127.0.0.1:2379"],
      bootstrapTrustedKeys,
      operatorTrustedKeys,
    };

    // Both trust roots present, no initialGenesisAuthorization -> rejected
    await expect(
      startWitnessDaemon(baseCfg, { pool, ownsPool: false, etcdClient: etcd, ownsEtcdClient: false, checkpointProvider: cpProvider }),
    ).rejects.toThrow();

    // Invalid operatorTrustedKeys -> rejected
    await expect(
      startWitnessDaemon(
        {
          ...baseCfg,
          operatorTrustedKeys: [{ operatorId: "op-bad", publicKeyHex: op.publicKeyHex, keyFingerprint: "0".repeat(64) }],
        },
        { pool, ownsPool: false, etcdClient: etcd, ownsEtcdClient: false, checkpointProvider: cpProvider },
      ),
    ).rejects.toThrow(/does not match publicKeyHex/i);

    // Expired initialGenesisAuthorization -> rejected
    const nowSec = Math.floor(Date.now() / 1000);
    const expiredAuth = await signInitialGenesisAuthorizationV1(
      {
        authVersion: 1,
        purpose: "INITIAL_GENESIS_V1",
        authId: "auth-c17-exp",
        clusterId: "cl-c17",
        epochId: "ep-c17",
        etcdClusterId: etcd.clusterId!,
        bootstrapTrustDigest: computeBootstrapTrustDigest("cl-c17", bootstrapTrustedKeys),
        operatorId: "op-c17",
        operatorKeyFingerprint: op.fingerprint,
        issuedAtSeconds: nowSec - 100,
        expiresAtSeconds: nowSec - 10,
      },
      op.signer,
    );
    await expect(
      startWitnessDaemon(
        { ...baseCfg, initialGenesisAuthorization: expiredAuth },
        { pool, ownsPool: false, etcdClient: etcd, ownsEtcdClient: false, checkpointProvider: cpProvider },
      ),
    ).rejects.toThrow();

    // Populated legacy PG row (last_applied_index > 0, etcd_cluster_id IS NULL) -> rejected through startWitnessDaemon
    await pool.query(
      `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_consecutive_persisted_index, last_applied_etcd_revision, etcd_cluster_id)
       VALUES ('cl-c17', 'ep-c17', 2, 2, 5, NULL)`,
    );
    await expect(
      startWitnessDaemon(baseCfg, { pool, ownsPool: false, etcdClient: etcd, ownsEtcdClient: false, checkpointProvider: cpProvider }),
    ).rejects.toThrow();
  });
});
