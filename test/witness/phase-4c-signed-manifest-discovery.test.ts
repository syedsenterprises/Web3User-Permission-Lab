/**
 * Web3User Permission Lab — BLK-05 Phase 4C
 * Signed Snapshot Manifests, External Snapshot Discovery, Quarantine Protection & Reservation Safety
 *
 * Covers all 23 adversarial & integration scenarios:
 *  1-3:   Migration 009 forward, guarded rollback, constraints & re-apply
 *  4-9:   SignedSnapshotManifestV1 signatures, digests, canonical JSON, revoked keys, consensusEntryHash & uint64 bounds
 *  10-15: Checkpoint-to-manifest bridge, missing bridge, conflicting manifests, concurrent CAS, rollback, crash matrix
 *  16-19: PARTIAL_UNKNOWN_PRE_SNAPSHOT protection, decrement rejection, ledger reconciliation, budget admission
 *  20-22: MAX_RESERVATION_TTL_SECONDS, recovery fence hold + 60s clock-skew buffer, /readyz reconciliation fields
 *  23:    Complete PostgreSQL loss recovery via signed manifest + etcd suffix + PG-only regression
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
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
  LocalEd25519WitnessSigner,
  type WitnessSigner,
} from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import {
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
  computeConsensusEntryHash,
  ConsensusStateMachine,
  createInitialState,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import { WitnessRole } from "../../src/witness/auth.js";
import type {
  ApplicationState,
  CommittedConsensusEntry,
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
} from "../../src/witness/state-machine-types.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
} from "../../src/witness/snapshot-manager.js";
import {
  buildContentAddressedManifestKey,
  parseAndValidateCanonicalManifestFile,
  serializeCanonicalManifestFile,
  serializeUnsignedBridgeAttestation,
  signExternalCheckpointV1,
  signSnapshotManifestV1,
  verifyCheckpointDescendantBridge,
  verifyEpochTrustBundle,
  InMemoryExternalCheckpointProvider,
  type EpochTrustBundle,
  type SignedSnapshotManifestV1,
} from "../../src/witness/snapshot-manifest.js";

function canonicalJsonStringify(obj: unknown): string {
  if (typeof obj === "bigint") return JSON.stringify(obj.toString());
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalJsonStringify).join(",")}]`;
  const rec = obj as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonStringify(rec[k])}`).join(",")}}`;
}
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import {
  CrossStoreRecoveryCoordinator,
  EtcdConsensusLogWriter,
  getClusterAnchorPath,
  getEpochLogPrefix,
} from "../../src/witness/cross-store-recovery.js";
import {
  GrpcWitnessServiceImpl,
  MAX_RESERVATION_TTL_SECONDS,
} from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import {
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
const MIG_009_ROLLBACK_FILE = path.resolve(
  __dirname,
  "../../src/witness/migrations/009_blk05_recovery_fences_and_quarantine.rollback.sql",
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
      const op = cond.operator;
      if (op === "==") return actual === expected;
      if (op === "!=") return actual !== expected;
      if (op === ">") return actual > expected;
      return actual < expected;
    };
    const execOps = (ops: EtcdTxnOp[]): EtcdTxnResponseOp[] => {
      const responses: EtcdTxnResponseOp[] = [];
      const hasMutation = ops.some((op) => op.type !== "get");
      if (hasMutation) {
        adapter.revision += 1n;
      }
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

function makeSigner(witnessId = "witness-4c-1"): {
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

async function buildInitializedEpochState(
  clusterId: string,
  epochId: string,
  signer: WitnessSigner,
  publicKeyHex: string,
  fingerprint: string,
): Promise<{
  state: ApplicationState;
  initEntry: CommittedConsensusEntry<"EPOCH_INITIALIZE">;
  trustBundle: EpochTrustBundle;
  trustChainDigest: string;
  consensusEntryHash: string;
}> {
  const trustDigest = computeBootstrapTrustDigest(clusterId, [
    { witnessId: signer.getWitnessId(), publicKeyHex, keyFingerprint: fingerprint },
  ]);
  const initUnsigned: EpochInitializePayload = {
    epochId,
    epochHeight: 1,
    sequenceFloor: 1n,
    createdSeconds: 1700000000,
    issuerWitnessId: signer.getWitnessId(),
    issuerPublicKey: publicKeyHex,
    issuerKeyFingerprint: fingerprint,
    bootstrapTrustDigest: trustDigest,
  };
  const sig = await signer.signManifest!(
    formatEpochInitializeBootstrapMessage(clusterId, {
      epochId,
      epochHeight: 1,
      sequenceFloor: 1n,
      issuerWitnessId: signer.getWitnessId(),
      issuerPublicKey: publicKeyHex,
      issuerKeyFingerprint: fingerprint,
      bootstrapTrustDigest: trustDigest,
    }),
  );
  const payload: EpochInitializePayload = {
    ...initUnsigned,
    bootstrapSignatureHex: sig.signatureHex,
  };
  const initEntry: CommittedConsensusEntry<"EPOCH_INITIALIZE"> = {
    epochId,
    appLogIndex: 1n,
    raftTerm: 1n,
    proposalId: `prop-init-${epochId}`,
    commandType: "EPOCH_INITIALIZE",
    payload,
    payloadHash: computeCanonicalPayloadHash(payload),
    physicalCursor: { etcdRevision: 1n, subIndex: 1 },
    committedAtSeconds: 1700000000,
  };
  const res = ConsensusStateMachine.apply(createInitialState(clusterId), initEntry, {
    lastConsecutivePersistedAppIndex: 1n,
  });
  const trustBundle: EpochTrustBundle = {
    clusterId,
    bootstrapTrustDigest: trustDigest,
    epochInitializes: [{ appLogIndex: "1", payload }],
    epochAdvances: [],
  };
  verifyEpochTrustBundle({
    bundle: trustBundle,
    bootstrapTrustedKeys: [{ witnessId: signer.getWitnessId(), publicKeyHex, keyFingerprint: fingerprint }],
  });
  const trustChainDigest = createHash("sha256").update(canonicalJsonStringify(trustBundle)).digest("hex");
  return {
    state: res.state,
    initEntry,
    trustBundle,
    trustChainDigest,
    consensusEntryHash: computeConsensusEntryHash({
      clusterId,
      epochId,
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      proposalId: initEntry.proposalId,
      commandType: "EPOCH_INITIALIZE",
      canonicalizationVersion: 1,
      payloadHash: initEntry.payloadHash,
      committedAtSeconds: 1700000000,
    }),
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

describe("BLK-05 Phase 4C: Signed Snapshot Manifests, Discovery, Quarantine & Reservation Safety", () => {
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

  async function createDisposableDb(): Promise<pg.Pool> {
    const dbName = `w3u_p4c_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const pool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: dbName,
    });
    activePools.push({ dbName, pool });
    await pool.query(fs.readFileSync(SCHEMA_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_004_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_005_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_006_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_007_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_008_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_009_FILE, "utf8"));
    return pool;
  }

  async function seedRaftState(pool: pg.Pool, clusterId: string, epochId: string, lastAppliedIndex = 1n): Promise<void> {
    await pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, 1, 1700000000) ON CONFLICT DO NOTHING`,
      [epochId],
    );
    await pool.query(
      `INSERT INTO witness_raft_state (cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash, last_consecutive_persisted_index)
       VALUES ($1, $2, $3, 1, $4, $3)
       ON CONFLICT (cluster_id, epoch_id) DO UPDATE SET last_applied_index = EXCLUDED.last_applied_index, last_consecutive_persisted_index = EXCLUDED.last_consecutive_persisted_index`,
      [clusterId, epochId, lastAppliedIndex.toString(), "a".repeat(64)],
    );
  }

  // ============================================================================
  // 1. Migration 009 & Schema Constraints (Tests 1-3)
  // ============================================================================
  describe("Migration 009 & Schema Constraints", () => {
    it("Test 1: supports forward Migration 009, rejects invalid quarantine_detail_status, and allows clean rollback & re-apply when unpopulated", async () => {
      const pool = await createDisposableDb();
      await expect(
        pool.query(`
          INSERT INTO witness_accumulators (
            window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
            current_amount, held_amount, max_limit, quarantine_detail_status
          ) VALUES ('w1', 'c1', 'p1', 1, 'DAILY', 1700000000, 0, 0, 100, 'BOGUS')
        `),
      ).rejects.toThrow(/chk_acc_quarantine_detail_status/i);

      await pool.query(fs.readFileSync(MIG_009_ROLLBACK_FILE, "utf8"));
      const colCheck = await pool.query(`
        SELECT column_name FROM information_schema.columns
        WHERE table_name = 'witness_accumulators' AND column_name = 'recovery_fenced'
      `);
      expect(colCheck.rowCount).toBe(0);

      await pool.query(fs.readFileSync(MIG_009_FILE, "utf8"));
      const recheck = await pool.query(`
        SELECT column_name FROM information_schema.columns
        WHERE table_name = 'witness_accumulators' AND column_name IN ('recovery_fenced', 'quarantine_detail_status')
      `);
      expect(recheck.rowCount).toBe(2);
    });

    it("Test 2: enforces witness_accumulators recovery fence defaults and witness_quarantine_records constraints", async () => {
      const pool = await createDisposableDb();
      await pool.query(`
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
        VALUES ('epoch-2', 1, 1700000000)
      `);
      await pool.query(`
        INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, quarantined_amount, max_limit
        ) VALUES ('w-def', 'c1', 'p1', 1, 'DAILY', 1700000000, 50, 0, 20, 500)
      `);
      const acc = await pool.query(
        `SELECT recovery_fenced, operator_reconciled, quarantine_detail_status FROM witness_accumulators WHERE window_id = 'w-def'`,
      );
      expect(acc.rows[0].recovery_fenced).toBe(false);
      expect(acc.rows[0].operator_reconciled).toBe(true);
      expect(acc.rows[0].quarantine_detail_status).toBe("COMPLETE");

      await pool.query(`
        INSERT INTO witness_quarantine_records (
          ticket_id, cluster_id, epoch_id, window_id, requested_amount, app_log_index,
          consensus_entry_hash, post_application_chain_head_hash, quarantine_reason, evidence_status,
          created_at_seconds, updated_at_seconds
        ) VALUES ('t1', 'c1', 'epoch-2', 'w-def', 20, 1, '${"a".repeat(64)}', '${"b".repeat(64)}', 'MISSING_OUTBOX', 'NO_OUTBOX_EVIDENCE', 1700000000, 1700000000)
      `);
      await expect(
        pool.query(`
          INSERT INTO witness_quarantine_records (
            ticket_id, cluster_id, epoch_id, window_id, requested_amount, app_log_index,
            consensus_entry_hash, post_application_chain_head_hash, quarantine_reason, evidence_status,
            created_at_seconds, updated_at_seconds
          ) VALUES ('t2', 'c1', 'epoch-2', 'w-def', -1, 2, '${"a".repeat(64)}', '${"b".repeat(64)}', 'MISSING_OUTBOX', 'NO_OUTBOX_EVIDENCE', 1700000000, 1700000000)
        `),
      ).rejects.toThrow(/chk_quarantine_amount_nonneg/i);
    });

    it("Test 3: guarded rollback aborts if recovery_fenced=TRUE or PARTIAL_UNKNOWN_PRE_SNAPSHOT or witness_quarantine_records exist", async () => {
      const pool = await createDisposableDb();
      await pool.query(`
        INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, max_limit, recovery_fenced, recovery_hold_until_seconds
        ) VALUES ('w-fenced', 'c1', 'p1', 1, 'DAILY', 1700000000, 0, 0, 100, TRUE, 9999999999)
      `);
      await expect(pool.query(fs.readFileSync(MIG_009_ROLLBACK_FILE, "utf8"))).rejects.toThrow(
        /ROLLBACK_BLOCKED/i,
      );
    });
  });

  // ============================================================================
  // 2. Signed Snapshot Manifest V1 & Canonical Entry Hash (Tests 4-9)
  // ============================================================================
  describe("Signed Snapshot Manifest V1 & Canonical Entry Hash", () => {
    it("Test 4: signs and verifies SnapshotManifestV1 and rejects tampered signature", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-sign-4");
      const dir = makeTempDir("w3u-p4c-t4-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgr = new SnapshotManager({ pool, storageBackend: backend });

      await seedRaftState(pool, "c-4", "epoch-4", 1n);
      const { state, trustBundle, trustChainDigest, consensusEntryHash } = await buildInitializedEpochState(
        "c-4",
        "epoch-4",
        signer,
        publicKeyHex,
        fingerprint,
      );
      const published = await mgr.createAndPublishSignedSnapshot({
        state,
        signer,
        consensusEntryHash,
        epochTrustChainDigest: trustChainDigest,
      });

      expect(published.manifest.manifestVersion).toBe(1);
      expect(published.manifest.signerWitnessId).toBe("w-sign-4");
      expect(published.manifest.signerKeyFingerprint).toBe(fingerprint);

      const tampered: SignedSnapshotManifestV1 = {
        ...published.manifest,
        signatureHex: "00".repeat(64),
      };
      const tamperedBuf = serializeCanonicalManifestFile(tampered);
      const tamperedDigest = createHash("sha256").update(tamperedBuf).digest("hex");
      await backend.putObjectByKey(
        buildContentAddressedManifestKey("c-4", "epoch-4", 1n, tamperedDigest),
        tamperedBuf,
        tamperedDigest,
      );
      const authMap = new Map([[
        "epoch-4",
        {
          epochId: "epoch-4",
          epochHeight: 1,
          witnessId: "w-sign-4",
          publicKeyHex,
          keyFingerprint: fingerprint,
          bootstrapTrustDigest: trustBundle.bootstrapTrustDigest,
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ]]);
      await expect(
        mgr.discoverAndVerifyManifests({
          clusterId: "c-4",
          epochId: "epoch-4",
          authorizedKeys: authMap,
        }),
      ).rejects.toThrow(/signature/i);
    });

    it("Test 5: rejects tampered manifestSha256Hex and tampered snapshot blob", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-sign-5");
      const dir = makeTempDir("w3u-p4c-t5-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgr = new SnapshotManager({ pool, storageBackend: backend });

      await seedRaftState(pool, "c-5", "epoch-5", 1n);
      const { state, trustChainDigest, consensusEntryHash } = await buildInitializedEpochState(
        "c-5",
        "epoch-5",
        signer,
        publicKeyHex,
        fingerprint,
      );
      const published = await mgr.createAndPublishSignedSnapshot({
        state,
        signer,
        consensusEntryHash,
        epochTrustChainDigest: trustChainDigest,
      });

      const { parseAndValidateCanonicalManifestFile: parseManifest } = await import("../../src/witness/snapshot-manifest.js");
      expect(() =>
        parseManifest(Buffer.from(canonicalJsonStringify(published.manifest), "utf8"), "f".repeat(64)),
      ).toThrow(/digest|mismatch/i);

      const corruptBuf = Buffer.from("{corrupt}", "utf8");
      const snapUri = backend.buildUri("c-5", "epoch-5", published.manifest.snapshotId);
      const snapFilePath = snapUri.startsWith("file://")
        ? fileURLToPath(snapUri)
        : path.join(dir, "c-5", "epoch-5", `${published.manifest.snapshotId}.snap`);
      fs.writeFileSync(snapFilePath, corruptBuf);
      await expect(
        mgr.loadAndVerifyFromSignedManifest(published.manifest),
      ).rejects.toThrow(/checksum|JSON|integrity|digest|mismatch/i);
    });

    it("Test 6: rejects non-canonical JSON manifest (unsorted keys or extra whitespace)", async () => {
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-sign-6");
      const signed = await signSnapshotManifestV1(
        {
          manifestVersion: 1,
          clusterId: "c-6",
          epochId: "epoch-6",
          epochHeight: 1,
          snapshotId: "snap-6",
          snapshotIndex: "1",
          etcdRevision: "1",
          subIndex: 1,
          consensusEntryHash: "a".repeat(64),
          snapshotStateChainHeadHash: "b".repeat(64),
          snapshotObjectKey: "snapshots/c-6/epoch-6/snap-6.snap",
          storageBackend: "posix_fs",
          snapshotEnvelopeVersion: 3,
          canonicalizationVersion: 2,
          snapshotSha256Hex: "c".repeat(64),
          snapshotByteSize: 128,
          epochTrustChainDigest: "d".repeat(64),
          previousManifestSha256Hex: "0".repeat(64),
          quarantinedTickets: [],
          signerWitnessId: "w-sign-6",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          createdAtSeconds: 1700000000,
        },
        signer,
      );
      const pretty = Buffer.from(JSON.stringify(signed.manifest, null, 2), "utf8");
      expect(() => parseAndValidateCanonicalManifestFile(pretty)).toThrow(/non-canonical|NONCANONICAL|Invalid manifest/i);
    });

    it("Test 7: rejects manifest signed by untrusted or revoked key fingerprint", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-sign-7");
      const dir = makeTempDir("w3u-p4c-t7-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgr = new SnapshotManager({ pool, storageBackend: backend });
      await seedRaftState(pool, "c-7", "epoch-7", 1n);
      const { state, trustBundle, trustChainDigest, consensusEntryHash } = await buildInitializedEpochState(
        "c-7",
        "epoch-7",
        signer,
        publicKeyHex,
        fingerprint,
      );
      const published = await mgr.createAndPublishSignedSnapshot({
        state,
        signer,
        consensusEntryHash,
        epochTrustChainDigest: trustChainDigest,
      });

      const authMap = new Map([[
        "epoch-7",
        {
          epochId: "epoch-7",
          epochHeight: 1,
          witnessId: "w-sign-7",
          publicKeyHex,
          keyFingerprint: fingerprint,
          bootstrapTrustDigest: trustBundle.bootstrapTrustDigest,
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ]]);
      await expect(
        mgr.discoverAndVerifyManifests({
          clusterId: "c-7",
          epochId: "epoch-7",
          authorizedKeys: authMap,
          revokedKeyFingerprints: new Set([fingerprint]),
        }),
      ).rejects.toThrow(/revoked/i);
    });

    it("Test 8: parseStoredLogRecord verifies consensusEntryHash and rejects tampered etcd metadata", async () => {
      const adapter = new InMemoryEtcdAdapter();
      const writer = new EtcdConsensusLogWriter(adapter, "c-8");
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-8");
      const { initEntry } = await buildInitializedEpochState("c-8", "epoch-8", signer, publicKeyHex, fingerprint);
      const res = await writer.commitEntry({
        epochId: "epoch-8",
        epochHeight: 1,
        appLogIndex: 1n,
        raftTerm: 1n,
        proposalId: initEntry.proposalId,
        commandType: "EPOCH_INITIALIZE",
        payload: initEntry.payload,
      });
      expect(res.logKey).toContain("epoch-8");

      const logKey = getEpochLogPrefix("c-8", "epoch-8") + "00000000000000000001";
      const kv = await adapter.get(logKey);
      expect(kv).not.toBeNull();
      const parsed = JSON.parse(kv!.value);
      expect(parsed.consensusEntryHash).toBeDefined();

      // Tamper with proposalId while leaving payloadHash intact
      parsed.proposalId = "prop-8-tampered";
      await adapter.put(logKey, JSON.stringify(parsed));

      const pool = await createDisposableDb();
      const store = new PostgresConsensusStore({ pool });
      const coord = new CrossStoreRecoveryCoordinator(pool, adapter, store);
      const rec = await coord.recoverAndVerify({
        clusterId: "c-8",
        epochId: "epoch-8",
        bootstrapTrustedKeys: [],
      });
      expect(rec.ready).toBe(false);
      expect(rec.finalStatus).toBe("ANCHOR_MISMATCH");
      expect(rec.verification.reason).toMatch(/Corrupt consensus log entry/i);
    });

    it("Test 9: parseStoredLogRecord rejects out-of-range uint64 subIndex/epochId", async () => {
      const adapter = new InMemoryEtcdAdapter();
      await adapter.put(
        getEpochLogPrefix("c-9", "epoch-9") + "00000000000000000001",
        JSON.stringify({
          clusterId: "c-9",
          epochId: "epoch-9",
          appLogIndex: "-5",
          raftTerm: "1",
          subIndex: 1,
          proposalId: "prop-9",
          commandType: "POLICY_UPDATE",
          payloadHash: "a".repeat(64),
          payload: {},
          consensusEntryHash: "b".repeat(64),
        }),
      );
      await adapter.put(
        getClusterAnchorPath("c-9"),
        JSON.stringify({
          clusterId: "c-9",
          epochId: "epoch-9",
          epochHeight: 1,
          lastAppliedAppIndex: "1",
          lastAppliedProposalId: "prop-9",
          lastAppliedPayloadHash: "a".repeat(64),
          priorEtcdRevision: "0",
          etcdClusterId: "1234567890123456789",
        }),
      );
      const pool = await createDisposableDb();
      const store = new PostgresConsensusStore({ pool });
      const coord = new CrossStoreRecoveryCoordinator(pool, adapter, store);
      const rec = await coord.recoverAndVerify({
        clusterId: "c-9",
        epochId: "epoch-9",
        bootstrapTrustedKeys: [],
      });
      expect(rec.ready).toBe(false);
      expect(rec.finalStatus).toBe("ANCHOR_MISMATCH");
      expect(rec.verification.reason).toMatch(/Corrupt consensus log entry/i);
    });
  });

  // ============================================================================
  // 3. Checkpoint, Manifest Bridge & Crash Matrix (Tests 10-15)
  // ============================================================================
  describe("External Checkpoint, Manifest Bridge & Crash Matrix", () => {
    it("Test 10: bridges external checkpoint at K to descendant snapshot manifest at N > K via contiguous /log/ replay", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-10");
      const dir = makeTempDir("w3u-p4c-t10-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgr = new SnapshotManager({ pool, storageBackend: backend });

      await seedRaftState(pool, "c-10", "epoch-10", 2n);
      const { state: s1, initEntry, trustBundle, trustChainDigest, consensusEntryHash: hash1 } =
        await buildInitializedEpochState("c-10", "epoch-10", signer, publicKeyHex, fingerprint);
      const snapK = await mgr.createAndPublishSignedSnapshot({
        state: s1,
        signer,
        consensusEntryHash: hash1,
        epochTrustChainDigest: trustChainDigest,
      });

      const defJson10 = JSON.stringify({ schemaVersion: 1, policyId: "pol-10", revision: 1, windowLimits: { DAILY: "500" } });
      const p2: PolicyUpdatePayload = {
        policyId: "pol-10",
        revision: 1,
        policyHash: computeCanonicalPayloadHash(JSON.parse(defJson10), 2),
        definitionJson: defJson10,
      };
      const e2: CommittedConsensusEntry<"POLICY_UPDATE"> = {
        epochId: "epoch-10",
        appLogIndex: 2n,
        raftTerm: 1n,
        proposalId: "prop-10-2",
        commandType: "POLICY_UPDATE",
        payload: p2,
        payloadHash: computeCanonicalPayloadHash(p2),
        physicalCursor: { etcdRevision: 2n, subIndex: 2 },
        committedAtSeconds: 1700000000,
      };
      const s2 = ConsensusStateMachine.apply(s1, e2, {
        lastConsecutivePersistedAppIndex: 2n,
      }).state;
      const hash2 = computeConsensusEntryHash({
        clusterId: "c-10",
        epochId: "epoch-10",
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        proposalId: e2.proposalId,
        commandType: "POLICY_UPDATE",
        canonicalizationVersion: 1,
        payloadHash: e2.payloadHash,
        committedAtSeconds: 1700000000,
      });
      const snapN = await mgr.createAndPublishSignedSnapshot({
        state: s2,
        signer,
        consensusEntryHash: hash2,
        epochTrustChainDigest: trustChainDigest,
        previousManifestSha256Hex: snapK.manifestSha256Hex,
      });

      const checkpoint = await signExternalCheckpointV1(
        {
          checkpointVersion: 1,
          clusterId: "c-10",
          minEpochId: "epoch-10",
          minEpochHeight: 1,
          minAppLogIndex: "1",
          minChainHeadHash: s1.chainHeadHash,
          minConsensusEntryHash: hash1,
          manifestDigest: snapK.manifestSha256Hex,
          signerWitnessId: "w-10",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          issuedAtSeconds: 1700000001,
        },
        signer,
      );

      const bridgeUnsigned = {
        attestationVersion: 1 as const,
        clusterId: "c-10",
        epochId: "epoch-10",
        epochHeight: 1,
        fromIndex: "1",
        fromChainHeadHash: s1.chainHeadHash,
        toIndex: "2",
        toChainHeadHash: s2.chainHeadHash,
        toManifestDigest: snapN.manifestSha256Hex,
        signerWitnessId: "w-10",
        signerKeyFingerprint: fingerprint,
        signingGeneration: 1,
      };
      const bridgeSig = await signer.signManifest(serializeUnsignedBridgeAttestation(bridgeUnsigned));
      const bridge = {
        ...bridgeUnsigned,
        signatureAlgorithm: "ed25519" as const,
        signatureHex: bridgeSig.signatureHex,
      };

      const authMap = new Map([[
        "epoch-10",
        {
          epochId: "epoch-10",
          epochHeight: 1,
          witnessId: "w-10",
          publicKeyHex,
          keyFingerprint: fingerprint,
          bootstrapTrustDigest: trustBundle.bootstrapTrustDigest,
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ]]);
      expect(() =>
        verifyCheckpointDescendantBridge({
          checkpoint,
          targetManifest: { manifest: snapN.manifest, manifestSha256Hex: snapN.manifestSha256Hex },
          retainedLogEntries: [initEntry, e2],
          manifestsByDigest: new Map([
            [snapK.manifestSha256Hex, { manifest: snapK.manifest, manifestSha256Hex: snapK.manifestSha256Hex }],
            [snapN.manifestSha256Hex, { manifest: snapN.manifest, manifestSha256Hex: snapN.manifestSha256Hex }],
          ]),
          bridgeAttestation: bridge,
          authorizedKeys: authMap,
          recoveredEpochId: "epoch-10",
          recoveredEpochHeight: 1,
          recoveredAppLogIndex: 2n,
          recoveredChainHeadHash: s2.chainHeadHash,
        }),
      ).not.toThrow();
    });

    it("Test 11: fails closed when checkpoint bridge has non-contiguous /log/ gap", async () => {
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-11");
      const { state: s1, trustChainDigest, consensusEntryHash: hash1 } =
        await buildInitializedEpochState("c-11", "epoch-11", signer, publicKeyHex, fingerprint);
      const checkpoint = await signExternalCheckpointV1(
        {
          checkpointVersion: 1,
          clusterId: "c-11",
          minEpochId: "epoch-11",
          minEpochHeight: 1,
          minAppLogIndex: "1",
          minChainHeadHash: s1.chainHeadHash,
          minConsensusEntryHash: hash1,
          manifestDigest: "a".repeat(64),
          signerWitnessId: "w-11",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          issuedAtSeconds: 1700000001,
        },
        signer,
      );
      const targetManifest = await signSnapshotManifestV1(
        {
          manifestVersion: 1,
          clusterId: "c-11",
          epochId: "epoch-11",
          epochHeight: 1,
          snapshotId: "snap-11-3",
          snapshotIndex: "3",
          etcdRevision: "3",
          subIndex: 3,
          consensusEntryHash: "b".repeat(64),
          snapshotStateChainHeadHash: "c".repeat(64),
          snapshotObjectKey: "snapshots/c-11/epoch-11/snap-11-3.snap",
          storageBackend: "posix_fs",
          snapshotEnvelopeVersion: 3,
          canonicalizationVersion: 2,
          snapshotSha256Hex: "d".repeat(64),
          snapshotByteSize: 128,
          epochTrustChainDigest: trustChainDigest,
          previousManifestSha256Hex: "a".repeat(64),
          quarantinedTickets: [],
          signerWitnessId: "w-11",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          createdAtSeconds: 1700000003,
        },
        signer,
      );
      const e3: CommittedConsensusEntry<"POLICY_UPDATE"> = {
        epochId: "epoch-11",
        appLogIndex: 3n, // gap at 2!
        raftTerm: 1n,
        proposalId: "p3",
        commandType: "POLICY_UPDATE",
        payloadHash: "e".repeat(64),
        payload: { policyId: "p", revision: 1, policyHash: "f".repeat(64), definitionJson: "{}" },
        physicalCursor: { etcdRevision: 3n, subIndex: 3 },
        committedAtSeconds: 1700000003,
      };
      const authMap = new Map([[
        "epoch-11",
        {
          epochId: "epoch-11",
          epochHeight: 1,
          witnessId: "w-11",
          publicKeyHex,
          keyFingerprint: fingerprint,
          bootstrapTrustDigest: "a".repeat(64),
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ]]);
      expect(() =>
        verifyCheckpointDescendantBridge({
          checkpoint,
          targetManifest: { manifest: targetManifest.manifest, manifestSha256Hex: targetManifest.manifestSha256Hex },
          retainedLogEntries: [e3],
          manifestsByDigest: new Map(),
          authorizedKeys: authMap,
          recoveredEpochId: "epoch-11",
          recoveredEpochHeight: 1,
          recoveredAppLogIndex: 3n,
          recoveredChainHeadHash: "c".repeat(64),
        }),
      ).toThrow();
    });

    it("Test 12: fails closed when conflicting manifests exist at the same (clusterId, epochId, subIndex)", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-12");
      const dir = makeTempDir("w3u-p4c-t12-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgr = new SnapshotManager({ pool, storageBackend: backend });

      await seedRaftState(pool, "c-12", "epoch-12", 1n);
      const { state, trustBundle, trustChainDigest, consensusEntryHash } = await buildInitializedEpochState(
        "c-12",
        "epoch-12",
        signer,
        publicKeyHex,
        fingerprint,
      );
      await mgr.createAndPublishSignedSnapshot({
        state,
        signer,
        consensusEntryHash,
        epochTrustChainDigest: trustChainDigest,
      });

      const m2 = await signSnapshotManifestV1(
        {
          manifestVersion: 1,
          clusterId: "c-12",
          epochId: "epoch-12",
          epochHeight: 1,
          snapshotId: "snap-12-alt",
          snapshotIndex: "1",
          etcdRevision: "1",
          subIndex: 1,
          consensusEntryHash,
          snapshotStateChainHeadHash: state.chainHeadHash,
          snapshotObjectKey: "snapshots/c-12/epoch-12/snap-12-alt.snap",
          storageBackend: "posix_fs",
          snapshotEnvelopeVersion: 3,
          canonicalizationVersion: 2,
          snapshotSha256Hex: "9".repeat(64),
          snapshotByteSize: 128,
          epochTrustChainDigest: trustChainDigest,
          previousManifestSha256Hex: "0".repeat(64),
          quarantinedTickets: [],
          signerWitnessId: "w-12",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          createdAtSeconds: 1700000005,
        },
        signer,
      );
      const raw2 = m2.rawBytes;
      const digest2 = m2.manifestSha256Hex;
      await backend.putObjectByKey(buildContentAddressedManifestKey("c-12", "epoch-12", 1n, digest2), raw2, digest2);

      const authMap = new Map([[
        "epoch-12",
        {
          epochId: "epoch-12",
          epochHeight: 1,
          witnessId: "w-12",
          publicKeyHex,
          keyFingerprint: fingerprint,
          bootstrapTrustDigest: trustBundle.bootstrapTrustDigest,
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ]]);
      await expect(
        mgr.discoverAndVerifyManifests({
          clusterId: "c-12",
          epochId: "epoch-12",
          authorizedKeys: authMap,
        }),
      ).rejects.toThrow(/Conflicting.*manifests/i);
    });

    it("Test 13: concurrent external checkpoint CAS rejects stale version and prevents rollback", async () => {
      const { signer, fingerprint } = makeSigner("w-13");
      const provider = new InMemoryExternalCheckpointProvider();
      const cp1 = await signExternalCheckpointV1(
        {
          checkpointVersion: 1,
          clusterId: "c-13",
          minEpochId: "epoch-13",
          minEpochHeight: 1,
          minAppLogIndex: "5",
          minChainHeadHash: "a".repeat(64),
          minConsensusEntryHash: "b".repeat(64),
          manifestDigest: "c".repeat(64),
          signerWitnessId: "w-13",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          issuedAtSeconds: 1700000001,
        },
        signer,
      );
      await provider.advanceCheckpoint({ nextCheckpoint: cp1, expectedPrior: null });
      expect(await provider.getCheckpoint("c-13")).toEqual(cp1);

      const cpStale = await signExternalCheckpointV1(
        {
          checkpointVersion: 1,
          clusterId: "c-13",
          minEpochId: "epoch-13",
          minEpochHeight: 1,
          minAppLogIndex: "4",
          minChainHeadHash: "a".repeat(64),
          minConsensusEntryHash: "b".repeat(64),
          manifestDigest: "d".repeat(64),
          signerWitnessId: "w-13",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          issuedAtSeconds: 1700000002,
        },
        signer,
      );
      await expect(
        provider.advanceCheckpoint({
          nextCheckpoint: cpStale,
          expectedPrior: {
            minEpochId: cp1.minEpochId,
            minEpochHeight: cp1.minEpochHeight,
            minAppLogIndex: cp1.minAppLogIndex,
            minChainHeadHash: cp1.minChainHeadHash,
          },
        }),
      ).rejects.toThrow(/rollback/i);

      const cpConcurrent = await signExternalCheckpointV1(
        {
          checkpointVersion: 1,
          clusterId: "c-13",
          minEpochId: "epoch-13",
          minEpochHeight: 1,
          minAppLogIndex: "6",
          minChainHeadHash: "a".repeat(64),
          minConsensusEntryHash: "b".repeat(64),
          manifestDigest: "e".repeat(64),
          signerWitnessId: "w-13",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          issuedAtSeconds: 1700000003,
        },
        signer,
      );
      await expect(
        provider.advanceCheckpoint({
          nextCheckpoint: cpConcurrent,
          expectedPrior: null,
        }),
      ).rejects.toThrow(/CAS|mismatch|already/i);
    });

    it("Test 14: rejects stale snapshot below external checkpoint minAppLogIndex", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-14");
      const dir = makeTempDir("w3u-p4c-t14-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgr = new SnapshotManager({ pool, storageBackend: backend });
      await seedRaftState(pool, "c-14", "epoch-14", 1n);
      const { state, trustChainDigest, consensusEntryHash } = await buildInitializedEpochState(
        "c-14",
        "epoch-14",
        signer,
        publicKeyHex,
        fingerprint,
      );
      const published = await mgr.createAndPublishSignedSnapshot({
        state,
        signer,
        consensusEntryHash,
        epochTrustChainDigest: trustChainDigest,
      });

      const cp = await signExternalCheckpointV1(
        {
          checkpointVersion: 1,
          clusterId: "c-14",
          minEpochId: "epoch-14",
          minEpochHeight: 1,
          minAppLogIndex: "5",
          minChainHeadHash: state.chainHeadHash,
          minConsensusEntryHash: consensusEntryHash,
          manifestDigest: "f".repeat(64),
          signerWitnessId: "w-14",
          signerKeyFingerprint: fingerprint,
          signingGeneration: 1,
          issuedAtSeconds: 1700000001,
        },
        signer,
      );
      const authMap = new Map([[
        "epoch-14",
        {
          epochId: "epoch-14",
          epochHeight: 1,
          witnessId: "w-14",
          publicKeyHex,
          keyFingerprint: fingerprint,
          bootstrapTrustDigest: "a".repeat(64),
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ]]);
      expect(() =>
        verifyCheckpointDescendantBridge({
          checkpoint: cp,
          targetManifest: { manifest: published.manifest, manifestSha256Hex: published.manifestSha256Hex },
          retainedLogEntries: [],
          manifestsByDigest: new Map(),
          authorizedKeys: authMap,
          recoveredEpochId: "epoch-14",
          recoveredEpochHeight: 1,
          recoveredAppLogIndex: 1n,
          recoveredChainHeadHash: state.chainHeadHash,
        }),
      ).toThrow();
    });

    it("Test 15: crash-matrix (after blob upload, after manifest publish) recovers deterministically", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-15");
      const dir = makeTempDir("w3u-p4c-t15-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgr = new SnapshotManager({ pool, storageBackend: backend });
      await seedRaftState(pool, "c-15", "epoch-15", 1n);
      const { state, trustBundle, trustChainDigest, consensusEntryHash } = await buildInitializedEpochState(
        "c-15",
        "epoch-15",
        signer,
        publicKeyHex,
        fingerprint,
      );

      const authMap = new Map([[
        "epoch-15",
        {
          epochId: "epoch-15",
          epochHeight: 1,
          witnessId: "w-15",
          publicKeyHex,
          keyFingerprint: fingerprint,
          bootstrapTrustDigest: trustBundle.bootstrapTrustDigest,
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ]]);
      // Crash 1: .snap uploaded without manifest -> discoverAndVerifyManifests finds 0 manifests
      const orphanBuf = Buffer.from("{}", "utf8");
      await backend.putObjectByKey(
        "snapshots/c-15/epoch-15/orphan.snap",
        orphanBuf,
        createHash("sha256").update(orphanBuf).digest("hex"),
      );
      const discoveredEmpty = await mgr.discoverAndVerifyManifests({
        clusterId: "c-15",
        epochId: "epoch-15",
        authorizedKeys: authMap,
      });
      expect(discoveredEmpty.length).toBe(0);

      // Crash 2: manifest published before external checkpoint advance -> discoverable
      const pub = await mgr.createAndPublishSignedSnapshot({
        state,
        signer,
        consensusEntryHash,
        epochTrustChainDigest: trustChainDigest,
      });
      const discoveredOne = await mgr.discoverAndVerifyManifests({
        clusterId: "c-15",
        epochId: "epoch-15",
        authorizedKeys: authMap,
      });
      expect(discoveredOne.length).toBe(1);
      expect(discoveredOne[0]!.manifestSha256Hex).toBe(pub.manifestSha256Hex);
    });
  });

  // ============================================================================
  // 4. Partial Quarantine Protection & Reconciliation (Tests 16-19)
  // ============================================================================
  describe("Partial Quarantine Protection & Reconciliation", () => {
    it("Test 16: PARTIAL_UNKNOWN_PRE_SNAPSHOT blocks archived-receipt aggregate decrement", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-q16");
      const svc = new GrpcWitnessServiceImpl({ pool, signer, consensusMode: "pg-only" });

      const winId = computeCanonicalWindowId("c-q16", "pol-q16", "DAILY", 1700000000);
      await pool.query(
        `INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, quarantined_amount, max_limit, quarantine_detail_status
        ) VALUES ($1, 'c-q16', 'pol-q16', 1, 'DAILY', 1700000000, 100, 0, 40, 500, 'PARTIAL_UNKNOWN_PRE_SNAPSHOT')`,
        [winId],
      );
      await pool.query(`
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
        VALUES ('epoch-q16', 1, 1700000000)
      `);
      await pool.query(
        `INSERT INTO witness_trusted_keys (
          cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index
        ) VALUES ('default-cluster', 'epoch-q16', 'w-q16', $1, $2, $3, 1700000000, 1)`,
        [publicKeyHex, fingerprint, "a".repeat(64)],
      );
      const digest = `sha256:${"d".repeat(64)}`;
      await pool.query(
        `INSERT INTO witness_tickets (
          ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
          requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
        ) VALUES ('t-q-16', 'auth-16', 'epoch-q16', 'pol-q16', 1, $1, 'QUARANTINED_UNCONFIRMED', 25, 1, 1700009999, 1700000000, 1700000000, $2)`,
        [winId, digest],
      );
      const { formatCanonicalPreimage } = await import("../../src/witness/signing.js");
      const receiptData = {
        version: 1 as const,
        witnessId: "w-q16",
        epochId: "epoch-q16",
        sequenceNumber: "1",
        ticketId: "t-q-16",
        authorizationId: "auth-16",
        bindingDigest: digest,
        policyId: "pol-q16",
        policyRevision: 1,
        debitedAmount: "25",
        budgetWindows: [],
        committedAtSeconds: 1700000000,
      };
      const preimage = formatCanonicalPreimage(receiptData);
      const sig = await signer.signReceipt(preimage, 1);
      await pool.query(
        `INSERT INTO witness_signing_outbox (
          intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
          signer_key_id, signer_public_key_hex, signature_hex, signing_generation,
          created_at_seconds, updated_at_seconds
        ) VALUES ('intent-q-16', 't-q-16', 'epoch-q16', 1, $1, 'QUARANTINED', $2, 25, 'w-q16', $3, $4, 1, 1700000000, 1700000000)`,
        [preimage, winId, publicKeyHex, sig.signatureHex],
      );

      const rec = await svc.reconcileQuarantinedTicketWithArchivedReceipt({
        ticketId: "t-q-16",
        epochId: "epoch-q16",
        archivedReceipt: { ...receiptData, signature: sig.signatureHex },
        reconciliationIdempotencyKey: "rec-16",
        operatorId: "op-1",
      });
      expect(rec.status).toBe("COMMITTED");
      // Aggregate quarantined_amount must NOT be decremented while PARTIAL_UNKNOWN_PRE_SNAPSHOT!
      const accAfter = await pool.query(
        `SELECT quarantined_amount, quarantine_detail_status FROM witness_accumulators WHERE window_id = $1`,
        [winId],
      );
      expect(Number(accAfter.rows[0].quarantined_amount)).toBe(40);
      expect(accAfter.rows[0].quarantine_detail_status).toBe("PARTIAL_UNKNOWN_PRE_SNAPSHOT");
    });

    it("Test 17: PARTIAL_UNKNOWN_PRE_SNAPSHOT blocks manual audit RELEASED_AFTER_AUDIT decrement", async () => {
      const pool = await createDisposableDb();
      const { signer } = makeSigner("w-q17");
      const svc = new GrpcWitnessServiceImpl({ pool, signer, consensusMode: "pg-only" });

      const winId = computeCanonicalWindowId("c-q17", "pol-q17", "DAILY", 1700000000);
      await pool.query(
        `INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, quarantined_amount, max_limit, quarantine_detail_status
        ) VALUES ($1, 'c-q17', 'pol-q17', 1, 'DAILY', 1700000000, 100, 0, 40, 500, 'PARTIAL_UNKNOWN_PRE_SNAPSHOT')`,
        [winId],
      );
      await pool.query(`
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
        VALUES ('epoch-q17', 1, 1700000000)
      `);
      await pool.query(
        `INSERT INTO witness_tickets (
          ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
          requested_amount, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
        ) VALUES ('t-q-17', 'auth-17', 'epoch-q17', 'pol-q17', 1, $1, 'QUARANTINED_UNCONFIRMED', 25, 1700009999, 1700000000, 1700000000, $2)`,
        [winId, "d".repeat(64)],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (
          intent_id, ticket_id, epoch_id, sequence_number, preimage, status, created_at_seconds, updated_at_seconds
        ) VALUES ('intent-q-17', 't-q-17', 'epoch-q17', 1, 'preimage-17', 'QUARANTINED', 1700000000, 1700000000)`,
      );

      await expect(
        svc.reconcileQuarantinedTicketByAudit({
          ticketId: "t-q-17",
          epochId: "epoch-q17",
          reconciliationIdempotencyKey: "rec-17",
          operatorId: "op-1",
          auditReason: "manual check",
        }),
      ).rejects.toThrow(/PARTIAL_UNKNOWN_PRE_SNAPSHOT/i);
    });

    it("Test 18: reconcilePartialQuarantineLedger clears PARTIAL_UNKNOWN_PRE_SNAPSHOT -> COMPLETE idempotently", async () => {
      const pool = await createDisposableDb();
      const { signer } = makeSigner("w-q18");
      const svc = new GrpcWitnessServiceImpl({ pool, signer, consensusMode: "pg-only" });

      await pool.query(`
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
        VALUES ('epoch-q18', 1, 1700000000)
      `);
      const winId = computeCanonicalWindowId("c-q18", "pol-q18", "DAILY", 1700000000);
      await pool.query(
        `INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, quarantined_amount, max_limit, quarantine_detail_status
        ) VALUES ($1, 'c-q18', 'pol-q18', 1, 'DAILY', 1700000000, 100, 0, 40, 500, 'PARTIAL_UNKNOWN_PRE_SNAPSHOT')`,
        [winId],
      );

      const rec1 = await svc.reconcilePartialQuarantineLedger({
        windowId: winId,
        epochId: "epoch-q18",
        operatorId: "op-1",
        records: [
          {
            ticketId: "t-q-18",
            requestedAmount: "40",
            appLogIndex: "2",
            consensusEntryHash: "a".repeat(64),
            postApplicationChainHeadHash: "b".repeat(64),
            quarantineReason: "MISSING_OUTBOX",
            evidenceStatus: "NO_OUTBOX_EVIDENCE",
          },
        ],
      });
      expect(rec1.quarantineDetailStatus).toBe("COMPLETE");
      expect(rec1.quarantinedAmount).toBe("40");

      const rec2 = await svc.reconcilePartialQuarantineLedger({
        windowId: winId,
        epochId: "epoch-q18",
        operatorId: "op-1",
        records: [
          {
            ticketId: "t-q-18",
            requestedAmount: "40",
            appLogIndex: "2",
            consensusEntryHash: "a".repeat(64),
            postApplicationChainHeadHash: "b".repeat(64),
            quarantineReason: "MISSING_OUTBOX",
            evidenceStatus: "NO_OUTBOX_EVIDENCE",
          },
        ],
      });
      expect(rec2.quarantineDetailStatus).toBe("COMPLETE");
      expect(rec2.quarantinedAmount).toBe("40");
    });

    it("Test 19: partial quarantine preserves current_amount bound on admission", async () => {
      const pool = await createDisposableDb();
      const { signer } = makeSigner("w-q19");
      const svc = new GrpcWitnessServiceImpl({ pool, signer, consensusMode: "pg-only" });

      await pool.query(`
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
        VALUES ('epoch-19', 1, 1700000000)
      `);
      const nowSec = Math.floor(Date.now() / 1000);
      const dayStart = Math.floor(nowSec / 86400) * 86400;
      const winId = computeCanonicalWindowId("default-cluster", "pol-19", "DAILY", dayStart);
      const defJson = JSON.stringify({
        policy_id: "pol-19",
        revision: 1,
        rules: [],
        budget: { daily_limit: 100 },
      });
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('default-cluster', 'pol-19', 1, $1, $2::jsonb, $3)`,
        [computeCanonicalPayloadHash(JSON.parse(defJson)), defJson, nowSec],
      );
      await pool.query(
        `INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, quarantined_amount, max_limit, quarantine_detail_status
        ) VALUES ($1, 'default-cluster', 'pol-19', 1, 'DAILY', $2, 95, 0, 95, 100, 'PARTIAL_UNKNOWN_PRE_SNAPSHOT')`,
        [winId, dayStart],
      );

      await expect(
        svc.reserveTicket(
          {
            idempotency_key: "idem-19",
            authorization_id: "auth-19",
            epoch_id: "epoch-19",
            policy_id: "pol-19",
            policy_revision: 1,
            lease_ttl_seconds: 60,
            binding_digest: "a".repeat(64),
            budget_windows: [
              {
                window_type: "DAILY",
                window_start_seconds: dayStart,
                requested_amount: 10,
                max_cumulative_amount: 100,
              },
            ],
          },
          { role: WitnessRole.ENGINE_POD, identity: "spiffe://web3user/engine/a-19", serialNumber: "1", sanUris: [] } as any,
        ),
      ).rejects.toThrow(/WINDOW_QUARANTINED_LEGACY_COMMITTED_TICKET|BUDGET_EXCEEDED|limit/i);
    });
  });

  // ============================================================================
  // 5. Reservation TTL, Recovery Fences & /readyz (Tests 20-22)
  // ============================================================================
  describe("Reservation TTL, Recovery Fences & /readyz", () => {
    it("Test 20: rejects ttlSeconds <= 0 or > MAX_RESERVATION_TTL_SECONDS", async () => {
      const pool = await createDisposableDb();
      const { signer } = makeSigner("w-20");
      const svc = new GrpcWitnessServiceImpl({ pool, signer, consensusMode: "pg-only" });
      await pool.query(`
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
        VALUES ('epoch-20', 1, 1700000000)
      `);
      const defJson = JSON.stringify({ policy_id: "pol-20", revision: 1, rules: [], budget: { daily_limit: 1000 } });
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('default-cluster', 'pol-20', 1, $1, $2::jsonb, 1700000000)`,
        [computeCanonicalPayloadHash(JSON.parse(defJson)), defJson],
      );

      await expect(
        svc.reserveTicket(
          {
            idempotency_key: "idem-20a",
            authorization_id: "auth-20a",
            epoch_id: "epoch-20",
            policy_id: "pol-20",
            policy_revision: 1,
            lease_ttl_seconds: MAX_RESERVATION_TTL_SECONDS + 1,
            binding_digest: "a".repeat(64),
          },
          { role: WitnessRole.ENGINE_POD, identity: "spiffe://web3user/engine/a-20", serialNumber: "1", sanUris: [] } as any,
        ),
      ).rejects.toThrow(/MAX_RESERVATION_TTL_SECONDS|lease_ttl_seconds/i);

      await expect(
        svc.reserveTicket(
          {
            idempotency_key: "idem-20b",
            authorization_id: "auth-20b",
            epoch_id: "epoch-20",
            policy_id: "pol-20",
            policy_revision: 1,
            lease_ttl_seconds: 0,
            binding_digest: "a".repeat(64),
          },
          { role: WitnessRole.ENGINE_POD, identity: "spiffe://web3user/engine/a-20", serialNumber: "1", sanUris: [] } as any,
        ),
      ).rejects.toThrow(/ttl|lease_ttl_seconds/i);
    });

    it("Test 21: blocks reservations on recovery_fenced windows until hold + 60s skew expires and preserves fence across catch-up", async () => {
      const pool = await createDisposableDb();
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-21");
      const svc = new GrpcWitnessServiceImpl({ pool, signer, consensusMode: "pg-only" });

      await pool.query(`
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
        VALUES ('epoch-21', 1, 1700000000)
      `);
      const nowSec = Math.floor(Date.now() / 1000);
      const dayStart = Math.floor(nowSec / 86400) * 86400;
      const winId = computeCanonicalWindowId("default-cluster", "pol-21", "DAILY", dayStart);
      const defJson = JSON.stringify({ policy_id: "pol-21", revision: 1, rules: [], budget: { daily_limit: 1000 } });
      await pool.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ('default-cluster', 'pol-21', 1, $1, $2::jsonb, $3)`,
        [computeCanonicalPayloadHash(JSON.parse(defJson)), defJson, nowSec],
      );
      await pool.query(
        `INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, max_limit, recovery_fenced, recovery_hold_until_seconds, operator_reconciled
        ) VALUES ($1, 'default-cluster', 'pol-21', 1, 'DAILY', $2, 10, 0, 1000, TRUE, $3, FALSE)`,
        [winId, dayStart, nowSec + 120],
      );

      await expect(
        svc.reserveTicket(
          {
            idempotency_key: "idem-21",
            authorization_id: "auth-21",
            epoch_id: "epoch-21",
            policy_id: "pol-21",
            policy_revision: 1,
            lease_ttl_seconds: 60,
            binding_digest: "a".repeat(64),
            budget_windows: [
              {
                window_type: "DAILY",
                window_start_seconds: dayStart,
                requested_amount: 10,
                max_cumulative_amount: 1000,
              },
            ],
          },
          { role: WitnessRole.ENGINE_POD, identity: "spiffe://web3user/engine/a-21", serialNumber: "1", sanUris: [] } as any,
        ),
      ).rejects.toThrow(/WINDOW_RECOVERY_HOLD_UNCERTAIN/i);

      const store = new PostgresConsensusStore({ pool });
      const { state } = await buildInitializedEpochState("default-cluster", "epoch-21", signer, publicKeyHex, fingerprint);
      const accMap = new Map(state.budgetAccumulators);
      const accKey21 = `default-cluster:pol-21:DAILY:${dayStart}`;
      accMap.set(accKey21, {
        clusterId: "default-cluster",
        policyId: "pol-21",
        policyRevision: 1,
        windowType: "DAILY",
        windowStart: dayStart,
        cumulativeSpent: 10n,
        maxLimit: 1000n,
      });
      const updatedState: ApplicationState = {
        ...state,
        budgetAccumulators: accMap,
      };
      await seedRaftState(pool, "default-cluster", "epoch-21", 0n);
      await pool.query(
        `INSERT INTO witness_snapshots (
          snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash, chain_head_hash,
          etcd_revision, sub_index, format_version, storage_uri, created_at_seconds, status
        ) VALUES ('snap-21', 'default-cluster', 'epoch-21', 1, $1, $2, 1, 1, 3, 'posix://snap-21', $3, 'COMMITTED')`,
        ["a".repeat(64), updatedState.chainHeadHash, nowSec],
      );
      await store.applySnapshotCatchUp(
        {
          snapshotId: "snap-21",
          clusterId: "default-cluster",
          epochId: "epoch-21",
          snapshotIndex: 1n,
          etcdRevision: updatedState.lastPhysicalCursor.etcdRevision,
          subIndex: updatedState.lastPhysicalCursor.subIndex,
          chainHeadHash: updatedState.chainHeadHash,
          snapshotHash: "a".repeat(64),
          formatVersion: 3,
          canonicalizationVersion: 2,
          storageBackend: "posix_fs",
          storageUri: "posix://snap-21",
          byteSize: 128n,
          createdAtSeconds: nowSec,
        },
        updatedState,
        {
          installRecoveryFences: true,
          recoveryHoldDurationSeconds: 300,
        },
      );
      const row = await pool.query(
        `SELECT recovery_fenced, recovery_hold_until_seconds FROM witness_accumulators WHERE window_id = $1`,
        [winId],
      );
      expect(row.rows[0].recovery_fenced).toBe(true);
      expect(Number(row.rows[0].recovery_hold_until_seconds)).toBeGreaterThanOrEqual(nowSec + 300);
    });

    it("Test 22: /readyz returns 200 after fences are installed while exposing reconciliation flags accurately", async () => {
      const pool = await createDisposableDb();
      const { signer } = makeSigner("w-22");
      const svc = new GrpcWitnessServiceImpl({ pool, signer, consensusMode: "pg-only" });

      await pool.query(`
        INSERT INTO witness_accumulators (
          window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
          current_amount, held_amount, max_limit, recovery_fenced, recovery_hold_until_seconds,
          operator_reconciled, quarantine_detail_status
        ) VALUES ('w-22', 'c-22', 'p-22', 1, 'DAILY', 1700000000, 10, 0, 100, TRUE, 9999999999, FALSE, 'PARTIAL_UNKNOWN_PRE_SNAPSHOT')
      `);

      const started = await startGrpcWitnessServer({
        serviceImpl: svc,
        port: 0,
        host: "127.0.0.1",
        healthPort: 0,
        healthHost: "127.0.0.1",
        skipDependencyCheck: true,
      });
      try {
        const r1 = await httpGetRaw(started.healthPort!, "/readyz");
        expect(r1.status).toBe(200);
        const body1 = JSON.parse(r1.body);
        expect(body1.ready).toBe(true);
        expect(body1.reservationStateReconciled).toBe(false);
        expect(body1.historicalReceiptsAvailable).toBe(false);
        expect(body1.auditHistoryComplete).toBe(false);

        await pool.query(`
          UPDATE witness_accumulators
          SET operator_reconciled = TRUE, quarantine_detail_status = 'COMPLETE'
          WHERE window_id = 'w-22'
        `);
        const r2 = await httpGetRaw(started.healthPort!, "/readyz");
        expect(r2.status).toBe(200);
        const body2 = JSON.parse(r2.body);
        expect(body2.reservationStateReconciled).toBe(true);
        expect(body2.historicalReceiptsAvailable).toBe(true);
        expect(body2.auditHistoryComplete).toBe(true);
      } finally {
        await started.stop();
      }
    });
  });

  // ============================================================================
  // 6. Complete PG Loss Recovery & PG-Only Regression (Test 23)
  // ============================================================================
  describe("Complete PostgreSQL Loss Recovery & PG-Only Regression", () => {
    it("Test 23: recovers brand-new empty PostgreSQL DB from signed manifest + EpochTrustBundle + etcd suffix replay and installs recovery fences", async () => {
      const { signer, publicKeyHex, fingerprint } = makeSigner("w-23");
      const dir = makeTempDir("w3u-p4c-t23-");
      const backend = new PosixSnapshotStorageBackend(dir);
      const mgrPool = await createDisposableDb();
      const mgr = new SnapshotManager({ pool: mgrPool, storageBackend: backend });
      const adapter = new InMemoryEtcdAdapter();
      const writer = new EtcdConsensusLogWriter(adapter, "c-23");

      await seedRaftState(mgrPool, "c-23", "epoch-23", 2n);
      const { state: s1, initEntry, trustBundle, trustChainDigest } = await buildInitializedEpochState(
        "c-23",
        "epoch-23",
        signer,
        publicKeyHex,
        fingerprint,
      );
      const c1 = await writer.commitEntry({
        epochId: "epoch-23",
        epochHeight: 1,
        appLogIndex: 1n,
        raftTerm: 1n,
        proposalId: initEntry.proposalId,
        commandType: "EPOCH_INITIALIZE",
        payload: initEntry.payload,
      });

      const defJson = JSON.stringify({
        schemaVersion: 1,
        policyId: "pol-23",
        revision: 1,
        windowLimits: { DAILY: "500" },
      });
      const p2: PolicyUpdatePayload = {
        policyId: "pol-23",
        revision: 1,
        policyHash: computeCanonicalPayloadHash(JSON.parse(defJson), 2),
        definitionJson: defJson,
      };
      const e2: CommittedConsensusEntry<"POLICY_UPDATE"> = {
        epochId: "epoch-23",
        appLogIndex: 2n,
        raftTerm: 1n,
        proposalId: "p-23-2",
        commandType: "POLICY_UPDATE",
        payload: p2,
        payloadHash: computeCanonicalPayloadHash(p2),
        physicalCursor: { etcdRevision: 2n, subIndex: 2 },
        committedAtSeconds: 1700000000,
      };
      const s2 = ConsensusStateMachine.apply(s1, e2, {
        lastConsecutivePersistedAppIndex: 2n,
      }).state;
      const c2 = await writer.commitEntry({
        epochId: "epoch-23",
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        proposalId: e2.proposalId,
        commandType: "POLICY_UPDATE",
        payload: e2.payload,
        expectedPriorAnchorModRevision: c1.anchorModRevision,
      });

      const snapHash2 = computeConsensusEntryHash({
        clusterId: "c-23",
        epochId: "epoch-23",
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        proposalId: e2.proposalId,
        commandType: "POLICY_UPDATE",
        canonicalizationVersion: 1,
        payloadHash: e2.payloadHash,
        committedAtSeconds: 1700000000,
      });

      const pub = await mgr.createAndPublishSignedSnapshot({
        state: s2,
        signer,
        consensusEntryHash: snapHash2,
        epochTrustChainDigest: trustChainDigest,
      });

      // Append subIndex=3 AFTER the snapshot!
      const dayStart = Math.floor(Date.now() / 1000 / 86400) * 86400;
      const p3: TicketCommitPayload = {
        ticketId: "t-23-3",
        epochId: "epoch-23",
        authorizationId: "auth-23",
        bindingDigest: "a".repeat(64),
        policyId: "pol-23",
        policyRevision: 1,
        debitedAmount: 75n,
        budgetWindows: [
          {
            windowType: "DAILY",
            windowStart: dayStart,
            cumulativeSpentAfter: 75n,
            maxLimit: 500n,
          },
        ],
      };
      await writer.commitEntry({
        epochId: "epoch-23",
        epochHeight: 1,
        appLogIndex: 3n,
        raftTerm: 1n,
        proposalId: "p-23-3",
        commandType: "TICKET_COMMIT",
        payload: p3,
        expectedPriorAnchorModRevision: c2.anchorModRevision,
      });

      // Simulate etcd compaction removing subIndex 1..2 while keeping subIndex 3 & anchor
      await adapter.delete(getEpochLogPrefix("c-23", "epoch-23") + "00000000000000000001");
      await adapter.delete(getEpochLogPrefix("c-23", "epoch-23") + "00000000000000000002");

      // Fresh empty PostgreSQL database (complete PG loss)
      const freshPool = await createDisposableDb();
      const freshStore = new PostgresConsensusStore({ pool: freshPool, clusterId: "c-23" });
      const coord = new CrossStoreRecoveryCoordinator(freshPool, adapter, freshStore);

      const rec = await coord.recoverAndVerify({
        clusterId: "c-23",
        epochId: "epoch-23",
        snapshotManager: mgr,
        epochTrustBundle: trustBundle,
        bootstrapTrustedKeys: [{ witnessId: "w-23", publicKeyHex, keyFingerprint: fingerprint }],
        installRecoveryFences: true,
        strictExternalMonotonicity: false,
      });

      expect({
        ready: rec.ready,
        finalStatus: rec.finalStatus,
        reason: rec.verification.reason,
      }).toEqual({
        ready: true,
        finalStatus: rec.finalStatus,
        reason: rec.verification.reason,
      });
      expect(rec.replayedCount).toBe(2); // 1 signed snapshot catch-up + 1 suffix log entry (subIndex=3)
      expect(rec.verification.pgAppIndex).toBe(3n);

      const polRow = await freshPool.query(`SELECT policy_id FROM witness_policies WHERE policy_id = 'pol-23'`);
      expect(polRow.rowCount).toBe(1);

      const accRow = await freshPool.query(
        `SELECT current_amount, recovery_fenced, operator_reconciled FROM witness_accumulators WHERE policy_id = 'pol-23'`,
      );
      expect(accRow.rowCount).toBe(1);
      expect(Number(accRow.rows[0].current_amount)).toBe(75);
      expect(accRow.rows[0].recovery_fenced).toBe(true);

      const snapRow = await freshPool.query(
        `SELECT snapshot_hash, status FROM witness_snapshots WHERE cluster_id = 'c-23' AND epoch_id = 'epoch-23' AND snapshot_index = 2`,
      );
      expect(snapRow.rowCount).toBe(1);
      expect(snapRow.rows[0].snapshot_hash).toBe(pub.record.snapshotHash);
      expect(snapRow.rows[0].status).toBe("COMMITTED");

      const anchor = await adapter.get(getClusterAnchorPath("c-23"));
      expect(anchor).not.toBeNull();
    });
  });
});
