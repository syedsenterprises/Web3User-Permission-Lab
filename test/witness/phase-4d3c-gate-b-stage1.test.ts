/**
 * Web3User Permission Lab — BLK-05 Phase 4D-3C Gate B Stage 1
 * Unit & Disposable PostgreSQL Concurrency / Trigger Verification Suite:
 *   - Stage 1A: Migration 014 triggers & guarded rollback + 4D-3B legacy compatibility
 *   - Stage 1B: BIGINT max (9223372036854775807) & ETCD_GENERATION_OVERFLOW,
 *               withFencedRecoveryTransaction() clock_timestamp() lease check,
 *               in-TX revocation check, forged FencedRecoveryPgClient rejection,
 *               and bounded 40001/40P01 full-transaction retries
 *   - Stage 1C: applySnapshotCatchUpStrict(), beyond-boundary PG rejection,
 *               exact conflict parity, COMPLETE & PARTIAL_UNKNOWN_PRE_SNAPSHOT accounting,
 *               ARCHIVED_RECEIPT_RECONCILED placeholder recognition,
 *               sequential legacy recovery boundaries, and zero standalone cross-store fence writes
 *   - Stage 1D: Fenced RecoveryIntentService transitions, canonical evidence matching,
 *               and blocking unfenced bypass when RECOVERY_V2 lock history exists
 *   - Concurrency Matrix: Scenarios 1A-1E + multi-window stress (zero 40P01 deadlocks)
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
import { LocalEd25519WitnessSigner, formatCanonicalPreimage } from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import { WitnessRole } from "../../src/witness/auth.js";
import {
  PostgresWitnessStore,
  ORDERED_BLK05_MIGRATIONS,
  BLK05_BASELINE_MIGRATION,
  executeOrderedMigrationStep,
  WitnessStorageError,
} from "../../src/witness/postgres-store.js";
import {
  acquireClusterRecoverySyncLockInTx,
  acquireClusterRecoverySyncSessionLock,
  releaseClusterRecoverySyncSessionLock,
} from "../../src/witness/recovery-execution-guards.js";
import {
  loadWitnessDaemonConfigFromEnv,
  startWitnessDaemon,
} from "../../src/witness/daemon.js";
import {
  PostgresConsensusStore,
  computeLegacyRecoveryBoundaryId,
  type PersistedSnapshotRecord,
} from "../../src/witness/consensus-store.js";
import {
  CrossStoreRecoveryCoordinator,
  EtcdConsensusLogWriter,
  getEpochLogPrefix,
} from "../../src/witness/cross-store-recovery.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
} from "../../src/witness/snapshot-manager.js";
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
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import * as EtcdGenProofModule from "../../src/witness/etcd-generation-proof.js";
import * as RecoveryGuardsModule from "../../src/witness/recovery-execution-guards.js";
import {
  MAX_ETCD_GENERATION_BIGINT,
  PostgresOperatorKeyRevocationStore,
  PostgresRecoveryExecutionLock,
  RecoveryExecutionGuardError,
  assertPositiveEtcdGenerationBigInt,
  assertPositiveEtcdGenerationString,
  signOperationalRecoveryAuthorizationV2,
  verifyOperationalRecoveryAuthorizationV2,
} from "../../src/witness/recovery-execution-guards.js";
import {
  RecoveryIntentService,
  signRecoveryIntentApproval,
  signRecoveryIntentProposal,
  type CheckpointAdvancedEvidenceV1,
  type EtcdSeededEvidenceV1,
  type PgProjectedEvidenceV1,
} from "../../src/witness/recovery-intents.js";
import {
  ConsensusStateMachine,
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
  computeConsensusEntryHash,
  createInitialState,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import type {
  ApplicationState,
  CommittedConsensusEntry,
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
} from "../../src/witness/state-machine-types.js";
import {
  InMemoryExternalCheckpointProvider,
  type AuthorizedEpochKey,
  type EpochTrustBundle,
  type OperatorTrustedKeyEntry,
} from "../../src/witness/snapshot-manifest.js";

function createDeferred<T = void>(): {
  promise: Promise<T>;
  resolve: (val: T) => void;
  reject: (err: unknown) => void;
} {
  let resolve!: (val: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function wrapPoolSqlstateObserver(pool: pg.Pool, onSqlstate: (code: string) => void): pg.Pool {
  const origConnect = pool.connect.bind(pool);
  return new Proxy(pool, {
    get(target, prop, receiver) {
      if (prop === "connect") {
        return async () => {
          const client = await origConnect();
          const origQuery = client.query.bind(client);
          return new Proxy(client, {
            get(cTarget, cProp, cReceiver) {
              if (cProp === "query") {
                return async (...args: unknown[]) => {
                  try {
                    return await (origQuery as (...a: unknown[]) => Promise<unknown>)(...args);
                  } catch (err: unknown) {
                    const code = (err as { code?: unknown })?.code;
                    if (typeof code === "string") {
                      onSqlstate(code);
                    }
                    throw err;
                  }
                };
              }
              const val = Reflect.get(cTarget, cProp, cReceiver);
              return typeof val === "function" ? val.bind(cTarget) : val;
            },
          });
        };
      }
      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
}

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
      if (ops.some((op) => op.type !== "get")) adapter.revision += 1n;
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
        const responses = execOps(succeeded ? thenOps : elseOps);
        return { succeeded, responses, revision: adapter.revision };
      },
    };
    return builder;
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MIG_FILES = [
  path.resolve(__dirname, "../../src/witness/schema.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/008_blk05_durable_signing_evidence.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/009_blk05_recovery_fences_and_quarantine.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/010_blk05_etcd_cluster_identity.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/011_blk05_etcd_recovery_intents.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/012_blk05_recovery_execution_locks.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/013_blk05_op_auth_and_operator_revocations.sql"),
  path.resolve(__dirname, "../../src/witness/migrations/014_blk05_gate_b_recovery_fencing.sql"),
];
const MIG_014_ROLLBACK_FILE = path.resolve(
  __dirname,
  "../../src/witness/migrations/014_blk05_gate_b_recovery_fencing.rollback.sql",
);

function makeOp(operatorId: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalEd25519WitnessSigner(operatorId, privateKey, publicKey);
  const publicKeyHex = signer.getPublicKeyHex();
  const keyFingerprint = computeKeyFingerprint(Buffer.from(publicKeyHex, "hex"));
  return { operatorId, signer, publicKeyHex, keyFingerprint };
}

async function seedRecoveryV2LockRow(
  pool: pg.Pool,
  params: {
    clusterId: string;
    intentId: string;
    proposalDigest: string;
    ownerId: string;
    lockId: string;
    fencingToken: bigint;
    etcdGeneration: bigint;
    expiresAtSeconds: number;
    activeOpAuthDigest?: string | null;
    maxGenSeen?: bigint;
  },
): Promise<void> {
  const maxGen = params.maxGenSeen ?? params.etcdGeneration;
  await pool.query(
    `DELETE FROM witness_recovery_execution_locks WHERE cluster_id = $1`,
    [params.clusterId],
  ).catch(() => {});
  const existing = await pool.query(
    `SELECT lease_version FROM witness_recovery_execution_locks WHERE cluster_id = $1`,
    [params.clusterId],
  );
  const nowSec = Math.floor(Date.now() / 1000);
  const acquiredAtSec = Math.min(nowSec, params.expiresAtSeconds - 30);
  if (existing.rows.length === 0) {
    await pool.query(
      `INSERT INTO witness_recovery_execution_locks (
         cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
         acquired_at_seconds, expires_at_seconds, released_at_seconds,
         lock_mode, proposal_digest, etcd_generation, active_op_auth_digest, max_etcd_generation_seen
       ) VALUES ($1, $2, $3, $4, $5, 1, $6, $7, NULL, 'RECOVERY_V2', $8, $9, NULL, $10)`,
      [
        params.clusterId,
        params.lockId,
        params.intentId,
        params.ownerId,
        params.fencingToken.toString(),
        acquiredAtSec,
        params.expiresAtSeconds,
        params.proposalDigest,
        params.etcdGeneration.toString(),
        maxGen.toString(),
      ],
    );
  } else {
    const nextVer = BigInt(existing.rows[0].lease_version) + 1n;
    await pool.query(
      `UPDATE witness_recovery_execution_locks
       SET lock_id = $2,
           intent_id = $3,
           owner_id = $4,
           fencing_token = $5,
           lease_version = $6,
           acquired_at_seconds = $7,
           expires_at_seconds = $8,
           released_at_seconds = NULL,
           lock_mode = 'RECOVERY_V2',
           proposal_digest = $9,
           etcd_generation = $10,
           active_op_auth_digest = NULL,
           max_etcd_generation_seen = $11
       WHERE cluster_id = $1`,
      [
        params.clusterId,
        params.lockId,
        params.intentId,
        params.ownerId,
        params.fencingToken.toString(),
        nextVer.toString(),
        acquiredAtSec,
        params.expiresAtSeconds,
        params.proposalDigest,
        params.etcdGeneration.toString(),
        maxGen.toString(),
      ],
    );
  }

  if (params.activeOpAuthDigest) {
    const curVer = await pool.query(
      `SELECT lease_version FROM witness_recovery_execution_locks WHERE cluster_id = $1`,
      [params.clusterId],
    );
    const ver2 = BigInt(curVer.rows[0].lease_version) + 1n;
    await pool.query(
      `UPDATE witness_recovery_execution_locks
       SET active_op_auth_digest = $2,
           lease_version = $3
       WHERE cluster_id = $1`,
      [params.clusterId, params.activeOpAuthDigest, ver2.toString()],
    );
  }
}

describe("BLK-05 Phase 4D-3C Gate B Stage 1: PG Hardening, Fencing & Concurrency", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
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
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  async function createDisposableDb() {
    const dbName = `w3u_4d3c_gb1_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const databaseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const pool = createManagedTestPool({ connectionString: databaseUrl, max: 12 });
    activePools.push({ dbName, pool });
    for (const file of MIG_FILES) {
      await pool.query(fs.readFileSync(file, "utf8"));
    }
    return { pool, dbName };
  }

  async function setupApprovedAndSeededIntent(params: {
    pool: pg.Pool;
    clusterId: string;
    intentId: string;
    sourceEpochId: string;
    targetEpochId: string;
    sourceEpochHeight?: number;
    targetEpochHeight?: number;
    snapshotIndex: bigint;
    chainHeadHash: string;
    manifestDigest?: string | null;
    checkpointDigest?: string;
    nowSec: number;
  }) {
    const sourceEpochHeight = params.sourceEpochHeight ?? 1;
    const targetEpochHeight = params.targetEpochHeight ?? sourceEpochHeight + 1;
    const op1 = makeOp("op-prop");
    const op2 = makeOp("op-appr");
    const op3 = makeOp("op-exec");
    const keys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, publicKeyHex: op1.publicKeyHex, keyFingerprint: op1.keyFingerprint },
      { operatorId: op2.operatorId, publicKeyHex: op2.publicKeyHex, keyFingerprint: op2.keyFingerprint },
      { operatorId: op3.operatorId, publicKeyHex: op3.publicKeyHex, keyFingerprint: op3.keyFingerprint },
    ];
    const svc = new RecoveryIntentService(params.pool, keys);
    const checkpointDigest = params.checkpointDigest ?? "b".repeat(64);
    const proposal = await signRecoveryIntentProposal(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_PROPOSAL_V1",
        intentId: params.intentId,
        clusterId: params.clusterId,
        expectedEtcdClusterId: "9001",
        sourceEpochId: params.sourceEpochId,
        targetEpochId: params.targetEpochId,
        sourceEpochHeight,
        targetEpochHeight,
        operationType: "ETCD_QUORUM_REBUILD",
        recoveryCheckpointDigest: checkpointDigest,
        recoveryManifestDigest: params.manifestDigest ?? null,
        proposedAppLogIndex: params.snapshotIndex.toString(),
        proposedChainHeadHash: params.chainHeadHash,
        proposerOperatorId: op1.operatorId,
        proposerKeyFingerprint: op1.keyFingerprint,
        proposedAtSeconds: params.nowSec,
        expiresAtSeconds: params.nowSec + 3600,
      },
      op1.signer,
    );
    await svc.createProposal(proposal, params.nowSec);
    const approval = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: params.intentId,
        clusterId: params.clusterId,
        expectedEtcdClusterId: "9001",
        proposalDigest: proposal.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: params.nowSec + 1,
        expiresAtSeconds: proposal.expiresAtSeconds,
      },
      op2.signer,
    );
    const approved = await svc.approveIntent({
      intentId: params.intentId,
      expectedVersion: 1n,
      approval,
      nowSeconds: params.nowSec + 1,
    });
    const etcdEv: EtcdSeededEvidenceV1 = {
      intentId: params.intentId,
      clusterId: params.clusterId,
      etcdClusterId: "9001",
      targetEpochId: params.targetEpochId,
      targetEpochHeight,
      etcdTxnRevision: "55",
      anchorModRevision: "55",
      seededLogKey: `/w3u/log/${params.intentId}/1`,
      seededEntryHash: "c".repeat(64),
      recordedAtSeconds: params.nowSec + 2,
    };
    const seeded = await svc.recordEtcdSeeded({
      intentId: params.intentId,
      expectedVersion: approved.version,
      evidence: etcdEv,
      nowSeconds: params.nowSec + 2,
    });
    return { svc, op1, op2, op3, keys, seeded };
  }

  async function buildSnapshotBundle(params: {
    clusterId: string;
    epochId: string;
    epochHeight: number;
    snapshotIndex: bigint;
    etcdRevision: bigint;
    createdAtSeconds: number;
    policyId: string;
    windowType: "HOURLY" | "DAILY";
    windowStart: number;
    cumulativeSpent: bigint;
    maxLimit: bigint;
    extraWindows?: Array<{ policyId: string; windowType: "HOURLY" | "DAILY"; windowStart: number; cumulativeSpent: bigint; maxLimit: bigint }>;
  }) {
    const wSigner = new LocalEd25519WitnessSigner("w-snap-1");
    const pubHex = wSigner.getPublicKeyHex();
    const fp = computeKeyFingerprint(Buffer.from(pubHex, "hex"));
    const initState = createInitialState(params.clusterId);
    const trustDigest = computeBootstrapTrustDigest(params.clusterId, [
      { witnessId: "w-snap-1", publicKeyHex: pubHex, keyFingerprint: fp },
    ]);
    const authorizedKeys = new Map<string, AuthorizedEpochKey>([
      [
        "w-snap-1",
        {
          epochId: params.epochId,
          epochHeight: params.epochHeight,
          witnessId: "w-snap-1",
          publicKeyHex: pubHex,
          keyFingerprint: fp,
          bootstrapTrustDigest: trustDigest,
          activatedAtSeconds: params.createdAtSeconds,
          sourceLogIndex: 1n,
        },
      ],
    ]);

    const accumulators = new Map(initState.budgetAccumulators);
    const policies = new Map(initState.policies);
    const allWins = [
      {
        policyId: params.policyId,
        windowType: params.windowType,
        windowStart: params.windowStart,
        cumulativeSpent: params.cumulativeSpent,
        maxLimit: params.maxLimit,
      },
      ...(params.extraWindows ?? []),
    ];
    for (const w of allWins) {
      const def = { policy_id: w.policyId, revision: 1, rules: [], budget: { daily_limit: Number(w.maxLimit) } };
      policies.set(`${w.policyId}:1`, {
        policyId: w.policyId,
        revision: 1,
        policyHash: computeCanonicalPayloadHash(def),
        definitionJson: JSON.stringify(def),
      });
      accumulators.set(`${params.clusterId}:${w.policyId}:${w.windowType}:${w.windowStart}`, {
        clusterId: params.clusterId,
        policyId: w.policyId,
        policyRevision: 1,
        windowType: w.windowType,
        windowStart: w.windowStart,
        cumulativeSpent: w.cumulativeSpent,
        maxLimit: w.maxLimit,
      });
    }

    const chainHeadHash = "e".repeat(64);
    const loadedState: ApplicationState = {
      ...initState,
      epochId: params.epochId,
      epochHeight: params.epochHeight,
      epochState: "ACTIVE",
      lastAppliedAppIndex: params.snapshotIndex,
      lastAppliedRaftTerm: 1n,
      lastConsecutivePersistedAppIndex: params.snapshotIndex,
      chainHeadHash,
      lastPhysicalCursor: { etcdRevision: params.etcdRevision, subIndex: 0 },
      budgetAccumulators: accumulators,
      policies,
    };

    const record: PersistedSnapshotRecord = {
      snapshotId: `snap-${params.epochId}-${params.snapshotIndex.toString()}`,
      clusterId: params.clusterId,
      epochId: params.epochId,
      snapshotIndex: params.snapshotIndex,
      etcdRevision: params.etcdRevision,
      subIndex: 0,
      chainHeadHash,
      snapshotHash: "f".repeat(64),
      formatVersion: 3,
      canonicalizationVersion: 2,
      storageBackend: "posix_fs",
      storageUri: `posix://${params.epochId}/${params.snapshotIndex.toString()}`,
      byteSize: 256n,
      createdAtSeconds: params.createdAtSeconds,
    };

    return { wSigner, pubHex, fp, trustDigest, authorizedKeys, loadedState, record };
  }

  it("1. Preserves Gate A boundary (no EtcdRecoveryOwnership / consumeOperationalAuthorization / mint) and enforces signed BIGINT cap 9223372036854775807", async () => {
    expect(Object.keys(EtcdGenProofModule).filter((k) => /mint|create|issue|forge|register|EtcdRecoveryOwnership/i.test(k))).toEqual([]);
    expect(Object.keys(RecoveryGuardsModule).filter((k) => /consumeOperationalAuthorization/i.test(k))).toEqual([]);

    expect(MAX_ETCD_GENERATION_BIGINT).toBe(9223372036854775807n);
    expect(assertPositiveEtcdGenerationBigInt(9223372036854775807n)).toBe(9223372036854775807n);
    expect(assertPositiveEtcdGenerationString("9223372036854775807")).toBe("9223372036854775807");

    expect(() => assertPositiveEtcdGenerationBigInt(9223372036854775808n)).toThrow(RecoveryExecutionGuardError);
    try {
      assertPositiveEtcdGenerationBigInt(9223372036854775808n);
    } catch (err) {
      expect((err as RecoveryExecutionGuardError).code).toBe("ETCD_GENERATION_OVERFLOW");
    }
    try {
      assertPositiveEtcdGenerationString("9223372036854775808");
    } catch (err) {
      expect((err as RecoveryExecutionGuardError).code).toBe("ETCD_GENERATION_OVERFLOW");
    }

    const { pool } = await createDisposableDb();
    const nowSec = Math.floor(Date.now() / 1000);
    const { seeded, op3, keys } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-bigint",
      intentId: "int-bigint",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });

    const maxAuth = await signOperationalRecoveryAuthorizationV2(
      {
        schemaVersion: 2,
        purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V2",
        intentId: seeded.proposal.intentId,
        clusterId: seeded.proposal.clusterId,
        proposalDigest: seeded.proposal.proposalDigest,
        targetEtcdClusterId: "9001",
        targetEpochId: seeded.proposal.targetEpochId,
        targetEpochHeight: 2,
        proposedAppLogIndex: "10",
        proposedChainHeadHash: "e".repeat(64),
        recoveryCheckpointDigest: seeded.proposal.recoveryCheckpointDigest,
        recoveryManifestDigest: null,
        expectedEtcdGeneration: "9223372036854775807",
        expectedFencingToken: "1",
        operatorId: op3.operatorId,
        operatorKeyFingerprint: op3.keyFingerprint,
        issuedAt: nowSec,
        expiresAt: nowSec + 300,
      },
      op3.signer,
    );
    expect(
      verifyOperationalRecoveryAuthorizationV2({
        authorization: maxAuth,
        intent: seeded,
        targetEtcdClusterId: "9001",
        operatorTrustedKeys: keys,
        expectedEtcdGeneration: "9223372036854775807",
        expectedFencingToken: "1",
        nowSeconds: nowSec + 10,
      }).opAuthDigest,
    ).toBe(maxAuth.opAuthDigest);

    await expect(
      signOperationalRecoveryAuthorizationV2(
        {
          schemaVersion: 2,
          purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V2",
          intentId: seeded.proposal.intentId,
          clusterId: seeded.proposal.clusterId,
          proposalDigest: seeded.proposal.proposalDigest,
          targetEtcdClusterId: "9001",
          targetEpochId: seeded.proposal.targetEpochId,
          targetEpochHeight: 2,
          proposedAppLogIndex: "10",
          proposedChainHeadHash: "e".repeat(64),
          recoveryCheckpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryManifestDigest: null,
          expectedEtcdGeneration: "9223372036854775808",
          expectedFencingToken: "1",
          operatorId: op3.operatorId,
          operatorKeyFingerprint: op3.keyFingerprint,
          issuedAt: nowSec,
          expiresAt: nowSec + 300,
        },
        op3.signer,
      ),
    ).rejects.toMatchObject({ code: "ETCD_GENERATION_OVERFLOW" });
  });

  it("2. Migration 014 trigger interaction matrix & guarded rollback (with 4D-3B legacy compatibility)", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const nowSec = Math.floor(Date.now() / 1000);

    // Legacy 4D-3B lock lifecycle works on fresh cluster (max_etcd_generation_seen = 0)
    const legacyLease = await lockSvc.acquire({
      clusterId: "cl-legacy-3b",
      intentId: "int-3b",
      ownerId: "w-3b",
      ttlSeconds: 30,
      nowSeconds: nowSec,
    });
    await lockSvc.renew({
      clusterId: "cl-legacy-3b",
      ownerId: "w-3b",
      lockId: legacyLease.lockId,
      fencingToken: legacyLease.fencingToken,
      ttlSeconds: 30,
      nowSeconds: nowSec + 5,
    });
    await lockSvc.release({
      clusterId: "cl-legacy-3b",
      ownerId: "w-3b",
      lockId: legacyLease.lockId,
      fencingToken: legacyLease.fencingToken,
      nowSeconds: nowSec + 10,
    });

    // Clean rollback works before Gate B RECOVERY_V2 / boundary evidence exists
    await pool.query(fs.readFileSync(MIG_014_ROLLBACK_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_FILES[MIG_FILES.length - 1], "utf8"));

    // Seed a RECOVERY_V2 lock row (gen=2) and check SQL protections
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-mig14",
      intentId: "int-m14",
      proposalDigest: "a".repeat(64),
      ownerId: "w-1",
      lockId: "lock-1",
      fencingToken: 1n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 60,
    });

    // Cannot acquire LEGACY lock after max_etcd_generation_seen > 0
    await expect(
      lockSvc.acquire({
        clusterId: "cl-mig14",
        intentId: "int-m14",
        ownerId: "w-legacy",
        ttlSeconds: 30,
        nowSeconds: nowSec + 120,
      }),
    ).rejects.toThrow(/LEGACY recovery lock acquisition is prohibited/i);

    // Stale etcd_generation <= max_etcd_generation_seen rejected on acquire
    await expect(
      pool.query(
        `UPDATE witness_recovery_execution_locks
         SET owner_id = 'w-2', fencing_token = 2, lease_version = lease_version + 1,
             etcd_generation = 2, max_etcd_generation_seen = 2, acquired_at_seconds = $2, expires_at_seconds = $3
         WHERE cluster_id = $1`,
        ["cl-mig14", nowSec, nowSec + 60],
      ),
    ).rejects.toThrow(/Stale etcd_generation/i);

    // Policy & trusted key immutability triggers
    await pool.query(
      `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
       VALUES ('cl-mig14', 'pol-m', 1, $1, '{}'::jsonb, $2)`,
      ["c".repeat(64), nowSec],
    );
    await expect(
      pool.query(`UPDATE witness_policies SET policy_hash = $1 WHERE policy_id = 'pol-m'`, ["d".repeat(64)]),
    ).rejects.toThrow(/immutable/i);
    await expect(pool.query(`DELETE FROM witness_policies WHERE policy_id = 'pol-m'`)).rejects.toThrow(/immutable/i);

    await pool.query(
      `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
       VALUES ('cl-mig14', 'ep-m', 'w-m', $1, $2, $3, $4, 1)`,
      ["1".repeat(64), "2".repeat(64), "3".repeat(64), nowSec],
    );
    await expect(
      pool.query(`UPDATE witness_trusted_keys SET public_key_hex = $1 WHERE witness_id = 'w-m'`, ["4".repeat(64)]),
    ).rejects.toThrow(/immutable/i);

    // Guarded rollback refuses when Gate B locks exist
    await expect(pool.query(fs.readFileSync(MIG_014_ROLLBACK_FILE, "utf8"))).rejects.toThrow(/ROLLBACK_BLOCKED/);
  }, 30000);

  it("3. withFencedRecoveryTransaction enforces clock_timestamp() lease, RECOVERY_V2 mode, in-TX revocation, and rejects forged clients", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const revStore = new PostgresOperatorKeyRevocationStore(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-tx" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { seeded, op3 } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-tx",
      intentId: "int-tx",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 5n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-tx",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 5n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-tx",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 20n,
      maxLimit: 100n,
    });

    // Rejects LEGACY lock
    await lockSvc.acquire({
      clusterId: "cl-tx",
      intentId: "int-tx",
      ownerId: "w-1",
      ttlSeconds: 60,
      nowSeconds: nowSec,
    });
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-tx",
          intentId: "int-tx",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "any",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "LEGACY_LOCK_PROHIBITED_FOR_RECOVERY" });

    // Rejects forged FencedRecoveryPgClient on applySnapshotCatchUpStrict
    const rawClient = await pool.connect();
    try {
      const forgedFenced = Object.freeze({
        client: rawClient,
        context: {
          clusterId: "cl-tx",
          lockId: "lock-1",
          intentId: "int-tx",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          fencingToken: 2n,
          leaseVersion: 2n,
          etcdGeneration: 1n,
          activeOpAuthDigest: null,
          dbNowSeconds: nowSec,
          expiresAtSeconds: nowSec + 60,
          observedRevocationRevision: 0n,
        },
      });
      await expect(
        store.applySnapshotCatchUpStrict({
          fencedClient: forgedFenced,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
        }),
      ).rejects.toMatchObject({ code: "FENCED_RECOVERY_TX_REQUIRED" });
    } finally {
      rawClient.release();
    }

    // Expired lock checked against PostgreSQL clock_timestamp() fails with LEASE_EXPIRED
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-tx",
      intentId: "int-tx",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-v2",
      fencingToken: 2n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec - 5,
    });
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-tx",
          intentId: "int-tx",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-v2",
          fencingToken: 2n,
          etcdGeneration: 1n,
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "LEASE_EXPIRED" });

    // Valid lock succeeds; leaked reference fails with FENCED_RECOVERY_TX_CLOSED after TX finishes
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-tx",
      intentId: "int-tx",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-2",
      lockId: "lock-v2-2",
      fencingToken: 3n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 120,
    });
    let leakedClient: RecoveryGuardsModule.FencedRecoveryPgClient | null = null;
    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-tx",
        intentId: "int-tx",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-v2-2",
        fencingToken: 3n,
        etcdGeneration: 2n,
        operatorKeyFingerprints: [op3.keyFingerprint],
      },
      async (fc) => {
        leakedClient = fc;
        return "ok";
      },
    );
    await expect(
      store.applySnapshotCatchUpStrict({
        fencedClient: leakedClient!,
        approvedIntent: seeded,
        record: snap.record,
        loadedState: snap.loadedState,
        recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
        checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
      }),
    ).rejects.toMatchObject({ code: "FENCED_RECOVERY_TX_CLOSED" });

    // In-TX revocation check fails closed immediately after operator key revocation
    await revStore.revokeOperatorKey({
      keyFingerprint: op3.keyFingerprint,
      operatorId: op3.operatorId,
      reason: "compromised",
      revokedBy: "sec-admin",
      revokedAtSeconds: nowSec,
    });
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-tx",
          intentId: "int-tx",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-2",
          lockId: "lock-v2-2",
          fencingToken: 3n,
          etcdGeneration: 2n,
          operatorKeyFingerprints: [op3.keyFingerprint],
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "REVOKED_RECOVERY_OPERATOR" });
  });

  it("4. applySnapshotCatchUpStrict enforces boundary identity, rejects PG history beyond boundary, detects conflicts, and preserves deterministic holds", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-strict" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { svc, seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-strict",
      intentId: "int-strict",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-strict",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 10n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-s",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 30n,
      maxLimit: 200n,
    });

    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-strict",
      intentId: "int-strict",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-s1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    // Rejects wrong snapshot chainHeadHash
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-strict",
          intentId: "int-strict",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-s1",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) =>
          store.applySnapshotCatchUpStrict({
            fencedClient: fc,
            approvedIntent: seeded,
            record: { ...snap.record, chainHeadHash: "9".repeat(64) },
            loadedState: { ...snap.loadedState, chainHeadHash: "9".repeat(64) },
            recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
            checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
            recoveryOptions: { persistSnapshotRecord: true },
          }),
      ),
    ).rejects.toMatchObject({ code: "RECOVERY_BOUNDARY_MISMATCH" });

    // Rejects PG history beyond approved boundary (pre-seeded index 11 > 10)
    await pool.query(
      `INSERT INTO witness_raft_state (
         cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash,
         etcd_cluster_id, last_applied_etcd_revision, last_consecutive_persisted_index,
         last_snapshot_index, last_snapshot_hash
       ) VALUES ('cl-strict', 'ep-2', 11, 1, $1, '9001', 60, 11, 10, $2)`,
      ["e".repeat(64), snap.record.snapshotHash],
    );
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-strict",
          intentId: "int-strict",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-s1",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) =>
          store.applySnapshotCatchUpStrict({
            fencedClient: fc,
            approvedIntent: seeded,
            record: snap.record,
            loadedState: snap.loadedState,
            recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
            checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
            recoveryOptions: { persistSnapshotRecord: true },
          }),
      ),
    ).rejects.toMatchObject({ code: "PG_HISTORY_BEYOND_RECOVERY_BOUNDARY" });

    // Reset to clean PG and execute initial strict catch-up + fenced PG_PROJECTED
    await pool.query(`DELETE FROM witness_snapshots WHERE cluster_id = 'cl-strict'`);
    // witness_raft_state has NO DELETE trigger, test cleanly on a fresh DB for valid projection:
    const { pool: cleanPool } = await createDisposableDb();
    const lock2 = new PostgresRecoveryExecutionLock(cleanPool);
    const store2 = new PostgresConsensusStore({ pool: cleanPool, clusterId: "cl-strict" });
    const { svc: svc2, seeded: seeded2 } = await setupApprovedAndSeededIntent({
      pool: cleanPool,
      clusterId: "cl-strict",
      intentId: "int-strict",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    await seedRecoveryV2LockRow(cleanPool, {
      clusterId: "cl-strict",
      intentId: "int-strict",
      proposalDigest: seeded2.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-s1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    const firstRes = await lock2.withFencedRecoveryTransaction(
      {
        clusterId: "cl-strict",
        intentId: "int-strict",
        proposalDigest: seeded2.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-s1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) => {
        const res = await store2.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded2,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded2.proposal.recoveryManifestDigest,
          checkpointDigest: seeded2.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            recoveryHoldDurationSeconds: 360,
            quarantineDetailStatus: "COMPLETE",
            persistSnapshotRecord: true,
          },
        });
        const pgEv: PgProjectedEvidenceV1 = {
          intentId: seeded2.proposal.intentId,
          clusterId: seeded2.proposal.clusterId,
          etcdClusterId: "9001",
          targetEpochId: "ep-2",
          targetEpochHeight: 2,
          etcdTxnRevision: "55",
          projectedAppLogIndex: "10",
          projectedChainHeadHash: "e".repeat(64),
          recordedAtSeconds: nowSec + 5,
        };
        await svc2.recordPgProjectedFenced({
          fencedClient: fc,
          intentId: "int-strict",
          expectedVersion: seeded2.version,
          evidence: pgEv,
        });
        return res;
      },
    );
    expect(firstRes.applied).toBe(true);
    expect(firstRes.adopted).toBe(false);

    const winId = computeCanonicalWindowId("cl-strict", "pol-s", "DAILY", dayStart);
    const accAfter1 = await cleanPool.query(
      `SELECT recovery_fenced, recovery_hold_until_seconds, operator_reconciled, recovery_fence_intent_id
       FROM witness_accumulators WHERE window_id = $1`,
      [winId],
    );
    const initialHoldUntil = Number(accAfter1.rows[0].recovery_hold_until_seconds);
    expect(accAfter1.rows[0].recovery_fenced).toBe(true);
    expect(accAfter1.rows[0].operator_reconciled).toBe(false);
    expect(accAfter1.rows[0].recovery_fence_intent_id).toBe("int-strict");

    // Simulate operator reconciliation TRUE + later successor retry (different snapshot createdAt & gen 2):
    await cleanPool.query(`UPDATE witness_accumulators SET operator_reconciled = TRUE WHERE window_id = $1`, [winId]);
    await expect(
      cleanPool.query(`UPDATE witness_accumulators SET operator_reconciled = FALSE WHERE window_id = $1`, [winId]),
    ).rejects.toThrow(/Cannot revert operator_reconciled/i);

    await seedRecoveryV2LockRow(cleanPool, {
      clusterId: "cl-strict",
      intentId: "int-strict",
      proposalDigest: seeded2.proposal.proposalDigest,
      ownerId: "w-2",
      lockId: "lock-s2",
      fencingToken: 2n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 200,
    });
    const intentNow = (await svc2.getIntent("int-strict"))!;
    const adoptRes = await lock2.withFencedRecoveryTransaction(
      {
        clusterId: "cl-strict",
        intentId: "int-strict",
        proposalDigest: seeded2.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-s2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) =>
        store2.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: intentNow,
          record: { ...snap.record, createdAtSeconds: nowSec + 5000 },
          loadedState: snap.loadedState,
          recoveryManifestDigest: intentNow.proposal.recoveryManifestDigest,
          checkpointDigest: intentNow.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            recoveryHoldDurationSeconds: 9999,
            quarantineDetailStatus: "COMPLETE",
            persistSnapshotRecord: true,
          },
        }),
    );
    expect(adoptRes.applied).toBe(false);
    expect(adoptRes.adopted).toBe(true);

    const accAfterAdopt = await cleanPool.query(
      `SELECT recovery_hold_until_seconds, operator_reconciled FROM witness_accumulators WHERE window_id = $1`,
      [winId],
    );
    expect(accAfterAdopt.rows[0].operator_reconciled).toBe(true);
    expect(Number(accAfterAdopt.rows[0].recovery_hold_until_seconds)).toBe(initialHoldUntil);

    // Conflicting snapshot_hash on same boundary fails closed
    await expect(
      lock2.withFencedRecoveryTransaction(
        {
          clusterId: "cl-strict",
          intentId: "int-strict",
          proposalDigest: seeded2.proposal.proposalDigest,
          ownerId: "w-2",
          lockId: "lock-s2",
          fencingToken: 2n,
          etcdGeneration: 2n,
        },
        async (fc) =>
          store2.applySnapshotCatchUpStrict({
            fencedClient: fc,
            approvedIntent: intentNow,
            record: { ...snap.record, snapshotHash: "0".repeat(64) },
            loadedState: snap.loadedState,
            recoveryManifestDigest: intentNow.proposal.recoveryManifestDigest,
            checkpointDigest: intentNow.proposal.recoveryCheckpointDigest,
            recoveryOptions: { persistSnapshotRecord: true },
          }),
      ),
    ).rejects.toMatchObject({ code: "SNAPSHOT_CONFLICT" });
  });

  it("5. Concurrency Scenario 1A & 1B: applySnapshotCatchUpStrict concurrent with Archived-Receipt & Manual-Audit Settlements (COMPLETE)", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-qab" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-qab",
      intentId: "int-qab",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-qab",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 10n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-qab",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 80n,
      maxLimit: 500n,
    });
    const winId = computeCanonicalWindowId("cl-qab", "pol-qab", "DAILY", dayStart);
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-qab",
      intentId: "int-qab",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-q1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    const qTickets = [
      {
        ticketId: "t-q-a",
        clusterId: "cl-qab",
        epochId: "ep-2",
        windowId: winId,
        requestedAmount: "30",
        appLogIndex: "8",
        consensusEntryHash: "1".repeat(64),
        postApplicationChainHeadHash: "2".repeat(64),
        quarantineReason: "MISSING_OUTBOX",
        evidenceStatus: "NO_OUTBOX_EVIDENCE" as const,
      },
      {
        ticketId: "t-q-b",
        clusterId: "cl-qab",
        epochId: "ep-2",
        windowId: winId,
        requestedAmount: "20",
        appLogIndex: "9",
        consensusEntryHash: "3".repeat(64),
        postApplicationChainHeadHash: "4".repeat(64),
        quarantineReason: "MISSING_OUTBOX",
        evidenceStatus: "ARCHIVED_RECEIPT_PENDING" as const,
      },
    ];

    // Initial catch-up installs Q1=30, Q2=20 -> quarantined_amount = 50
    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qab",
        intentId: "int-qab",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-q1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) =>
        store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: qTickets,
            persistSnapshotRecord: true,
          },
        }),
    );
    await pool.query(`UPDATE witness_accumulators SET operator_reconciled = TRUE WHERE window_id = $1`, [winId]);

    // Seed tickets/outbox for settlement of t-q-a (archived receipt) & t-q-b (manual audit)
    const observed1ASqlstates: string[] = [];
    const observed1BSqlstates: string[] = [];
    const tx1AHoldLock = createDeferred();
    const tx1ASawContention = createDeferred();
    const grpcSvc1A = new GrpcWitnessServiceImpl({
      pool: wrapPoolSqlstateObserver(pool, (code) => {
        observed1ASqlstates.push(code);
        if (code === "55P03") {
          tx1ASawContention.resolve();
        }
      }),
      signer: snap.wSigner,
      consensusMode: "pg-only",
      clusterId: "cl-qab",
    });
    const grpcSvc1B = new GrpcWitnessServiceImpl({
      pool: wrapPoolSqlstateObserver(pool, (code) => {
        observed1BSqlstates.push(code);
      }),
      signer: snap.wSigner,
      consensusMode: "pg-only",
      clusterId: "cl-qab",
    });
    const receiptA = {
      version: 1 as const,
      witnessId: "w-snap-1",
      epochId: "ep-2",
      sequenceNumber: "1",
      ticketId: "t-q-a",
      authorizationId: "auth-qa",
      bindingDigest: `sha256:${"a".repeat(64)}`,
      policyId: "pol-qab",
      policyRevision: 1,
      debitedAmount: "30",
      budgetWindows: [],
      committedAtSeconds: nowSec,
    };
    const preimageA = formatCanonicalPreimage(receiptA);
    const sigA = await snap.wSigner.signReceipt(preimageA, 1);

    await pool.query(
      `INSERT INTO witness_tickets (
         ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
         requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
       ) VALUES
         ('t-q-a', 'auth-qa', 'ep-2', 'pol-qab', 1, $1, 'QUARANTINED_UNCONFIRMED', 30, 1, $2, $3, $3, $4),
         ('t-q-b', 'auth-qb', 'ep-2', 'pol-qab', 1, $1, 'QUARANTINED_UNCONFIRMED', 20, 2, $2, $3, $3, $5)`,
      [winId, nowSec + 3600, nowSec, `sha256:${"a".repeat(64)}`, `sha256:${"b".repeat(64)}`],
    );
    await pool.query(
      `INSERT INTO witness_signing_outbox (
         intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
         signer_key_id, signer_public_key_hex, signature_hex, signing_generation, created_at_seconds, updated_at_seconds
       ) VALUES
         ('oi-qa', 't-q-a', 'ep-2', 1, $1, 'QUARANTINED', $2, 30, 'w-snap-1', $3, $4, 1, $5, $5),
         ('oi-qb', 't-q-b', 'ep-2', 2, $6, 'QUARANTINED', $2, 20, NULL, NULL, NULL, NULL, $5, $5)`,
      [preimageA, winId, snap.pubHex, sigA.signatureHex, nowSec, "{}"],
    );

    // Scenario 1A: Barrier-synchronized overlapping TXs: strict catch-up holds row lock on winId while archived-receipt settlement hits real PG 55P03 and retries cleanly
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-qab",
      intentId: "int-qab",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-2",
      lockId: "lock-q2",
      fencingToken: 2n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 120,
    });
    const catchPromiseA = lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qab",
        intentId: "int-qab",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-q2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) => {
        const res = await store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: qTickets,
            persistSnapshotRecord: true,
          },
        });
        tx1AHoldLock.resolve();
        await tx1ASawContention.promise;
        return res;
      },
    );
    await tx1AHoldLock.promise;
    const settlePromiseA = grpcSvc1A.reconcileQuarantinedTicketWithArchivedReceipt({
      ticketId: "t-q-a",
      epochId: "ep-2",
      archivedReceipt: { ...receiptA, signature: sigA.signatureHex },
      reconciliationIdempotencyKey: "rk-qa",
      operatorId: "op-admin",
    });
    const [catchResA, settleResA] = await Promise.all([catchPromiseA, settlePromiseA]);
    expect(observed1ASqlstates).toContain("55P03");
    expect(catchResA.adopted).toBe(true);
    expect(settleResA.status).toBe("COMMITTED");

    const post1A = await pool.query(`SELECT quarantined_amount, operator_reconciled FROM witness_accumulators WHERE window_id = $1`, [winId]);
    expect(Number(post1A.rows[0].quarantined_amount)).toBe(20);
    expect(post1A.rows[0].operator_reconciled).toBe(true);

    // Scenario 1B: Barrier-synchronized overlapping TXs: manual-audit settlement overlaps strict catch-up row locks
    const tx1BLocked = createDeferred();
    const tx1BStartedStrict = createDeferred();
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-qab",
      intentId: "int-qab",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-3",
      lockId: "lock-q3",
      fencingToken: 3n,
      etcdGeneration: 3n,
      expiresAtSeconds: nowSec + 120,
    });
    const catchPromiseB = lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qab",
        intentId: "int-qab",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-3",
        lockId: "lock-q3",
        fencingToken: 3n,
        etcdGeneration: 3n,
      },
      async (fc) => {
        const r = await store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: qTickets,
            persistSnapshotRecord: true,
          },
        });
        tx1BLocked.resolve();
        await tx1BStartedStrict.promise;
        return r;
      },
    );
    await tx1BLocked.promise;
    const settlePromiseB = grpcSvc1B.reconcileQuarantinedTicketByAudit({
      ticketId: "t-q-b",
      epochId: "ep-2",
      reconciliationIdempotencyKey: "rk-qb",
      auditReason: "verified manual audit",
      operatorId: "op-admin",
    });
    const deadline1B = Date.now() + 2000;
    while (!observed1BSqlstates.includes("55P03") && Date.now() < deadline1B) {
      await new Promise((r) => setTimeout(r, 10));
    }
    tx1BStartedStrict.resolve();
    const [catchResB, settleResB] = await Promise.all([catchPromiseB, settlePromiseB]);
    expect(observed1BSqlstates).toContain("55P03");
    expect(catchResB.adopted).toBe(true);
    expect(settleResB.status).toBe("RELEASED_AFTER_AUDIT");

    const post1B = await pool.query(`SELECT quarantined_amount, operator_reconciled FROM witness_accumulators WHERE window_id = $1`, [winId]);
    expect(Number(post1B.rows[0].quarantined_amount)).toBe(0);
    expect(post1B.rows[0].operator_reconciled).toBe(true);

    // Additional stale retry after both settlements keeps quarantined_amount = 0 and statuses terminal
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-qab",
      intentId: "int-qab",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-4",
      lockId: "lock-q4",
      fencingToken: 4n,
      etcdGeneration: 4n,
      expiresAtSeconds: nowSec + 120,
    });
    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qab",
        intentId: "int-qab",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-4",
        lockId: "lock-q4",
        fencingToken: 4n,
        etcdGeneration: 4n,
      },
      async (fc) =>
        store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: qTickets,
            persistSnapshotRecord: true,
          },
        }),
    );
    const finalAcc = await pool.query(`SELECT quarantined_amount, operator_reconciled FROM witness_accumulators WHERE window_id = $1`, [winId]);
    const finalQ = await pool.query(`SELECT ticket_id, evidence_status FROM witness_quarantine_records ORDER BY ticket_id ASC`);
    expect(Number(finalAcc.rows[0].quarantined_amount)).toBe(0);
    expect(finalAcc.rows[0].operator_reconciled).toBe(true);
    expect(finalQ.rows).toEqual([
      { ticket_id: "t-q-a", evidence_status: "COMMITTED_VIA_ARCHIVE" },
      { ticket_id: "t-q-b", evidence_status: "RELEASED_AFTER_AUDIT" },
    ]);

    // Trigger rejects regressing terminal quarantine record directly via SQL
    await expect(
      pool.query(`UPDATE witness_quarantine_records SET evidence_status = 'NO_OUTBOX_EVIDENCE' WHERE ticket_id = 't-q-a'`),
    ).rejects.toThrow(/Terminal quarantine evidence_status/i);
  });

  it("6. Concurrency Scenario 1C & PARTIAL_UNKNOWN_PRE_SNAPSHOT: partial ledger reconciliation + ARCHIVED_RECEIPT_RECONCILED placeholder beforehand", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-part" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-part",
      intentId: "int-part",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-part",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 10n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-part",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 100n,
      maxLimit: 500n,
    });
    const winId = computeCanonicalWindowId("cl-part", "pol-part", "DAILY", dayStart);

    // Pre-seed PARTIAL window with pre-snapshot residual = 40 AND a ticket settled via archive BEFORE catch-up!
    await pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ('ep-2', 2, $1, $2, 0)`,
      [nowSec, "e".repeat(64)],
    );
    await pool.query(
      `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
       VALUES ('cl-part', 'ep-2', 'w-snap-1', $1, $2, $3, $4, 1)`,
      [snap.pubHex, snap.fp, snap.trustDigest, nowSec],
    );
    await pool.query(
      `INSERT INTO witness_accumulators (
         window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
         current_amount, held_amount, quarantined_amount, max_limit, recovery_fenced, recovery_hold_until_seconds,
         operator_reconciled, quarantine_detail_status, recovery_fence_intent_id
       ) VALUES ($1, 'cl-part', 'pol-part', 1, 'DAILY', $2, 100, 0, 40, 500, TRUE, $3, FALSE, 'PARTIAL_UNKNOWN_PRE_SNAPSHOT', 'int-part')`,
      [winId, dayStart, nowSec + 360],
    );
    const grpcSvc = new GrpcWitnessServiceImpl({ pool, signer: snap.wSigner, consensusMode: "pg-only", clusterId: "cl-part" });
    const preReceipt = {
      version: 1 as const,
      witnessId: "w-snap-1",
      epochId: "ep-2",
      sequenceNumber: "1",
      ticketId: "t-pre-arch",
      authorizationId: "auth-pre",
      bindingDigest: `sha256:${"c".repeat(64)}`,
      policyId: "pol-part",
      policyRevision: 1,
      debitedAmount: "15",
      budgetWindows: [],
      committedAtSeconds: nowSec,
    };
    const preImg = formatCanonicalPreimage(preReceipt);
    const preSig = await snap.wSigner.signReceipt(preImg, 1);
    await pool.query(
      `INSERT INTO witness_tickets (
         ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
         requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
       ) VALUES ('t-pre-arch', 'auth-pre', 'ep-2', 'pol-part', 1, $1, 'QUARANTINED_UNCONFIRMED', 15, 1, $2, $3, $3, $4)`,
      [winId, nowSec + 3600, nowSec, `sha256:${"c".repeat(64)}`],
    );
    await pool.query(
      `INSERT INTO witness_signing_outbox (
         intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
         signer_key_id, signer_public_key_hex, signature_hex, signing_generation, created_at_seconds, updated_at_seconds
       ) VALUES ('oi-pre', 't-pre-arch', 'ep-2', 1, $1, 'QUARANTINED', $2, 15, 'w-snap-1', $3, $4, 1, $5, $5)`,
      [preImg, winId, snap.pubHex, preSig.signatureHex, nowSec],
    );
    // Archived receipt reconciled BEFORE catch-up creates ARCHIVED_RECEIPT_RECONCILED placeholder row
    await grpcSvc.reconcileQuarantinedTicketWithArchivedReceipt({
      ticketId: "t-pre-arch",
      epochId: "ep-2",
      archivedReceipt: { ...preReceipt, signature: preSig.signatureHex },
      reconciliationIdempotencyKey: "rk-pre",
      operatorId: "op-admin",
    });

    const partialSuffixTickets = [
      {
        ticketId: "t-pre-arch",
        clusterId: "cl-part",
        epochId: "ep-2",
        windowId: winId,
        requestedAmount: "15",
        appLogIndex: "7",
        consensusEntryHash: "5".repeat(64),
        postApplicationChainHeadHash: "6".repeat(64),
        quarantineReason: "MISSING_OUTBOX",
        evidenceStatus: "ARCHIVED_RECEIPT_PENDING" as const,
      },
      {
        ticketId: "t-suf-3",
        clusterId: "cl-part",
        epochId: "ep-2",
        windowId: winId,
        requestedAmount: "25",
        appLogIndex: "9",
        consensusEntryHash: "7".repeat(64),
        postApplicationChainHeadHash: "8".repeat(64),
        quarantineReason: "MISSING_OUTBOX",
        evidenceStatus: "NO_OUTBOX_EVIDENCE" as const,
      },
    ];

    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-part",
      intentId: "int-part",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-p1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });
    // Strict catch-up recognizes ARCHIVED_RECEIPT_RECONCILED placeholder (delta=0) and adds only t-suf-3 (+25 -> 40+25 = 65)
    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-part",
        intentId: "int-part",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-p1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) =>
        store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "PARTIAL_UNKNOWN_PRE_SNAPSHOT",
            quarantinedTickets: partialSuffixTickets,
            persistSnapshotRecord: true,
          },
        }),
    );
    const accPartial = await pool.query(`SELECT quarantined_amount, quarantine_detail_status FROM witness_accumulators WHERE window_id = $1`, [winId]);
    expect(Number(accPartial.rows[0].quarantined_amount)).toBe(65);
    expect(accPartial.rows[0].quarantine_detail_status).toBe("PARTIAL_UNKNOWN_PRE_SNAPSHOT");

    // Scenario 1C: Barrier-synchronized partial-ledger reconciliation overlapping with successor adoption (gen 2)
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-part",
      intentId: "int-part",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-2",
      lockId: "lock-p2",
      fencingToken: 2n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 120,
    });
    const obs1CSqlstates: string[] = [];
    const tx1CLockHeld = createDeferred();
    const tx1CContinue = createDeferred();
    const grpcSvc1C = new GrpcWitnessServiceImpl({
      pool: wrapPoolSqlstateObserver(pool, (code) => {
        obs1CSqlstates.push(code);
        if (code === "55P03") {
          tx1CContinue.resolve();
        }
      }),
      signer: snap.wSigner,
      consensusMode: "pg-only",
      clusterId: "cl-part",
    });
    const adopt1CPromise = lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-part",
        intentId: "int-part",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-p2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) => {
        const res = await store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "PARTIAL_UNKNOWN_PRE_SNAPSHOT",
            quarantinedTickets: partialSuffixTickets,
            persistSnapshotRecord: true,
          },
        });
        tx1CLockHeld.resolve();
        await tx1CContinue.promise;
        return res;
      },
    );
    await tx1CLockHeld.promise;
    const ledger1CPromise = grpcSvc1C.reconcilePartialQuarantineLedger({
      windowId: winId,
      epochId: "ep-2",
      operatorId: "op-admin",
      records: [
        {
          ticketId: "t-pre-1",
          requestedAmount: "40",
          appLogIndex: "2",
          consensusEntryHash: "a".repeat(64),
          postApplicationChainHeadHash: "b".repeat(64),
          quarantineReason: "PRE_SNAP_LEDGER",
          evidenceStatus: "NO_OUTBOX_EVIDENCE",
        },
        {
          ticketId: "t-suf-3",
          requestedAmount: "25",
          appLogIndex: "9",
          consensusEntryHash: "7".repeat(64),
          postApplicationChainHeadHash: "8".repeat(64),
          quarantineReason: "MISSING_OUTBOX",
          evidenceStatus: "NO_OUTBOX_EVIDENCE",
        },
      ],
    });
    const [adopt1C, ledger1C] = await Promise.all([adopt1CPromise, ledger1CPromise]);
    expect(obs1CSqlstates).toContain("55P03");
    expect(adopt1C.adopted).toBe(true);
    expect(ledger1C.quarantineDetailStatus).toBe("COMPLETE");
    expect(Number(ledger1C.quarantinedAmount)).toBe(65);

    const post1C = await pool.query(
      `SELECT quarantined_amount, quarantine_detail_status, operator_reconciled FROM witness_accumulators WHERE window_id = $1`,
      [winId],
    );
    expect(Number(post1C.rows[0].quarantined_amount)).toBe(65);
    expect(post1C.rows[0].quarantine_detail_status).toBe("COMPLETE");
    expect(post1C.rows[0].operator_reconciled).toBe(true);
  });

  it("7. Concurrency Scenario 1D, 1E & Multi-window Lock-Order Stress: concurrent absent ticket insert, 40001 full-TX retry, and zero deadlocks", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-stress" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;
    const hourStart = Math.floor(nowSec / 3600) * 3600;

    const { seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-stress",
      intentId: "int-stress",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 12n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-stress",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 12n,
      etcdRevision: 70n,
      createdAtSeconds: nowSec,
      policyId: "pol-m1",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 60n,
      maxLimit: 500n,
      extraWindows: [
        { policyId: "pol-m2", windowType: "HOURLY", windowStart: hourStart, cumulativeSpent: 40n, maxLimit: 300n },
        { policyId: "pol-m3", windowType: "DAILY", windowStart: dayStart, cumulativeSpent: 50n, maxLimit: 400n },
      ],
    });
    const w1 = computeCanonicalWindowId("cl-stress", "pol-m1", "DAILY", dayStart);
    const w2 = computeCanonicalWindowId("cl-stress", "pol-m2", "HOURLY", hourStart);
    const w3 = computeCanonicalWindowId("cl-stress", "pol-m3", "DAILY", dayStart);

    // Scenario 1D: Genuine concurrent absent-ticket insertion across overlapping PG transactions + real contention
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-stress",
      intentId: "int-stress",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-st1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });
    const absentTicket = [
      {
        ticketId: "t-absent-1",
        clusterId: "cl-stress",
        epochId: "ep-2",
        windowId: w1,
        requestedAmount: "30",
        appLogIndex: "11",
        consensusEntryHash: "1".repeat(64),
        postApplicationChainHeadHash: "2".repeat(64),
        quarantineReason: "MISSING_OUTBOX",
        evidenceStatus: "NO_OUTBOX_EVIDENCE" as const,
      },
      {
        ticketId: "t-absent-2",
        clusterId: "cl-stress",
        epochId: "ep-2",
        windowId: w2,
        requestedAmount: "15",
        appLogIndex: "12",
        consensusEntryHash: "3".repeat(64),
        postApplicationChainHeadHash: "4".repeat(64),
        quarantineReason: "MISSING_OUTBOX",
        evidenceStatus: "NO_OUTBOX_EVIDENCE" as const,
      },
    ];
    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-stress",
        intentId: "int-stress",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-st1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) =>
        store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: [absentTicket[0]],
            persistSnapshotRecord: true,
          },
        }),
    );
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-stress",
      intentId: "int-stress",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-2",
      lockId: "lock-st2",
      fencingToken: 2n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 120,
    });
    const obs1DSqlstates: string[] = [];
    const strict1DHoldsRows = createDeferred();
    const strict1DRelease = createDeferred();
    const grpcSvc1D = new GrpcWitnessServiceImpl({
      pool: wrapPoolSqlstateObserver(pool, (code) => {
        obs1DSqlstates.push(code);
        if (code === "55P03") {
          strict1DRelease.resolve();
        }
      }),
      signer: snap.wSigner,
      consensusMode: "pg-only",
      clusterId: "cl-stress",
    });

    const strict1DPromise = lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-stress",
        intentId: "int-stress",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-st2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) => {
        const res = await store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: absentTicket,
            persistSnapshotRecord: true,
          },
        });
        strict1DHoldsRows.resolve();
        await strict1DRelease.promise;
        return res;
      },
    );
    await strict1DHoldsRows.promise;
    const partial1DPromise = grpcSvc1D.reconcilePartialQuarantineLedger({
      windowId: w2,
      epochId: "ep-2",
      operatorId: "op-admin",
      records: [
        {
          ticketId: "t-absent-extra-2",
          requestedAmount: "10",
          appLogIndex: "13",
          consensusEntryHash: "5".repeat(64),
          postApplicationChainHeadHash: "6".repeat(64),
          quarantineReason: "PRE_SNAP_EXTRA",
          evidenceStatus: "NO_OUTBOX_EVIDENCE",
        },
      ],
    });
    const [res1D, partial1D] = await Promise.all([strict1DPromise, partial1DPromise]);
    expect(obs1DSqlstates).toContain("55P03");
    expect(res1D.adopted).toBe(true);
    expect(Number(partial1D.quarantinedAmount)).toBe(25);

    const accCheck1D = await pool.query(
      `SELECT window_id, quarantined_amount FROM witness_accumulators WHERE window_id IN ($1, $2, $3) ORDER BY window_id ASC`,
      [w1, w2, w3],
    );
    const qMap = new Map(accCheck1D.rows.map((r) => [String(r.window_id), Number(r.quarantined_amount)]));
    expect(qMap.get(w1)).toBe(30);
    expect(qMap.get(w2)).toBe(25);
    expect(qMap.get(w3)).toBe(0);

    // Multi-window lock-order stress under repeated concurrent contention (zero 40P01 deadlocks)
    const obsStressSqlstates: string[] = [];
    const grpcSvcStress = new GrpcWitnessServiceImpl({
      pool: wrapPoolSqlstateObserver(pool, (code) => obsStressSqlstates.push(code)),
      signer: snap.wSigner,
      consensusMode: "pg-only",
      clusterId: "cl-stress",
    });
    await pool.query(
      `INSERT INTO witness_tickets (
         ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
         requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
       ) VALUES ('t-absent-2', 'auth-ab2', 'ep-2', 'pol-m2', 1, $1, 'QUARANTINED_UNCONFIRMED', 15, 2, $2, $3, $3, $4)`,
      [w2, nowSec + 3600, nowSec, `sha256:${"e".repeat(64)}`],
    );
    await pool.query(
      `INSERT INTO witness_signing_outbox (
         intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
         created_at_seconds, updated_at_seconds
       ) VALUES ('oi-ab2', 't-absent-2', 'ep-2', 2, '{}', 'QUARANTINED', $1, 15, $2, $2)`,
      [w2, nowSec],
    );

    const stressLockBarrier = createDeferred();
    const stressAuditContention = createDeferred();
    const obsAuditSqlstates: string[] = [];
    const grpcAuditStress = new GrpcWitnessServiceImpl({
      pool: wrapPoolSqlstateObserver(pool, (code) => {
        obsAuditSqlstates.push(code);
        if (code === "55P03") {
          stressAuditContention.resolve();
        }
      }),
      signer: snap.wSigner,
      consensusMode: "pg-only",
      clusterId: "cl-stress",
    });
    const stressStrictP = lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-stress",
        intentId: "int-stress",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-st2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) => {
        const res = await store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: absentTicket,
            persistSnapshotRecord: true,
          },
        });
        stressLockBarrier.resolve();
        await stressAuditContention.promise;
        return res;
      },
    );
    await stressLockBarrier.promise;
    const stressAuditP = grpcAuditStress.reconcileQuarantinedTicketByAudit({
      ticketId: "t-absent-2",
      epochId: "ep-2",
      reconciliationIdempotencyKey: "rk-ab2",
      auditReason: "concurrent multi-window stress audit",
      operatorId: "op-admin",
    });
    const extraReconcileP = grpcSvcStress.reconcilePartialQuarantineLedger({
      windowId: w3,
      epochId: "ep-2",
      operatorId: "op-admin",
      records: [
        {
          ticketId: "t-w3-1",
          requestedAmount: "12",
          appLogIndex: "14",
          consensusEntryHash: "9".repeat(64),
          postApplicationChainHeadHash: "a".repeat(64),
          quarantineReason: "STRESS_W3",
          evidenceStatus: "NO_OUTBOX_EVIDENCE",
        },
      ],
    });
    const stressResults = await Promise.all([stressStrictP, stressAuditP, extraReconcileP]);
    expect(obsAuditSqlstates).toContain("55P03");
    expect(obsAuditSqlstates).not.toContain("40P01");
    expect(obsStressSqlstates).not.toContain("40P01");
    expect(stressResults[0].adopted).toBe(true);
    expect(stressResults[1].status).toBe("RELEASED_AFTER_AUDIT");
    expect(Number(stressResults[2].quarantinedAmount)).toBe(12);
    const finalW2 = await pool.query(`SELECT quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [w2]);
    const finalW3 = await pool.query(`SELECT quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [w3]);
    expect(Number(finalW2.rows[0].quarantined_amount)).toBe(10);
    expect(Number(finalW3.rows[0].quarantined_amount)).toBe(12);
  });

  it("8. Stage 1D RecoveryIntentService: canonical timestamp-insensitive matching, fenced transitions, stale-token rejection, and unfenced bypass block", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const nowSec = Math.floor(Date.now() / 1000);
    const { svc, seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-int",
      intentId: "int-fenced",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });

    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-int",
      intentId: "int-fenced",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-i1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    // Unfenced transition blocked when RECOVERY_V2 lock history exists
    const pgEv1: PgProjectedEvidenceV1 = {
      intentId: "int-fenced",
      clusterId: "cl-int",
      etcdClusterId: "9001",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      etcdTxnRevision: "55",
      projectedAppLogIndex: "10",
      projectedChainHeadHash: "e".repeat(64),
      recordedAtSeconds: nowSec + 10,
    };
    await expect(
      svc.recordPgProjected({
        intentId: "int-fenced",
        expectedVersion: seeded.version,
        evidence: pgEv1,
      }),
    ).rejects.toMatchObject({ code: "FENCED_RECOVERY_TX_REQUIRED" });

    // Fenced PG_PROJECTED transition succeeds + preserves original recordedAtSeconds on retry with different timestamp
    const projected = await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-int",
        intentId: "int-fenced",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-i1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) =>
        svc.recordPgProjectedFenced({
          fencedClient: fc,
          intentId: "int-fenced",
          expectedVersion: seeded.version,
          evidence: pgEv1,
        }),
    );
    expect(projected.status).toBe("PG_PROJECTED");
    expect(projected.pgProjectedAtSeconds).toBe(nowSec + 10);

    // Successor gen 2 / token 2 retries PG_PROJECTED with different timestamp (nowSec + 999) -> adopts preserving original
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-int",
      intentId: "int-fenced",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-2",
      lockId: "lock-i2",
      fencingToken: 2n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 120,
    });
    const adoptedPg = await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-int",
        intentId: "int-fenced",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-i2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
        async (fc) =>
        svc.recordPgProjectedFenced({
          fencedClient: fc,
          intentId: "int-fenced",
          expectedVersion: seeded.version,
          evidence: { ...pgEv1, recordedAtSeconds: nowSec + 999 },
        }),
    );
    expect(adoptedPg.status).toBe("PG_PROJECTED");
    expect(adoptedPg.pgProjectedAtSeconds).toBe(nowSec + 10);

    // Valid 011 status transition (PG_PROJECTED -> CHECKPOINT_ADVANCED, version + 1) attempting to alter already-recorded pg_projected_at_seconds is blocked by Migration 014 trigger
    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents
         SET status = 'CHECKPOINT_ADVANCED',
             checkpoint_advanced_evidence = $1::jsonb,
             checkpoint_advanced_at_seconds = $2,
             pg_projected_at_seconds = 1,
             version = version + 1
         WHERE intent_id = 'int-fenced'`,
        [
          JSON.stringify({
            intentId: "int-fenced",
            clusterId: "cl-int",
            targetEpochId: "ep-2",
            targetEpochHeight: 2,
            priorCheckpointDigest: seeded.proposal.recoveryCheckpointDigest,
            newCheckpointDigest: "f".repeat(64),
            recordedAtSeconds: nowSec + 20,
          }),
          nowSec + 20,
        ],
      ),
    ).rejects.toThrow(/pg_projected_evidence is immutable/i);

    // Stale worker (token 1) cannot advance CHECKPOINT_ADVANCED after token 2 takeover
    const cpEv: CheckpointAdvancedEvidenceV1 = {
      intentId: "int-fenced",
      clusterId: "cl-int",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      priorCheckpointDigest: seeded.proposal.recoveryCheckpointDigest,
      newCheckpointDigest: "f".repeat(64),
      recordedAtSeconds: nowSec + 20,
    };
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-int",
          intentId: "int-fenced",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-i1",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) =>
          svc.recordCheckpointAdvancedFenced({
            fencedClient: fc,
            intentId: "int-fenced",
            expectedVersion: projected.version,
            evidence: cpEv,
          }),
      ),
    ).rejects.toMatchObject({ code: "STALE_FENCING_TOKEN" });

    // Owner w-2 (token 2) advances CHECKPOINT_ADVANCED and completes intent
    const cpAdvanced = await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-int",
        intentId: "int-fenced",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-i2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) =>
        svc.recordCheckpointAdvancedFenced({
          fencedClient: fc,
          intentId: "int-fenced",
          expectedVersion: projected.version,
          evidence: cpEv,
        }),
    );
    const completed = await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-int",
        intentId: "int-fenced",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-i2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) =>
        svc.completeIntentFenced({
          fencedClient: fc,
          intentId: "int-fenced",
          expectedVersion: cpAdvanced.version,
          completedAtSeconds: nowSec + 30,
        }),
    );
    expect(completed.status).toBe("COMPLETED");
  });

  it("9. Two sequential legacy recoveries preserve operator_reconciled per boundary while installing new fence on distinct snapshot", async () => {
    const { pool } = await createDisposableDb();
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-leg2" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    // Legacy recovery #1 (ep-l1, index 1)
    const snap1 = await buildSnapshotBundle({
      clusterId: "cl-leg2",
      epochId: "ep-l1",
      epochHeight: 1,
      snapshotIndex: 1n,
      etcdRevision: 10n,
      createdAtSeconds: nowSec,
      policyId: "pol-l",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 20n,
      maxLimit: 500n,
    });
    const initUnsigned: EpochInitializePayload = {
      epochId: "ep-l1",
      epochHeight: 1,
      sequenceFloor: 1n,
      createdSeconds: nowSec,
      issuerWitnessId: "w-snap-1",
      issuerPublicKey: snap1.pubHex,
      issuerKeyFingerprint: snap1.fp,
      bootstrapTrustDigest: snap1.trustDigest,
    };
    const initSig = await snap1.wSigner.signManifest!(
      formatEpochInitializeBootstrapMessage("cl-leg2", {
        epochId: "ep-l1",
        epochHeight: 1,
        sequenceFloor: 1n,
        issuerWitnessId: "w-snap-1",
        issuerPublicKey: snap1.pubHex,
        issuerKeyFingerprint: snap1.fp,
        bootstrapTrustDigest: snap1.trustDigest,
      }),
    );
    const initPayload: EpochInitializePayload = {
      ...initUnsigned,
      bootstrapSignatureHex: initSig.signatureHex,
    };
    const initHash = computeCanonicalPayloadHash(initPayload, 2);
    const initEntry: CommittedConsensusEntry<"EPOCH_INITIALIZE"> = {
      epochId: "ep-l1",
      appLogIndex: 1n,
      raftTerm: 1n,
      physicalCursor: { etcdRevision: 10n, subIndex: 0 },
      commandType: "EPOCH_INITIALIZE",
      payload: initPayload,
      payloadHash: initHash,
      proposalId: "prop-l1-1",
      committedAtSeconds: nowSec,
      canonicalizationVersion: 2,
    };
    const initApplied = ConsensusStateMachine.apply(createInitialState("cl-leg2"), initEntry);
    expect(initApplied.status).toBe("APPLIED");
    const snap1Matching = {
      record: { ...snap1.record, chainHeadHash: initApplied.state.chainHeadHash },
      loadedState: { ...snap1.loadedState, chainHeadHash: initApplied.state.chainHeadHash },
    };

    await store.applySnapshotCatchUp(snap1Matching.record, snap1Matching.loadedState, {
      authorizedKeys: snap1.authorizedKeys,
      installRecoveryFences: true,
      persistSnapshotRecord: true,
    });
    const winId = computeCanonicalWindowId("cl-leg2", "pol-l", "DAILY", dayStart);
    const initJsonObj = {
      ...initPayload,
      sequenceFloor: initPayload.sequenceFloor.toString(),
    };
    await pool.query(
      `INSERT INTO witness_consensus_log (
         epoch_id, log_index, term, etcd_revision, payload_type, payload, payload_hash, proposal_id, committed_at_seconds, canonicalization_version, sub_index
       ) VALUES ('ep-l1', 1, 1, 10, 'EPOCH_INITIALIZE', $1::jsonb, $2, 'prop-l1-1', $3, 2, 0)`,
      [JSON.stringify(initJsonObj), initHash, nowSec],
    );
    await pool.query(`UPDATE witness_accumulators SET operator_reconciled = TRUE WHERE window_id = $1`, [winId]);

    // Retry of legacy #1 preserves operator_reconciled = TRUE
    await store.applySnapshotCatchUp(snap1Matching.record, snap1Matching.loadedState, {
      authorizedKeys: snap1.authorizedKeys,
      installRecoveryFences: true,
      persistSnapshotRecord: true,
    });
    const afterRetry1 = await pool.query(`SELECT operator_reconciled, recovery_fence_intent_id FROM witness_accumulators WHERE window_id = $1`, [winId]);
    expect(afterRetry1.rows[0].operator_reconciled).toBe(true);
    expect(afterRetry1.rows[0].recovery_fence_intent_id).toBe(computeLegacyRecoveryBoundaryId("ep-l1", 1n));

    // Legacy recovery #2 (ep-l2, index 2) gets distinct boundary ID -> re-fences with operator_reconciled = FALSE
    const snap2 = await buildSnapshotBundle({
      clusterId: "cl-leg2",
      epochId: "ep-l2",
      epochHeight: 2,
      snapshotIndex: 2n,
      etcdRevision: 20n,
      createdAtSeconds: nowSec + 50,
      policyId: "pol-l",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 30n,
      maxLimit: 500n,
    });
    await store.applySnapshotCatchUp(snap2.record, snap2.loadedState, {
      authorizedKeys: snap2.authorizedKeys,
      installRecoveryFences: true,
      persistSnapshotRecord: true,
    });
    const afterRec2 = await pool.query(`SELECT recovery_fenced, operator_reconciled, recovery_fence_intent_id FROM witness_accumulators WHERE window_id = $1`, [winId]);
    expect(afterRec2.rows[0].recovery_fenced).toBe(true);
    expect(afterRec2.rows[0].operator_reconciled).toBe(false);
    expect(afterRec2.rows[0].recovery_fence_intent_id).toBe(computeLegacyRecoveryBoundaryId("ep-l2", 2n));
  });

  it("10. Closes legacy withFencedPgTransaction bypass on RECOVERY_V2 clusters and covers guard/revocation/op-auth edge cases", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const revStore = new PostgresOperatorKeyRevocationStore(pool);
    const nowSec = Math.floor(Date.now() / 1000);

    // Pre-Gate-B LEGACY cluster works with withFencedPgTransaction
    const legLease = await lockSvc.acquire({
      clusterId: "cl-leg-ok",
      intentId: "int-leg-ok",
      ownerId: "w-leg",
      ttlSeconds: 60,
      nowSeconds: nowSec,
    });
    const legOut = await lockSvc.withFencedPgTransaction(
      {
        clusterId: "cl-leg-ok",
        ownerId: "w-leg",
        lockId: legLease.lockId,
        fencingToken: legLease.fencingToken,
        nowSeconds: nowSec + 1,
      },
      async () => "legacy-ok",
    );
    expect(legOut).toBe("legacy-ok");

    // Cluster with RECOVERY_V2 lock_mode rejects withFencedPgTransaction
    const { seeded, op3 } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-bypass",
      intentId: "int-bypass",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 5n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-bypass",
      intentId: "int-bypass",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-v2",
      lockId: "lock-v2",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });
    await expect(
      lockSvc.withFencedPgTransaction(
        {
          clusterId: "cl-bypass",
          ownerId: "w-v2",
          lockId: "lock-v2",
          fencingToken: 1n,
          nowSeconds: nowSec + 1,
        },
        async () => "bypassed",
      ),
    ).rejects.toMatchObject({ code: "LEGACY_LOCK_PROHIBITED_FOR_RECOVERY" });

    // Even if released (lock_mode='LEGACY', owner_id=NULL, max_etcd_generation_seen=1), withFencedPgTransaction still rejects
    await pool.query(
      `UPDATE witness_recovery_execution_locks
       SET owner_id = NULL, intent_id = NULL,
           acquired_at_seconds = NULL, expires_at_seconds = NULL,
           released_at_seconds = $1, lock_mode = 'LEGACY',
           proposal_digest = NULL, etcd_generation = NULL, active_op_auth_digest = NULL,
           lease_version = lease_version + 1
       WHERE cluster_id = 'cl-bypass'`,
      [nowSec + 10],
    );
    await expect(
      lockSvc.withFencedPgTransaction(
        {
          clusterId: "cl-bypass",
          ownerId: "w-v2",
          lockId: "lock-v2",
          fencingToken: 1n,
          nowSeconds: nowSec + 11,
        },
        async () => "bypassed",
      ),
    ).rejects.toMatchObject({ code: "LEGACY_LOCK_PROHIBITED_FOR_RECOVERY" });

    // LOCK_NOT_FOUND, LOCK_NOT_HELD, invalid retry bounds
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-missing",
          intentId: "int-bypass",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-1",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "LOCK_NOT_FOUND" });

    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-bypass",
          intentId: "int-bypass",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-v2",
          lockId: "lock-v2",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "LOCK_NOT_HELD" });

    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-bypass",
          intentId: "int-bypass",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-v2",
          lockId: "lock-v2",
          fencingToken: 1n,
          etcdGeneration: 1n,
          maxSerializationRetries: -1,
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "INVALID_LOCK_PARAMS" });

    // expectedActiveOpAuthDigest validation + missing consumption + revoked consumption signer key
    const authDigest = "7".repeat(64);
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-bypass",
      intentId: "int-bypass",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-v2",
      lockId: "lock-v2-auth",
      fencingToken: 2n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 120,
      activeOpAuthDigest: authDigest,
    });

    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-bypass",
          intentId: "int-bypass",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-v2",
          lockId: "lock-v2-auth",
          fencingToken: 2n,
          etcdGeneration: 2n,
          expectedActiveOpAuthDigest: "8".repeat(64),
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "OP_AUTH_BINDING_MISMATCH" });

    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-bypass",
          intentId: "int-bypass",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-v2",
          lockId: "lock-v2-auth",
          fencingToken: 2n,
          etcdGeneration: 2n,
          expectedActiveOpAuthDigest: authDigest,
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "OP_AUTH_CONSUMPTION_MISSING" });

    await pool.query(
      `INSERT INTO witness_recovery_op_auth_consumptions (
         op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
         target_etcd_cluster_id, target_epoch_id, target_epoch_height,
         proposed_app_log_index, proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
         etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
         issued_at_seconds, expires_at_seconds, consumed_at_seconds
       ) VALUES ($1, 2, 'int-bypass', 'cl-bypass', $2, '9001', 'ep-2', 2, 5, $3, $4, NULL, 2, 2, 'lock-v2-auth', 'w-v2', $5, $6, $7, $8, $7)`,
      [
        authDigest,
        seeded.proposal.proposalDigest,
        "e".repeat(64),
        seeded.proposal.recoveryCheckpointDigest,
        op3.operatorId,
        op3.keyFingerprint,
        nowSec,
        nowSec + 3600,
      ],
    );
    const validAuthRes = await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-bypass",
        intentId: "int-bypass",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-v2",
        lockId: "lock-v2-auth",
        fencingToken: 2n,
        etcdGeneration: 2n,
        expectedActiveOpAuthDigest: authDigest,
      },
      async (fc) => fc.context.activeOpAuthDigest,
    );
    expect(validAuthRes).toBe(authDigest);

    // Revoking consumption signer key immediately blocks fenced TX even when not in params.operatorKeyFingerprints
    await revStore.revokeOperatorKey({
      keyFingerprint: op3.keyFingerprint,
      operatorId: op3.operatorId,
      reason: "key compromise",
      revokedBy: "sec-ops",
      revokedAtSeconds: nowSec,
    });
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-bypass",
          intentId: "int-bypass",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-v2",
          lockId: "lock-v2-auth",
          fencingToken: 2n,
          etcdGeneration: 2n,
          expectedActiveOpAuthDigest: authDigest,
        },
        async () => "nope",
      ),
    ).rejects.toMatchObject({ code: "REVOKED_RECOVERY_OPERATOR" });
  });

  it("11. Enforces mandatory recoveryManifestDigest and checkpointDigest parity (missing, null, mismatch, match) before PG mutations", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-dig" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    // Case A: approved intent has non-null recoveryManifestDigest
    const manifestDig = "a".repeat(64);
    const checkpointDig = "b".repeat(64);
    const { seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-dig",
      intentId: "int-dig-1",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 5n,
      chainHeadHash: "e".repeat(64),
      manifestDigest: manifestDig,
      checkpointDigest: checkpointDig,
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-dig",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 5n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-dig",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 20n,
      maxLimit: 100n,
    });
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-dig",
      intentId: "int-dig-1",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-d1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    const badCases: Array<{
      label: string;
      manifestDigest: unknown;
      checkpointDigest: unknown;
      expectedCode: string;
    }> = [
      { label: "omitted manifest", manifestDigest: undefined, checkpointDigest: checkpointDig, expectedCode: "RECOVERY_MANIFEST_MISMATCH" },
      { label: "null manifest when intent non-null", manifestDigest: null, checkpointDigest: checkpointDig, expectedCode: "RECOVERY_MANIFEST_MISMATCH" },
      { label: "wrong manifest", manifestDigest: "9".repeat(64), checkpointDigest: checkpointDig, expectedCode: "RECOVERY_MANIFEST_MISMATCH" },
      { label: "omitted checkpoint", manifestDigest: manifestDig, checkpointDigest: undefined, expectedCode: "RECOVERY_CHECKPOINT_MISMATCH" },
      { label: "null checkpoint", manifestDigest: manifestDig, checkpointDigest: null, expectedCode: "RECOVERY_CHECKPOINT_MISMATCH" },
      { label: "wrong checkpoint", manifestDigest: manifestDig, checkpointDigest: "8".repeat(64), expectedCode: "RECOVERY_CHECKPOINT_MISMATCH" },
    ];
    for (const bc of badCases) {
      await expect(
        lockSvc.withFencedRecoveryTransaction(
          {
            clusterId: "cl-dig",
            intentId: "int-dig-1",
            proposalDigest: seeded.proposal.proposalDigest,
            ownerId: "w-1",
            lockId: "lock-d1",
            fencingToken: 1n,
            etcdGeneration: 1n,
          },
          async (fc) =>
            store.applySnapshotCatchUpStrict({
              fencedClient: fc,
              approvedIntent: seeded,
              record: snap.record,
              loadedState: snap.loadedState,
              recoveryManifestDigest: bc.manifestDigest as string | null,
              checkpointDigest: bc.checkpointDigest as string | null,
              recoveryOptions: { authorizedKeys: snap.authorizedKeys, persistSnapshotRecord: true },
            }),
        ),
      ).rejects.toMatchObject({ code: bc.expectedCode });
    }
    const zeroProj = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_raft_state WHERE cluster_id = 'cl-dig'`);
    expect(Number(zeroProj.rows[0].cnt)).toBe(0);

    // Matching non-null digests succeed
    const okNonNull = await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-dig",
        intentId: "int-dig-1",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-d1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) =>
        store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: manifestDig,
          checkpointDigest: checkpointDig,
          recoveryOptions: { authorizedKeys: snap.authorizedKeys, persistSnapshotRecord: true },
        }),
    );
    expect(okNonNull.applied).toBe(true);

    // Case B: approved intent has manifestDigest === null -> non-null manifestDigest or undefined must fail closed
    const { seeded: seededNull } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-dig2",
      intentId: "int-dig-2",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-3",
      snapshotIndex: 5n,
      chainHeadHash: "e".repeat(64),
      manifestDigest: null,
      checkpointDigest: checkpointDig,
      nowSec,
    });
    const storeNull = new PostgresConsensusStore({ pool, clusterId: "cl-dig2" });
    const snap2 = await buildSnapshotBundle({
      clusterId: "cl-dig2",
      epochId: "ep-3",
      epochHeight: 2,
      snapshotIndex: 5n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-dig2",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 20n,
      maxLimit: 100n,
    });
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-dig2",
      intentId: "int-dig-2",
      proposalDigest: seededNull.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-d2",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-dig2",
          intentId: "int-dig-2",
          proposalDigest: seededNull.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-d2",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) =>
          storeNull.applySnapshotCatchUpStrict({
            fencedClient: fc,
            approvedIntent: seededNull,
            record: snap2.record,
            loadedState: snap2.loadedState,
            recoveryManifestDigest: "c".repeat(64),
            checkpointDigest: checkpointDig,
            recoveryOptions: { authorizedKeys: snap2.authorizedKeys, persistSnapshotRecord: true },
          }),
      ),
    ).rejects.toMatchObject({ code: "RECOVERY_MANIFEST_MISMATCH" });
  });

  it("12. Enforces multi-cluster isolation (sequential + simultaneous barrier-overlapped two-cluster strict recovery)", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { seeded: seedA } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-iso-a",
      intentId: "int-iso-a",
      sourceEpochId: "ep-a1",
      targetEpochId: "ep-a2",
      snapshotIndex: 4n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const { seeded: seedB } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-iso-b",
      intentId: "int-iso-b",
      sourceEpochId: "ep-b1",
      targetEpochId: "ep-b2",
      sourceEpochHeight: 2,
      targetEpochHeight: 3,
      snapshotIndex: 4n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snapA = await buildSnapshotBundle({
      clusterId: "cl-iso-a",
      epochId: "ep-a2",
      epochHeight: 2,
      snapshotIndex: 4n,
      etcdRevision: 40n,
      createdAtSeconds: nowSec,
      policyId: "pol-a",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 15n,
      maxLimit: 100n,
    });
    const snapB = await buildSnapshotBundle({
      clusterId: "cl-iso-b",
      epochId: "ep-b2",
      epochHeight: 3,
      snapshotIndex: 4n,
      etcdRevision: 41n,
      createdAtSeconds: nowSec,
      policyId: "pol-b",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 25n,
      maxLimit: 200n,
    });
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-iso-a",
      intentId: "int-iso-a",
      proposalDigest: seedA.proposal.proposalDigest,
      ownerId: "w-a",
      lockId: "lock-a",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-iso-b",
      intentId: "int-iso-b",
      proposalDigest: seedB.proposal.proposalDigest,
      ownerId: "w-b",
      lockId: "lock-b",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    const storeA = new PostgresConsensusStore({ pool, clusterId: "cl-iso-a" });
    const storeB = new PostgresConsensusStore({ pool, clusterId: "cl-iso-b" });

    // Barrier guarantees Cluster A & Cluster B execute overlapping strict recovery transactions without blocking or ACCUMULATOR_UNEXPLAINED_EXTRA_ROW
    const aEntered = createDeferred();
    const bEntered = createDeferred();
    const [outA, outB] = await Promise.all([
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-iso-a",
          intentId: "int-iso-a",
          proposalDigest: seedA.proposal.proposalDigest,
          ownerId: "w-a",
          lockId: "lock-a",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) => {
          const r = await storeA.applySnapshotCatchUpStrict({
            fencedClient: fc,
            approvedIntent: seedA,
            record: snapA.record,
            loadedState: snapA.loadedState,
            recoveryManifestDigest: seedA.proposal.recoveryManifestDigest,
            checkpointDigest: seedA.proposal.recoveryCheckpointDigest,
            recoveryOptions: { authorizedKeys: snapA.authorizedKeys, installRecoveryFences: true, persistSnapshotRecord: true },
          });
          aEntered.resolve();
          await bEntered.promise;
          return r;
        },
      ),
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-iso-b",
          intentId: "int-iso-b",
          proposalDigest: seedB.proposal.proposalDigest,
          ownerId: "w-b",
          lockId: "lock-b",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) => {
          const r = await storeB.applySnapshotCatchUpStrict({
            fencedClient: fc,
            approvedIntent: seedB,
            record: snapB.record,
            loadedState: snapB.loadedState,
            recoveryManifestDigest: seedB.proposal.recoveryManifestDigest,
            checkpointDigest: seedB.proposal.recoveryCheckpointDigest,
            recoveryOptions: { authorizedKeys: snapB.authorizedKeys, installRecoveryFences: true, persistSnapshotRecord: true },
          });
          bEntered.resolve();
          await aEntered.promise;
          return r;
        },
      ),
    ]);
    expect(outA.applied).toBe(true);
    expect(outB.applied).toBe(true);
  });

  it("13. Excludes RELEASED_AFTER_AUDIT outbox rows, avoids app_log_index=1 placeholder collisions, and rejects reconcilePartialQuarantineLedger conflicts", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-qfix" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-qfix",
      intentId: "int-qfix",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 8n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-qfix",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 8n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-qf",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 100n,
      maxLimit: 500n,
    });
    const winId = computeCanonicalWindowId("cl-qfix", "pol-qf", "DAILY", dayStart);
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-qfix",
      intentId: "int-qfix",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-qf1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qfix",
        intentId: "int-qfix",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-qf1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) =>
        store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: [
              {
                ticketId: "t-unres",
                clusterId: "cl-qfix",
                epochId: "ep-2",
                windowId: winId,
                requestedAmount: "25",
                appLogIndex: "2",
                consensusEntryHash: "1".repeat(64),
                postApplicationChainHeadHash: "2".repeat(64),
                quarantineReason: "MISSING_OUTBOX",
                evidenceStatus: "NO_OUTBOX_EVIDENCE",
              },
            ],
            persistSnapshotRecord: true,
          },
        }),
    );

    // Ticket settled via manual audit (witness_tickets.state = RELEASED_AFTER_AUDIT, outbox.status = 'QUARANTINED')
    // without a witness_quarantine_records row MUST NOT be counted in COMPLETE live unresolved sum!
    await pool.query(
      `INSERT INTO witness_tickets (
         ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
         requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
       ) VALUES ('t-aud-only', 'auth-aud-only', 'ep-2', 'pol-qf', 1, $1, 'RELEASED_AFTER_AUDIT', 40, 1, $2, $3, $3, $4)`,
      [winId, nowSec + 3600, nowSec, `sha256:${"c".repeat(64)}`],
    );
    await pool.query(
      `INSERT INTO witness_signing_outbox (
         intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
         created_at_seconds, updated_at_seconds
       ) VALUES ('oi-aud-only', 't-aud-only', 'ep-2', 1, '{}', 'QUARANTINED', $1, 40, $2, $2)`,
      [winId, nowSec],
    );

    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-qfix",
      intentId: "int-qfix",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-2",
      lockId: "lock-qf2",
      fencingToken: 2n,
      etcdGeneration: 2n,
      expiresAtSeconds: nowSec + 120,
    });
    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qfix",
        intentId: "int-qfix",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-2",
        lockId: "lock-qf2",
        fencingToken: 2n,
        etcdGeneration: 2n,
      },
      async (fc) =>
        store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snap.authorizedKeys,
            installRecoveryFences: true,
            quarantineDetailStatus: "COMPLETE",
            quarantinedTickets: [
              {
                ticketId: "t-unres",
                clusterId: "cl-qfix",
                epochId: "ep-2",
                windowId: winId,
                requestedAmount: "25",
                appLogIndex: "2",
                consensusEntryHash: "1".repeat(64),
                postApplicationChainHeadHash: "2".repeat(64),
                quarantineReason: "MISSING_OUTBOX",
                evidenceStatus: "NO_OUTBOX_EVIDENCE",
              },
            ],
            persistSnapshotRecord: true,
          },
        }),
    );
    const accComplete = await pool.query(`SELECT quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
    expect(Number(accComplete.rows[0].quarantined_amount)).toBe(25);

    // Multiple archived-receipt placeholders under PARTIAL_UNKNOWN_PRE_SNAPSHOT (no uq_quarantine_epoch_log collision!)
    await pool.query(
      `UPDATE witness_accumulators SET quarantine_detail_status = 'PARTIAL_UNKNOWN_PRE_SNAPSHOT' WHERE window_id = $1`,
      [winId],
    );
    const grpcSvc = new GrpcWitnessServiceImpl({ pool, signer: snap.wSigner, consensusMode: "pg-only", clusterId: "cl-qfix" });
    for (let i = 1; i <= 2; i++) {
      const tid = `t-arch-${i}`;
      const rec = {
        version: 1 as const,
        witnessId: "w-snap-1",
        epochId: "ep-2",
        sequenceNumber: String(10 + i),
        ticketId: tid,
        authorizationId: `auth-arch-${i}`,
        bindingDigest: `sha256:${String(i).repeat(64)}`,
        policyId: "pol-qf",
        policyRevision: 1,
        debitedAmount: "10",
        budgetWindows: [],
        committedAtSeconds: nowSec,
      };
      const pre = formatCanonicalPreimage(rec);
      const sig = await snap.wSigner.signReceipt(pre, 1);
      await pool.query(
        `INSERT INTO witness_tickets (
           ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, state,
           requested_amount, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, binding_digest
         ) VALUES ($1, $2, 'ep-2', 'pol-qf', 1, $3, 'QUARANTINED_UNCONFIRMED', 10, $4, $5, $6, $6, $7)`,
        [tid, rec.authorizationId, winId, 10 + i, nowSec + 3600, nowSec, rec.bindingDigest],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount,
           signer_key_id, signer_public_key_hex, signature_hex, signing_generation, created_at_seconds, updated_at_seconds
         ) VALUES ($1, $2, 'ep-2', $3, $4, 'QUARANTINED', $5, 10, 'w-snap-1', $6, $7, 1, $8, $8)`,
        [`oi-arch-${i}`, tid, 10 + i, pre, winId, snap.pubHex, sig.signatureHex, nowSec],
      );
      await grpcSvc.reconcileQuarantinedTicketWithArchivedReceipt({
        ticketId: tid,
        epochId: "ep-2",
        archivedReceipt: { ...rec, signature: sig.signatureHex },
        reconciliationIdempotencyKey: `rk-arch-${i}`,
        operatorId: "op-admin",
      });
    }
    const placeholders = await pool.query(
      `SELECT ticket_id, app_log_index, evidence_status FROM witness_quarantine_records WHERE ticket_id LIKE 't-arch-%' ORDER BY ticket_id ASC`,
    );
    expect(placeholders.rows).toEqual([
      { ticket_id: "t-arch-1", app_log_index: null, evidence_status: "COMMITTED_VIA_ARCHIVE" },
      { ticket_id: "t-arch-2", app_log_index: null, evidence_status: "COMMITTED_VIA_ARCHIVE" },
    ]);

    // Conflicting reconcilePartialQuarantineLedger rejects instead of silently doing ON CONFLICT DO NOTHING
    await expect(
      grpcSvc.reconcilePartialQuarantineLedger({
        windowId: winId,
        epochId: "ep-2",
        operatorId: "op-admin",
        records: [
          {
            ticketId: "t-unres",
            requestedAmount: "999",
            appLogIndex: "2",
            consensusEntryHash: "1".repeat(64),
            postApplicationChainHeadHash: "2".repeat(64),
            quarantineReason: "MISSING_OUTBOX",
            evidenceStatus: "NO_OUTBOX_EVIDENCE",
          },
        ],
      }),
    ).rejects.toThrow(/QUARANTINE_RECORD_CONFLICT/i);
  });

  it("14. Exercises real PostgreSQL SQLSTATE 40001 and 40P01 with full-TX rollback, retry revalidation, exhaustion, and non-retryable rollback", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const revStore = new PostgresOperatorKeyRevocationStore(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-realpg" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { seeded, op3 } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-realpg",
      intentId: "int-realpg",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 5n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-realpg",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 5n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-rp",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 10n,
      maxLimit: 500n,
    });
    const wA = computeCanonicalWindowId("cl-realpg", "pol-rp", "DAILY", dayStart);
    const wB = computeCanonicalWindowId("cl-realpg", "pol-rp2", "DAILY", dayStart);
    const polRp = snap.loadedState.policies.get("pol-rp:1")!;
    await pool.query(
      `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
       VALUES
         ('cl-realpg', 'pol-rp', 1, $1, $2::jsonb, $4),
         ('cl-realpg', 'pol-rp2', 1, $3, '{}'::jsonb, $4)`,
      [polRp.policyHash, polRp.definitionJson, "b".repeat(64), nowSec],
    );
    await pool.query(
      `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
       VALUES
         ($1, 'cl-realpg', 'pol-rp', 1, 'DAILY', $3, 10, 0, 500),
         ($2, 'cl-realpg', 'pol-rp2', 1, 'DAILY', $3, 0, 0, 500)`,
      [wA, wB, dayStart],
    );
    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-realpg",
      intentId: "int-realpg",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-rp1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    // A) Real PostgreSQL SQLSTATE 40001 + full-TX rollback + retry revalidation + final DB state verification
    const obs40001: string[] = [];
    const fencedWith40001Observer = new PostgresRecoveryExecutionLock(
      wrapPoolSqlstateObserver(pool, (code) => obs40001.push(code)),
    );
    const tx1OpenBarrier = createDeferred();
    const txBUpdatedAndCommitted = createDeferred();
    let attemptNum = 0;
    let sentinelSeenInAttempt2 = 999;

    const peer40001P = (async () => {
      await tx1OpenBarrier.promise;
      const peer = await pool.connect();
      try {
        await peer.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
        await peer.query(`UPDATE witness_accumulators SET held_amount = 1 WHERE window_id = $1`, [wB]);
        await peer.query("COMMIT");
      } finally {
        peer.release();
      }
      txBUpdatedAndCommitted.resolve();
    })();

    const tx40001Out = await fencedWith40001Observer.withFencedRecoveryTransaction(
      {
        clusterId: "cl-realpg",
        intentId: "int-realpg",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-rp1",
        fencingToken: 1n,
        etcdGeneration: 1n,
        operatorKeyFingerprints: [op3.keyFingerprint],
        maxSerializationRetries: 3,
      },
      async (fc) => {
        attemptNum += 1;
        if (attemptNum === 1) {
          await fc.client.query(
            `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-rollback-probe', 99, $1)`,
            [nowSec],
          );
          await fc.client.query(`SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`, [wB]);
          tx1OpenBarrier.resolve();
          await txBUpdatedAndCommitted.promise;
          await fc.client.query(`UPDATE witness_accumulators SET held_amount = 2 WHERE window_id = $1`, [wB]);
          return "should-not-commit";
        }
        const probeRes = await fc.client.query(`SELECT COUNT(*) AS cnt FROM witness_epochs WHERE epoch_id = 'ep-rollback-probe'`);
        sentinelSeenInAttempt2 = Number(probeRes.rows[0].cnt);
        await fc.client.query(`UPDATE witness_accumulators SET held_amount = 0 WHERE window_id = $1`, [wB]);
        return store.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seeded,
          record: snap.record,
          loadedState: snap.loadedState,
          recoveryManifestDigest: seeded.proposal.recoveryManifestDigest,
          checkpointDigest: seeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: { authorizedKeys: snap.authorizedKeys, installRecoveryFences: true, persistSnapshotRecord: true },
        });
      },
    );
    await peer40001P;
    expect(obs40001).toContain("40001");
    expect(attemptNum).toBe(2);
    expect(sentinelSeenInAttempt2).toBe(0);
    expect((tx40001Out as { applied: boolean }).applied).toBe(true);

    // B) Retry exhaustion -> RECOVERY_SERIALIZATION_EXHAUSTED + clean rollback + zero leaked connections
    const exhaustBarrier1 = createDeferred();
    const exhaustPeerReady1 = createDeferred();
    const exhaustBarrier2 = createDeferred();
    const exhaustPeerReady2 = createDeferred();
    let exAttempts = 0;
    const obsExhaust: string[] = [];
    const exhaustLock = new PostgresRecoveryExecutionLock(
      wrapPoolSqlstateObserver(pool, (code) => obsExhaust.push(code)),
    );
    const peerExhaust = (async () => {
      for (const [waitOpen, notifyDone, val] of [
        [exhaustBarrier1, exhaustPeerReady1, 5],
        [exhaustBarrier2, exhaustPeerReady2, 6],
      ] as const) {
        await waitOpen.promise;
        const c = await pool.connect();
        try {
          await c.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
          await c.query(`UPDATE witness_accumulators SET held_amount = $1 WHERE window_id = $2`, [val, wB]);
          await c.query("COMMIT");
        } finally {
          c.release();
        }
        notifyDone.resolve();
      }
    })();
    await expect(
      exhaustLock.withFencedRecoveryTransaction(
        {
          clusterId: "cl-realpg",
          intentId: "int-realpg",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-rp1",
          fencingToken: 1n,
          etcdGeneration: 1n,
          maxSerializationRetries: 1,
        },
        async (fc) => {
          exAttempts += 1;
          await fc.client.query(
            `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-exhaust-probe', 98, $1)`,
            [nowSec],
          );
          await fc.client.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [wB]);
          if (exAttempts === 1) {
            exhaustBarrier1.resolve();
            await exhaustPeerReady1.promise;
          } else {
            exhaustBarrier2.resolve();
            await exhaustPeerReady2.promise;
          }
          await fc.client.query(`UPDATE witness_accumulators SET held_amount = 99 WHERE window_id = $1`, [wB]);
          return "never";
        },
      ),
    ).rejects.toMatchObject({ code: "RECOVERY_SERIALIZATION_EXHAUSTED" });
    await peerExhaust;
    expect(obsExhaust.filter((c) => c === "40001").length).toBe(2);
    expect(exAttempts).toBe(2);
    const exhaustProbe = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_epochs WHERE epoch_id = 'ep-exhaust-probe'`);
    expect(Number(exhaustProbe.rows[0].cnt)).toBe(0);

    // C) Retry rechecks ownership/revocation/expiry: operator key revoked during retry fails closed before 2nd callback run
    const revOpen = createDeferred();
    const revPeerDone = createDeferred();
    let revAttempts = 0;
    const revPeer = (async () => {
      await revOpen.promise;
      const c = await pool.connect();
      try {
        await c.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
        await c.query(`UPDATE witness_accumulators SET held_amount = 7 WHERE window_id = $1`, [wB]);
        await c.query("COMMIT");
      } finally {
        c.release();
      }
      await revStore.revokeOperatorKey({
        keyFingerprint: op3.keyFingerprint,
        operatorId: op3.operatorId,
        reason: "revoked mid-retry",
        revokedBy: "sec-admin",
        revokedAtSeconds: nowSec + 5,
      });
      revPeerDone.resolve();
    })();
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-realpg",
          intentId: "int-realpg",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-rp1",
          fencingToken: 1n,
          etcdGeneration: 1n,
          operatorKeyFingerprints: [op3.keyFingerprint],
          maxSerializationRetries: 2,
        },
        async (fc) => {
          revAttempts += 1;
          await fc.client.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [wB]);
          revOpen.resolve();
          await revPeerDone.promise;
          await fc.client.query(`UPDATE witness_accumulators SET held_amount = 8 WHERE window_id = $1`, [wB]);
          return "never";
        },
      ),
    ).rejects.toMatchObject({ code: "REVOKED_RECOVERY_OPERATOR" });
    await revPeer;
    expect(revAttempts).toBe(1);

    // D) Real PostgreSQL SQLSTATE 40P01 deadlock detection + full rollback + automatic retry success
    await pool.query(`UPDATE witness_accumulators SET held_amount = 0 WHERE window_id = $1`, [wB]);
    const txDL1LockedA = createDeferred();
    const txDL2LockedBAndWaitingA = createDeferred();
    const obs40P01: string[] = [];
    const dlLockSvc = new PostgresRecoveryExecutionLock(
      wrapPoolSqlstateObserver(pool, (code) => obs40P01.push(code)),
    );
    let dlAttempts = 0;

    const peerDeadlockP = (async () => {
      await txDL1LockedA.promise;
      const peer = await pool.connect();
      try {
        await peer.query("BEGIN");
        await peer.query(`SELECT window_id FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`, [wB]);
        txDL2LockedBAndWaitingA.resolve();
        // Wait 120ms so TX1 (dlLockSvc) enters lock wait on wB FIRST and wins DeadLockCheck victim selection with 40P01
        await new Promise((r) => setTimeout(r, 120));
        await peer.query(`SELECT window_id FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`, [wA]);
        await peer.query("COMMIT");
      } catch {
        await peer.query("ROLLBACK").catch(() => {});
      } finally {
        peer.release();
      }
    })();

    const dlOut = await dlLockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-realpg",
        intentId: "int-realpg",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-rp1",
        fencingToken: 1n,
        etcdGeneration: 1n,
        maxSerializationRetries: 3,
      },
      async (fc) => {
        dlAttempts += 1;
        await fc.client.query(
          `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ($1, $2, $3)`,
          [`ep-dl-${dlAttempts}`, 100 + dlAttempts, nowSec],
        );
        if (dlAttempts === 1) {
          await fc.client.query(`SELECT window_id FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`, [wA]);
          txDL1LockedA.resolve();
          await txDL2LockedBAndWaitingA.promise;
          await fc.client.query(`SELECT window_id FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`, [wB]);
        }
        return "dl-ok";
      },
    );
    await peerDeadlockP;
    expect(dlOut).toBe("dl-ok");
    expect(obs40P01).toContain("40P01");
    expect(dlAttempts).toBe(2);
    const rolledBack = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_epochs WHERE epoch_id = 'ep-dl-1'`);
    expect(Number(rolledBack.rows[0].cnt)).toBe(0);
    const committedRetry = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_epochs WHERE epoch_id = 'ep-dl-2'`);
    expect(Number(committedRetry.rows[0].cnt)).toBe(1);

    // E) Non-retryable error rolls back immediately (1 attempt) and releases connections cleanly
    let nonRetryAttempts = 0;
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-realpg",
          intentId: "int-realpg",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-rp1",
          fencingToken: 1n,
          etcdGeneration: 1n,
          maxSerializationRetries: 3,
        },
        async (fc) => {
          nonRetryAttempts += 1;
          await fc.client.query(
            `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-nonretry-probe', 150, $1)`,
            [nowSec],
          );
          throw new RecoveryExecutionGuardError("non-retryable test error", "NON_RETRYABLE_TEST");
        },
      ),
    ).rejects.toMatchObject({ code: "NON_RETRYABLE_TEST" });
    expect(nonRetryAttempts).toBe(1);
    const nonRetryCheck = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_epochs WHERE epoch_id = 'ep-nonretry-probe'`);
    expect(Number(nonRetryCheck.rows[0].cnt)).toBe(0);
    expect(pool.idleCount).toBe(pool.totalCount);
  });

  it("15. Verifies populated Migration 013->014 upgrade, 014 idempotency, schema-qualified 013 rollback, triggers, and PostgresWitnessStore provisioning", async () => {
    // A) Populated Migration 013 database -> 014 rollback no-ops cleanly in custom schema, 014 upgrade succeeds + is idempotent
    const dbName = `w3u_4d3c_m13_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const databaseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const pool = createManagedTestPool({ connectionString: databaseUrl, max: 6 });
    activePools.push({ dbName, pool });

    for (let i = 0; i < MIG_FILES.length - 1; i++) {
      await pool.query(fs.readFileSync(MIG_FILES[i], "utf8"));
    }
    const nowSec = Math.floor(Date.now() / 1000);
    await pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-m13', 1, $1)`,
      [nowSec],
    );
    await pool.query(
      `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
       VALUES ('cl-m13', 'pol-m13', 1, $1, '{}'::jsonb, $2)`,
      ["a".repeat(64), nowSec],
    );

    await expect(pool.query(fs.readFileSync(MIG_014_ROLLBACK_FILE, "utf8"))).resolves.toBeDefined();

    const mig014Sql = fs.readFileSync(MIG_FILES[MIG_FILES.length - 1], "utf8");
    await pool.query(mig014Sql);
    await pool.query(mig014Sql);
    const polKeep = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_policies WHERE policy_id = 'pol-m13'`);
    expect(Number(polKeep.rows[0].cnt)).toBe(1);

    await expect(
      pool.query(
        `INSERT INTO witness_recovery_execution_locks (
           cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
           acquired_at_seconds, expires_at_seconds, lock_mode, proposal_digest, etcd_generation,
           active_op_auth_digest, max_etcd_generation_seen
         ) VALUES ('cl-bad-ins', 'l1', 'i1', 'o1', 1, 1, $1, $2, 'RECOVERY_V2', $3, 1, $4, 1)`,
        [nowSec, nowSec + 60, "b".repeat(64), "c".repeat(64)],
      ),
    ).rejects.toThrow(/active_op_auth_digest/i);

    await expect(pool.query(`TRUNCATE TABLE witness_policies`)).rejects.toThrow(/TRUNCATE is strictly prohibited/i);
    await expect(pool.query(`TRUNCATE TABLE witness_trusted_keys`)).rejects.toThrow(/TRUNCATE is strictly prohibited/i);
    await expect(pool.query(`TRUNCATE TABLE witness_quarantine_records`)).rejects.toThrow(/TRUNCATE is strictly prohibited/i);

    // B) Fresh database provisioning via PostgresWitnessStore.initializeBlk05Schema() applies 004..014 & verifies Gate B
    const freshDb = `w3u_4d3c_prov_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    await adminPool.query(`CREATE DATABASE "${freshDb}"`);
    createdDatabases.push(freshDb);
    const freshPool = createManagedTestPool({
      connectionString: `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${freshDb}`,
      max: 4,
    });
    activePools.push({ dbName: freshDb, pool: freshPool });

    const freshStore = new PostgresWitnessStore({ pool: freshPool, epochId: "ep-boot" });
    await freshStore.initializeBlk05Schema();
    await freshStore.verifyBlk05GateBSchema();
    const migRows = await freshPool.query(`SELECT migration_name FROM witness_schema_migrations ORDER BY migration_name ASC`);
    expect(migRows.rows.map((r) => String(r.migration_name))).toContain("014_blk05_gate_b_recovery_fencing.sql");
    expect(migRows.rows.length).toBe(ORDERED_BLK05_MIGRATIONS.length + 1);

    await freshStore.initializeBlk05Schema();

    // Unmigrated Migration 013 DB fails closed on initializeBlk05Schema() with SCHEMA_MIGRATION_REQUIRED
    const m13OnlyDb = `w3u_4d3c_unmig_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    await adminPool.query(`CREATE DATABASE "${m13OnlyDb}"`);
    createdDatabases.push(m13OnlyDb);
    const m13Pool = createManagedTestPool({
      connectionString: `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${m13OnlyDb}`,
      max: 4,
    });
    activePools.push({ dbName: m13OnlyDb, pool: m13Pool });
    for (let i = 0; i < MIG_FILES.length - 1; i++) {
      await m13Pool.query(fs.readFileSync(MIG_FILES[i], "utf8"));
    }
    const unmigStore = new PostgresWitnessStore({ pool: m13Pool, epochId: "ep-boot" });
    await expect(unmigStore.initializeBlk05Schema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
  });

  it("16. Verifies RecoveryIntentService expectedVersion checks on idempotent retries and repeated CrossStoreRecoveryCoordinator.recoverAndVerify() after reconciliation", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const nowSec = Math.floor(Date.now() / 1000);
    const { svc, seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-ver",
      intentId: "int-ver",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });

    const etcdEv = { ...seeded.etcdSeededEvidence!, recordedAtSeconds: nowSec + 50 };
    await expect(
      svc.recordEtcdSeeded({
        intentId: "int-ver",
        expectedVersion: 99n,
        evidence: etcdEv,
        nowSeconds: nowSec + 50,
      }),
    ).rejects.toMatchObject({ code: "STALE_VERSION_CONFLICT" });
    const idemEtcd = await svc.recordEtcdSeeded({
      intentId: "int-ver",
      expectedVersion: seeded.version,
      evidence: etcdEv,
      nowSeconds: nowSec + 50,
    });
    expect(idemEtcd.etcdSeededAtSeconds).toBe(seeded.etcdSeededAtSeconds);

    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-ver",
      intentId: "int-ver",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-1",
      lockId: "lock-v1",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });
    const pgEv: PgProjectedEvidenceV1 = {
      intentId: "int-ver",
      clusterId: "cl-ver",
      etcdClusterId: "9001",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      etcdTxnRevision: "55",
      projectedAppLogIndex: "10",
      projectedChainHeadHash: "e".repeat(64),
      recordedAtSeconds: nowSec + 10,
    };
    const projected = await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-ver",
        intentId: "int-ver",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-v1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) => svc.recordPgProjectedFenced({ fencedClient: fc, intentId: "int-ver", expectedVersion: seeded.version, evidence: pgEv }),
    );
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-ver",
          intentId: "int-ver",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-v1",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) => svc.recordPgProjectedFenced({ fencedClient: fc, intentId: "int-ver", expectedVersion: 99n, evidence: pgEv }),
      ),
    ).rejects.toMatchObject({ code: "STALE_VERSION_CONFLICT" });
    const cpEv: CheckpointAdvancedEvidenceV1 = {
      intentId: "int-ver",
      clusterId: "cl-ver",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      priorCheckpointDigest: seeded.proposal.recoveryCheckpointDigest,
      newCheckpointDigest: "f".repeat(64),
      recordedAtSeconds: nowSec + 20,
    };
    await lockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-ver",
        intentId: "int-ver",
        proposalDigest: seeded.proposal.proposalDigest,
        ownerId: "w-1",
        lockId: "lock-v1",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) => svc.recordCheckpointAdvancedFenced({ fencedClient: fc, intentId: "int-ver", expectedVersion: projected.version, evidence: cpEv }),
    );
    await expect(
      lockSvc.withFencedRecoveryTransaction(
        {
          clusterId: "cl-ver",
          intentId: "int-ver",
          proposalDigest: seeded.proposal.proposalDigest,
          ownerId: "w-1",
          lockId: "lock-v1",
          fencingToken: 1n,
          etcdGeneration: 1n,
        },
        async (fc) => svc.recordCheckpointAdvancedFenced({ fencedClient: fc, intentId: "int-ver", expectedVersion: 99n, evidence: cpEv }),
      ),
    ).rejects.toMatchObject({ code: "STALE_VERSION_CONFLICT" });

    // CrossStoreRecoveryCoordinator.recoverAndVerify() repeated after operator reconciliation preserves operator_reconciled + hold horizon
    const { pool: srcPool } = await createDisposableDb();
    const { pool: recPool } = await createDisposableDb();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "w3u-gb1-rec-"));
    try {
      const wSigner = new LocalEd25519WitnessSigner("w-coord");
      const pubHex = wSigner.getPublicKeyHex();
      const fp = computeKeyFingerprint(Buffer.from(pubHex, "hex"));
      const bootstrapKeys = [{ witnessId: "w-coord", publicKeyHex: pubHex, keyFingerprint: fp }];
      const srcStore = new PostgresConsensusStore({ pool: srcPool, clusterId: "cl-coord", bootstrapTrustedKeys: bootstrapKeys });
      const snapStore = new PostgresConsensusStore({ pool: recPool, clusterId: "cl-coord", bootstrapTrustedKeys: bootstrapKeys });
      const trustDigest = computeBootstrapTrustDigest("cl-coord", bootstrapKeys);
      const initPayloadUnsigned = {
        epochId: "ep-c1",
        epochHeight: 1,
        sequenceFloor: 1n,
        createdSeconds: nowSec,
        issuerWitnessId: "w-coord",
        issuerPublicKey: pubHex,
        issuerKeyFingerprint: fp,
        bootstrapTrustDigest: trustDigest,
      };
      const initSig = await wSigner.signManifest!(formatEpochInitializeBootstrapMessage("cl-coord", initPayloadUnsigned));
      const initPayload: EpochInitializePayload = { ...initPayloadUnsigned, bootstrapSignatureHex: initSig.signatureHex };
      const etcd = new InMemoryEtcdAdapter();
      const writer = new EtcdConsensusLogWriter(etcd, "cl-coord");
      const c1 = await writer.commitEntry({
        epochId: "ep-c1",
        epochHeight: 1,
        appLogIndex: 1n,
        raftTerm: 1n,
        proposalId: "prop-c1",
        commandType: "EPOCH_INITIALIZE",
        payload: initPayload,
      });
      await srcStore.applyEntry(c1.entry);

      const polDef = { schemaVersion: 1, policyId: "pol-c", revision: 1, windowLimits: { DAILY: "500" } };
      const polPayload: PolicyUpdatePayload = {
        policyId: "pol-c",
        revision: 1,
        policyHash: computeCanonicalPayloadHash(polDef, 2),
        definitionJson: JSON.stringify(polDef),
      };
      const c2 = await writer.commitEntry({
        epochId: "ep-c1",
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        proposalId: "prop-c2",
        commandType: "POLICY_UPDATE",
        payload: polPayload,
        expectedPriorAnchorModRevision: c1.anchorModRevision,
      });
      const app2 = await srcStore.applyEntry(c2.entry);
      expect(app2.committedToDatabase).toBe(true);

      const entryHash2 = computeConsensusEntryHash({
        clusterId: "cl-coord",
        epochId: "ep-c1",
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalId: "prop-c2",
        canonicalizationVersion: c2.entry.canonicalizationVersion ?? 2,
        payloadHash: c2.entry.payloadHash,
        committedAtSeconds: c2.entry.committedAtSeconds,
      });
      const cpProvider = new InMemoryExternalCheckpointProvider();
      const mgr = new SnapshotManager({ pool: srcPool, storageBackend: new PosixSnapshotStorageBackend(tmpDir) });
      await mgr.createAndPublishSignedSnapshot({
        state: app2.state,
        signer: wSigner,
        consensusEntryHash: entryHash2,
        epochTrustChainDigest: trustDigest,
        checkpointProvider: cpProvider,
        expectedPriorCheckpoint: null,
      });

      const dayStart = Math.floor(nowSec / 86400) * 86400;
      const winId = computeCanonicalWindowId("cl-coord", "pol-c", "DAILY", dayStart);
      const tPayload: TicketCommitPayload = {
        ticketId: "t-c3",
        epochId: "ep-c1",
        authorizationId: "auth-c3",
        bindingDigest: "a".repeat(64),
        policyId: "pol-c",
        policyRevision: 1,
        debitedAmount: 20n,
        budgetWindows: [{ windowType: "DAILY", windowStart: dayStart, cumulativeSpentAfter: 20n, maxLimit: 500n }],
      };
      await writer.commitEntry({
        epochId: "ep-c1",
        epochHeight: 1,
        appLogIndex: 3n,
        raftTerm: 1n,
        proposalId: "prop-c3",
        commandType: "TICKET_COMMIT",
        payload: tPayload,
        expectedPriorAnchorModRevision: c2.anchorModRevision,
      });

      // Delete log entry 1 from etcd so recovery exercises signed-manifest snapshot catch-up at index 2 + suffix replay at index 3
      await etcd.delete(getEpochLogPrefix("cl-coord", "ep-c1") + "00000000000000000001");
      const trustBundle: EpochTrustBundle = {
        clusterId: "cl-coord",
        bootstrapTrustDigest: trustDigest,
        epochInitializes: [{ appLogIndex: "1", payload: initPayload }],
        epochAdvances: [],
      };

      const coord = new CrossStoreRecoveryCoordinator(recPool, etcd, snapStore);
      const r1 = await coord.recoverAndVerify({
        clusterId: "cl-coord",
        epochId: "ep-c1",
        snapshotLoader: mgr,
        snapshotManager: mgr,
        epochTrustBundle: trustBundle,
        checkpointProvider: cpProvider,
        strictExternalMonotonicity: true,
        installRecoveryFences: true,
        bootstrapTrustedKeys: bootstrapKeys,
      });
      if (!r1.ready) {
        throw new Error(`r1 not ready: finalStatus=${r1.finalStatus} status=${r1.verification.status} reason=${r1.verification.reason}`);
      }
      expect(r1.ready).toBe(true);
      await recPool.query(`UPDATE witness_accumulators SET operator_reconciled = TRUE WHERE window_id = $1`, [winId]);
      const before2 = await recPool.query(
        `SELECT recovery_hold_until_seconds, recovery_fence_intent_id FROM witness_accumulators WHERE window_id = $1`,
        [winId],
      );
      expect(before2.rows[0].recovery_fence_intent_id).toBe(computeLegacyRecoveryBoundaryId("ep-c1", 3n));

      const r2 = await coord.recoverAndVerify({
        clusterId: "cl-coord",
        epochId: "ep-c1",
        snapshotLoader: mgr,
        snapshotManager: mgr,
        epochTrustBundle: trustBundle,
        checkpointProvider: cpProvider,
        strictExternalMonotonicity: true,
        installRecoveryFences: true,
        bootstrapTrustedKeys: bootstrapKeys,
      });
      expect(r2.ready).toBe(true);
      const after2 = await recPool.query(
        `SELECT operator_reconciled, recovery_hold_until_seconds, recovery_fence_intent_id FROM witness_accumulators WHERE window_id = $1`,
        [winId],
      );
      expect(after2.rows[0].operator_reconciled).toBe(true);
      expect(after2.rows[0].recovery_hold_until_seconds).toBe(before2.rows[0].recovery_hold_until_seconds);
      expect(after2.rows[0].recovery_fence_intent_id).toBe(computeLegacyRecoveryBoundaryId("ep-c1", 3n));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("17. Priority 1: Closes applySnapshotCatchUp() and CrossStoreRecoveryCoordinator.recoverAndVerify() bypasses on active/released RECOVERY_V2 clusters and under concurrency", async () => {
    const { pool } = await createDisposableDb();
    const lockSvc = new PostgresRecoveryExecutionLock(pool);
    const store = new PostgresConsensusStore({ pool, clusterId: "cl-p1" });
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    const { seeded } = await setupApprovedAndSeededIntent({
      pool,
      clusterId: "cl-p1",
      intentId: "int-p1",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snap = await buildSnapshotBundle({
      clusterId: "cl-p1",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 10n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-p1",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 30n,
      maxLimit: 500n,
    });
    await pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ('ep-2', 2, $1, $2, 0)`,
      [nowSec, "e".repeat(64)],
    );
    const polP1 = snap.loadedState.policies.get("pol-p1:1")!;
    await pool.query(
      `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
       VALUES ('cl-p1', 'pol-p1', 1, $1, $2::jsonb, $3)`,
      [polP1.policyHash, polP1.definitionJson, nowSec],
    );
    const winId = computeCanonicalWindowId("cl-p1", "pol-p1", "DAILY", dayStart);
    await pool.query(
      `INSERT INTO witness_accumulators (
         window_id, cluster_id, policy_id, policy_revision, window_type, window_start,
         current_amount, held_amount, max_limit, recovery_fenced, recovery_hold_until_seconds,
         operator_reconciled, quarantine_detail_status, recovery_fence_intent_id
       ) VALUES ($1, 'cl-p1', 'pol-p1', 1, 'DAILY', $2, 30, 0, 500, TRUE, $3, TRUE, 'COMPLETE', 'int-p1')`,
      [winId, dayStart, nowSec + 360],
    );

    await seedRecoveryV2LockRow(pool, {
      clusterId: "cl-p1",
      intentId: "int-p1",
      proposalDigest: seeded.proposal.proposalDigest,
      ownerId: "w-v2",
      lockId: "lock-p1-v2",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    // Active RECOVERY_V2 cluster rejects applySnapshotCatchUp()
    await expect(
      store.applySnapshotCatchUp(snap.record, snap.loadedState, {
        authorizedKeys: snap.authorizedKeys,
        installRecoveryFences: true,
        persistSnapshotRecord: true,
      }),
    ).rejects.toMatchObject({ code: "LEGACY_RECOVERY_PROHIBITED_USE_STRICT" });

    // Released RECOVERY_V2 lock (owner_id IS NULL, lock_mode = 'LEGACY', max_etcd_generation_seen = 1) still rejects applySnapshotCatchUp() & recoverAndVerify()
    await pool.query(
      `UPDATE witness_recovery_execution_locks
       SET owner_id = NULL,
           intent_id = NULL,
           lock_mode = 'LEGACY',
           proposal_digest = NULL,
           etcd_generation = NULL,
           active_op_auth_digest = NULL,
           acquired_at_seconds = NULL,
           expires_at_seconds = NULL,
           released_at_seconds = $1,
           lease_version = lease_version + 1
       WHERE cluster_id = 'cl-p1'`,
      [nowSec + 10],
    );

    await expect(
      store.applySnapshotCatchUp(snap.record, snap.loadedState, {
        authorizedKeys: snap.authorizedKeys,
        installRecoveryFences: true,
        persistSnapshotRecord: true,
      }),
    ).rejects.toMatchObject({ code: "LEGACY_RECOVERY_PROHIBITED_USE_STRICT" });

    const etcd = new InMemoryEtcdAdapter();
    const writer = new EtcdConsensusLogWriter(etcd, "cl-p1");
    const initPayload: EpochInitializePayload = {
      epochId: "ep-p1-x",
      epochHeight: 1,
      sequenceFloor: 0n,
      createdSeconds: nowSec,
    };
    const c1 = await writer.commitEntry({
      epochId: "ep-p1-x",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      proposalId: "prop-p1-x",
      commandType: "EPOCH_INITIALIZE",
      payload: initPayload,
      expectedPriorAnchorModRevision: 0n,
    });
    expect(c1.anchorModRevision).toBeGreaterThan(0n);

    const coord = new CrossStoreRecoveryCoordinator(pool, etcd, store);
    await expect(
      coord.recoverAndVerify({
        clusterId: "cl-p1",
        epochId: "ep-p1-x",
        installRecoveryFences: true,
      }),
    ).rejects.toMatchObject({ code: "LEGACY_RECOVERY_PROHIBITED_USE_STRICT" });

    // Verify existing fence, reconciliation, and hold horizon remain completely untouched
    const accAfterReject = await pool.query(
      `SELECT recovery_fence_intent_id, operator_reconciled, recovery_hold_until_seconds FROM witness_accumulators WHERE window_id = $1`,
      [winId],
    );
    expect(accAfterReject.rows[0].recovery_fence_intent_id).toBe("int-p1");
    expect(accAfterReject.rows[0].operator_reconciled).toBe(true);
    expect(Number(accAfterReject.rows[0].recovery_hold_until_seconds)).toBe(nowSec + 360);

    // Concurrency test: V2 fenced catch-up holds lock row while overlapping legacy applySnapshotCatchUp() waits and fails closed
    const { pool: concPool } = await createDisposableDb();
    const concLockSvc = new PostgresRecoveryExecutionLock(concPool);
    const concStore = new PostgresConsensusStore({ pool: concPool, clusterId: "cl-p1-conc" });
    const { seeded: cSeeded } = await setupApprovedAndSeededIntent({
      pool: concPool,
      clusterId: "cl-p1-conc",
      intentId: "int-p1c",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const cSnap = await buildSnapshotBundle({
      clusterId: "cl-p1-conc",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 10n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-p1c",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 45n,
      maxLimit: 500n,
    });
    await seedRecoveryV2LockRow(concPool, {
      clusterId: "cl-p1-conc",
      intentId: "int-p1c",
      proposalDigest: cSeeded.proposal.proposalDigest,
      ownerId: "w-v2",
      lockId: "lock-p1c",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    const v2HoldBarrier = createDeferred();
    const v2ReleaseBarrier = createDeferred();
    const v2CatchP = concLockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-p1-conc",
        intentId: "int-p1c",
        proposalDigest: cSeeded.proposal.proposalDigest,
        ownerId: "w-v2",
        lockId: "lock-p1c",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) => {
        v2HoldBarrier.resolve();
        await v2ReleaseBarrier.promise;
        return concStore.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: cSeeded,
          record: cSnap.record,
          loadedState: cSnap.loadedState,
          recoveryManifestDigest: cSeeded.proposal.recoveryManifestDigest,
          checkpointDigest: cSeeded.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: cSnap.authorizedKeys,
            installRecoveryFences: true,
            persistSnapshotRecord: true,
          },
        });
      },
    );

    await v2HoldBarrier.promise;
    const legacyCatchP = concStore.applySnapshotCatchUp(cSnap.record, cSnap.loadedState, {
      authorizedKeys: cSnap.authorizedKeys,
      installRecoveryFences: true,
      persistSnapshotRecord: true,
    });
    await new Promise((r) => setTimeout(r, 80));
    v2ReleaseBarrier.resolve();

    const [v2Res, legRes] = await Promise.allSettled([v2CatchP, legacyCatchP]);
    expect(v2Res.status).toBe("fulfilled");
    expect(legRes.status).toBe("rejected");
    if (legRes.status === "rejected") {
      expect((legRes.reason as { code?: string }).code).toBe("LEGACY_RECOVERY_PROHIBITED_USE_STRICT");
    }
    const cWin = computeCanonicalWindowId("cl-p1-conc", "pol-p1c", "DAILY", dayStart);
    const cAcc = await concPool.query(
      `SELECT recovery_fence_intent_id, current_amount FROM witness_accumulators WHERE window_id = $1`,
      [cWin],
    );
    expect(cAcc.rows[0].recovery_fence_intent_id).toBe("int-p1c");
    expect(Number(cAcc.rows[0].current_amount)).toBe(45);
  });

  it("18. Priority 2 & 3: Daemon fails closed on pre-014/partial/tampered schemas before recovery or gRPC, and passes on fresh & full schemas", async () => {
    const baseCfgForDb = (dbUrl: string) =>
      loadWitnessDaemonConfigFromEnv({
        NODE_ENV: "test",
        DATABASE_URL: dbUrl,
        WITNESS_SIGNER_PROVIDER: "local",
        WITNESS_ID: "w-daemon-sec",
        WITNESS_ALLOW_INSECURE_GRPC: "true",
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: "cl-dsec",
        WITNESS_EPOCH_ID: "ep-dsec",
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      });

    const createEmptyDb = async () => {
      const dbName = `w3u_4d3c_dsec_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
      await adminPool.query(`CREATE DATABASE "${dbName}"`);
      createdDatabases.push(dbName);
      const dbUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
      const p = createManagedTestPool({ connectionString: dbUrl, max: 6 });
      activePools.push({ dbName, pool: p });
      return { pool: p, dbUrl };
    };

    const seedHealthyEtcd = async (clusterId: string, epochId: string) => {
      const etcd = new InMemoryEtcdAdapter();
      const w = new EtcdConsensusLogWriter(etcd, clusterId);
      await w.commitEntry({
        epochId,
        epochHeight: 1,
        appLogIndex: 1n,
        raftTerm: 1n,
        proposalId: `init-${epochId}`,
        commandType: "EPOCH_INITIALIZE",
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 } satisfies EpochInitializePayload,
        expectedPriorAnchorModRevision: 0n,
      });
      return etcd;
    };

    // A) Fresh empty database startup succeeds, provisions 004..014 + witness_schema_migrations, serves /readyz 200
    {
      const { pool, dbUrl } = await createEmptyDb();
      const etcd = await seedHealthyEtcd("cl-dsec", "ep-dsec");
      const daemon = await startWitnessDaemon(baseCfgForDb(dbUrl), {
        pool,
        ownsPool: false,
        etcdClient: etcd,
        ownsEtcdClient: false,
      });
      try {
        const res = await new Promise<{ status: number }>((resolve, reject) => {
          import("node:http").then(({ default: http }) => {
            http
              .get(`http://127.0.0.1:${daemon.server.healthPort}/readyz`, (r) => resolve({ status: r.statusCode ?? 0 }))
              .on("error", reject);
          });
        });
        expect(res.status).toBe(200);
        const migCount = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_schema_migrations`);
        expect(Number(migCount.rows[0].cnt)).toBe(ORDERED_BLK05_MIGRATIONS.length + 1);
      } finally {
        await daemon.shutdown("TEST_DONE");
      }
    }

    // B) Existing raw SQL database WITHOUT witness_schema_migrations FAILS CLOSED on daemon startup,
    //    whereas an existing properly provisioned DB (with witness_schema_migrations) starts cleanly.
    {
      const { pool, dbUrl } = await createEmptyDb();
      for (const file of MIG_FILES) {
        await pool.query(fs.readFileSync(file, "utf8"));
      }
      let etcdCreated = false;
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), {
          pool,
          ownsPool: false,
          createEtcdClient: () => {
            etcdCreated = true;
            return new InMemoryEtcdAdapter();
          },
        }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
      expect(etcdCreated).toBe(false);

      const { pool: histPool, dbUrl: histDbUrl } = await createEmptyDb();
      await new PostgresWitnessStore({ pool: histPool, epochId: "ep-dsec-init" }).initializeBlk05Schema();
      const etcd = await seedHealthyEtcd("cl-dsec", "ep-dsec");
      const daemon = await startWitnessDaemon(baseCfgForDb(histDbUrl), {
        pool: histPool,
        ownsPool: false,
        etcdClient: etcd,
        ownsEtcdClient: false,
      });
      await daemon.shutdown("TEST_DONE");
    }

    // C) Existing Migration 013 DB fails closed BEFORE recovery or gRPC startup
    {
      const { pool, dbUrl } = await createEmptyDb();
      for (let i = 0; i < MIG_FILES.length - 1; i++) {
        await pool.query(fs.readFileSync(MIG_FILES[i], "utf8"));
      }
      let etcdCreated = false;
      let serverStarted = false;
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), {
          pool,
          ownsPool: false,
          createEtcdClient: () => {
            etcdCreated = true;
            return new InMemoryEtcdAdapter();
          },
          startServer: async (opts) => {
            serverStarted = true;
            const { startGrpcWitnessServer } = await import("../../src/witness/grpc-server.js");
            return startGrpcWitnessServer(opts);
          },
        }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
      expect(etcdCreated).toBe(false);
      expect(serverStarted).toBe(false);
    }

    // D) Partial migration DB (up to 010) fails closed before recovery or gRPC
    {
      const { pool, dbUrl } = await createEmptyDb();
      for (let i = 0; i <= 7; i++) {
        await pool.query(fs.readFileSync(MIG_FILES[i], "utf8"));
      }
      let etcdCreated = false;
      let serverStarted = false;
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), {
          pool,
          ownsPool: false,
          createEtcdClient: () => {
            etcdCreated = true;
            return new InMemoryEtcdAdapter();
          },
          startServer: async (opts) => {
            serverStarted = true;
            const { startGrpcWitnessServer } = await import("../../src/witness/grpc-server.js");
            return startGrpcWitnessServer(opts);
          },
        }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
      expect(etcdCreated).toBe(false);
      expect(serverStarted).toBe(false);
    }

    // E) Missing/disabled trigger or dropped constraint causes verifyBlk05GateBSchema & daemon startup to fail closed
    {
      const { pool, dbUrl } = await createEmptyDb();
      const vStore = new PostgresWitnessStore({ pool, epochId: "ep-dsec" });
      await vStore.initializeBlk05Schema();
      await vStore.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

      // Drop TRUNCATE trigger -> fail closed
      await pool.query(`DROP TRIGGER trg_witness_policies_no_truncate ON witness_policies`);
      await expect(vStore.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), { pool, ownsPool: false, etcdClient: new InMemoryEtcdAdapter(), ownsEtcdClient: false }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });

      // Re-apply 014 to restore trigger, then disable another trigger -> fail closed
      await pool.query(fs.readFileSync(MIG_FILES[MIG_FILES.length - 1], "utf8"));
      await vStore.verifyBlk05GateBSchema();
      await pool.query(`ALTER TABLE witness_recovery_execution_locks DISABLE TRIGGER trg_witness_recovery_execution_locks_no_truncate`);
      await expect(vStore.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
      await pool.query(`ALTER TABLE witness_recovery_execution_locks ENABLE TRIGGER trg_witness_recovery_execution_locks_no_truncate`);
      await vStore.verifyBlk05GateBSchema();

      // Drop constraint chk_rec_lock_v2_binding -> fail closed
      await pool.query(`ALTER TABLE witness_recovery_execution_locks DROP CONSTRAINT chk_rec_lock_v2_binding`);
      await expect(vStore.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
    }
  });

  it("19. Priority 4: Partial initialization fails closed on daemon startup and safely resumes on initializeBlk05Schema() without re-running completed migrations", async () => {
    const dbName = `w3u_4d3c_part_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const dbUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const pool = createManagedTestPool({ connectionString: dbUrl, max: 6 });
    activePools.push({ dbName, pool });

    // Simulate crash midway through initializeBlk05Schema(): baseline + 004..010 committed and recorded, 011..014 missing
    await pool.query(fs.readFileSync(MIG_FILES[0], "utf8")); // schema.sql
    await pool.query(
      `CREATE TABLE IF NOT EXISTS witness_schema_migrations (
         migration_name VARCHAR(128) PRIMARY KEY,
         applied_at_seconds BIGINT NOT NULL
       )`,
    );
    const nowSec = Math.floor(Date.now() / 1000);
    await pool.query(
      `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds) VALUES ('000_schema_baseline.sql', $1)`,
      [nowSec],
    );
    for (let i = 0; i < 7; i++) {
      // ORDERED_BLK05_MIGRATIONS[0..6] = 004..010
      await pool.query(fs.readFileSync(MIG_FILES[i + 1], "utf8"));
      await pool.query(
        `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds) VALUES ($1, $2)`,
        [ORDERED_BLK05_MIGRATIONS[i], nowSec],
      );
    }

    const store = new PostgresWitnessStore({ pool, epochId: "ep-part" });
    await expect(store.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });

    // Daemon startup must fail closed on partial initialization
    const cfg = loadWitnessDaemonConfigFromEnv({
      NODE_ENV: "test",
      DATABASE_URL: dbUrl,
      WITNESS_SIGNER_PROVIDER: "local",
      WITNESS_ID: "w-part",
      WITNESS_ALLOW_INSECURE_GRPC: "true",
      WITNESS_GRPC_PORT: "0",
      WITNESS_HEALTH_PORT: "0",
      WITNESS_SKIP_DEPENDENCY_CHECK: "true",
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_CLUSTER_ID: "cl-part",
      WITNESS_EPOCH_ID: "ep-part",
      WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
    });
    await expect(
      startWitnessDaemon(cfg, { pool, ownsPool: false, etcdClient: new InMemoryEtcdAdapter(), ownsEtcdClient: false }),
    ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });

    // Re-running initializeBlk05Schema() cleanly resumes remaining 011..014 and verifies history
    await store.initializeBlk05Schema();
    await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });
    const migRows = await pool.query(`SELECT migration_name FROM witness_schema_migrations ORDER BY migration_name ASC`);
    expect(migRows.rows.length).toBe(ORDERED_BLK05_MIGRATIONS.length + 1);

    // Out-of-order migration history fails closed with SCHEMA_MIGRATION_OUT_OF_ORDER
    await pool.query(
      `DELETE FROM witness_schema_migrations WHERE migration_name = $1`,
      [ORDERED_BLK05_MIGRATIONS[6]], // delete 010 while 011..014 remain
    );
    await expect(store.initializeBlk05Schema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_OUT_OF_ORDER" });
  });

  it("20. Priority 5 & 6A: TRUNCATE blocks on locks & intents and multi-schema current_schema() isolation", async () => {
    const dbName = `w3u_4d3c_p56_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const baseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const rootPool = createManagedTestPool({ connectionString: baseUrl, max: 4 });
    activePools.push({ dbName, pool: rootPool });

    await rootPool.query(`CREATE SCHEMA s_old; CREATE SCHEMA s_new;`);
    const oldPool = createManagedTestPool({ connectionString: baseUrl, max: 4, options: "-c search_path=s_old,public" });
    const newPool = createManagedTestPool({ connectionString: baseUrl, max: 8, options: "-c search_path=s_new,s_old,public" });
    try {
      // s_old has an incomplete pre-Gate-B schema; s_new has full BLK-05 schema despite s_old being in search_path!
      await oldPool.query(fs.readFileSync(MIG_FILES[0], "utf8"));
      const newStore = new PostgresWitnessStore({ pool: newPool, epochId: "ep-snew" });
      await newStore.initializeBlk05Schema();
      await newStore.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

      await expect(newPool.query(`TRUNCATE TABLE witness_recovery_execution_locks`)).rejects.toThrow(/TRUNCATE is strictly prohibited/i);
      await expect(newPool.query(`TRUNCATE TABLE witness_etcd_recovery_intents CASCADE`)).rejects.toThrow(/TRUNCATE is strictly prohibited/i);

      // s_old failing schema check does not leak into s_new, and s_old fails closed on its own
      const oldStore = new PostgresWitnessStore({ pool: oldPool, epochId: "ep-sold" });
      await expect(oldStore.verifyBlk05GateBSchema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
    } finally {
      await oldPool.end();
      await newPool.end();
    }
  });

  it("21. Priority 6B: CrossStoreRecoveryCoordinator standalone fence loop retries cleanly on SQLSTATE 40001 and releases connections", async () => {
    const { pool: fPool } = await createDisposableDb();
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;
    const etcd = new InMemoryEtcdAdapter();
    const writer = new EtcdConsensusLogWriter(etcd, "cl-f40001");
    const wF = new LocalEd25519WitnessSigner("w-f40001");
    const wFPub = wF.getPublicKeyHex();
    const s = {
      signer: wF,
      publicKeyHex: wFPub,
      fingerprint: computeKeyFingerprint(Buffer.from(wFPub, "hex")),
    };
    const trustDigest = computeBootstrapTrustDigest("cl-f40001", [
      { witnessId: s.signer.getWitnessId(), publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint },
    ]);
    const bootSig = await s.signer.signManifest!(
      formatEpochInitializeBootstrapMessage("cl-f40001", {
        epochId: "ep-f1",
        epochHeight: 1,
        sequenceFloor: 1n,
        issuerWitnessId: s.signer.getWitnessId(),
        issuerPublicKey: s.publicKeyHex,
        issuerKeyFingerprint: s.fingerprint,
        bootstrapTrustDigest: trustDigest,
      }),
    );
    const c1 = await writer.commitEntry({
      epochId: "ep-f1",
      epochHeight: 1,
      appLogIndex: 1n,
      raftTerm: 1n,
      proposalId: "p-f1",
      commandType: "EPOCH_INITIALIZE",
      payload: {
        epochId: "ep-f1",
        epochHeight: 1,
        sequenceFloor: 1n,
        createdSeconds: nowSec,
        issuerWitnessId: s.signer.getWitnessId(),
        issuerPublicKey: s.publicKeyHex,
        issuerKeyFingerprint: s.fingerprint,
        bootstrapTrustDigest: trustDigest,
        bootstrapSignatureHex: bootSig.signatureHex,
      } satisfies EpochInitializePayload,
      expectedPriorAnchorModRevision: 0n,
    });
    const def = JSON.stringify({ schemaVersion: 1, policyId: "pol-f", revision: 1, windowLimits: { DAILY: "500" } });
    const c2 = await writer.commitEntry({
      epochId: "ep-f1",
      epochHeight: 1,
      appLogIndex: 2n,
      raftTerm: 1n,
      proposalId: "p-f2",
      commandType: "POLICY_UPDATE",
      payload: {
        policyId: "pol-f",
        revision: 1,
        policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
        definitionJson: def,
      } satisfies PolicyUpdatePayload,
      expectedPriorAnchorModRevision: c1.anchorModRevision,
    });
    await writer.commitEntry({
      epochId: "ep-f1",
      epochHeight: 1,
      appLogIndex: 3n,
      raftTerm: 1n,
      proposalId: "p-f3",
      commandType: "TICKET_COMMIT",
      payload: {
        ticketId: "t-f3",
        epochId: "ep-f1",
        authorizationId: "auth-f3",
        bindingDigest: "d".repeat(64),
        policyId: "pol-f",
        policyRevision: 1,
        debitedAmount: 10n,
        budgetWindows: [{ windowType: "DAILY", windowStart: dayStart, cumulativeSpentAfter: 10n, maxLimit: 500n }],
      } satisfies TicketCommitPayload,
      expectedPriorAnchorModRevision: c2.anchorModRevision,
    });

    const fStore = new PostgresConsensusStore({
      pool: fPool,
      clusterId: "cl-f40001",
      bootstrapTrustedKeys: [{ witnessId: s.signer.getWitnessId(), publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
    });
    await fStore.applyEntry(c1.entry, { etcdClusterId: "1234567890123456789" });
    await fPool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ('ep-f1', 1, $1, '', 0)
       ON CONFLICT (epoch_id) DO NOTHING`,
      [nowSec],
    );
    await fPool.query(
      `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
       VALUES ('cl-f40001', 'pol-f', 1, $1, $2::jsonb, $3)`,
      [computeCanonicalPayloadHash(JSON.parse(def), 2), def, nowSec],
    );
    const fWin = computeCanonicalWindowId("cl-f40001", "pol-f", "DAILY", dayStart);
    await fPool.query(
      `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
       VALUES ($1, 'cl-f40001', 'pol-f', 1, 'DAILY', $2, 0, 0, 500)`,
      [fWin, dayStart],
    );
    const fObs: string[] = [];
    const observedPool = wrapPoolSqlstateObserver(fPool, (c) => fObs.push(c));
    const fenceStarted = createDeferred();
    const peerCommitted = createDeferred();
    const origConnect = observedPool.connect.bind(observedPool);
    let interceptedOnce = false;
    const hookPool = new Proxy(observedPool, {
      get(target, prop, receiver) {
        if (prop === "connect") {
          return async () => {
            const client = await origConnect();
            const origQ = client.query.bind(client);
            return new Proxy(client, {
              get(cT, cP, cR) {
                if (cP === "query") {
                  return async (...args: unknown[]) => {
                    const sql = typeof args[0] === "string" ? args[0] : "";
                    if (!interceptedOnce && sql.includes("WHERE cluster_id = $1") && sql.includes("FROM witness_accumulators")) {
                      interceptedOnce = true;
                      fenceStarted.resolve();
                      await peerCommitted.promise;
                    }
                    return await (origQ as (...a: unknown[]) => Promise<unknown>)(...args);
                  };
                }
                const v = Reflect.get(cT, cP, cR);
                return typeof v === "function" ? v.bind(cT) : v;
              },
            });
          };
        }
        const val = Reflect.get(target, prop, receiver);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    const peerF40001 = (async () => {
      await fenceStarted.promise;
      const peer = await fPool.connect();
      try {
        await peer.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
        await peer.query(`UPDATE witness_accumulators SET held_amount = 1 WHERE window_id = $1`, [fWin]);
        await peer.query("COMMIT");
      } finally {
        peer.release();
      }
      peerCommitted.resolve();
    })();
    const fCoord = new CrossStoreRecoveryCoordinator(hookPool, etcd, fStore);
    const fRecRes = await fCoord.recoverAndVerify({
      clusterId: "cl-f40001",
      epochId: "ep-f1",
      installRecoveryFences: true,
      bootstrapTrustedKeys: [{ witnessId: s.signer.getWitnessId(), publicKeyHex: s.publicKeyHex, keyFingerprint: s.fingerprint }],
    });
    if (!fRecRes.ready) {
      fenceStarted.resolve();
      peerCommitted.resolve();
      throw new Error(`fRecRes not ready: finalStatus=${fRecRes.finalStatus} status=${fRecRes.verification.status} reason=${fRecRes.verification.reason}`);
    }
    await peerF40001;
    expect(fRecRes.ready).toBe(true);
    expect(fObs).toContain("40001");
    const fencedRow = await fPool.query(`SELECT recovery_fenced FROM witness_accumulators WHERE window_id = $1`, [fWin]);
    expect(fencedRow.rows[0].recovery_fenced).toBe(true);
    expect(fPool.idleCount).toBe(fPool.totalCount);
  });

  it("22. Priority 6C: Concurrent window_id=NULL quarantine insertion fails closed on SQLSTATE 23505 with zero leaked connections", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;
    const { pool: qNullPool } = await createDisposableDb();
    const qLockSvc = new PostgresRecoveryExecutionLock(qNullPool);
    const sA = new PostgresConsensusStore({ pool: qNullPool, clusterId: "cl-qn-a" });
    const sB = new PostgresConsensusStore({ pool: qNullPool, clusterId: "cl-qn-b" });
    const { seeded: seedA } = await setupApprovedAndSeededIntent({
      pool: qNullPool,
      clusterId: "cl-qn-a",
      intentId: "int-qn-a",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const { seeded: seedB } = await setupApprovedAndSeededIntent({
      pool: qNullPool,
      clusterId: "cl-qn-b",
      intentId: "int-qn-b",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      snapshotIndex: 10n,
      chainHeadHash: "e".repeat(64),
      nowSec,
    });
    const snapA = await buildSnapshotBundle({
      clusterId: "cl-qn-a",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 10n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-qn-a",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 10n,
      maxLimit: 500n,
    });
    const snapB = await buildSnapshotBundle({
      clusterId: "cl-qn-b",
      epochId: "ep-2",
      epochHeight: 2,
      snapshotIndex: 10n,
      etcdRevision: 55n,
      createdAtSeconds: nowSec,
      policyId: "pol-qn-b",
      windowType: "DAILY",
      windowStart: dayStart,
      cumulativeSpent: 10n,
      maxLimit: 500n,
    });
    await seedRecoveryV2LockRow(qNullPool, {
      clusterId: "cl-qn-a",
      intentId: "int-qn-a",
      proposalDigest: seedA.proposal.proposalDigest,
      ownerId: "w-a",
      lockId: "lock-qna",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });
    await seedRecoveryV2LockRow(qNullPool, {
      clusterId: "cl-qn-b",
      intentId: "int-qn-b",
      proposalDigest: seedB.proposal.proposalDigest,
      ownerId: "w-b",
      lockId: "lock-qnb",
      fencingToken: 1n,
      etcdGeneration: 1n,
      expiresAtSeconds: nowSec + 120,
    });

    const aInsertedHold = createDeferred();
    const aRelease = createDeferred();
    const pQnA = qLockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qn-a",
        intentId: "int-qn-a",
        proposalDigest: seedA.proposal.proposalDigest,
        ownerId: "w-a",
        lockId: "lock-qna",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) => {
        const res = await sA.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seedA,
          record: snapA.record,
          loadedState: snapA.loadedState,
          recoveryManifestDigest: seedA.proposal.recoveryManifestDigest,
          checkpointDigest: seedA.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snapA.authorizedKeys,
            quarantinedTickets: [
              {
                ticketId: "t-nullwin-shared",
                clusterId: "cl-qn-a",
                epochId: "ep-2",
                windowId: null,
                requestedAmount: "0",
                appLogIndex: "4",
                consensusEntryHash: "1".repeat(64),
                postApplicationChainHeadHash: "2".repeat(64),
                quarantineReason: "MISSING_OUTBOX",
                evidenceStatus: "NO_OUTBOX_EVIDENCE",
              },
            ],
            persistSnapshotRecord: true,
          },
        });
        aInsertedHold.resolve();
        await aRelease.promise;
        return res;
      },
    );
    await aInsertedHold.promise;
    const pQnB = qLockSvc.withFencedRecoveryTransaction(
      {
        clusterId: "cl-qn-b",
        intentId: "int-qn-b",
        proposalDigest: seedB.proposal.proposalDigest,
        ownerId: "w-b",
        lockId: "lock-qnb",
        fencingToken: 1n,
        etcdGeneration: 1n,
      },
      async (fc) =>
        sB.applySnapshotCatchUpStrict({
          fencedClient: fc,
          approvedIntent: seedB,
          record: snapB.record,
          loadedState: snapB.loadedState,
          recoveryManifestDigest: seedB.proposal.recoveryManifestDigest,
          checkpointDigest: seedB.proposal.recoveryCheckpointDigest,
          recoveryOptions: {
            authorizedKeys: snapB.authorizedKeys,
            quarantinedTickets: [
              {
                ticketId: "t-nullwin-shared",
                clusterId: "cl-qn-b",
                epochId: "ep-2",
                windowId: null,
                requestedAmount: "0",
                appLogIndex: "4",
                consensusEntryHash: "1".repeat(64),
                postApplicationChainHeadHash: "2".repeat(64),
                quarantineReason: "MISSING_OUTBOX",
                evidenceStatus: "NO_OUTBOX_EVIDENCE",
              },
            ],
            persistSnapshotRecord: true,
          },
        }),
    );
    await new Promise((r) => setTimeout(r, 80));
    aRelease.resolve();

    const [resQnA, resQnB] = await Promise.allSettled([pQnA, pQnB]);
    expect(resQnA.status).toBe("fulfilled");
    expect(resQnB.status).toBe("rejected");
    if (resQnB.status === "rejected") {
      expect((resQnB.reason as { code?: string }).code).toBe("23505");
    }
    const qRowFinal = await qNullPool.query(`SELECT cluster_id, window_id FROM witness_quarantine_records WHERE ticket_id = 't-nullwin-shared'`);
    expect(qRowFinal.rows).toEqual([{ cluster_id: "cl-qn-a", window_id: null }]);
    expect(qNullPool.idleCount).toBe(qNullPool.totalCount);
  });

  it("23. Priority 1: Closed absent-lock-row race — both barrier schedules (Legacy-first & V2-first) + rollback cleanup", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const dayStart = Math.floor(nowSec / 86400) * 86400;

    // Schedule A: Zero lock rows exist. Legacy TX A acquires cluster sync lock first, holds barrier;
    // concurrent V2 TX B must WAIT on PostgreSQL advisory lock, then commit V2 history after A commits.
    {
      const { pool } = await createDisposableDb();
      const clusterId = "cl-sched-a";
      const snapA = await buildSnapshotBundle({
        clusterId,
        epochId: "ep-a",
        epochHeight: 1,
        snapshotIndex: 3n,
        etcdRevision: 10n,
        createdAtSeconds: nowSec,
        policyId: "pol-a",
        windowType: "DAILY",
        windowStart: dayStart,
        cumulativeSpent: 20n,
        maxLimit: 500n,
      });

      const txALocked = createDeferred<void>();
      const allowTxACommit = createDeferred<void>();

      const clientA = await pool.connect();
      const txAPromise = (async () => {
        let syncLockA: string | null = null;
        let lockHealthyA = true;
        try {
          syncLockA = await acquireClusterRecoverySyncSessionLock(clientA, clusterId);
          await clientA.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
          await acquireClusterRecoverySyncLockInTx(clientA, clusterId);
          const zeroCheck = await clientA.query(
            `SELECT * FROM witness_recovery_execution_locks WHERE cluster_id = $1 FOR UPDATE`,
            [clusterId],
          );
          expect(zeroCheck.rowCount).toBe(0);
          txALocked.resolve();
          await allowTxACommit.promise;
          await clientA.query(
            `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds)
             VALUES ('ep-a', 1, $1) ON CONFLICT DO NOTHING`,
            [nowSec],
          );
          await clientA.query("COMMIT");
        } catch (err) {
          await clientA.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          lockHealthyA = await releaseClusterRecoverySyncSessionLock(clientA, syncLockA);
          clientA.release(!lockHealthyA);
        }
      })();

      await txALocked.promise;
      let v2CommittedBeforeA = false;
      let v2SawCommittedEpochA = false;
      const clientB = await pool.connect();
      const txBPromise = (async () => {
        let syncLockB: string | null = null;
        let lockHealthyB = true;
        try {
          syncLockB = await acquireClusterRecoverySyncSessionLock(clientB, clusterId);
          await clientB.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
          await acquireClusterRecoverySyncLockInTx(clientB, clusterId);
          // Reached only AFTER TX A commits and releases session advisory lock, so SERIALIZABLE snapshot sees TX A's commit
          const epVisibility = await clientB.query(
            `SELECT epoch_id FROM witness_epochs WHERE epoch_id = 'ep-a'`,
          );
          v2SawCommittedEpochA = epVisibility.rowCount === 1;
          v2CommittedBeforeA = false;
          await clientB.query(
            `INSERT INTO witness_etcd_recovery_intents (
               intent_id, cluster_id, expected_etcd_cluster_id, operation_type,
               source_epoch_id, target_epoch_id, source_epoch_height, target_epoch_height,
               proposed_app_log_index, proposed_chain_head_hash, recovery_manifest_digest,
               recovery_checkpoint_digest, proposal_digest,
               proposer_operator_id, proposer_key_fingerprint, proposer_signature_hex, proposed_at_seconds, expires_at_seconds,
               approver_operator_id, approver_key_fingerprint, approver_signature_hex, approved_at_seconds,
               approval_digest, status, version
             ) VALUES (
               'int-sa', $1, '12345', 'ETCD_TOTAL_LOSS_RESEED',
               'ep-a', 'ep-a2', 1, 2,
               3, $2, $2,
               $3, $4,
               'op-1', $5, $6, $7, $8,
               'op-2', $9, $10, $7,
               $11, 'APPROVED', 2
             )`,
            [
              clusterId,
              "a".repeat(64),
              "b".repeat(64),
              "c".repeat(64),
              "1".repeat(64),
              "2".repeat(128),
              nowSec,
              nowSec + 600,
              "3".repeat(64),
              "4".repeat(128),
              "d".repeat(64),
            ],
          );
          await clientB.query(
            `INSERT INTO witness_recovery_execution_locks (
               cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
               acquired_at_seconds, expires_at_seconds, released_at_seconds,
               lock_mode, proposal_digest, etcd_generation, active_op_auth_digest, max_etcd_generation_seen
             ) VALUES (
               $1, 'lock-sa', 'int-sa', 'w-v2', 1, 1,
               $2, $3, NULL,
               'RECOVERY_V2', $4, 1, NULL, 1
             )`,
            [clusterId, nowSec, nowSec + 120, "c".repeat(64)],
          );
          await clientB.query("COMMIT");
          v2CommittedBeforeA = true;
        } catch (err) {
          await clientB.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          lockHealthyB = await releaseClusterRecoverySyncSessionLock(clientB, syncLockB);
          clientB.release(!lockHealthyB);
        }
      })();

      // Observe TX B genuinely blocked on PostgreSQL advisory lock in pg_stat_activity
      const deadlineA = Date.now() + 3000;
      let observedAdvisoryWaitA = false;
      while (Date.now() < deadlineA) {
        const waitRes = await pool.query<{ wait_event: string | null }>(
          `SELECT wait_event FROM pg_stat_activity
           WHERE datname = current_database() AND state = 'active' AND wait_event_type = 'Lock'`,
        );
        if (waitRes.rows.some((r) => r.wait_event === "advisory")) {
          observedAdvisoryWaitA = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 20));
      }
      expect(observedAdvisoryWaitA).toBe(true);
      expect(v2CommittedBeforeA).toBe(false);

      allowTxACommit.resolve();
      await Promise.all([txAPromise, txBPromise]);
      expect(v2CommittedBeforeA).toBe(true);
      expect(v2SawCommittedEpochA).toBe(true);

      // Subsequent legacy catch-up & legacy lock acquire on clusterId MUST fail closed
      const storeA = new PostgresConsensusStore({ pool, clusterId });
      await expect(
        storeA.applySnapshotCatchUp(snapA.record, snapA.loadedState, {
          authorizedKeys: snapA.authorizedKeys,
          installRecoveryFences: true,
        }),
      ).rejects.toMatchObject({ code: "LEGACY_RECOVERY_PROHIBITED_USE_STRICT" });
      const lockSvcA = new PostgresRecoveryExecutionLock(pool);
      await expect(
        lockSvcA.acquire({ clusterId, intentId: "leg", ownerId: "w-leg", lockId: "l-leg", ttlSeconds: 60 }),
      ).rejects.toMatchObject({ code: "LEGACY_LOCK_PROHIBITED_FOR_RECOVERY" });
      expect(pool.idleCount).toBe(pool.totalCount);
    }

    // Schedule B: Zero lock rows exist. V2 TX A inserts first-time RECOVERY_V2 lock row (trigger acquires cluster sync lock);
    // concurrent legacy applySnapshotCatchUp() AND CrossStoreRecoveryCoordinator.recoverAndVerify() must WAIT,
    // then observe V2 history after TX A commits and FAIL CLOSED with zero legacy writes.
    {
      const { pool } = await createDisposableDb();
      const clusterId = "cl-sched-b";
      const snapB = await buildSnapshotBundle({
        clusterId,
        epochId: "ep-b",
        epochHeight: 1,
        snapshotIndex: 4n,
        etcdRevision: 12n,
        createdAtSeconds: nowSec,
        policyId: "pol-b",
        windowType: "DAILY",
        windowStart: dayStart,
        cumulativeSpent: 35n,
        maxLimit: 500n,
      });

      const v2Inserted = createDeferred<void>();
      const allowV2Commit = createDeferred<void>();
      const clientV2 = await pool.connect();
      const v2TxPromise = (async () => {
        try {
          await clientV2.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
          await clientV2.query(
            `INSERT INTO witness_etcd_recovery_intents (
               intent_id, cluster_id, expected_etcd_cluster_id, operation_type,
               source_epoch_id, target_epoch_id, source_epoch_height, target_epoch_height,
               proposed_app_log_index, proposed_chain_head_hash, recovery_manifest_digest,
               recovery_checkpoint_digest, proposal_digest,
               proposer_operator_id, proposer_key_fingerprint, proposer_signature_hex, proposed_at_seconds, expires_at_seconds,
               approver_operator_id, approver_key_fingerprint, approver_signature_hex, approved_at_seconds,
               approval_digest, status, version
             ) VALUES (
               'int-sb', $1, '22345', 'ETCD_TOTAL_LOSS_RESEED',
               'ep-b', 'ep-b2', 1, 2,
               4, $2, $2,
               $3, $4,
               'op-1', $5, $6, $7, $8,
               'op-2', $9, $10, $7,
               $11, 'APPROVED', 2
             )`,
            [
              clusterId,
              "a".repeat(64),
              "b".repeat(64),
              "c".repeat(64),
              "1".repeat(64),
              "2".repeat(128),
              nowSec,
              nowSec + 600,
              "3".repeat(64),
              "4".repeat(128),
              "d".repeat(64),
            ],
          );
          await clientV2.query(
            `INSERT INTO witness_recovery_execution_locks (
               cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
               acquired_at_seconds, expires_at_seconds, released_at_seconds,
               lock_mode, proposal_digest, etcd_generation, active_op_auth_digest, max_etcd_generation_seen
             ) VALUES (
               $1, 'lock-sb', 'int-sb', 'w-v2', 1, 1,
               $2, $3, NULL,
               'RECOVERY_V2', $4, 1, NULL, 1
             )`,
            [clusterId, nowSec, nowSec + 120, "c".repeat(64)],
          );
          v2Inserted.resolve();
          await allowV2Commit.promise;
          await clientV2.query("COMMIT");
        } catch (err) {
          await clientV2.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          clientV2.release();
        }
      })();

      await v2Inserted.promise;

      const storeB = new PostgresConsensusStore({ pool, clusterId });
      const legacyCatchUpPromise = storeB.applySnapshotCatchUp(snapB.record, snapB.loadedState, {
        authorizedKeys: snapB.authorizedKeys,
        installRecoveryFences: true,
        persistSnapshotRecord: true,
      });

      const etcdB = new InMemoryEtcdAdapter();
      const writerB = new EtcdConsensusLogWriter(etcdB, clusterId);
      await writerB.commitEntry({
        epochId: "ep-b-x",
        epochHeight: 1,
        appLogIndex: 1n,
        raftTerm: 1n,
        proposalId: "prop-sb-1",
        commandType: "EPOCH_INITIALIZE",
        payload: { epochId: "ep-b-x", epochHeight: 1, sequenceFloor: 0n, createdSeconds: nowSec },
        expectedPriorAnchorModRevision: 0n,
      });
      const coordB = new CrossStoreRecoveryCoordinator(pool, etcdB, storeB);
      const legacyCoordPromise = coordB.recoverAndVerify({
        clusterId,
        epochId: "ep-b-x",
        installRecoveryFences: true,
      });

      // Verify legacy catch-up / coordinator genuinely blocked on advisory lock before TX V2 commits
      const deadlineB = Date.now() + 3000;
      let observedAdvisoryWaitB = false;
      while (Date.now() < deadlineB) {
        const waitRes = await pool.query<{ wait_event: string | null }>(
          `SELECT wait_event FROM pg_stat_activity
           WHERE datname = current_database() AND state = 'active' AND wait_event_type = 'Lock'`,
        );
        if (waitRes.rows.some((r) => r.wait_event === "advisory")) {
          observedAdvisoryWaitB = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 20));
      }
      expect(observedAdvisoryWaitB).toBe(true);

      allowV2Commit.resolve();
      await v2TxPromise;
      const [catchRes, coordRes] = await Promise.allSettled([legacyCatchUpPromise, legacyCoordPromise]);
      expect(catchRes.status).toBe("rejected");
      if (catchRes.status === "rejected") {
        expect(catchRes.reason).toMatchObject({ code: "LEGACY_RECOVERY_PROHIBITED_USE_STRICT" });
      }
      expect(coordRes.status).toBe("rejected");
      if (coordRes.status === "rejected") {
        expect(coordRes.reason).toMatchObject({ code: "LEGACY_RECOVERY_PROHIBITED_USE_STRICT" });
      }

      const snapRows = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_snapshots WHERE cluster_id = $1`, [clusterId]);
      expect(Number(snapRows.rows[0].cnt)).toBe(0);
      const epRows = await pool.query(`SELECT COUNT(*) AS cnt FROM witness_epochs WHERE epoch_id IN ('ep-b', 'ep-b-x')`);
      expect(Number(epRows.rows[0].cnt)).toBe(0);

      // Schedule C: Rolled-back V2 activation on clean cluster does NOT leave V2 history or leaked advisory lock
      const cleanCluster = "cl-sched-rollback";
      const rbClient = await pool.connect();
      try {
        await rbClient.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
        await acquireClusterRecoverySyncLockInTx(rbClient, cleanCluster);
        await rbClient.query("ROLLBACK");
      } finally {
        rbClient.release();
      }
      const lockSvcRb = new PostgresRecoveryExecutionLock(pool);
      const acquired = await lockSvcRb.acquire({
        clusterId: cleanCluster,
        intentId: "int-leg-ok",
        ownerId: "w-leg-ok",
        lockId: "l-leg-ok",
        ttlSeconds: 60,
      });
      expect(acquired.ownerId).toBe("w-leg-ok");
      expect(pool.idleCount).toBe(pool.totalCount);
    }
  });

  it("24. Priority 2: Mandatory witness_schema_migrations validation on etcd-consensus daemon startup", async () => {
    const baseCfgForDb = (dbUrl: string) =>
      loadWitnessDaemonConfigFromEnv({
        NODE_ENV: "test",
        DATABASE_URL: dbUrl,
        WITNESS_SIGNER_PROVIDER: "local",
        WITNESS_ID: "w-p2-sec",
        WITNESS_ALLOW_INSECURE_GRPC: "true",
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
        WITNESS_CONSENSUS_MODE: "etcd-consensus",
        WITNESS_CLUSTER_ID: "cl-p2",
        WITNESS_EPOCH_ID: "ep-p2",
        WITNESS_ETCD_ENDPOINTS: "http://127.0.0.1:2379",
      });

    const createProvisionedDb = async () => {
      const dbName = `w3u_p2_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
      await adminPool.query(`CREATE DATABASE "${dbName}"`);
      createdDatabases.push(dbName);
      const dbUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
      const pool = createManagedTestPool({ connectionString: dbUrl });
      activePools.push({ dbName, pool });
      const store = new PostgresWitnessStore({ pool, epochId: "ep-p2" });
      await store.initializeBlk05Schema();
      return { pool, dbUrl, store };
    };

    // 1. Missing baseline record (000_schema_baseline.sql) -> fails closed before etcd/server creation
    {
      const { pool, dbUrl } = await createProvisionedDb();
      await pool.query(`DELETE FROM witness_schema_migrations WHERE migration_name = $1`, [BLK05_BASELINE_MIGRATION]);
      let etcdCreated = false;
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), {
          pool,
          ownsPool: false,
          createEtcdClient: () => {
            etcdCreated = true;
            return new InMemoryEtcdAdapter();
          },
        }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
      expect(etcdCreated).toBe(false);
    }

    // 2. Missing intermediate migration (008) & missing 014 -> fail closed before etcd/server creation
    for (const missingMig of ["008_blk05_durable_signing_evidence.sql", "014_blk05_gate_b_recovery_fencing.sql"]) {
      const { pool, dbUrl } = await createProvisionedDb();
      await pool.query(`DELETE FROM witness_schema_migrations WHERE migration_name = $1`, [missingMig]);
      let serverStarted = false;
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), {
          pool,
          ownsPool: false,
          etcdClient: new InMemoryEtcdAdapter(),
          ownsEtcdClient: false,
          startServer: async (opts) => {
            serverStarted = true;
            const { startGrpcWitnessServer } = await import("../../src/witness/grpc-server.js");
            return startGrpcWitnessServer(opts);
          },
        }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
      expect(serverStarted).toBe(false);
    }

    // 3. Unknown extra migration entry -> fails closed
    {
      const { pool, dbUrl } = await createProvisionedDb();
      await pool.query(
        `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds) VALUES ('999_rogue.sql', 1700000000)`,
      );
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), { pool, ownsPool: false, etcdClient: new InMemoryEtcdAdapter(), ownsEtcdClient: false }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
    }

    // 4. Timestamp ordering violation (009 timestamp < 008 timestamp) -> fails closed
    {
      const { pool, dbUrl } = await createProvisionedDb();
      await pool.query(
        `UPDATE witness_schema_migrations SET applied_at_seconds = 1000 WHERE migration_name = '008_blk05_durable_signing_evidence.sql'`,
      );
      await pool.query(
        `UPDATE witness_schema_migrations SET applied_at_seconds = 900 WHERE migration_name = '009_blk05_recovery_fences_and_quarantine.sql'`,
      );
      await expect(
        startWitnessDaemon(baseCfgForDb(dbUrl), { pool, ownsPool: false, etcdClient: new InMemoryEtcdAdapter(), ownsEtcdClient: false }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
    }

    // 5. Explicitly passing requireMigrationHistory: false is refused fail-closed
    {
      const { store } = await createProvisionedDb();
      await expect(
        store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: false }),
      ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_REQUIRED" });
    }
  });

  it("25. Priority 3: Concurrent two-pool provisioning on empty, partial, complete, and isolated PostgreSQL schemas", async () => {
    const schemaPath = MIG_FILES[0];
    const migDir = path.join(path.dirname(schemaPath), "migrations");

    const createTwoPools = async () => {
      const dbName = `w3u_p3_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
      await adminPool.query(`CREATE DATABASE "${dbName}"`);
      createdDatabases.push(dbName);
      const dbUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
      const p1 = createManagedTestPool({ connectionString: dbUrl, max: 4 });
      const p2 = createManagedTestPool({ connectionString: dbUrl, max: 4 });
      activePools.push({ dbName, pool: p1 });
      return { dbName, dbUrl, p1, p2 };
    };

    // (a) Empty schema initialized concurrently by two independent pools
    {
      const { p1, p2 } = await createTwoPools();
      try {
        const s1 = new PostgresWitnessStore({ pool: p1, epochId: "ep-c1" });
        const s2 = new PostgresWitnessStore({ pool: p2, epochId: "ep-c2" });
        await Promise.all([s1.initializeBlk05Schema(), s2.initializeBlk05Schema()]);
        const migRows = await p1.query(`SELECT migration_name FROM witness_schema_migrations ORDER BY migration_name`);
        expect(migRows.rows.map((r) => r.migration_name)).toEqual([BLK05_BASELINE_MIGRATION, ...ORDERED_BLK05_MIGRATIONS].sort());
        await s1.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });
        await s2.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });
        expect(p1.idleCount).toBe(p1.totalCount);
        expect(p2.idleCount).toBe(p2.totalCount);
      } finally {
        await p2.end();
      }
    }

    // (b) Partially initialized schema (baseline + 004..010) resumed concurrently by two independent pools
    {
      const { p1, p2 } = await createTwoPools();
      try {
        await p1.query(fs.readFileSync(schemaPath, "utf8"));
        await p1.query(
          `CREATE TABLE witness_schema_migrations (
             migration_name VARCHAR(128) PRIMARY KEY,
             applied_at_seconds BIGINT NOT NULL CHECK (applied_at_seconds >= 0)
           )`,
        );
        let ts = Math.floor(Date.now() / 1000) - 50;
        await p1.query(
          `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds) VALUES ($1, $2)`,
          [BLK05_BASELINE_MIGRATION, ts++],
        );
        for (let i = 0; i <= 6; i++) {
          const name = ORDERED_BLK05_MIGRATIONS[i];
          await p1.query(fs.readFileSync(path.join(migDir, name), "utf8"));
          await p1.query(
            `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds) VALUES ($1, $2)`,
            [name, ts++],
          );
        }

        const s1 = new PostgresWitnessStore({ pool: p1, epochId: "ep-p1" });
        const s2 = new PostgresWitnessStore({ pool: p2, epochId: "ep-p2" });
        await Promise.all([s1.initializeBlk05Schema(), s2.initializeBlk05Schema()]);
        const cntRes = await p1.query(`SELECT COUNT(*) AS cnt FROM witness_schema_migrations`);
        expect(Number(cntRes.rows[0].cnt)).toBe(ORDERED_BLK05_MIGRATIONS.length + 1);
        expect(p1.idleCount).toBe(p1.totalCount);
        expect(p2.idleCount).toBe(p2.totalCount);
      } finally {
        await p2.end();
      }
    }

    // (c) Complete schema invoked concurrently + (d) Two separate PostgreSQL schemas concurrently
    {
      const { dbUrl, p1, p2 } = await createTwoPools();
      let poolAlpha: pg.Pool | undefined;
      let poolBeta: pg.Pool | undefined;
      try {
        const s1 = new PostgresWitnessStore({ pool: p1, epochId: "ep-done1" });
        const s2 = new PostgresWitnessStore({ pool: p2, epochId: "ep-done2" });
        await s1.initializeBlk05Schema();
        await Promise.all([s1.initializeBlk05Schema(), s2.initializeBlk05Schema()]);

        await p1.query(`CREATE SCHEMA schema_alpha; CREATE SCHEMA schema_beta;`);
        poolAlpha = createManagedTestPool({ connectionString: dbUrl, options: "-c search_path=schema_alpha,public" });
        poolBeta = createManagedTestPool({ connectionString: dbUrl, options: "-c search_path=schema_beta,public" });
        await Promise.all([
          new PostgresWitnessStore({ pool: poolAlpha, epochId: "ep-alpha" }).initializeBlk05Schema(),
          new PostgresWitnessStore({ pool: poolBeta, epochId: "ep-beta" }).initializeBlk05Schema(),
        ]);
        const cA = await poolAlpha.query(`SELECT COUNT(*) AS cnt FROM schema_alpha.witness_schema_migrations`);
        const cB = await poolBeta.query(`SELECT COUNT(*) AS cnt FROM schema_beta.witness_schema_migrations`);
        expect(Number(cA.rows[0].cnt)).toBe(ORDERED_BLK05_MIGRATIONS.length + 1);
        expect(Number(cB.rows[0].cnt)).toBe(ORDERED_BLK05_MIGRATIONS.length + 1);
      } finally {
        await Promise.all([
          p2.end().catch(() => {}),
          poolAlpha?.end().catch(() => {}),
          poolBeta?.end().catch(() => {}),
        ]);
      }
    }
  });

  it("26. Priority 4: Crash-consistent atomic migration + history, fault injection, ambiguous state, and CONCURRENTLY safety", async () => {
    const newDb = async () => {
      const dbName = `w3u_p4_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
      await adminPool.query(`CREATE DATABASE "${dbName}"`);
      createdDatabases.push(dbName);
      const dbUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
      const pool = createManagedTestPool({ connectionString: dbUrl });
      activePools.push({ dbName, pool });
      return { pool, store: new PostgresWitnessStore({ pool, epochId: "ep-p4" }) };
    };

    // 1. Interruption DURING migration 011 (after 011 DDL runs, before history insert & COMMIT) -> atomic rollback
    {
      const { pool, store } = await newDb();
      await expect(
        store.initializeBlk05Schema({
          _testFaultHook: (stage, mig) => {
            if (stage === "during_migration" && mig === "011_blk05_etcd_recovery_intents.sql") {
              throw new Error("INJECTED_CRASH_DURING_011");
            }
          },
        }),
      ).rejects.toThrow("INJECTED_CRASH_DURING_011");

      const trig011 = await pool.query(
        `SELECT tgname FROM pg_trigger WHERE tgname = 'trg_witness_etcd_recovery_intents_transition'`,
      );
      expect(trig011.rowCount).toBe(0);
      const hist011 = await pool.query(
        `SELECT * FROM witness_schema_migrations WHERE migration_name = '011_blk05_etcd_recovery_intents.sql'`,
      );
      expect(hist011.rowCount).toBe(0);

      // Restart cleanly resumes and completes
      await store.initializeBlk05Schema();
      await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });
    }

    // 2. Interruption BEFORE COMMIT on 013 (after DDL + history insert, right before COMMIT) -> atomic rollback
    {
      const { pool, store } = await newDb();
      await expect(
        store.initializeBlk05Schema({
          _testFaultHook: (stage, mig) => {
            if (stage === "before_commit" && mig === "013_blk05_op_auth_and_operator_revocations.sql") {
              throw new Error("INJECTED_CRASH_BEFORE_COMMIT_013");
            }
          },
        }),
      ).rejects.toThrow("INJECTED_CRASH_BEFORE_COMMIT_013");

      const reg013 = await pool.query(`SELECT to_regclass('witness_operator_revocation_state')::TEXT AS tbl`);
      expect(reg013.rows[0].tbl).toBeNull();
      const hist013 = await pool.query(
        `SELECT * FROM witness_schema_migrations WHERE migration_name = '013_blk05_op_auth_and_operator_revocations.sql'`,
      );
      expect(hist013.rowCount).toBe(0);

      await store.initializeBlk05Schema();
      await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });
    }

    // 3. Interruption AFTER COMMIT on 009 -> 009 & history committed, 010..014 untouched; restart resumes from 010
    {
      const { pool, store } = await newDb();
      await expect(
        store.initializeBlk05Schema({
          _testFaultHook: (stage, mig) => {
            if (stage === "after_commit" && mig === "009_blk05_recovery_fences_and_quarantine.sql") {
              throw new Error("INJECTED_CRASH_AFTER_COMMIT_009");
            }
          },
        }),
      ).rejects.toThrow("INJECTED_CRASH_AFTER_COMMIT_009");

      const appliedBefore = await pool.query(`SELECT migration_name FROM witness_schema_migrations ORDER BY migration_name`);
      expect(appliedBefore.rows.length).toBe(7); // 000 + 004..009
      await store.initializeBlk05Schema();
      await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });
    }

    // 4. Ambiguous committed DDL without history record (manually applied 013 without 013 row) -> fails closed
    {
      const { pool, store } = await newDb();
      await expect(
        store.initializeBlk05Schema({
          _testFaultHook: (stage, mig) => {
            if (stage === "after_commit" && mig === "012_blk05_recovery_execution_locks.sql") {
              throw new Error("STOP_AT_012");
            }
          },
        }),
      ).rejects.toThrow("STOP_AT_012");
      const mig013Sql = fs.readFileSync(
        path.join(path.dirname(MIG_FILES[0]), "migrations/013_blk05_op_auth_and_operator_revocations.sql"),
        "utf8",
      );
      await pool.query(mig013Sql);
      await expect(store.initializeBlk05Schema()).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_AMBIGUOUS_STATE" });
    }

    // 5. Non-transactional DDL (CREATE INDEX CONCURRENTLY) commits outside TX & refuses invalid index rerun
    {
      const { pool, store } = await newDb();
      await store.initializeBlk05Schema();
      const client = await pool.connect();
      try {
        await executeOrderedMigrationStep(client, {
          name: "990_test_concurrent_idx.sql",
          sql: `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_test_epochs_created_conc ON witness_epochs (created_at_seconds);`,
          appliedAtSeconds: Math.floor(Date.now() / 1000),
        });
        const okHist = await client.query(
          `SELECT * FROM witness_schema_migrations WHERE migration_name = '990_test_concurrent_idx.sql'`,
        );
        expect(okHist.rowCount).toBe(1);

        // Failing CONCURRENTLY (duplicate unique key in witness_epochs) leaves an INVALID index and fails closed
        await client.query(
          `INSERT INTO witness_epochs (epoch_id, epoch_height, state, created_at_seconds)
           VALUES ('e-c1', 100, 'ACTIVE', 10), ('e-c2', 101, 'ACTIVE', 10)`,
        );
        await expect(
          executeOrderedMigrationStep(client, {
            name: "991_test_bad_concurrent_idx.sql",
            sql: `CREATE UNIQUE INDEX CONCURRENTLY idx_test_epochs_dup_conc ON witness_epochs (created_at_seconds);`,
            appliedAtSeconds: Math.floor(Date.now() / 1000),
          }),
        ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_AMBIGUOUS_STATE" });

        // Subsequent non-transactional migration MUST refuse to run while invalid index exists
        await expect(
          executeOrderedMigrationStep(client, {
            name: "992_test_blocked_by_invalid.sql",
            sql: `CREATE INDEX CONCURRENTLY idx_test_epochs_other ON witness_epochs (epoch_height);`,
            appliedAtSeconds: Math.floor(Date.now() / 1000),
          }),
        ).rejects.toMatchObject({ code: "SCHEMA_MIGRATION_AMBIGUOUS_STATE" });
      } finally {
        client.release();
      }
    }
  });

  it("27. Priority 5: Hardened verifyBlk05GateBSchema detects replica triggers, spoofed comments, altered predicates, missing constraints, and NOT VALID", async () => {
    const createFull = async () => {
      const dbName = `w3u_p5_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
      await adminPool.query(`CREATE DATABASE "${dbName}"`);
      createdDatabases.push(dbName);
      const dbUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
      const pool = createManagedTestPool({ connectionString: dbUrl });
      activePools.push({ dbName, pool });
      const store = new PostgresWitnessStore({ pool, epochId: "ep-p5" });
      await store.initializeBlk05Schema();
      return { pool, store };
    };

    // 1. Replica-only trigger state ('R') rejected
    {
      const { pool, store } = await createFull();
      await pool.query(
        `ALTER TABLE witness_recovery_execution_locks ENABLE REPLICA TRIGGER trg_witness_recovery_execution_locks_no_truncate`,
      );
      await expect(store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true })).rejects.toThrow(
        /non-origin\/non-always enabled state 'R'/,
      );
    }

    // 2. Spoofed comment-only trigger function body rejected
    {
      const { pool, store } = await createFull();
      await pool.query(
        `CREATE OR REPLACE FUNCTION trg_witness_recovery_execution_locks_insert_gate_b_func()
         RETURNS TRIGGER AS $$
         BEGIN
           /* witness_acquire_cluster_recovery_sync_lock RAISE EXCEPTION max_etcd_generation_seen active_op_auth_digest */
           RETURN NEW;
         END;
         $$ LANGUAGE plpgsql`,
      );
      await expect(store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true })).rejects.toThrow(
        /missing executable invariant/,
      );
    }

    // 3. Altered uq_witness_etcd_recovery_active_cluster predicate (missing CHECKPOINT_ADVANCED) rejected
    {
      const { pool, store } = await createFull();
      await pool.query(`DROP INDEX uq_witness_etcd_recovery_active_cluster`);
      await pool.query(
        `CREATE UNIQUE INDEX uq_witness_etcd_recovery_active_cluster
         ON witness_etcd_recovery_intents (cluster_id)
         WHERE status IN ('PROPOSED', 'APPROVED', 'ETCD_SEEDED', 'PG_PROJECTED')`,
      );
      await expect(store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true })).rejects.toThrow(
        /uq_witness_etcd_recovery_active_cluster/,
      );
    }

    // 4. Dropped trusted-key hex constraint and dropped chk_budget_limit rejected
    {
      const { pool, store } = await createFull();
      await pool.query(`ALTER TABLE witness_trusted_keys DROP CONSTRAINT chk_trusted_key_pubkey_hex`);
      await expect(store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true })).rejects.toThrow(
        /witness_trusted_keys\.chk_trusted_key_pubkey_hex/,
      );
      await pool.query(`ALTER TABLE witness_accumulators DROP CONSTRAINT chk_budget_limit`);
      await expect(store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true })).rejects.toThrow(
        /witness_accumulators\.chk_budget_limit/,
      );
    }

    // 5. NOT VALID constraint (convalidated = false) rejected
    {
      const { pool, store } = await createFull();
      await pool.query(`ALTER TABLE witness_accumulators DROP CONSTRAINT chk_positive_amounts`);
      await pool.query(
        `ALTER TABLE witness_accumulators ADD CONSTRAINT chk_positive_amounts
         CHECK (current_amount >= 0 AND held_amount >= 0 AND quarantined_amount >= 0) NOT VALID`,
      );
      await expect(store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true })).rejects.toThrow(
        /witness_accumulators\.chk_positive_amounts/,
      );
    }
  });
});
