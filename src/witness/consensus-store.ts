/**
 * Web3User Permission Lab - Milestone 13-D Phase D3: Stage 2-B.2 (Step 4)
 * PostgresConsensusStore: Two-Phase State Publication, Tier-2 Replay & Recovery
 *
 * Bridges the pure deterministic reducer (`ConsensusStateMachine`) to durable
 * PostgreSQL persistence (`witness_consensus_log`, `witness_raft_state`,
 * `witness_snapshots`) under strict ACID invariants:
 *
 * - INV-AUTH-01 (PostgreSQL Authority): Candidate state is never published in memory
 *   until the corresponding PostgreSQL transaction has committed successfully.
 * - INV-RET-01 (Durable Retention): `last_consecutive_persisted_index` advances
 *   only on contiguous, committed consensus log entries.
 * - INV-REP-01 (Two-Tier Idempotent Replay): In-memory verification for
 *   `L >= F_ret`, PostgreSQL `witness_consensus_log` lookup for `L < F_ret`.
 * - Single-writer serialization via `SELECT ... FROM witness_raft_state FOR UPDATE`.
 * - Deterministic 5-step hash-chain replay and genesis recovery.
 */

import pg, { type PoolClient, type PoolConfig } from "pg";
import { normalizeUint64ClusterId } from "./etcd-client-adapter.js";
import { normalizeBudgetWindowType } from "./signing.js";
import type {
  AuthorizedEpochKey,
  QuarantinedTicketRecoveryRecord,
} from "./snapshot-manifest.js";
import {
  type ApplicationState,
  type BackpressureConfig,
  type BackpressureEvaluation,
  type BackpressureStreamState,
  type BootstrapTrustedKeyEntry,
  type CommittedConsensusEntry,
  type ConsensusCommandType,
  type EpochAdvancePayload,
  type EpochInitializePayload,
  type PhysicalStreamCursor,
  type PolicyUpdatePayload,
  type StateMachineApplyOptions,
  type StateMachineApplyStatus,
  type TicketCommitPayload,
  PayloadHashMismatchError,
  StateMachineError,
  UnverifiableHistoricalEntryError,
  HistoricalIndexConflictError,
} from "./state-machine-types.js";
import {
  BackpressurePolicy,
  ConsensusStateMachine,
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
  createInitialState,
  getCanonicalAccumulatorKey,
  verifyEpochAdvanceRotationAuth,
  verifyEpochInitializeBootstrapAuth,
  parseAndValidatePolicyDefinition,
} from "./state-machine.js";
import { PG_SQLSTATE } from "./postgres-store.js";
import {
  acquireClusterRecoverySyncLockInTx,
  acquireClusterRecoverySyncSessionLock,
  assertFencedRecoveryPgClient,
  releaseClusterRecoverySyncSessionLock,
  type FencedRecoveryPgClient,
} from "./recovery-execution-guards.js";
import type { PersistedRecoveryIntentRecord } from "./recovery-intents.js";

import {
  ManagedPgPoolLifecycle,
  type PoolErrorCallback,
  type PoolHealthStatus,
} from "./pg-pool-lifecycle.js";

const { Pool } = pg;

// ============================================================================
// Constants & Error Types
// ============================================================================

export function computeLegacyRecoveryBoundaryId(
  epochId: string,
  appLogIndex: bigint | number | string,
): string {
  return `legacy-recovery:${epochId}:${BigInt(appLogIndex).toString()}`;
}

export const GENESIS_CHAIN_HEAD_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

export class ConsensusStoreError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly originalError?: unknown
  ) {
    super(message);
    this.name = "ConsensusStoreError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class ConsensusConflictError extends ConsensusStoreError {
  constructor(
    message: string,
    public readonly conflictKind: "PROPOSAL_ID" | "LOG_INDEX" | "UNIQUE_VIOLATION",
    originalError?: unknown
  ) {
    super(message, `CONSENSUS_CONFLICT_${conflictKind}`, originalError);
    this.name = "ConsensusConflictError";
  }
}

export class UnverifiableDurableHistoryError extends ConsensusStoreError {
  constructor(message: string, public readonly epochId: string) {
    super(message, "UNVERIFIABLE_DURABLE_HISTORY");
    this.name = "UnverifiableDurableHistoryError";
  }
}

export class StaleAuthoritativeStateError extends ConsensusStoreError {
  constructor(
    public readonly inMemoryIndex: bigint,
    public readonly databaseIndex: bigint
  ) {
    super(
      `In-memory authoritative state (index ${inMemoryIndex.toString()}) is behind PostgreSQL durable state (index ${databaseIndex.toString()}); call recover() before applying new entries`,
      "STALE_AUTHORITATIVE_STATE"
    );
    this.name = "StaleAuthoritativeStateError";
  }
}

export class ReplayVerificationError extends ConsensusStoreError {
  constructor(message: string, code = "REPLAY_VERIFICATION_FAILED", originalError?: unknown) {
    super(message, code, originalError);
    this.name = "ReplayVerificationError";
  }
}

// ============================================================================
// Options, Snapshot Loader & Result Contracts
// ============================================================================

export interface PersistedSnapshotRecord {
  readonly snapshotId: string;
  readonly clusterId: string;
  readonly epochId: string;
  readonly snapshotIndex: bigint;
  readonly snapshotHash: string;
  readonly chainHeadHash: string;
  readonly etcdRevision: bigint;
  readonly subIndex: number;
  readonly formatVersion: number;
  readonly canonicalizationVersion: 1 | 2;
  readonly storageBackend: string;
  readonly storageUri: string;
  readonly byteSize: bigint;
  readonly createdAtSeconds: number;
}

/**
 * Optional snapshot rehydrator interface used during Step 4 replay before
 * Step 5 (`SnapshotManager`) is integrated. Must verify blob integrity
 * (e.g., SHA-256 against `record.snapshotHash`) and return null if corrupt/unavailable
 * so replay can fall back to an earlier snapshot or genesis.
 */
export interface ConsensusSnapshotLoader {
  loadAndVerify(record: PersistedSnapshotRecord): Promise<ApplicationState | null>;
}

export interface PostgresConsensusStoreOptions {
  readonly pool?: pg.Pool;
  readonly poolConfig?: PoolConfig;
  readonly clusterId?: string;
  /**
   * Optional per-transaction `SET LOCAL statement_timeout` in milliseconds.
   * Defaults to 10,000 ms. Set to 0 to disable.
   */
  readonly statementTimeoutMs?: number;
  /**
   * Default retention window (W_mem) passed to `ConsensusStateMachine.apply()`.
   */
  readonly memoryRetentionWindow?: bigint;
  /**
   * Default backpressure configuration overrides.
   */
  readonly backpressureConfig?: Partial<BackpressureConfig>;
  /**
   * Optional diagnostic callback invoked on idle-client errors for
   * component-owned pools (`options.pool` omitted).
   */
  readonly onPoolError?: PoolErrorCallback;
  /**
   * When true, applyEntry() requires authoritative maxLimit (or an existing PG row)
   * to project TICKET_COMMIT budgetWindows into witness_accumulators.
   */
  readonly enforceStrictAccumulatorProjection?: boolean;
  /**
   * Out-of-band operator-provisioned bootstrap trusted keys for cryptographic
   * EPOCH_INITIALIZE verification and replica trust-root digest consistency.
   */
  readonly bootstrapTrustedKeys?: ReadonlyArray<BootstrapTrustedKeyEntry>;
}

export interface ConsensusBeforeCommitContext {
  readonly entry: CommittedConsensusEntry;
  readonly candidateState: ApplicationState;
  readonly computedPayloadHash: string;
  readonly nowSeconds: number;
}

export interface ConsensusExpectedReceipt {
  readonly ticketId: string;
  readonly authorizationId: string;
  readonly bindingDigest: string;
  readonly epochId: string;
  readonly sequenceNumber?: string;
  readonly receiptChainHash?: string;
}

export interface ConsensusStoreApplyOptions extends StateMachineApplyOptions {
  /**
   * Test-only / fault-injection hook invoked strictly after PostgreSQL `COMMIT`
   * succeeds and immediately before `this.authoritativeState` is published.
   */
  readonly onAfterCommitBeforePublish?: () => void;
  /**
   * BLK-05 Phase 3B-2B: Hook executed inside the same PostgreSQL transaction as
   * consensus log, raft state, policy, and accumulator projections, immediately before COMMIT.
   */
  readonly onBeforePgCommit?: (
    client: PoolClient,
    context: ConsensusBeforeCommitContext,
  ) => Promise<void>;
  /**
   * BLK-05 Phase 3B-2B: Expected receipt metadata for strict duplicate receipt verification.
   */
  readonly expectedReceipt?: ConsensusExpectedReceipt;
  /**
   * BLK-05 Phase 3B-2B: Require durable `witness_receipts` verification on duplicate TICKET_COMMIT.
   */
  readonly requireReceiptOnDuplicateCommit?: boolean;
  /**
   * BLK-05 Phase 3B-2B: When true, duplicate/already-applied entries refresh `authoritativeState`
   * via `recoverInternal()` after releasing the PostgreSQL transaction (under the held mutex).
   */
  readonly refreshAuthoritativeStateOnDuplicate?: boolean;
  /**
   * BLK-05 Phase 4D-1: Authoritative uint64 etcd cluster_id bound to this consensus entry.
   */
  readonly etcdClusterId?: string;
  /**
   * Gate B Stage 1: When true (used by legacy recovery replay), rejects execution if the cluster
   * has active or historical RECOVERY_V2 fencing in `witness_recovery_execution_locks`.
   */
  readonly rejectIfRecoveryV2History?: boolean;
}

export interface ConsensusStoreApplyResult {
  readonly status: StateMachineApplyStatus;
  readonly committedToDatabase: boolean;
  readonly verifiedViaTier2: boolean;
  readonly appliedAppIndex: bigint;
  readonly appliedRaftTerm: bigint;
  readonly physicalCursor: PhysicalStreamCursor;
  readonly chainHeadHash: string;
  readonly state: ApplicationState;
  readonly rejectionReason?: string;
  readonly duplicateDetected?: boolean;
  readonly retentionFloorIndex?: bigint;
}

export interface ConsensusStoreRecoverOptions {
  readonly memoryRetentionWindow?: bigint;
  readonly enforceBacklogLimit?: boolean;
  readonly snapshotLoader?: ConsensusSnapshotLoader;
}

export interface PersistedRaftStateRecord {
  readonly clusterId: string;
  readonly epochId: string;
  readonly lastAppliedIndex: bigint;
  readonly lastAppliedTerm: bigint;
  readonly lastAppliedHash: string;
  readonly updatedAtSeconds: number;
  readonly lastAppliedEtcdRevision: bigint;
  readonly lastAppliedSubIndex: number;
  readonly lastConsecutivePersistedIndex: bigint;
  readonly lastSnapshotIndex: bigint;
  readonly lastSnapshotHash: string;
  readonly etcdClusterId?: string | null;
}

// ============================================================================
// Payload Serialization & Hydration Helpers
// ============================================================================

function serializePayloadToJsonb(payload: unknown): string {
  return JSON.stringify(payload, (_key, value) =>
    typeof value === "bigint" ? value.toString() : value
  );
}

function parseBigIntField(value: unknown, fieldName: string): bigint {
  if (typeof value === "bigint") {
    return value;
  }
  if (typeof value === "string" && /^-?\d+$/.test(value)) {
    return BigInt(value);
  }
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    return BigInt(value);
  }
  throw new ReplayVerificationError(
    `Invalid bigint value for payload field '${fieldName}': ${String(value)}`,
    "INVALID_PERSISTED_PAYLOAD"
  );
}

/**
 * Re-hydrates known `bigint` fields in `ConsensusPayloadMap` after reading
 * JSONB from PostgreSQL so both `ConsensusStateMachine.apply()` and
 * `computeCanonicalPayloadHash(..., 1 | 2)` observe exact domain types.
 */
function hydratePayloadFromJsonb(
  commandType: ConsensusCommandType,
  rawPayload: unknown
): unknown {
  if (rawPayload === null || typeof rawPayload !== "object" || Array.isArray(rawPayload)) {
    return rawPayload;
  }

  const record = rawPayload as Record<string, unknown>;

  if (commandType === "EPOCH_INITIALIZE") {
    return {
      ...record,
      sequenceFloor: parseBigIntField(record.sequenceFloor, "sequenceFloor"),
    } satisfies Record<string, unknown> as unknown as EpochInitializePayload;
  }

  if (commandType === "TICKET_COMMIT") {
    const hydrated: Record<string, unknown> = {
      ...record,
      debitedAmount: parseBigIntField(record.debitedAmount ?? 0, "debitedAmount"),
    };
    if (Array.isArray(record.budgetWindows)) {
      hydrated.budgetWindows = record.budgetWindows.map((win: unknown, idx: number) => {
        if (win === null || typeof win !== "object" || Array.isArray(win)) {
          return win;
        }
        const w = win as Record<string, unknown>;
        return {
          ...w,
          cumulativeSpentAfter: parseBigIntField(
            w.cumulativeSpentAfter,
            `budgetWindows[${idx}].cumulativeSpentAfter`
          ),
          ...(w.maxLimit !== undefined
            ? { maxLimit: parseBigIntField(w.maxLimit, `budgetWindows[${idx}].maxLimit`) }
            : {}),
        };
      });
    }
    return hydrated as unknown as TicketCommitPayload;
  }

  return rawPayload;
}

function normalizeCanonVersion(raw: unknown): 1 | 2 {
  const num = Number(raw);
  if (num === 1 || num === 2) {
    return num;
  }
  throw new ReplayVerificationError(
    `Unsupported persisted canonicalization_version: ${String(raw)}`,
    "INVALID_CANONICALIZATION_VERSION"
  );
}

function getPgErrorCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function getPgErrorConstraint(err: unknown): string | undefined {
  if (err && typeof err === "object" && "constraint" in err) {
    const constraint = (err as { constraint?: unknown }).constraint;
    return typeof constraint === "string" ? constraint : undefined;
  }
  return undefined;
}

// ============================================================================
// PostgresConsensusStore Implementation
// ============================================================================

export class PostgresConsensusStore {
  private readonly pool: pg.Pool;
  private readonly ownPool: boolean;
  private readonly poolLifecycle: ManagedPgPoolLifecycle;
  private readonly clusterId: string;
  private readonly statementTimeoutMs: number;
  private readonly defaultMemoryRetentionWindow: bigint;
  private readonly defaultBackpressureConfig?: Partial<BackpressureConfig>;
  private readonly enforceStrictAccumulatorProjection: boolean;
  private readonly bootstrapTrustedKeys?: ReadonlyArray<BootstrapTrustedKeyEntry>;
  private authoritativeState: ApplicationState;
  private closed = false;
  private closePromise: Promise<void> | null = null;
  /**
   * FIFO in-process async mutex serializing the full transaction-to-publication
   * sequence on this `PostgresConsensusStore` instance.
   * Note: Protects a single store instance in-process; cross-process concurrency
   * is enforced by PostgreSQL `SELECT ... FOR UPDATE` on `witness_raft_state`.
   */
  private mutexTail: Promise<void> = Promise.resolve();

  constructor(options: PostgresConsensusStoreOptions = {}) {
    if (options.pool) {
      this.pool = options.pool;
      this.ownPool = false;
    } else {
      const config: PoolConfig = options.poolConfig || {
        host: process.env.PGHOST || "127.0.0.1",
        port: Number(process.env.PGPORT || 5432),
        user: process.env.PGUSER || "postgres",
        password: process.env.PGPASSWORD || "postgres",
        database: process.env.PGDATABASE || "web3user_witness_test",
        max: 20,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 5000,
      };
      this.pool = new Pool(config);
      this.ownPool = true;
    }

    this.poolLifecycle = new ManagedPgPoolLifecycle({
      component: "PostgresConsensusStore",
      pool: this.pool,
      ownPool: this.ownPool,
      onPoolError: options.onPoolError,
    });

    this.clusterId = options.clusterId ?? "default-cluster";
    this.enforceStrictAccumulatorProjection = Boolean(options.enforceStrictAccumulatorProjection);
    this.bootstrapTrustedKeys = options.bootstrapTrustedKeys;
    if (!this.clusterId || this.clusterId.trim().length === 0) {
      throw new ConsensusStoreError("clusterId must be a non-empty string", "INVALID_CLUSTER_ID");
    }

    const timeout = options.statementTimeoutMs ?? 10_000;
    if (!Number.isInteger(timeout) || timeout < 0) {
      throw new ConsensusStoreError(
        "statementTimeoutMs must be a non-negative integer",
        "INVALID_STATEMENT_TIMEOUT"
      );
    }
    this.statementTimeoutMs = timeout;
    this.defaultMemoryRetentionWindow =
      options.memoryRetentionWindow ?? BackpressurePolicy.DEFAULTS.memoryRetentionWindow;
    this.defaultBackpressureConfig = options.backpressureConfig;

    this.authoritativeState = createInitialState(this.clusterId);
  }

  /**
   * Returns the currently published, PostgreSQL-backed authoritative state.
   * Uncommitted candidate states are never exposed through this accessor.
   */
  public getAuthoritativeState(): ApplicationState {
    return this.authoritativeState;
  }

  public getClusterId(): string {
    return this.clusterId;
  }

  public getPoolHealth(): PoolHealthStatus {
    return this.poolLifecycle.getHealth();
  }

  public async verifyPoolHealth(): Promise<PoolHealthStatus> {
    return this.poolLifecycle.verifyConnectivity();
  }

  public async close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.closed = true;
    this.poolLifecycle.markClosing();
    this.closePromise = (async () => {
      await this.mutexTail;
      if (this.ownPool) {
        try {
          await this.pool.end();
        } finally {
          this.poolLifecycle.markClosed();
        }
      } else {
        this.poolLifecycle.markClosed();
      }
    })();
    return this.closePromise;
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new ConsensusStoreError("PostgresConsensusStore is closed", "STORE_CLOSED");
    }
  }

  /**
   * Serializes operations on this store instance in strict FIFO order.
   * Always releases the mutex on both resolution and rejection.
   */
  private async withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.mutexTail;
    let release!: () => void;
    this.mutexTail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  /**
   * Pure delegation to Step 2 `BackpressurePolicy.evaluate()` using the currently
   * published authoritative state.
   */
  public evaluateBackpressure(
    currentStreamState: BackpressureStreamState,
    elapsedPauseSeconds = 0,
    retryAttempts = 0,
    configOverride?: Partial<BackpressureConfig>
  ): BackpressureEvaluation {
    const state = this.authoritativeState;
    return BackpressurePolicy.evaluate(
      currentStreamState,
      state.lastAppliedAppIndex,
      state.lastConsecutivePersistedAppIndex,
      BigInt(state.appliedIndices.size),
      elapsedPauseSeconds,
      retryAttempts,
      {
        memoryRetentionWindow: this.defaultMemoryRetentionWindow,
        ...this.defaultBackpressureConfig,
        ...configOverride,
      }
    );
  }

  /**
   * Reads the current `witness_raft_state` row for `(clusterId, epochId)` if present.
   */
  public async getRaftState(epochId: string): Promise<PersistedRaftStateRecord | null> {
    this.assertOpen();
    const res = await this.pool.query(
      `SELECT cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash,
              updated_at_seconds, last_applied_etcd_revision, last_applied_sub_index,
              last_consecutive_persisted_index, last_snapshot_index, last_snapshot_hash,
              etcd_cluster_id
       FROM witness_raft_state
       WHERE cluster_id = $1 AND epoch_id = $2`,
      [this.clusterId, epochId]
    );

    if (res.rowCount === 0) {
      return null;
    }

    return this.mapRaftStateRow(res.rows[0]);
  }

  // ==========================================================================
  // Two-Phase State Publication: applyEntry()
  // ==========================================================================

  /**
   * Applies a committed consensus entry using strict Two-Phase State Publication:
   * 1. Acquires single-writer lock on `witness_raft_state` (`FOR UPDATE`).
   * 2. Verifies in-memory state parity with PostgreSQL durable watermark.
   * 3. Evaluates `ConsensusStateMachine.apply()` into an isolated `candidateState`.
   * 4. If `HISTORICAL_RECORD_PRUNED`, performs Tier-2 verification against `witness_consensus_log`.
   * 5. If `APPLIED`, inserts into `witness_consensus_log` and updates `witness_raft_state`
   *    within a single ACID transaction.
   * 6. Only after `COMMIT` succeeds is `this.authoritativeState` updated.
   */
  public async applyEntry(
    entry: CommittedConsensusEntry,
    options: ConsensusStoreApplyOptions = {}
  ): Promise<ConsensusStoreApplyResult> {
    this.assertOpen();

    if (!entry) {
      throw new StateMachineError("Cannot apply undefined or null consensus entry", "INVALID_ARGUMENT");
    }
    if (!entry.epochId || entry.epochId.trim().length === 0) {
      throw new StateMachineError("Consensus entry epochId must be non-empty", "INVALID_EPOCH_ID");
    }
    if (!entry.proposalId || entry.proposalId.trim().length === 0) {
      throw new StateMachineError("Consensus entry proposalId must be non-empty", "INVALID_PROPOSAL_ID");
    }

    const canonVersion: 1 | 2 = entry.canonicalizationVersion ?? 1;
    const computedPayloadHash = computeCanonicalPayloadHash(entry.payload, canonVersion);
    if (entry.payloadHash && entry.payloadHash !== computedPayloadHash) {
      throw new PayloadHashMismatchError(entry.appLogIndex, entry.payloadHash, computedPayloadHash);
    }

    return this.withMutex(async () => {
      this.assertOpen();
      const { result, needsRefresh } = await this.applyEntryInternal(
        entry,
        options,
        canonVersion,
        computedPayloadHash,
      );
      if (needsRefresh) {
        const refreshed = await this.recoverInternal(entry.epochId, {});
        return {
          ...result,
          appliedAppIndex: refreshed.lastAppliedAppIndex,
          appliedRaftTerm: refreshed.lastAppliedRaftTerm,
          physicalCursor: refreshed.lastPhysicalCursor,
          chainHeadHash: refreshed.chainHeadHash,
          state: refreshed,
          retentionFloorIndex: refreshed.retentionFloorIndex,
        };
      }
      return result;
    });
  }

  private async applyEntryInternal(
    entry: CommittedConsensusEntry,
    options: ConsensusStoreApplyOptions,
    canonVersion: 1 | 2,
    computedPayloadHash: string
  ): Promise<{ result: ConsensusStoreApplyResult; needsRefresh: boolean }> {
    const lockEpochId = this.resolveLockEpochId(entry);
    const client = await this.pool.connect();
    let inTransaction = false;
    let syncLockKey: string | null = null;
    let lockHealthy = true;

    try {
      if (options.rejectIfRecoveryV2History) {
        syncLockKey = await acquireClusterRecoverySyncSessionLock(client, this.clusterId);
      }
      await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE");
      inTransaction = true;

      if (this.statementTimeoutMs > 0) {
        await client.query(`SET LOCAL statement_timeout = ${this.statementTimeoutMs}`);
      }

      if (options.rejectIfRecoveryV2History) {
        await this.assertNoRecoveryV2HistoryInTx(client);
      }

      // 1. Atomic bootstrap + single-writer row lock on witness_raft_state
      const lockedRaftState = await this.bootstrapAndLockRaftState(client, lockEpochId);
      const normalizedEtcdClusterId = normalizeUint64ClusterId(options.etcdClusterId) ?? null;
      if (
        normalizedEtcdClusterId !== null &&
        lockedRaftState.etcdClusterId &&
        lockedRaftState.etcdClusterId !== normalizedEtcdClusterId
      ) {
        throw new ConsensusStoreError(
          `witness_raft_state etcd_cluster_id mismatch for (${this.clusterId}, ${lockEpochId}): PG='${lockedRaftState.etcdClusterId}', expected='${normalizedEtcdClusterId}'`,
          "ETCD_CLUSTER_ID_MISMATCH",
        );
      }
      if (
        lockedRaftState.lastAppliedIndex > 0n &&
        !lockedRaftState.etcdClusterId &&
        normalizedEtcdClusterId !== null
      ) {
        throw new ConsensusStoreError(
          `Populated legacy witness_raft_state row for (${this.clusterId}, ${lockEpochId}) has NULL etcd_cluster_id; automatic backfill is prohibited and explicit operator reconciliation is required`,
          "LEGACY_ETCD_CLUSTER_ID_MISSING",
        );
      }

      // 2. Fail closed if in-memory authoritative state is behind PostgreSQL
      if (
        lockedRaftState.lastConsecutivePersistedIndex >
        this.authoritativeState.lastConsecutivePersistedAppIndex
      ) {
        throw new StaleAuthoritativeStateError(
          this.authoritativeState.lastConsecutivePersistedAppIndex,
          lockedRaftState.lastConsecutivePersistedIndex
        );
      }

      // 3. Evaluate pure transition into isolated candidateState
      const memoryRetentionWindow =
        options.memoryRetentionWindow ?? this.defaultMemoryRetentionWindow;
      const applyResult = ConsensusStateMachine.apply(this.authoritativeState, entry, {
        ...options,
        memoryRetentionWindow,
        lastConsecutivePersistedAppIndex: lockedRaftState.lastConsecutivePersistedIndex,
        backpressureConfig: options.backpressureConfig ?? this.defaultBackpressureConfig,
      });

      // 4A. Tier-2 Verification (Historical entry pruned from memory)
      if (applyResult.status === "HISTORICAL_RECORD_PRUNED") {
        await this.verifyTier2HistoricalEntry(client, entry, computedPayloadHash);
        if (
          entry.commandType === "TICKET_COMMIT" &&
          (options.expectedReceipt || options.requireReceiptOnDuplicateCommit)
        ) {
          await this.verifyDuplicateReceiptInTx(client, entry, options.expectedReceipt);
        }
        await client.query("COMMIT");
        inTransaction = false;
        return {
          needsRefresh: Boolean(options.refreshAuthoritativeStateOnDuplicate),
          result: {
            status: "ALREADY_APPLIED",
            committedToDatabase: false,
            verifiedViaTier2: true,
            appliedAppIndex: this.authoritativeState.lastAppliedAppIndex,
            appliedRaftTerm: this.authoritativeState.lastAppliedRaftTerm,
            physicalCursor: this.authoritativeState.lastPhysicalCursor,
            chainHeadHash: this.authoritativeState.chainHeadHash,
            state: this.authoritativeState,
            duplicateDetected: true,
            retentionFloorIndex: this.authoritativeState.retentionFloorIndex,
          },
        };
      }

      // 4B. Tier-1 Idempotent Duplicate or Domain Rejection (no DB write)
      if (applyResult.status === "ALREADY_APPLIED" || applyResult.status === "COMMAND_REJECTED") {
        if (
          applyResult.status === "ALREADY_APPLIED" &&
          entry.commandType === "TICKET_COMMIT" &&
          (options.expectedReceipt || options.requireReceiptOnDuplicateCommit)
        ) {
          await this.verifyDuplicateReceiptInTx(client, entry, options.expectedReceipt);
        }
        await client.query("COMMIT");
        inTransaction = false;
        return {
          needsRefresh:
            applyResult.status === "ALREADY_APPLIED" &&
            Boolean(options.refreshAuthoritativeStateOnDuplicate),
          result: {
            ...applyResult,
            committedToDatabase: false,
            verifiedViaTier2: false,
          },
        };
      }

      // 5. Durable Write: witness_consensus_log + witness_raft_state in single ACID tx
      const candidateState = applyResult.state;
      const serializedPayload = serializePayloadToJsonb(entry.payload);
      const nowSeconds = Math.floor(Date.now() / 1000);

      await this.insertConsensusLogRow(
        client,
        entry,
        serializedPayload,
        computedPayloadHash,
        canonVersion
      );

      // Update witness_raft_state for lockEpochId
      // Only bind etcd_cluster_id at genesis (last_applied_index = 0); never silently backfill populated legacy rows.
      await client.query(
        `UPDATE witness_raft_state
         SET last_applied_index = $1,
             last_applied_term = $2,
             last_applied_hash = $3,
             updated_at_seconds = $4,
             last_applied_etcd_revision = $5,
             last_applied_sub_index = $6,
             last_consecutive_persisted_index = $7,
             etcd_cluster_id = CASE
               WHEN witness_raft_state.last_applied_index = 0
                 THEN COALESCE(witness_raft_state.etcd_cluster_id, $10)
               ELSE witness_raft_state.etcd_cluster_id
             END
         WHERE cluster_id = $8 AND epoch_id = $9`,
        [
          candidateState.lastAppliedAppIndex.toString(),
          candidateState.lastAppliedRaftTerm.toString(),
          candidateState.chainHeadHash,
          nowSeconds,
          candidateState.lastPhysicalCursor.etcdRevision.toString(),
          candidateState.lastPhysicalCursor.subIndex,
          candidateState.lastAppliedAppIndex.toString(),
          this.clusterId,
          lockEpochId,
          normalizedEtcdClusterId,
        ]
      );

      // F-STEP4-01: On EPOCH_ADVANCE, atomically seed/update witness_raft_state for the
      // target epochId within the same ACID transaction so subsequent entries in the new
      // epoch inherit the monotonic durable watermark and chain-head state.
      if (entry.commandType === "EPOCH_ADVANCE" && candidateState.epochId !== lockEpochId) {
        const effectiveEtcdClusterId =
          lockedRaftState.etcdClusterId ??
          (lockedRaftState.lastAppliedIndex === 0n ? normalizedEtcdClusterId : null);
        await client.query(
          `INSERT INTO witness_raft_state (
             cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash,
             updated_at_seconds, last_applied_etcd_revision, last_applied_sub_index,
             last_consecutive_persisted_index, last_snapshot_index, last_snapshot_hash,
             etcd_cluster_id
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0, '', $10)
           ON CONFLICT (cluster_id, epoch_id) DO UPDATE SET
             last_applied_index = EXCLUDED.last_applied_index,
             last_applied_term = EXCLUDED.last_applied_term,
             last_applied_hash = EXCLUDED.last_applied_hash,
             updated_at_seconds = EXCLUDED.updated_at_seconds,
             last_applied_etcd_revision = EXCLUDED.last_applied_etcd_revision,
             last_applied_sub_index = EXCLUDED.last_applied_sub_index,
             last_consecutive_persisted_index = EXCLUDED.last_consecutive_persisted_index,
             etcd_cluster_id = CASE
               WHEN witness_raft_state.last_applied_index = 0
                 THEN COALESCE(witness_raft_state.etcd_cluster_id, EXCLUDED.etcd_cluster_id)
               ELSE witness_raft_state.etcd_cluster_id
             END`,
          [
            this.clusterId,
            candidateState.epochId,
            candidateState.lastAppliedAppIndex.toString(),
            candidateState.lastAppliedRaftTerm.toString(),
            candidateState.chainHeadHash,
            nowSeconds,
            candidateState.lastPhysicalCursor.etcdRevision.toString(),
            candidateState.lastPhysicalCursor.subIndex,
            candidateState.lastAppliedAppIndex.toString(),
            effectiveEtcdClusterId,
          ]
        );
      }

      // Migration 008: Cryptographic EPOCH_INITIALIZE / EPOCH_ADVANCE trusted-key provenance
      if (entry.commandType === "EPOCH_INITIALIZE") {
        const initPayload = entry.payload as EpochInitializePayload;
        if (this.bootstrapTrustedKeys || initPayload.bootstrapSignatureHex !== undefined) {
          verifyEpochInitializeBootstrapAuth(
            this.clusterId,
            initPayload,
            this.bootstrapTrustedKeys ?? [],
          );
          await this.projectTrustedKeyRow(client, {
            epochId: initPayload.epochId,
            witnessId: initPayload.issuerWitnessId!,
            publicKeyHex: initPayload.issuerPublicKey!.trim().toLowerCase(),
            keyFingerprint: initPayload.issuerKeyFingerprint!.trim().toLowerCase(),
            bootstrapTrustDigest: initPayload.bootstrapTrustDigest!.trim().toLowerCase(),
            activatedAtSeconds: initPayload.createdSeconds,
            sourceLogIndex: entry.appLogIndex,
          });
        }
      }

      if (entry.commandType === "EPOCH_ADVANCE") {
        const advPayload = entry.payload as EpochAdvancePayload;
        const hasRotation =
          advPayload.issuerPublicKey !== undefined ||
          advPayload.rotationSignatureHex !== undefined ||
          advPayload.issuerKeyFingerprint !== undefined;
        if (hasRotation) {
          const priorKeyRes = await client.query(
            `SELECT witness_id, public_key_hex, bootstrap_trust_digest
             FROM witness_trusted_keys
             WHERE cluster_id = $1 AND epoch_id = $2
             ORDER BY source_log_index DESC
             LIMIT 1`,
            [this.clusterId, advPayload.fromEpochId],
          );
          if (priorKeyRes.rows.length === 0) {
            throw new ConsensusStoreError(
              `UNAUTHORIZED_KEY_ROTATION: No prior witness_trusted_keys row for (${this.clusterId}, ${advPayload.fromEpochId})`,
              "UNAUTHORIZED_KEY_ROTATION",
            );
          }
          const priorRow = priorKeyRes.rows[0];
          verifyEpochAdvanceRotationAuth(
            this.clusterId,
            advPayload,
            String(priorRow.public_key_hex),
          );
          await this.projectTrustedKeyRow(client, {
            epochId: advPayload.toEpochId,
            witnessId: advPayload.issuerWitnessId!,
            publicKeyHex: advPayload.issuerPublicKey!.trim().toLowerCase(),
            keyFingerprint: advPayload.issuerKeyFingerprint!.trim().toLowerCase(),
            bootstrapTrustDigest: String(priorRow.bootstrap_trust_digest),
            activatedAtSeconds: advPayload.advancedAtSeconds,
            sourceLogIndex: entry.appLogIndex,
          });
        } else {
          // Inherit prior epoch trusted keys when EPOCH_ADVANCE does not rotate keys
          const priorKeys = await client.query(
            `SELECT witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest
             FROM witness_trusted_keys
             WHERE cluster_id = $1 AND epoch_id = $2`,
            [this.clusterId, advPayload.fromEpochId],
          );
          for (const pk of priorKeys.rows) {
            await this.projectTrustedKeyRow(client, {
              epochId: advPayload.toEpochId,
              witnessId: String(pk.witness_id),
              publicKeyHex: String(pk.public_key_hex),
              keyFingerprint: String(pk.key_fingerprint),
              bootstrapTrustDigest: String(pk.bootstrap_trust_digest),
              activatedAtSeconds: advPayload.advancedAtSeconds,
              sourceLogIndex: entry.appLogIndex,
            });
          }
        }
      }

      // BLK-05 Phase 3B-2B/2D: Execute caller's atomic projection hook inside the same TX
      // before projectAccumulatorRow so held_amount settlement precedes chk_budget_limit check.
      if (options.onBeforePgCommit) {
        await options.onBeforePgCommit(client, {
          entry,
          candidateState,
          computedPayloadHash,
          nowSeconds,
        });
      }

      // Project POLICY_UPDATE into witness_policies & update governing witness_accumulators (Option A decrease reject)
      if (entry.commandType === "POLICY_UPDATE") {
        const pu = entry.payload as PolicyUpdatePayload;
        await this.projectPolicyUpdate(client, pu, nowSeconds);
      }

      // Project TICKET_COMMIT budgetWindows into witness_accumulators with strict divergence & limit checks
      if (entry.commandType === "TICKET_COMMIT") {
        const tc = entry.payload as TicketCommitPayload;
        const bws = tc.budgetWindows ?? [];

        // Unconditional single-window-per-ticket invariant regardless of optional callbacks
        if (bws.length > 1) {
          throw new ConsensusStoreError(
            `INVALID_BUDGET_WINDOW_CARDINALITY: TICKET_COMMIT '${tc.ticketId}' has ${bws.length} budgetWindows; expected at most 1`,
            "INVALID_BUDGET_WINDOW_CARDINALITY",
          );
        }

        let quarantinedAtomically = false;
        let lockedTicketDebited: bigint | undefined;

        if (!options.onBeforePgCommit && tc.ticketId) {
          const tRes = await client.query(
            `SELECT ticket_id, state, window_id, requested_amount
             FROM witness_tickets
             WHERE ticket_id = $1
             FOR UPDATE NOWAIT`,
            [tc.ticketId],
          );
          if (tRes.rows.length > 0) {
            const tRow = tRes.rows[0];
            const ticketReqAmt = BigInt(tRow.requested_amount ?? 0);
            if (ticketReqAmt !== tc.debitedAmount) {
              throw new ConsensusStoreError(
                `TICKET_AMOUNT_MISMATCH: Ticket '${tc.ticketId}' requested_amount (${ticketReqAmt.toString()}) !== consensus debitedAmount (${tc.debitedAmount.toString()})`,
                "TICKET_AMOUNT_MISMATCH",
              );
            }
            lockedTicketDebited = ticketReqAmt;

            if (tRow.window_id === null || tRow.window_id === undefined) {
              if (bws.length !== 0 || tc.debitedAmount !== 0n || ticketReqAmt !== 0n) {
                throw new ConsensusStoreError(
                  `UNBUDGETED_TICKET_MISMATCH: Ticket '${tc.ticketId}' has window_id=NULL but consensus payload has budgetWindows=${bws.length}, debitedAmount=${tc.debitedAmount.toString()}`,
                  "UNBUDGETED_TICKET_MISMATCH",
                );
              }
            } else {
              if (bws.length !== 1 || ticketReqAmt <= 0n) {
                throw new ConsensusStoreError(
                  `BUDGETED_TICKET_MISMATCH: Ticket '${tc.ticketId}' requires exactly 1 budgetWindow and requested_amount > 0`,
                  "BUDGETED_TICKET_MISMATCH",
                );
              }
              const bw = bws[0];
              const normType = normalizeBudgetWindowType(bw.windowType);
              const targetAcc = await client.query(
                `SELECT window_id FROM witness_accumulators
                 WHERE cluster_id = $1 AND policy_id = $2 AND window_type = $3 AND window_start = $4`,
                [this.clusterId, tc.policyId, normType, bw.windowStart],
              );
              const resolvedTargetId =
                targetAcc.rows.length > 0
                  ? String(targetAcc.rows[0].window_id)
                  : computeCanonicalWindowId(this.clusterId, tc.policyId, normType, bw.windowStart);
              if (resolvedTargetId !== String(tRow.window_id)) {
                throw new ConsensusStoreError(
                  `WINDOW_ATTRIBUTION_MISMATCH: Ticket '${tc.ticketId}' window_id '${tRow.window_id}' !== consensus window '${resolvedTargetId}'`,
                  "WINDOW_ATTRIBUTION_MISMATCH",
                );
              }
            }

            // Legacy NULL-evidence quarantine path: atomically transfer held_amount -> quarantined_amount
            // and project current_amount in one single UPDATE statement.
            if (tRow.state === "COMMITTING_SIGNING_PENDING") {
              const rCheck = await client.query(
                `SELECT 1 FROM witness_receipts WHERE ticket_id = $1`,
                [tc.ticketId],
              );
              if (rCheck.rows.length === 0) {
                const oRes = await client.query(
                  `SELECT status, signature_hex
                   FROM witness_signing_outbox
                   WHERE ticket_id = $1
                   FOR UPDATE NOWAIT`,
                  [tc.ticketId],
                );
                if (
                  oRes.rows.length > 0 &&
                  (oRes.rows[0].status === "PENDING" || oRes.rows[0].status === "SIGNING") &&
                  !oRes.rows[0].signature_hex
                ) {
                  if (tRow.window_id !== null && tRow.window_id !== undefined) {
                    const bw = bws[0];
                    const quarUpd = await client.query(
                      `UPDATE witness_accumulators
                       SET current_amount     = $2::NUMERIC(78, 0),
                           held_amount        = held_amount - $3::NUMERIC(78, 0),
                           quarantined_amount = quarantined_amount + $3::NUMERIC(78, 0)
                       WHERE window_id = $1
                         AND held_amount >= $3::NUMERIC(78, 0)
                         AND $2::NUMERIC(78, 0) = current_amount + $3::NUMERIC(78, 0)
                         AND (quarantined_amount + $3::NUMERIC(78, 0)) <= $2::NUMERIC(78, 0)
                         AND ($2::NUMERIC(78, 0) + (held_amount - $3::NUMERIC(78, 0))) <= max_limit
                       RETURNING window_id`,
                      [
                        String(tRow.window_id),
                        bw.cumulativeSpentAfter.toString(),
                        ticketReqAmt.toString(),
                      ],
                    );
                    if (quarUpd.rowCount !== 1) {
                      throw new ConsensusStoreError(
                        `ACCUMULATOR_DIVERGENCE: Atomic quarantine projection failed for ticket '${tc.ticketId}' on window '${tRow.window_id}'`,
                        "ACCUMULATOR_DIVERGENCE",
                      );
                    }
                    quarantinedAtomically = true;
                  }

                  await client.query(
                    `UPDATE witness_tickets
                     SET state = 'QUARANTINED_UNCONFIRMED', updated_at_seconds = $1
                     WHERE ticket_id = $2`,
                    [nowSeconds, tc.ticketId],
                  );
                  await client.query(
                    `UPDATE witness_signing_outbox
                     SET status = 'QUARANTINED',
                         last_error = 'QUARANTINED_COMMITTED_MISSING_SIGNING_EVIDENCE',
                         updated_at_seconds = $1
                     WHERE ticket_id = $2`,
                    [nowSeconds, tc.ticketId],
                  );
                }
              }
            }
          }
        }

        if (!quarantinedAtomically) {
          for (const bw of bws) {
            const winType = normalizeBudgetWindowType(bw.windowType);
            await this.projectAccumulatorRow(
              client,
              this.clusterId,
              tc.policyId,
              tc.policyRevision,
              winType,
              bw.windowStart,
              bw.cumulativeSpentAfter,
              bw.maxLimit,
              this.enforceStrictAccumulatorProjection,
              undefined,
              lockedTicketDebited,
            );
          }
        }
      }

      // 6. Commit PostgreSQL transaction
      await client.query("COMMIT");
      inTransaction = false;

      // Optional test hook for crash-around-commit simulation
      if (options.onAfterCommitBeforePublish) {
        options.onAfterCommitBeforePublish();
      }

      // 7. Phase 2: Publish committed candidate state in memory
      const publishedState: ApplicationState = Object.freeze({
        ...candidateState,
        lastConsecutivePersistedAppIndex: candidateState.lastAppliedAppIndex,
      });
      this.authoritativeState = publishedState;

      return {
        needsRefresh: false,
        result: {
          status: "APPLIED",
          committedToDatabase: true,
          verifiedViaTier2: false,
          appliedAppIndex: publishedState.lastAppliedAppIndex,
          appliedRaftTerm: publishedState.lastAppliedRaftTerm,
          physicalCursor: publishedState.lastPhysicalCursor,
          chainHeadHash: publishedState.chainHeadHash,
          state: publishedState,
          retentionFloorIndex: publishedState.retentionFloorIndex,
        },
      };
    } catch (err) {
      if (inTransaction) {
        try {
          await client.query("ROLLBACK");
        } catch {
          // Best-effort rollback on connection/tx error; client will be released
        }
      }
      throw this.classifyDatabaseError(err, entry);
    } finally {
      lockHealthy = await releaseClusterRecoverySyncSessionLock(client, syncLockKey);
      client.release(!lockHealthy);
    }
  }

  // ==========================================================================
  // 5-Step Deterministic Replay & Recovery: recover()
  // ==========================================================================

  /**
   * Reconstructs authoritative in-memory state strictly from PostgreSQL durable
   * records (`witness_raft_state`, `witness_snapshots`, `witness_consensus_log`).
   *
   * Fails closed on any gap, missing record, hash mismatch, or chain-head mismatch.
   * Publishes the reconstructed state only after full verification succeeds.
   */
  public async recover(
    epochId: string,
    options: ConsensusStoreRecoverOptions = {}
  ): Promise<ApplicationState> {
    this.assertOpen();
    if (!epochId || epochId.trim().length === 0) {
      throw new ConsensusStoreError("epochId must be non-empty for recovery", "INVALID_EPOCH_ID");
    }

    return this.withMutex(async () => {
      this.assertOpen();
      return this.recoverInternal(epochId, options);
    });
  }

  private async recoverInternal(
    epochId: string,
    options: ConsensusStoreRecoverOptions
  ): Promise<ApplicationState> {
    const client = await this.pool.connect();
    try {
      // 1. Inspect witness_raft_state and witness_consensus_log summary
      const raftRes = await client.query(
        `SELECT cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash,
                updated_at_seconds, last_applied_etcd_revision, last_applied_sub_index,
                last_consecutive_persisted_index, last_snapshot_index, last_snapshot_hash,
                etcd_cluster_id
         FROM witness_raft_state
         WHERE cluster_id = $1 AND epoch_id = $2`,
        [this.clusterId, epochId]
      );

      const logStatsRes = await client.query(
        `SELECT MIN(log_index) AS min_idx,
                MAX(log_index) AS max_idx,
                COUNT(*)::BIGINT AS total_rows
         FROM witness_consensus_log
         WHERE epoch_id = $1`,
        [epochId]
      );

      const totalRows = BigInt(logStatsRes.rows[0].total_rows ?? 0);
      const maxLogIndex =
        logStatsRes.rows[0].max_idx !== null ? BigInt(logStatsRes.rows[0].max_idx) : 0n;

      // Empty epoch handling
      if (raftRes.rowCount === 0) {
        if (totalRows > 0n) {
          throw new UnverifiableDurableHistoryError(
            `witness_consensus_log contains ${totalRows.toString()} row(s) for epoch '${epochId}' but witness_raft_state row is missing`,
            epochId
          );
        }
        const emptyState = createInitialState(this.clusterId);
        this.authoritativeState = emptyState;
        return emptyState;
      }

      const raftState = this.mapRaftStateRow(raftRes.rows[0]);
      const L_c_persisted = raftState.lastConsecutivePersistedIndex;

      if (L_c_persisted === 0n) {
        if (totalRows > 0n) {
          throw new UnverifiableDurableHistoryError(
            `witness_raft_state.last_consecutive_persisted_index is 0 for epoch '${epochId}', but witness_consensus_log has ${totalRows.toString()} row(s)`,
            epochId
          );
        }
        const emptyState = createInitialState(this.clusterId);
        this.authoritativeState = emptyState;
        return emptyState;
      }

      if (maxLogIndex > L_c_persisted) {
        throw new UnverifiableDurableHistoryError(
          `witness_consensus_log max index (${maxLogIndex.toString()}) exceeds last_consecutive_persisted_index (${L_c_persisted.toString()}) for epoch '${epochId}'`,
          epochId
        );
      }

      // 2. Snapshot Selection & Validation (with Genesis Fallback)
      let baseState: ApplicationState = createInitialState(this.clusterId);
      let startIndex = 1n;

      if (options.snapshotLoader) {
        const snapRes = await client.query(
          `SELECT snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash,
                  chain_head_hash, etcd_revision, sub_index, format_version,
                  canonicalization_version, storage_backend, storage_uri, byte_size,
                  created_at_seconds
           FROM witness_snapshots
           WHERE cluster_id = $1 AND epoch_id = $2
             AND status = 'COMMITTED'
             AND snapshot_index <= $3
           ORDER BY snapshot_index DESC`,
          [this.clusterId, epochId, L_c_persisted.toString()]
        );

        for (const row of snapRes.rows) {
          const snapRecord: PersistedSnapshotRecord = {
            snapshotId: String(row.snapshot_id),
            clusterId: String(row.cluster_id),
            epochId: String(row.epoch_id),
            snapshotIndex: BigInt(row.snapshot_index),
            snapshotHash: String(row.snapshot_hash),
            chainHeadHash: String(row.chain_head_hash),
            etcdRevision: BigInt(row.etcd_revision),
            subIndex: Number(row.sub_index),
            formatVersion: Number(row.format_version),
            canonicalizationVersion: normalizeCanonVersion(row.canonicalization_version),
            storageBackend: String(row.storage_backend),
            storageUri: String(row.storage_uri),
            byteSize: BigInt(row.byte_size),
            createdAtSeconds: Number(row.created_at_seconds),
          };

          if (snapRecord.formatVersion !== 1 && snapRecord.formatVersion !== 2 && snapRecord.formatVersion !== 3) {
            continue;
          }
          if (snapRecord.clusterId !== this.clusterId || snapRecord.epochId !== epochId) {
            continue;
          }

          const loaded = await options.snapshotLoader.loadAndVerify(snapRecord);
          if (
            loaded &&
            loaded.clusterId === this.clusterId &&
            loaded.epochId === epochId &&
            loaded.lastAppliedAppIndex === snapRecord.snapshotIndex &&
            loaded.chainHeadHash === snapRecord.chainHeadHash
          ) {
            baseState = loaded;
            startIndex = loaded.lastAppliedAppIndex + 1n;
            break;
          }
        }
      }

      // 3. Build Epoch Lineage Segments [startIndex, L_c_persisted] across EPOCH_ADVANCE boundaries
      if (startIndex <= L_c_persisted) {
        const segments = await this.buildReplaySegments(client, epochId, startIndex, L_c_persisted);

        // 4. Contiguous Log Query & Cryptographic Replay per Segment
        for (const seg of segments) {
          const logRes = await client.query(
            `SELECT epoch_id, log_index, term, etcd_revision, payload_type, payload,
                    payload_hash, proposal_id, committed_at_seconds,
                    canonicalization_version, sub_index
             FROM witness_consensus_log
             WHERE epoch_id = $1 AND log_index >= $2 AND log_index <= $3
             ORDER BY log_index ASC`,
            [seg.epochId, seg.fromIndex.toString(), seg.toIndex.toString()]
          );

          const expectedCount = seg.toIndex - seg.fromIndex + 1n;
          if (BigInt(logRes.rows.length) !== expectedCount) {
            let expectedIdx = seg.fromIndex;
            for (const row of logRes.rows) {
              const actualIdx = BigInt(row.log_index);
              if (actualIdx !== expectedIdx) {
                throw new UnverifiableHistoricalEntryError(expectedIdx);
              }
              expectedIdx += 1n;
            }
            throw new UnverifiableHistoricalEntryError(expectedIdx);
          }

          let expectedIdx = seg.fromIndex;
          for (const row of logRes.rows) {
            const actualIdx = BigInt(row.log_index);
            if (actualIdx !== expectedIdx) {
              throw new UnverifiableHistoricalEntryError(expectedIdx);
            }

            const commandType = String(row.payload_type) as ConsensusCommandType;
            const canonVersion = normalizeCanonVersion(row.canonicalization_version);
            const hydratedPayload = hydratePayloadFromJsonb(commandType, row.payload);
            const computedHash = computeCanonicalPayloadHash(hydratedPayload, canonVersion);
            const storedHash = String(row.payload_hash);

            if (computedHash !== storedHash) {
              throw new PayloadHashMismatchError(actualIdx, storedHash, computedHash);
            }

            if (!row.proposal_id || String(row.proposal_id).trim().length === 0) {
              throw new UnverifiableDurableHistoryError(
                `Persisted log entry at index ${actualIdx.toString()} in epoch '${seg.epochId}' is missing proposal_id`,
                seg.epochId
              );
            }

            const entry: CommittedConsensusEntry = {
              epochId: String(row.epoch_id),
              appLogIndex: actualIdx,
              raftTerm: BigInt(row.term),
              physicalCursor: {
                etcdRevision: BigInt(row.etcd_revision),
                subIndex: Number(row.sub_index),
              },
              commandType,
              payload: hydratedPayload as CommittedConsensusEntry["payload"],
              payloadHash: storedHash,
              proposalId: String(row.proposal_id),
              committedAtSeconds: Number(row.committed_at_seconds),
              canonicalizationVersion: canonVersion,
            };

            const applyRes = ConsensusStateMachine.apply(baseState, entry, {
              lastConsecutivePersistedAppIndex: L_c_persisted,
              memoryRetentionWindow:
                options.memoryRetentionWindow ?? this.defaultMemoryRetentionWindow,
              enforceBacklogLimit: options.enforceBacklogLimit ?? true,
            });

            if (applyRes.status !== "APPLIED") {
              throw new ReplayVerificationError(
                `Replay at index ${actualIdx.toString()} yielded unexpected status '${applyRes.status}'`,
                "REPLAY_UNEXPECTED_STATUS"
              );
            }

            baseState = applyRes.state;
            expectedIdx += 1n;
          }
        }
      }

      // 5. Watermark & Chain-Head Parity Check
      if (baseState.lastAppliedAppIndex !== L_c_persisted) {
        throw new ReplayVerificationError(
          `Replayed index (${baseState.lastAppliedAppIndex.toString()}) does not match persisted watermark (${L_c_persisted.toString()})`,
          "REPLAY_WATERMARK_MISMATCH"
        );
      }

      if (
        raftState.lastAppliedIndex === L_c_persisted &&
        raftState.lastAppliedHash !== "" &&
        baseState.chainHeadHash !== raftState.lastAppliedHash
      ) {
        throw new ReplayVerificationError(
          `Replayed chainHeadHash '${baseState.chainHeadHash}' does not match witness_raft_state.last_applied_hash '${raftState.lastAppliedHash}'`,
          "REPLAY_CHAIN_HEAD_MISMATCH"
        );
      }

      // 6. Atomic Publication
      const publishedState: ApplicationState = Object.freeze({
        ...baseState,
        lastConsecutivePersistedAppIndex: L_c_persisted,
      });
      this.authoritativeState = publishedState;
      return publishedState;
    } finally {
      client.release();
    }
  }

  /**
   * Resolves ordered `(epochId, fromIndex, toIndex)` segments from `startIndex` to
   * `endIndex`, walking `EPOCH_ADVANCE` predecessors backwards when `startIndex`
   * precedes the first log index of `targetEpochId`.
   */
  private async buildReplaySegments(
    client: PoolClient,
    targetEpochId: string,
    startIndex: bigint,
    endIndex: bigint
  ): Promise<Array<{ epochId: string; fromIndex: bigint; toIndex: bigint }>> {
    const segments: Array<{ epochId: string; fromIndex: bigint; toIndex: bigint }> = [];
    const visitedEpochs = new Set<string>();
    let currentEpochId = targetEpochId;
    let currentToIndex = endIndex;

    while (currentToIndex >= startIndex) {
      if (visitedEpochs.has(currentEpochId)) {
        throw new UnverifiableDurableHistoryError(
          `Cycle detected in EPOCH_ADVANCE lineage at epoch '${currentEpochId}'`,
          targetEpochId
        );
      }
      visitedEpochs.add(currentEpochId);

      // Check if an EPOCH_ADVANCE entry in a predecessor epoch transitioned into currentEpochId
      const predRes = await client.query(
        `SELECT epoch_id, log_index
         FROM witness_consensus_log
         WHERE payload_type = 'EPOCH_ADVANCE'
           AND payload->>'toEpochId' = $1
           AND log_index <= $2
         ORDER BY log_index DESC
         LIMIT 1`,
        [currentEpochId, currentToIndex.toString()]
      );

      if (predRes.rowCount && predRes.rowCount > 0) {
        const predEpochId = String(predRes.rows[0].epoch_id);
        const advanceIndex = BigInt(predRes.rows[0].log_index);
        const segFrom = advanceIndex + 1n > startIndex ? advanceIndex + 1n : startIndex;
        if (segFrom <= currentToIndex) {
          segments.push({
            epochId: currentEpochId,
            fromIndex: segFrom,
            toIndex: currentToIndex,
          });
        }
        currentEpochId = predEpochId;
        currentToIndex = advanceIndex;
      } else {
        segments.push({
          epochId: currentEpochId,
          fromIndex: startIndex,
          toIndex: currentToIndex,
        });
        break;
      }
    }

    segments.reverse();
    return segments;
  }

  // ==========================================================================
  // Private Transactional Helpers
  // ==========================================================================

  private resolveLockEpochId(entry: CommittedConsensusEntry): string {
    if (
      this.authoritativeState.epochState !== "INITIAL" &&
      this.authoritativeState.epochId.length > 0
    ) {
      return this.authoritativeState.epochId;
    }
    return entry.epochId;
  }

  private async bootstrapAndLockRaftState(
    client: PoolClient,
    epochId: string
  ): Promise<PersistedRaftStateRecord> {
    const nowSeconds = Math.floor(Date.now() / 1000);
    await client.query(
      `INSERT INTO witness_raft_state (
         cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash,
         updated_at_seconds, last_applied_etcd_revision, last_applied_sub_index,
         last_consecutive_persisted_index, last_snapshot_index, last_snapshot_hash
       ) VALUES ($1, $2, 0, 0, '', $3, 0, 0, 0, 0, '')
       ON CONFLICT (cluster_id, epoch_id) DO NOTHING`,
      [this.clusterId, epochId, nowSeconds]
    );

    const lockRes = await client.query(
      `SELECT cluster_id, epoch_id, last_applied_index, last_applied_term, last_applied_hash,
              updated_at_seconds, last_applied_etcd_revision, last_applied_sub_index,
              last_consecutive_persisted_index, last_snapshot_index, last_snapshot_hash,
              etcd_cluster_id
       FROM witness_raft_state
       WHERE cluster_id = $1 AND epoch_id = $2
       FOR UPDATE`,
      [this.clusterId, epochId]
    );

    if (lockRes.rowCount === 0) {
      throw new ConsensusStoreError(
        `Failed to lock witness_raft_state row for (${this.clusterId}, ${epochId})`,
        "RAFT_STATE_LOCK_FAILED"
      );
    }

    return this.mapRaftStateRow(lockRes.rows[0]);
  }

  private async verifyTier2HistoricalEntry(
    client: PoolClient,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string
  ): Promise<void> {
    const logRes = await client.query(
      `SELECT proposal_id, payload_hash, canonicalization_version
       FROM witness_consensus_log
       WHERE epoch_id = $1 AND log_index = $2`,
      [entry.epochId, entry.appLogIndex.toString()]
    );

    if (logRes.rowCount === 0) {
      throw new UnverifiableHistoricalEntryError(entry.appLogIndex);
    }

    const row = logRes.rows[0];
    const storedProposalId = row.proposal_id ? String(row.proposal_id) : "";
    const storedPayloadHash = String(row.payload_hash);

    if (storedProposalId !== entry.proposalId) {
      throw new HistoricalIndexConflictError(
        entry.appLogIndex,
        "PROPOSAL_ID",
        `Tier-2 historical index conflict at index ${entry.appLogIndex.toString()}: recorded proposalId '${storedProposalId}', replayed with '${entry.proposalId}'`
      );
    }

    if (storedPayloadHash !== computedPayloadHash) {
      throw new HistoricalIndexConflictError(
        entry.appLogIndex,
        "PAYLOAD_HASH",
        `Tier-2 historical index conflict at index ${entry.appLogIndex.toString()}: recorded payloadHash '${storedPayloadHash}', replayed with '${computedPayloadHash}'`
      );
    }

    // Verify proposal_id uniqueness across indices in this epoch
    const propRes = await client.query(
      `SELECT log_index
       FROM witness_consensus_log
       WHERE epoch_id = $1 AND proposal_id = $2`,
      [entry.epochId, entry.proposalId]
    );

    if (propRes.rowCount && propRes.rowCount > 0) {
      const recordedIdx = BigInt(propRes.rows[0].log_index);
      if (recordedIdx !== entry.appLogIndex) {
        throw new StateMachineError(
          `Proposal ID '${entry.proposalId}' was previously applied at index ${recordedIdx.toString()}, but replayed at index ${entry.appLogIndex.toString()}`,
          "PROPOSAL_ID_INDEX_CONFLICT"
        );
      }
    }
  }

  private async insertConsensusLogRow(
    client: PoolClient,
    entry: CommittedConsensusEntry,
    serializedPayload: string,
    computedPayloadHash: string,
    canonVersion: 1 | 2
  ): Promise<void> {
    await client.query(
      `INSERT INTO witness_consensus_log (
         epoch_id, log_index, term, etcd_revision, payload_type, payload,
         payload_hash, proposal_id, committed_at_seconds,
         canonicalization_version, sub_index
       ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11)`,
      [
        entry.epochId,
        entry.appLogIndex.toString(),
        entry.raftTerm.toString(),
        entry.physicalCursor.etcdRevision.toString(),
        entry.commandType,
        serializedPayload,
        computedPayloadHash,
        entry.proposalId,
        entry.committedAtSeconds,
        canonVersion,
        entry.physicalCursor.subIndex,
      ]
    );
  }

  private classifyDatabaseError(err: unknown, entry: CommittedConsensusEntry): unknown {
    const pgCode = getPgErrorCode(err);
    if (pgCode === PG_SQLSTATE.UNIQUE_VIOLATION) {
      const constraint = getPgErrorConstraint(err);
      if (constraint === "uq_consensus_log_proposal_id") {
        return new ConsensusConflictError(
          `Duplicate proposal_id '${entry.proposalId}' in epoch '${entry.epochId}'`,
          "PROPOSAL_ID",
          err
        );
      }
      if (constraint === "witness_consensus_log_pkey") {
        return new ConsensusConflictError(
          `Duplicate log_index ${entry.appLogIndex.toString()} in epoch '${entry.epochId}'`,
          "LOG_INDEX",
          err
        );
      }
      return new ConsensusConflictError(
        `Unique constraint violation (${constraint ?? "unknown"}) while persisting consensus entry`,
        "UNIQUE_VIOLATION",
        err
      );
    }
    return err;
  }

  /**
   * Shared transactional projection helpers used by both `applySnapshotCatchUp` (legacy)
   * and `applySnapshotCatchUpStrict` (Stage 1C fenced recovery).
   */
  /**
   * Authoritative in-transaction guard preventing legacy recovery paths from mutating
   * PostgreSQL state on any cluster with active or historical `RECOVERY_V2` fencing.
   */
  public async assertNoRecoveryV2HistoryInTx(client: PoolClient): Promise<void> {
    // Acquire shared cluster-level transaction-scoped advisory lock BEFORE inspecting or modifying
    // any table so absent-row SERIALIZABLE races against concurrent RECOVERY_V2 activation cannot occur.
    await acquireClusterRecoverySyncLockInTx(client, this.clusterId);
    const lockTbl = await client.query(
      `SELECT to_regclass(format('%I.witness_recovery_execution_locks', current_schema())) AS tbl`,
    );
    if (!lockTbl.rows[0]?.tbl) {
      return;
    }
    const colRes = await client.query(
      `SELECT 1
       FROM information_schema.columns
       WHERE table_schema = current_schema()
         AND table_name = 'witness_recovery_execution_locks'
         AND column_name = 'lock_mode'
       LIMIT 1`,
    );
    if ((colRes.rowCount ?? 0) === 0) {
      return;
    }
    const rowRes = await client.query(
      `SELECT lock_mode, max_etcd_generation_seen
       FROM witness_recovery_execution_locks
       WHERE cluster_id = $1
       FOR UPDATE`,
      [this.clusterId],
    );
    if (rowRes.rows.length > 0) {
      const lockMode = String(rowRes.rows[0].lock_mode ?? "LEGACY");
      const maxGenSeen = BigInt(String(rowRes.rows[0].max_etcd_generation_seen ?? "0"));
      if (lockMode === "RECOVERY_V2" || maxGenSeen > 0n) {
        throw new ConsensusStoreError(
          `Cluster '${this.clusterId}' has RECOVERY_V2 execution history (lock_mode=${lockMode}, max_etcd_generation_seen=${maxGenSeen.toString()}); legacy recovery is prohibited — use applySnapshotCatchUpStrict() inside withFencedRecoveryTransaction()`,
          "LEGACY_RECOVERY_PROHIBITED_USE_STRICT",
        );
      }
    }
  }

  private async hasFenceIntentColumn(client: PoolClient): Promise<boolean> {
    const res = await client.query(
      `SELECT 1 FROM information_schema.columns
       WHERE table_schema = current_schema()
         AND table_name = 'witness_accumulators'
         AND column_name = 'recovery_fence_intent_id'
       LIMIT 1`,
    );
    return (res.rowCount ?? 0) > 0;
  }

  private async upsertAndVerifyPolicyRowsInTx(
    client: PoolClient,
    loadedState: ApplicationState,
    nowSeconds: number,
    strictParityCheck: boolean,
  ): Promise<void> {
    if (loadedState.policies.size === 0) {
      return;
    }
    const polTbl = await client.query(
      `SELECT to_regclass(format('%I.witness_policies', current_schema())) AS tbl`,
    );
    if (!polTbl.rows[0]?.tbl) {
      return;
    }
    const sortedPolicies = [...loadedState.policies.values()].sort((a, b) =>
      a.policyId !== b.policyId
        ? a.policyId.localeCompare(b.policyId)
        : a.revision - b.revision,
    );
    for (const pol of sortedPolicies) {
      const checkPolicyParity = async (): Promise<boolean> => {
        const existing = await client.query(
          `SELECT policy_hash
           FROM witness_policies
           WHERE cluster_id = $1 AND policy_id = $2 AND revision = $3
           FOR UPDATE`,
          [this.clusterId, pol.policyId, pol.revision],
        );
        if (existing.rows.length > 0) {
          if (String(existing.rows[0].policy_hash).toLowerCase() !== pol.policyHash.toLowerCase()) {
            throw new ConsensusStoreError(
              `POLICY_CONFLICT: Conflicting policy_hash for (${this.clusterId}, ${pol.policyId}, ${pol.revision})`,
              "POLICY_CONFLICT",
            );
          }
          return true;
        }
        return false;
      };
      if (strictParityCheck && (await checkPolicyParity())) {
        continue;
      }
      const insPol = await client.query(
        `INSERT INTO witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)
         ON CONFLICT (cluster_id, policy_id, revision) DO NOTHING
         RETURNING policy_id`,
        [
          this.clusterId,
          pol.policyId,
          pol.revision,
          pol.policyHash,
          pol.definitionJson ?? "{}",
          nowSeconds,
        ],
      );
      if (strictParityCheck && (insPol.rowCount ?? 0) === 0) {
        const matched = await checkPolicyParity();
        if (!matched) {
          throw new ConsensusStoreError(
            `POLICY_CONFLICT: Unexpected policy insert conflict for (${this.clusterId}, ${pol.policyId}, ${pol.revision})`,
            "POLICY_CONFLICT",
          );
        }
      }
    }
  }

  private async installRecoveryFencesAndQuarantineInTx(
    client: PoolClient,
    params: {
      readonly record: PersistedSnapshotRecord;
      readonly loadedState: ApplicationState;
      readonly boundaryIntentId: string;
      readonly holdAnchorSeconds: number;
      readonly strictParity: boolean;
      readonly nowSeconds: number;
      readonly installRecoveryFences?: boolean;
      readonly recoveryHoldDurationSeconds?: number;
      readonly quarantineDetailStatus?: "COMPLETE" | "PARTIAL_UNKNOWN_PRE_SNAPSHOT";
      readonly quarantinedTickets?: ReadonlyArray<QuarantinedTicketRecoveryRecord>;
    },
  ): Promise<void> {
    const {
      record,
      loadedState,
      boundaryIntentId,
      holdAnchorSeconds,
      strictParity,
      nowSeconds,
    } = params;

    const sortedAccumulators = [...loadedState.budgetAccumulators.values()]
      .map((acc) => {
        const normType = normalizeBudgetWindowType(acc.windowType);
        return {
          acc,
          normType,
          durationSec: normType === "HOURLY" ? 3600 : 86400,
          winId: computeCanonicalWindowId(acc.clusterId, acc.policyId, normType, acc.windowStart),
        };
      })
      .sort((a, b) => a.winId.localeCompare(b.winId));

    const touchedWindows = new Set<string>();
    for (const item of sortedAccumulators) {
      touchedWindows.add(item.winId);
    }

    const sortedTickets = [...(params.quarantinedTickets ?? [])].sort((a, b) =>
      a.ticketId.localeCompare(b.ticketId),
    );
    for (const qt of sortedTickets) {
      if (qt.windowId) {
        touchedWindows.add(qt.windowId);
      }
    }

    // Canonical lock order: ALWAYS lock witness_accumulators (window_id ASC) BEFORE witness_quarantine_records
    const lockedWindowIds = [...touchedWindows].sort((a, b) => a.localeCompare(b));
    if (lockedWindowIds.length > 0) {
      await client.query(
        `SELECT window_id
         FROM witness_accumulators
         WHERE window_id = ANY($1::varchar[])
         ORDER BY window_id ASC
         FOR UPDATE`,
        [lockedWindowIds],
      );
    }

    if (params.installRecoveryFences || params.quarantineDetailStatus) {
      const fenceColCheck = await client.query(
        `SELECT 1 FROM information_schema.columns
         WHERE table_schema = current_schema()
           AND table_name = 'witness_accumulators'
           AND column_name = 'recovery_fenced'
         LIMIT 1`,
      );
      if ((fenceColCheck.rowCount ?? 0) > 0) {
        const hasIntentCol = await this.hasFenceIntentColumn(client);
        const dbNowRes = await client.query(`SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now`);
        const dbNow = Number(dbNowRes.rows[0].db_now);
        const holdDuration = Math.max(360, params.recoveryHoldDurationSeconds ?? 360);
        const targetHoldUntil = strictParity
          ? holdAnchorSeconds + holdDuration
          : Math.max(holdAnchorSeconds, dbNow) + holdDuration;
        const detailStatus = params.quarantineDetailStatus ?? "COMPLETE";

        for (const item of sortedAccumulators) {
          const isActiveWindow = strictParity
            ? item.acc.windowStart + item.durationSec > holdAnchorSeconds ||
              item.acc.windowStart + item.durationSec > dbNow
            : item.acc.windowStart + item.durationSec > dbNow;
          if (params.installRecoveryFences && isActiveWindow) {
            if (hasIntentCol) {
              await client.query(
                `UPDATE witness_accumulators
                 SET recovery_fenced = TRUE,
                     recovery_hold_until_seconds = CASE
                       WHEN witness_accumulators.recovery_fenced = TRUE
                         AND witness_accumulators.recovery_fence_intent_id IS NOT DISTINCT FROM $4
                       THEN witness_accumulators.recovery_hold_until_seconds
                       ELSE GREATEST(witness_accumulators.recovery_hold_until_seconds, $1)
                     END,
                     operator_reconciled = CASE
                       WHEN witness_accumulators.recovery_fenced = FALSE
                         OR witness_accumulators.recovery_fence_intent_id IS DISTINCT FROM $4
                       THEN FALSE
                       ELSE witness_accumulators.operator_reconciled
                     END,
                     quarantine_detail_status = CASE
                       WHEN quarantine_detail_status = 'PARTIAL_UNKNOWN_PRE_SNAPSHOT' THEN 'PARTIAL_UNKNOWN_PRE_SNAPSHOT'
                       ELSE $2
                     END,
                     recovery_fence_intent_id = $4,
                     recovery_fence_hold_anchor_seconds = CASE
                       WHEN witness_accumulators.recovery_fenced = TRUE
                         AND witness_accumulators.recovery_fence_intent_id IS NOT DISTINCT FROM $4
                       THEN witness_accumulators.recovery_fence_hold_anchor_seconds
                       ELSE $5
                     END
                 WHERE window_id = $3`,
                [targetHoldUntil, detailStatus, item.winId, boundaryIntentId, holdAnchorSeconds],
              );
            } else {
              await client.query(
                `UPDATE witness_accumulators
                 SET recovery_fenced = TRUE,
                     recovery_hold_until_seconds = GREATEST(witness_accumulators.recovery_hold_until_seconds, $1),
                     operator_reconciled = CASE
                       WHEN witness_accumulators.recovery_fenced = FALSE THEN FALSE
                       ELSE witness_accumulators.operator_reconciled
                     END,
                     quarantine_detail_status = CASE
                       WHEN quarantine_detail_status = 'PARTIAL_UNKNOWN_PRE_SNAPSHOT' THEN 'PARTIAL_UNKNOWN_PRE_SNAPSHOT'
                       ELSE $2
                     END
                 WHERE window_id = $3`,
                [targetHoldUntil, detailStatus, item.winId],
              );
            }
          } else if (detailStatus === "PARTIAL_UNKNOWN_PRE_SNAPSHOT") {
            await client.query(
              `UPDATE witness_accumulators
               SET quarantine_detail_status = 'PARTIAL_UNKNOWN_PRE_SNAPSHOT'
               WHERE window_id = $1`,
              [item.winId],
            );
          }
        }
      }
    }

    if (sortedTickets.length > 0) {
      const qTableCheck = await client.query(
        `SELECT 1 FROM information_schema.tables
         WHERE table_schema = current_schema()
           AND table_name = 'witness_quarantine_records'
         LIMIT 1`,
      );
      if ((qTableCheck.rowCount ?? 0) > 0) {
        const newlyInsertedUnresolvedByWindow = new Map<string, bigint>();
        const windowsWithQuarantine = new Set<string>();

        for (const qt of sortedTickets) {
          if (qt.windowId) {
            windowsWithQuarantine.add(qt.windowId);
          }

          if (strictParity) {
            const existingQ = await client.query(
              `SELECT ticket_id, cluster_id, epoch_id, window_id, requested_amount,
                      app_log_index, consensus_entry_hash, post_application_chain_head_hash,
                      quarantine_reason, evidence_status
               FROM witness_quarantine_records
               WHERE ticket_id = $1
               FOR UPDATE`,
              [qt.ticketId],
            );
            if (existingQ.rows.length > 0) {
              const qRow = existingQ.rows[0];
              const isArchivedPlaceholder =
                String(qRow.evidence_status) === "COMMITTED_VIA_ARCHIVE" &&
                String(qRow.quarantine_reason) === "ARCHIVED_RECEIPT_RECONCILED" &&
                (qRow.app_log_index === null || BigInt(qRow.app_log_index) === 1n) &&
                String(qRow.consensus_entry_hash) === "0".repeat(64) &&
                String(qRow.post_application_chain_head_hash) === "0".repeat(64);
              const coreIdentityMismatch =
                String(qRow.cluster_id) !== qt.clusterId ||
                String(qRow.epoch_id) !== qt.epochId ||
                (qRow.window_id ?? null) !== (qt.windowId ?? null) ||
                BigInt(qRow.requested_amount) !== BigInt(qt.requestedAmount);
              const coreProvenanceMismatch =
                !isArchivedPlaceholder &&
                (qRow.app_log_index === null ||
                  BigInt(qRow.app_log_index) !== BigInt(qt.appLogIndex) ||
                  String(qRow.consensus_entry_hash).toLowerCase() !== qt.consensusEntryHash.toLowerCase() ||
                  String(qRow.post_application_chain_head_hash).toLowerCase() !==
                    qt.postApplicationChainHeadHash.toLowerCase() ||
                  String(qRow.quarantine_reason) !== qt.quarantineReason);

              if (coreIdentityMismatch || coreProvenanceMismatch) {
                throw new ConsensusStoreError(
                  `QUARANTINE_RECORD_CONFLICT: Conflicting witness_quarantine_records entry for ticket '${qt.ticketId}'`,
                  "QUARANTINE_RECORD_CONFLICT",
                );
              }
              continue;
            }
          }

          const insQ = await client.query(
            strictParity
              ? `INSERT INTO witness_quarantine_records (
                   ticket_id, cluster_id, epoch_id, window_id, requested_amount,
                   app_log_index, consensus_entry_hash, post_application_chain_head_hash,
                   quarantine_reason, evidence_status, created_at_seconds, updated_at_seconds
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
                 RETURNING ticket_id`
              : `INSERT INTO witness_quarantine_records (
                   ticket_id, cluster_id, epoch_id, window_id, requested_amount,
                   app_log_index, consensus_entry_hash, post_application_chain_head_hash,
                   quarantine_reason, evidence_status, created_at_seconds, updated_at_seconds
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
                 ON CONFLICT (ticket_id) DO NOTHING
                 RETURNING ticket_id`,
            [
              qt.ticketId,
              qt.clusterId,
              qt.epochId,
              qt.windowId,
              qt.requestedAmount,
              qt.appLogIndex,
              qt.consensusEntryHash,
              qt.postApplicationChainHeadHash,
              qt.quarantineReason,
              qt.evidenceStatus,
              nowSeconds,
            ],
          );
          if (
            (insQ.rowCount ?? 0) > 0 &&
            qt.windowId &&
            (qt.evidenceStatus === "NO_OUTBOX_EVIDENCE" || qt.evidenceStatus === "ARCHIVED_RECEIPT_PENDING")
          ) {
            newlyInsertedUnresolvedByWindow.set(
              qt.windowId,
              (newlyInsertedUnresolvedByWindow.get(qt.windowId) ?? 0n) + BigInt(qt.requestedAmount),
            );
          }
        }

        const sortedQuarWindows = [...windowsWithQuarantine].sort((a, b) => a.localeCompare(b));
        for (const winId of sortedQuarWindows) {
          const accRowRes = await client.query(
            `SELECT quarantined_amount, quarantine_detail_status
             FROM witness_accumulators
             WHERE window_id = $1
             FOR UPDATE`,
            [winId],
          );
          if (accRowRes.rows.length !== 1) {
            continue;
          }
          const detailStatus = String(accRowRes.rows[0].quarantine_detail_status ?? "COMPLETE");
          if (detailStatus === "COMPLETE") {
            const liveRes = await client.query(
              `SELECT (
                 COALESCE((
                   SELECT SUM(q.requested_amount)
                   FROM witness_quarantine_records q
                   WHERE q.window_id = $1
                     AND q.evidence_status IN ('NO_OUTBOX_EVIDENCE', 'ARCHIVED_RECEIPT_PENDING')
                 ), 0)
                 +
                 COALESCE((
                   SELECT SUM(o.requested_amount)
                   FROM witness_signing_outbox o
                   JOIN witness_tickets t ON t.ticket_id = o.ticket_id
                   WHERE o.window_id = $1
                     AND o.status = 'QUARANTINED'
                     AND t.state = 'QUARANTINED_UNCONFIRMED'
                     AND NOT EXISTS (
                       SELECT 1 FROM witness_quarantine_records q2 WHERE q2.ticket_id = o.ticket_id
                     )
                 ), 0)
               )::NUMERIC(78, 0)::TEXT AS live_unresolved`,
              [winId],
            );
            const liveUnresolved = String(liveRes.rows[0].live_unresolved ?? "0");
            await client.query(
              `UPDATE witness_accumulators
               SET quarantined_amount = $1::NUMERIC(78, 0)
               WHERE window_id = $2`,
              [liveUnresolved, winId],
            );
          } else {
            // PARTIAL_UNKNOWN_PRE_SNAPSHOT: preserve unattributed historical residual and settlements;
            // add only newly inserted unresolved quarantine records from this catch-up.
            const delta = newlyInsertedUnresolvedByWindow.get(winId) ?? 0n;
            if (delta > 0n) {
              await client.query(
                `UPDATE witness_accumulators
                 SET quarantined_amount = quarantined_amount + $1::NUMERIC(78, 0)
                 WHERE window_id = $2`,
                [delta.toString(), winId],
              );
            }
          }
        }
      }
    }
  }

  /**
   * Stage 1C Strict Recovery Snapshot Catch-Up.
   * Must execute inside an active `withFencedRecoveryTransaction()` (`FencedRecoveryPgClient`),
   * bound to an approved recovery intent (`ETCD_SEEDED` / `PG_PROJECTED` / `CHECKPOINT_ADVANCED`).
   */
  public async applySnapshotCatchUpStrict(params: {
    readonly fencedClient: FencedRecoveryPgClient;
    readonly approvedIntent: PersistedRecoveryIntentRecord;
    readonly record: PersistedSnapshotRecord;
    readonly loadedState: ApplicationState;
    readonly recoveryManifestDigest: string | null;
    readonly checkpointDigest: string | null;
    readonly recoveryOptions?: {
      readonly authorizedKeys?: ReadonlyMap<string, AuthorizedEpochKey>;
      readonly installRecoveryFences?: boolean;
      readonly recoveryHoldDurationSeconds?: number;
      readonly quarantineDetailStatus?: "COMPLETE" | "PARTIAL_UNKNOWN_PRE_SNAPSHOT";
      readonly quarantinedTickets?: ReadonlyArray<QuarantinedTicketRecoveryRecord>;
      readonly persistSnapshotRecord?: boolean;
      readonly etcdClusterId?: string;
    };
  }): Promise<{ applied: boolean; adopted: boolean; state: ApplicationState }> {
    this.assertOpen();
    const { fencedClient, approvedIntent, record, loadedState, recoveryOptions } = params;

    if (
      approvedIntent.status !== "ETCD_SEEDED" &&
      approvedIntent.status !== "PG_PROJECTED" &&
      approvedIntent.status !== "CHECKPOINT_ADVANCED"
    ) {
      throw new ConsensusStoreError(
        `Strict snapshot catch-up requires intent in ETCD_SEEDED/PG_PROJECTED/CHECKPOINT_ADVANCED (got '${approvedIntent.status}')`,
        "INVALID_INTENT_STATE",
      );
    }
    if (!approvedIntent.approval) {
      throw new ConsensusStoreError(
        `Strict snapshot catch-up requires an approved intent for '${approvedIntent.proposal.intentId}'`,
        "INVALID_INTENT_STATE",
      );
    }

    assertFencedRecoveryPgClient(fencedClient, {
      clusterId: approvedIntent.proposal.clusterId,
      intentId: approvedIntent.proposal.intentId,
      proposalDigest: approvedIntent.proposal.proposalDigest,
    });

    if (
      record.clusterId !== this.clusterId ||
      loadedState.clusterId !== this.clusterId ||
      approvedIntent.proposal.clusterId !== this.clusterId
    ) {
      throw new ConsensusStoreError(
        `Snapshot clusterId mismatch: expected '${this.clusterId}', got '${record.clusterId}'/'${loadedState.clusterId}'/'${approvedIntent.proposal.clusterId}'`,
        "SNAPSHOT_CLUSTER_MISMATCH",
      );
    }

    const approvedBoundaryIdx = BigInt(approvedIntent.proposal.proposedAppLogIndex);
    if (
      record.epochId !== approvedIntent.proposal.targetEpochId ||
      loadedState.epochId !== record.epochId ||
      loadedState.epochHeight !== approvedIntent.proposal.targetEpochHeight ||
      record.snapshotIndex !== approvedBoundaryIdx ||
      loadedState.lastAppliedAppIndex !== approvedBoundaryIdx ||
      record.chainHeadHash !== approvedIntent.proposal.proposedChainHeadHash ||
      loadedState.chainHeadHash !== record.chainHeadHash
    ) {
      throw new ConsensusStoreError(
        `Snapshot '${record.snapshotId}' does not match approved recovery intent boundary (${approvedIntent.proposal.targetEpochId}, idx=${approvedBoundaryIdx.toString()})`,
        "RECOVERY_BOUNDARY_MISMATCH",
      );
    }

    const expectedEtcdClusterId =
      normalizeUint64ClusterId(
        recoveryOptions?.etcdClusterId ?? approvedIntent.proposal.expectedEtcdClusterId,
      ) ?? null;
    if (
      expectedEtcdClusterId === null ||
      expectedEtcdClusterId !== approvedIntent.proposal.expectedEtcdClusterId
    ) {
      throw new ConsensusStoreError(
        `etcdClusterId '${String(expectedEtcdClusterId)}' does not match approved expectedEtcdClusterId '${approvedIntent.proposal.expectedEtcdClusterId}'`,
        "ETCD_CLUSTER_ID_MISMATCH",
      );
    }

    if (
      params.recoveryManifestDigest === undefined ||
      params.recoveryManifestDigest !== approvedIntent.proposal.recoveryManifestDigest
    ) {
      throw new ConsensusStoreError(
        `Recovery manifest digest '${String(params.recoveryManifestDigest)}' does not match approved intent '${String(approvedIntent.proposal.recoveryManifestDigest)}'`,
        "RECOVERY_MANIFEST_MISMATCH",
      );
    }
    if (
      params.checkpointDigest === undefined ||
      params.checkpointDigest !== approvedIntent.proposal.recoveryCheckpointDigest
    ) {
      throw new ConsensusStoreError(
        `Recovery checkpoint digest '${String(params.checkpointDigest)}' does not match approved intent '${String(approvedIntent.proposal.recoveryCheckpointDigest)}'`,
        "RECOVERY_CHECKPOINT_MISMATCH",
      );
    }
    for (const qt of recoveryOptions?.quarantinedTickets ?? []) {
      if (qt.clusterId !== this.clusterId || qt.epochId !== record.epochId) {
        throw new ConsensusStoreError(
          `Quarantined ticket '${qt.ticketId}' (${qt.clusterId}, ${qt.epochId}) does not match target (${this.clusterId}, ${record.epochId})`,
          "QUARANTINE_RECORD_CONFLICT",
        );
      }
    }

    const client = fencedClient.client;
    const nowSeconds = fencedClient.context.dbNowSeconds;

    if (recoveryOptions?.persistSnapshotRecord) {
      await client.query(
        `INSERT INTO witness_snapshots (
           snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash, chain_head_hash,
           etcd_revision, sub_index, format_version, canonicalization_version,
           storage_backend, storage_uri, byte_size, status, created_at_seconds
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'COMMITTED', $14)
         ON CONFLICT (cluster_id, epoch_id, snapshot_index) DO NOTHING`,
        [
          record.snapshotId,
          record.clusterId,
          record.epochId,
          record.snapshotIndex.toString(),
          record.snapshotHash,
          record.chainHeadHash,
          record.etcdRevision.toString(),
          record.subIndex,
          record.formatVersion,
          record.canonicalizationVersion,
          record.storageBackend,
          record.storageUri,
          record.byteSize.toString(),
          record.createdAtSeconds,
        ],
      );
    }

    const snapCheck = await client.query(
      `SELECT snapshot_id, snapshot_hash, chain_head_hash, etcd_revision, sub_index, status
       FROM witness_snapshots
       WHERE cluster_id = $1 AND epoch_id = $2 AND snapshot_index = $3
       FOR UPDATE`,
      [record.clusterId, record.epochId, record.snapshotIndex.toString()],
    );
    if (snapCheck.rowCount === 0 || snapCheck.rows[0].status !== "COMMITTED") {
      throw new ConsensusStoreError(
        `Snapshot '${record.snapshotId}' is not COMMITTED in PostgreSQL`,
        "SNAPSHOT_NOT_COMMITTED",
      );
    }
    const snapRow = snapCheck.rows[0];
    if (
      String(snapRow.snapshot_id) !== record.snapshotId ||
      String(snapRow.snapshot_hash).toLowerCase() !== record.snapshotHash.toLowerCase() ||
      String(snapRow.chain_head_hash).toLowerCase() !== record.chainHeadHash.toLowerCase() ||
      BigInt(snapRow.etcd_revision) !== record.etcdRevision ||
      Number(snapRow.sub_index) !== record.subIndex
    ) {
      throw new ConsensusStoreError(
        `SNAPSHOT_CONFLICT: Existing witness_snapshots row at (${record.clusterId}, ${record.epochId}, ${record.snapshotIndex.toString()}) conflicts with '${record.snapshotId}'`,
        "SNAPSHOT_CONFLICT",
      );
    }

    const raftState = await this.bootstrapAndLockRaftState(client, record.epochId);
    if (raftState.etcdClusterId && raftState.etcdClusterId !== expectedEtcdClusterId) {
      throw new ConsensusStoreError(
        `witness_raft_state etcd_cluster_id mismatch during strict catch-up: PG='${raftState.etcdClusterId}', expected='${expectedEtcdClusterId}'`,
        "ETCD_CLUSTER_ID_MISMATCH",
      );
    }
    if (raftState.lastAppliedIndex > 0n && !raftState.etcdClusterId) {
      throw new ConsensusStoreError(
        `Populated legacy witness_raft_state row for (${this.clusterId}, ${record.epochId}) has NULL etcd_cluster_id during strict catch-up`,
        "LEGACY_ETCD_CLUSTER_ID_MISSING",
      );
    }

    // Reject any unauthenticated PostgreSQL history beyond the approved recovery boundary.
    if (
      raftState.lastAppliedIndex > approvedBoundaryIdx ||
      raftState.lastConsecutivePersistedIndex > approvedBoundaryIdx ||
      raftState.lastAppliedEtcdRevision > record.etcdRevision
    ) {
      throw new ConsensusStoreError(
        `PG_HISTORY_BEYOND_RECOVERY_BOUNDARY: PostgreSQL state (${raftState.lastAppliedIndex.toString()}/${raftState.lastConsecutivePersistedIndex.toString()}, rev=${raftState.lastAppliedEtcdRevision.toString()}) exceeds approved boundary (${approvedBoundaryIdx.toString()}, rev=${record.etcdRevision.toString()})`,
        "PG_HISTORY_BEYOND_RECOVERY_BOUNDARY",
      );
    }
    const maxLogRes = await client.query(
      `SELECT COALESCE(MAX(log_index), 0)::TEXT AS max_idx
       FROM witness_consensus_log
       WHERE epoch_id = $1`,
      [record.epochId],
    );
    const maxLogIdx = BigInt(maxLogRes.rows[0]?.max_idx ?? "0");
    if (maxLogIdx > approvedBoundaryIdx) {
      throw new ConsensusStoreError(
        `PG_HISTORY_BEYOND_RECOVERY_BOUNDARY: witness_consensus_log max index ${maxLogIdx.toString()} in '${record.epochId}' exceeds approved boundary ${approvedBoundaryIdx.toString()}`,
        "PG_HISTORY_BEYOND_RECOVERY_BOUNDARY",
      );
    }

    // Canonical lock order: lock witness_epochs BEFORE witness_accumulators
    await client.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (epoch_id) DO NOTHING`,
      [
        record.epochId,
        loadedState.epochHeight,
        nowSeconds,
        record.chainHeadHash,
        loadedState.lastSequenceNumber.toString(),
      ],
    );
    const epochCheck = await client.query(
      `SELECT epoch_height, last_sequence_number
       FROM witness_epochs
       WHERE epoch_id = $1
       FOR UPDATE`,
      [record.epochId],
    );
    if (
      epochCheck.rows.length !== 1 ||
      Number(epochCheck.rows[0].epoch_height) !== loadedState.epochHeight
    ) {
      throw new ConsensusStoreError(
        `EPOCH_CONFLICT: witness_epochs height conflict for '${record.epochId}'`,
        "EPOCH_CONFLICT",
      );
    }

    const alreadyAtBoundary = raftState.lastConsecutivePersistedIndex === approvedBoundaryIdx;
    if (alreadyAtBoundary) {
      if (
        raftState.lastAppliedIndex !== approvedBoundaryIdx ||
        raftState.lastAppliedHash.toLowerCase() !== record.chainHeadHash.toLowerCase() ||
        raftState.lastSnapshotIndex !== record.snapshotIndex ||
        raftState.lastSnapshotHash.toLowerCase() !== record.snapshotHash.toLowerCase() ||
        raftState.lastAppliedEtcdRevision !== record.etcdRevision
      ) {
        throw new ConsensusStoreError(
          `PG_RECOVERY_BOUNDARY_CONFLICT: Existing witness_raft_state at boundary ${approvedBoundaryIdx.toString()} disagrees with approved snapshot '${record.snapshotId}'`,
          "PG_RECOVERY_BOUNDARY_CONFLICT",
        );
      }
    }

    if (recoveryOptions?.authorizedKeys) {
      const sortedKeys = [...recoveryOptions.authorizedKeys.values()].sort((a, b) =>
        a.witnessId.localeCompare(b.witnessId),
      );
      for (const ak of sortedKeys) {
        await this.projectTrustedKeyRow(client, {
          epochId: ak.epochId,
          witnessId: ak.witnessId,
          publicKeyHex: ak.publicKeyHex,
          keyFingerprint: ak.keyFingerprint,
          bootstrapTrustDigest: ak.bootstrapTrustDigest,
          activatedAtSeconds: ak.activatedAtSeconds,
          sourceLogIndex: ak.sourceLogIndex,
        });
      }
    }

    await this.upsertAndVerifyPolicyRowsInTx(client, loadedState, nowSeconds, true);

    if (!alreadyAtBoundary) {
      await client.query(
        `UPDATE witness_raft_state
         SET last_applied_index = $1,
             last_applied_term = $2,
             last_applied_hash = $3,
             updated_at_seconds = $4,
             last_applied_etcd_revision = $5,
             last_applied_sub_index = $6,
             last_consecutive_persisted_index = $7,
             last_snapshot_index = $8,
             last_snapshot_hash = $9,
             etcd_cluster_id = CASE
               WHEN witness_raft_state.last_applied_index = 0
                 THEN COALESCE(witness_raft_state.etcd_cluster_id, $12)
               ELSE witness_raft_state.etcd_cluster_id
             END
         WHERE cluster_id = $10 AND epoch_id = $11`,
        [
          record.snapshotIndex.toString(),
          loadedState.lastAppliedRaftTerm.toString(),
          record.chainHeadHash,
          nowSeconds,
          record.etcdRevision.toString(),
          record.subIndex,
          record.snapshotIndex.toString(),
          record.snapshotIndex.toString(),
          record.snapshotHash,
          this.clusterId,
          record.epochId,
          expectedEtcdClusterId,
        ],
      );
    }

    const hasCanonicalCols = await this.hasCanonicalAccumulatorColumns(client);
    if (!hasCanonicalCols) {
      throw new ConsensusStoreError(
        "Strict recovery snapshot catch-up requires Migration 007+ canonical witness_accumulators columns (cluster_id, policy_id, policy_revision)",
        "SCHEMA_MISSING_CANONICAL_ACCUMULATOR_COLUMNS",
      );
    }
    const sortedAccsForProj = [...loadedState.budgetAccumulators.values()].sort((a, b) => {
      const wa = computeCanonicalWindowId(
        a.clusterId,
        a.policyId,
        normalizeBudgetWindowType(a.windowType),
        a.windowStart,
      );
      const wb = computeCanonicalWindowId(
        b.clusterId,
        b.policyId,
        normalizeBudgetWindowType(b.windowType),
        b.windowStart,
      );
      return wa.localeCompare(wb);
    });
    for (const acc of sortedAccsForProj) {
      await this.projectAccumulatorRow(
        client,
        acc.clusterId,
        acc.policyId,
        acc.policyRevision,
        acc.windowType,
        acc.windowStart,
        acc.cumulativeSpent,
        acc.maxLimit,
        true,
        hasCanonicalCols,
      );
    }

    const allAccRows = await client.query(
      `SELECT window_id, cluster_id, policy_id, window_type, window_start, current_amount
       FROM witness_accumulators
       WHERE cluster_id = $1
       ORDER BY window_id ASC
       FOR UPDATE`,
      [this.clusterId],
    );
    for (const row of allAccRows.rows) {
      let normType: string;
      try {
        normType = normalizeBudgetWindowType(row.window_type);
      } catch {
        normType = String(row.window_type).trim().toUpperCase();
      }
      const rowKey = hasCanonicalCols
        ? `${String(row.cluster_id)}:${String(row.policy_id)}:${normType}:${Number(row.window_start)}`
        : `${normType}:${Number(row.window_start)}`;
      if (loadedState.budgetAccumulators.has(rowKey)) {
        continue;
      }
      const curAmt = BigInt(String(row.current_amount));
      if (curAmt === 0n) {
        continue;
      }
      const durationSec = normType === "HOURLY" ? 3600 : 86400;
      const isExpired = Number(row.window_start) + durationSec <= record.createdAtSeconds;
      if (!isExpired) {
        throw new ConsensusStoreError(
          `Unexplained active accumulator row '${rowKey}' (current_amount=${curAmt.toString()}) in PostgreSQL is absent from authoritative snapshot '${record.snapshotId}'`,
          "ACCUMULATOR_UNEXPLAINED_EXTRA_ROW",
        );
      }
    }

    await this.installRecoveryFencesAndQuarantineInTx(client, {
      record,
      loadedState,
      boundaryIntentId: approvedIntent.proposal.intentId,
      holdAnchorSeconds: Math.max(approvedIntent.approval.approvedAtSeconds, record.createdAtSeconds),
      strictParity: true,
      nowSeconds,
      installRecoveryFences: recoveryOptions?.installRecoveryFences,
      recoveryHoldDurationSeconds: recoveryOptions?.recoveryHoldDurationSeconds,
      quarantineDetailStatus: recoveryOptions?.quarantineDetailStatus,
      quarantinedTickets: recoveryOptions?.quarantinedTickets,
    });

    return {
      applied: !alreadyAtBoundary,
      adopted: alreadyAtBoundary,
      state: loadedState,
    };
  }

  /**
   * Legacy Phase 4C/4D-1 catch-up entrypoint preserved for historical callers.
   * Gate B / 4D-3C callers MUST use `applySnapshotCatchUpStrict()`.
   * Uses monotonic fence & quarantine accounting helpers so sequential legacy recoveries
   * advance distinct boundary IDs without clobbering prior operator reconciliations.
   */
  public async applySnapshotCatchUp(
    record: PersistedSnapshotRecord,
    loadedState: ApplicationState,
    recoveryOptions?: {
      readonly authorizedKeys?: ReadonlyMap<string, AuthorizedEpochKey>;
      readonly installRecoveryFences?: boolean;
      readonly recoveryHoldDurationSeconds?: number;
      readonly quarantineDetailStatus?: "COMPLETE" | "PARTIAL_UNKNOWN_PRE_SNAPSHOT";
      readonly quarantinedTickets?: ReadonlyArray<QuarantinedTicketRecoveryRecord>;
      readonly persistSnapshotRecord?: boolean;
      readonly etcdClusterId?: string;
    },
  ): Promise<{ applied: boolean; state: ApplicationState }> {
    this.assertOpen();
    if (record.clusterId !== this.clusterId || loadedState.clusterId !== this.clusterId) {
      throw new ConsensusStoreError(
        `Snapshot clusterId mismatch: expected '${this.clusterId}', got '${record.clusterId}'/'${loadedState.clusterId}'`,
        "SNAPSHOT_CLUSTER_MISMATCH",
      );
    }
    if (
      loadedState.epochId !== record.epochId ||
      loadedState.lastAppliedAppIndex !== record.snapshotIndex ||
      loadedState.chainHeadHash !== record.chainHeadHash
    ) {
      throw new ConsensusStoreError(
        `Loaded snapshot state does not match PersistedSnapshotRecord for '${record.snapshotId}'`,
        "SNAPSHOT_STATE_MISMATCH",
      );
    }

    const maxRetries = 4;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      const client = await this.pool.connect();
      let inTransaction = false;
      let syncLockKey: string | null = null;
      let lockHealthy = true;
      try {
        syncLockKey = await acquireClusterRecoverySyncSessionLock(client, this.clusterId);
        await client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
        inTransaction = true;

        // Canonical lock order: enforce RECOVERY_V2 prohibition inside the authoritative TX first.
        await this.assertNoRecoveryV2HistoryInTx(client);

        if (recoveryOptions?.persistSnapshotRecord) {
          await client.query(
            `INSERT INTO witness_snapshots (
               snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash, chain_head_hash,
               etcd_revision, sub_index, format_version, canonicalization_version,
               storage_backend, storage_uri, byte_size, status, created_at_seconds
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'COMMITTED', $14)
             ON CONFLICT (cluster_id, epoch_id, snapshot_index) DO NOTHING`,
            [
              record.snapshotId,
              record.clusterId,
              record.epochId,
              record.snapshotIndex.toString(),
              record.snapshotHash,
              record.chainHeadHash,
              record.etcdRevision.toString(),
              record.subIndex,
              record.formatVersion,
              record.canonicalizationVersion,
              record.storageBackend,
              record.storageUri,
              record.byteSize.toString(),
              record.createdAtSeconds,
            ],
          );
        }

        const snapCheck = await client.query(
          `SELECT status FROM witness_snapshots
           WHERE snapshot_id = $1 AND cluster_id = $2 AND epoch_id = $3`,
          [record.snapshotId, record.clusterId, record.epochId],
        );
        if (snapCheck.rowCount === 0 || snapCheck.rows[0].status !== "COMMITTED") {
          throw new ConsensusStoreError(
            `Snapshot '${record.snapshotId}' is not COMMITTED in PostgreSQL`,
            "SNAPSHOT_NOT_COMMITTED",
          );
        }

        const raftState = await this.bootstrapAndLockRaftState(client, record.epochId);
        const normalizedEtcdClusterId = normalizeUint64ClusterId(recoveryOptions?.etcdClusterId) ?? null;
        if (
          normalizedEtcdClusterId !== null &&
          raftState.etcdClusterId &&
          raftState.etcdClusterId !== normalizedEtcdClusterId
        ) {
          throw new ConsensusStoreError(
            `witness_raft_state etcd_cluster_id mismatch during snapshot catch-up: PG='${raftState.etcdClusterId}', expected='${normalizedEtcdClusterId}'`,
            "ETCD_CLUSTER_ID_MISMATCH",
          );
        }
        if (
          raftState.lastAppliedIndex > 0n &&
          !raftState.etcdClusterId &&
          normalizedEtcdClusterId !== null
        ) {
          throw new ConsensusStoreError(
            `Populated legacy witness_raft_state row for (${this.clusterId}, ${record.epochId}) has NULL etcd_cluster_id during snapshot catch-up`,
            "LEGACY_ETCD_CLUSTER_ID_MISSING",
          );
        }

        // Monotonicity guard: never overwrite newer or equal PostgreSQL state with an older snapshot.
        const legacyBoundaryId = computeLegacyRecoveryBoundaryId(record.epochId, record.snapshotIndex);
        if (
          raftState.lastConsecutivePersistedIndex >= record.snapshotIndex ||
          raftState.lastAppliedEtcdRevision > record.etcdRevision
        ) {
          if (
            raftState.lastAppliedIndex === record.snapshotIndex &&
            (recoveryOptions?.installRecoveryFences ||
              recoveryOptions?.quarantineDetailStatus ||
              (recoveryOptions?.quarantinedTickets && recoveryOptions.quarantinedTickets.length > 0))
          ) {
            await this.installRecoveryFencesAndQuarantineInTx(client, {
              record,
              loadedState,
              boundaryIntentId: legacyBoundaryId,
              holdAnchorSeconds: record.createdAtSeconds,
              strictParity: false,
              nowSeconds: Math.floor(Date.now() / 1000),
              installRecoveryFences: recoveryOptions?.installRecoveryFences,
              recoveryHoldDurationSeconds: recoveryOptions?.recoveryHoldDurationSeconds,
              quarantineDetailStatus: recoveryOptions?.quarantineDetailStatus,
              quarantinedTickets: recoveryOptions?.quarantinedTickets,
            });
          }
          await client.query("COMMIT");
          inTransaction = false;
          const current = await this.recover(record.epochId);
          return { applied: false, state: current };
        }

        const nowSeconds = Math.floor(Date.now() / 1000);
        await client.query(
          `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (epoch_id) DO NOTHING`,
          [
            record.epochId,
            loadedState.epochHeight,
            nowSeconds,
            record.chainHeadHash,
            loadedState.lastSequenceNumber.toString(),
          ],
        );

        // Phase 4C: Project verified witness_trusted_keys from authenticated EpochTrustBundle
        if (recoveryOptions?.authorizedKeys) {
          for (const ak of recoveryOptions.authorizedKeys.values()) {
            await this.projectTrustedKeyRow(client, {
              epochId: ak.epochId,
              witnessId: ak.witnessId,
              publicKeyHex: ak.publicKeyHex,
              keyFingerprint: ak.keyFingerprint,
              bootstrapTrustDigest: ak.bootstrapTrustDigest,
              activatedAtSeconds: ak.activatedAtSeconds,
              sourceLogIndex: ak.sourceLogIndex,
            });
          }
        }

        // Phase 4C: Project verified witness_policies from snapshot ApplicationState (when Migration 007+ is present)
        await this.upsertAndVerifyPolicyRowsInTx(client, loadedState, nowSeconds, false);

        await client.query(
          `UPDATE witness_raft_state
           SET last_applied_index = $1,
               last_applied_term = $2,
               last_applied_hash = $3,
               updated_at_seconds = $4,
               last_applied_etcd_revision = $5,
               last_applied_sub_index = $6,
               last_consecutive_persisted_index = $7,
               last_snapshot_index = $8,
               last_snapshot_hash = $9,
               etcd_cluster_id = CASE
                 WHEN witness_raft_state.last_applied_index = 0
                   THEN COALESCE(witness_raft_state.etcd_cluster_id, $12)
                 ELSE witness_raft_state.etcd_cluster_id
               END
           WHERE cluster_id = $10 AND epoch_id = $11`,
          [
            record.snapshotIndex.toString(),
            loadedState.lastAppliedRaftTerm.toString(),
            record.chainHeadHash,
            nowSeconds,
            record.etcdRevision.toString(),
            record.subIndex,
            record.snapshotIndex.toString(),
            record.snapshotIndex.toString(),
            record.snapshotHash,
            this.clusterId,
            record.epochId,
            normalizedEtcdClusterId,
          ],
        );

        const hasCanonicalCols = await this.hasCanonicalAccumulatorColumns(client);
        const sortedLegacyAccs = [...loadedState.budgetAccumulators.values()].sort((a, b) => {
          const wa = computeCanonicalWindowId(
            a.clusterId,
            a.policyId,
            normalizeBudgetWindowType(a.windowType),
            a.windowStart,
          );
          const wb = computeCanonicalWindowId(
            b.clusterId,
            b.policyId,
            normalizeBudgetWindowType(b.windowType),
            b.windowStart,
          );
          return wa.localeCompare(wb);
        });
        for (const acc of sortedLegacyAccs) {
          await this.projectAccumulatorRow(
            client,
            acc.clusterId,
            acc.policyId,
            acc.policyRevision,
            acc.windowType,
            acc.windowStart,
            acc.cumulativeSpent,
            acc.maxLimit,
            true,
            hasCanonicalCols,
          );
        }

        // Task C: Inspect existing witness_accumulators rows absent from the snapshot
        const allAccRows = await client.query(
          hasCanonicalCols
            ? `SELECT window_id, cluster_id, policy_id, window_type, window_start, current_amount
               FROM witness_accumulators
               WHERE cluster_id = $1
               ORDER BY window_id ASC
               FOR UPDATE`
            : `SELECT window_id, window_type, window_start, current_amount
               FROM witness_accumulators
               ORDER BY window_id ASC
               FOR UPDATE`,
          hasCanonicalCols ? [this.clusterId] : [],
        );
        for (const row of allAccRows.rows) {
          let normType: string;
          try {
            normType = normalizeBudgetWindowType(row.window_type);
          } catch {
            normType = String(row.window_type).trim().toUpperCase();
          }
          const rowKey = hasCanonicalCols
            ? `${String(row.cluster_id)}:${String(row.policy_id)}:${normType}:${Number(row.window_start)}`
            : `${normType}:${Number(row.window_start)}`;
          if (loadedState.budgetAccumulators.has(rowKey)) {
            continue;
          }
          const curAmt = BigInt(String(row.current_amount));
          if (curAmt === 0n) {
            continue;
          }
          const durationSec = normType === "HOURLY" ? 3600 : 86400;
          const isExpired = Number(row.window_start) + durationSec <= record.createdAtSeconds;
          if (!isExpired) {
            throw new ConsensusStoreError(
              `Unexplained active accumulator row '${rowKey}' (current_amount=${curAmt.toString()}) in PostgreSQL is absent from authoritative snapshot '${record.snapshotId}'`,
              "ACCUMULATOR_UNEXPLAINED_EXTRA_ROW",
            );
          }
          // Expired historical row (window_start + duration <= snapshot createdAtSeconds): preserved untouched.
        }

        await this.installRecoveryFencesAndQuarantineInTx(client, {
          record,
          loadedState,
          boundaryIntentId: legacyBoundaryId,
          holdAnchorSeconds: record.createdAtSeconds,
          strictParity: false,
          nowSeconds,
          installRecoveryFences: recoveryOptions?.installRecoveryFences,
          recoveryHoldDurationSeconds: recoveryOptions?.recoveryHoldDurationSeconds,
          quarantineDetailStatus: recoveryOptions?.quarantineDetailStatus,
          quarantinedTickets: recoveryOptions?.quarantinedTickets,
        });

        await client.query("COMMIT");
        inTransaction = false;
        this.authoritativeState = loadedState;
        return { applied: true, state: loadedState };
      } catch (err) {
        if (inTransaction) {
          try {
            await client.query("ROLLBACK");
          } catch {
            // Best-effort rollback
          }
        }
        const pgCode =
          typeof err === "object" && err !== null && "code" in err
            ? String((err as { code?: unknown }).code ?? "")
            : "";
        if ((pgCode === "40001" || pgCode === "40P01") && attempt < maxRetries) {
          continue;
        }
        throw err;
      } finally {
        lockHealthy = await releaseClusterRecoverySyncSessionLock(client, syncLockKey);
        client.release(!lockHealthy);
      }
    }

    throw new ConsensusStoreError(
      `applySnapshotCatchUp failed after ${maxRetries + 1} SERIALIZABLE attempts`,
      "RECOVERY_SERIALIZATION_EXHAUSTED",
    );
  }

  private async hasCanonicalAccumulatorColumns(client: PoolClient): Promise<boolean> {
    const colRes = await client.query(
      `SELECT COUNT(*)::int AS cnt
       FROM information_schema.columns
       WHERE table_schema = current_schema()
         AND table_name = 'witness_accumulators'
         AND column_name IN ('cluster_id', 'policy_id', 'policy_revision')`,
    );
    return Number(colRes.rows[0]?.cnt ?? 0) === 3;
  }

  private async projectPolicyUpdate(
    client: PoolClient,
    pu: PolicyUpdatePayload,
    nowSeconds: number,
  ): Promise<void> {
    const tblRes = await client.query(
      `SELECT to_regclass(format('%I.witness_policies', current_schema())) AS reg`,
    );
    if (!tblRes.rows[0]?.reg) {
      return;
    }

    let parsedLimits: Map<string, bigint> | null = null;
    if (pu.definitionJson !== undefined && pu.definitionJson !== "{}") {
      const validated = parseAndValidatePolicyDefinition(
        pu.policyId,
        pu.revision,
        pu.definitionJson,
        pu.policyHash,
      );
      parsedLimits = validated.windowLimits;
    }

    await client.query(
      `INSERT INTO witness_policies (
         cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds
       ) VALUES ($1, $2, $3, $4, $5::jsonb, $6)
       ON CONFLICT (cluster_id, policy_id, revision) DO NOTHING`,
      [
        this.clusterId,
        pu.policyId,
        pu.revision,
        pu.policyHash,
        pu.definitionJson ?? "{}",
        nowSeconds,
      ],
    );

    if (parsedLimits && (await this.hasCanonicalAccumulatorColumns(client))) {
      const accRows = await client.query(
        `SELECT window_id, window_type, window_start, current_amount, held_amount, max_limit
         FROM witness_accumulators
         WHERE cluster_id = $1 AND policy_id = $2
         ORDER BY window_type ASC, window_start ASC
         FOR UPDATE`,
        [this.clusterId, pu.policyId],
      );
      for (const row of accRows.rows) {
        const winType = normalizeBudgetWindowType(row.window_type);
        const newLimit = parsedLimits.get(winType);
        if (newLimit !== undefined) {
          const committedPlusHeld =
            BigInt(String(row.current_amount)) + BigInt(String(row.held_amount));
          if (newLimit < committedPlusHeld) {
            throw new ConsensusStoreError(
              `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD: policy '${pu.policyId}' rev ${pu.revision} limit ${newLimit.toString()} < current_amount + held_amount (${committedPlusHeld.toString()}) on window '${row.window_id}'`,
              "POLICY_LIMIT_BELOW_COMMITTED_OR_HELD",
            );
          }
          await client.query(
            `UPDATE witness_accumulators
             SET policy_revision = $1, max_limit = $2
             WHERE window_id = $3`,
            [pu.revision, newLimit.toString(), row.window_id],
          );
        }
      }
    }
  }

  private async projectAccumulatorRow(
    client: PoolClient,
    clusterId: string,
    policyId: string,
    policyRevision: number,
    windowType: string,
    windowStart: number,
    cumulativeSpent: bigint,
    authoritativeMaxLimit?: bigint,
    strictRequireLimit = true,
    knownCanonicalCols?: boolean,
    expectedDebitedAmount?: bigint,
  ): Promise<void> {
    const hasCanonical = knownCanonicalCols ?? (await this.hasCanonicalAccumulatorColumns(client));
    const existing = await client.query(
      hasCanonical
        ? `SELECT window_id, current_amount, held_amount, max_limit
           FROM witness_accumulators
           WHERE cluster_id = $1 AND policy_id = $2 AND window_type = $3 AND window_start = $4
           FOR UPDATE`
        : `SELECT window_id, current_amount, held_amount, max_limit
           FROM witness_accumulators
           WHERE window_type = $1 AND window_start = $2
           FOR UPDATE`,
      hasCanonical ? [clusterId, policyId, windowType, windowStart] : [windowType, windowStart],
    );
    if (existing.rowCount && existing.rowCount > 0) {
      const currentAmt = BigInt(String(existing.rows[0].current_amount));
      const heldAmt = BigInt(String(existing.rows[0].held_amount));
      const maxLimit = BigInt(String(existing.rows[0].max_limit));

      if (authoritativeMaxLimit !== undefined && authoritativeMaxLimit !== maxLimit) {
        throw new ConsensusStoreError(
          `Inconsistent policy max_limit for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}): PostgreSQL has ${maxLimit.toString()}, authoritative consensus specifies ${authoritativeMaxLimit.toString()}`,
          "ACCUMULATOR_LIMIT_MISMATCH",
        );
      }
      if (currentAmt > cumulativeSpent) {
        throw new ConsensusStoreError(
          `Accumulator divergence for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}): PostgreSQL current_amount (${currentAmt.toString()}) exceeds authoritative consensus cumulativeSpent (${cumulativeSpent.toString()})`,
          "ACCUMULATOR_DIVERGENCE",
        );
      }
      if (cumulativeSpent > maxLimit) {
        throw new ConsensusStoreError(
          `Accumulator projection for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}) exceeds max_limit (${cumulativeSpent.toString()} > ${maxLimit.toString()})`,
          "ACCUMULATOR_LIMIT_EXCEEDED",
        );
      }
      if (cumulativeSpent + heldAmt > maxLimit) {
        throw new ConsensusStoreError(
          `Accumulator projection for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}) violates chk_budget_limit (cumulativeSpent=${cumulativeSpent.toString()} + held_amount=${heldAmt.toString()} > max_limit=${maxLimit.toString()}); outstanding holds must be settled in the same transaction`,
          "ACCUMULATOR_HOLD_CONFLICT",
        );
      }
      if (currentAmt < cumulativeSpent) {
        if (
          expectedDebitedAmount !== undefined &&
          cumulativeSpent !== currentAmt + expectedDebitedAmount
        ) {
          throw new ConsensusStoreError(
            `ACCUMULATOR_DIVERGENCE: Expected cumulativeSpent=${(currentAmt + expectedDebitedAmount).toString()} (current=${currentAmt.toString()} + debited=${expectedDebitedAmount.toString()}), got ${cumulativeSpent.toString()}`,
            "ACCUMULATOR_DIVERGENCE",
          );
        }
        await client.query(
          `UPDATE witness_accumulators SET current_amount = $1 WHERE window_id = $2`,
          [cumulativeSpent.toString(), existing.rows[0].window_id],
        );
      } else if (expectedDebitedAmount !== undefined && expectedDebitedAmount > 0n) {
        throw new ConsensusStoreError(
          `ACCUMULATOR_DIVERGENCE: Expected cumulativeSpent=${(currentAmt + expectedDebitedAmount).toString()}, got ${cumulativeSpent.toString()}`,
          "ACCUMULATOR_DIVERGENCE",
        );
      }
      return;
    }

    if (authoritativeMaxLimit === undefined) {
      if (!strictRequireLimit) {
        return;
      }
      throw new ConsensusStoreError(
        `Cannot initialize witness_accumulators row for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}) without authoritative policy max_limit`,
        "MISSING_AUTHORITATIVE_MAX_LIMIT",
      );
    }
    if (cumulativeSpent > authoritativeMaxLimit) {
      throw new ConsensusStoreError(
        `Cannot initialize witness_accumulators row for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}): cumulativeSpent (${cumulativeSpent.toString()}) exceeds authoritative max_limit (${authoritativeMaxLimit.toString()})`,
        "ACCUMULATOR_LIMIT_EXCEEDED",
      );
    }

    const verifyExistingAccumulator = (row: Record<string, unknown>): void => {
      const currentAmt = BigInt(String(row.current_amount));
      const heldAmt = BigInt(String(row.held_amount));
      const maxLimit = BigInt(String(row.max_limit));

      if (authoritativeMaxLimit !== undefined && authoritativeMaxLimit !== maxLimit) {
        throw new ConsensusStoreError(
          `Inconsistent policy max_limit for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}): PostgreSQL has ${maxLimit.toString()}, authoritative consensus specifies ${authoritativeMaxLimit.toString()}`,
          "ACCUMULATOR_LIMIT_MISMATCH",
        );
      }
      if (currentAmt > cumulativeSpent) {
        throw new ConsensusStoreError(
          `Accumulator divergence for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}): PostgreSQL current_amount (${currentAmt.toString()}) exceeds authoritative consensus cumulativeSpent (${cumulativeSpent.toString()})`,
          "ACCUMULATOR_DIVERGENCE",
        );
      }
      if (cumulativeSpent > maxLimit) {
        throw new ConsensusStoreError(
          `Accumulator projection for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}) exceeds max_limit (${cumulativeSpent.toString()} > ${maxLimit.toString()})`,
          "ACCUMULATOR_LIMIT_EXCEEDED",
        );
      }
      if (cumulativeSpent + heldAmt > maxLimit) {
        throw new ConsensusStoreError(
          `Accumulator projection for (${clusterId}, ${policyId}, ${windowType}, ${windowStart}) violates chk_budget_limit (cumulativeSpent=${cumulativeSpent.toString()} + held_amount=${heldAmt.toString()} > max_limit=${maxLimit.toString()}); outstanding holds must be settled in the same transaction`,
          "ACCUMULATOR_HOLD_CONFLICT",
        );
      }
    };

    const windowId = computeCanonicalWindowId(clusterId, policyId, windowType, windowStart);

    if (hasCanonical) {
      const insAcc = await client.query(
        `INSERT INTO witness_accumulators (
           window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8)
         ON CONFLICT DO NOTHING
         RETURNING window_id`,
        [
          windowId,
          clusterId,
          policyId,
          policyRevision,
          windowType,
          windowStart,
          cumulativeSpent.toString(),
          authoritativeMaxLimit.toString(),
        ],
      );
      if ((insAcc.rowCount ?? 0) === 0) {
        const conflictRes = await client.query(
          `SELECT window_id, current_amount, held_amount, max_limit
           FROM witness_accumulators
           WHERE window_id = $1
           FOR UPDATE`,
          [windowId],
        );
        if (conflictRes.rows.length !== 1) {
          throw new ConsensusStoreError(
            `ACCUMULATOR_CONFLICT: Conflicting insert for canonical key (${clusterId}, ${policyId}, ${windowType}, ${windowStart}) without matching window_id '${windowId}'`,
            "ACCUMULATOR_CONFLICT",
          );
        }
        verifyExistingAccumulator(conflictRes.rows[0]);
        if (BigInt(String(conflictRes.rows[0].current_amount)) < cumulativeSpent) {
          await client.query(
            `UPDATE witness_accumulators SET current_amount = $1 WHERE window_id = $2`,
            [cumulativeSpent.toString(), windowId],
          );
        }
      }
    } else {
      const insAcc = await client.query(
        `INSERT INTO witness_accumulators (
           window_id, window_type, window_start, current_amount, held_amount, max_limit
         ) VALUES ($1, $2, $3, $4, 0, $5)
         ON CONFLICT (window_id) DO NOTHING
         RETURNING window_id`,
        [windowId, windowType, windowStart, cumulativeSpent.toString(), authoritativeMaxLimit.toString()],
      );
      if ((insAcc.rowCount ?? 0) === 0) {
        const conflictRes = await client.query(
          `SELECT window_id, current_amount, held_amount, max_limit
           FROM witness_accumulators
           WHERE window_id = $1
           FOR UPDATE`,
          [windowId],
        );
        if (conflictRes.rows.length !== 1) {
          throw new ConsensusStoreError(
            `ACCUMULATOR_CONFLICT: Conflicting insert for legacy window_id '${windowId}'`,
            "ACCUMULATOR_CONFLICT",
          );
        }
        verifyExistingAccumulator(conflictRes.rows[0]);
      }
    }
  }

  private async verifyDuplicateReceiptInTx(
    client: PoolClient,
    entry: CommittedConsensusEntry,
    expected?: ConsensusExpectedReceipt,
  ): Promise<void> {
    const tc = entry.payload as TicketCommitPayload;
    const ticketId = expected?.ticketId ?? tc.ticketId;
    const expectedAuthId = expected?.authorizationId ?? tc.authorizationId;
    const expectedBinding = expected?.bindingDigest ?? tc.bindingDigest;
    const expectedEpochId = expected?.epochId ?? entry.epochId;

    const res = await client.query(
      `SELECT ticket_id, authorization_id, epoch_id, sequence_number, binding_digest, receipt_chain_hash
       FROM witness_receipts
       WHERE ticket_id = $1`,
      [ticketId],
    );

    if (res.rows.length === 0) {
      throw new ConsensusStoreError(
        `RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT: Committed TICKET_COMMIT at epoch '${entry.epochId}' index ${entry.appLogIndex.toString()} lacks durable receipt for ticket '${ticketId}'`,
        "RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT",
      );
    }

    const row = res.rows[0];
    if (
      String(row.ticket_id) !== ticketId ||
      String(row.authorization_id) !== expectedAuthId ||
      String(row.binding_digest) !== expectedBinding ||
      String(row.epoch_id) !== expectedEpochId ||
      (expected?.sequenceNumber !== undefined &&
        String(row.sequence_number) !== String(expected.sequenceNumber)) ||
      (expected?.receiptChainHash !== undefined &&
        String(row.receipt_chain_hash) !== expected.receiptChainHash)
    ) {
      throw new ConsensusStoreError(
        `RECEIPT_CONFLICT: Existing receipt for ticket '${ticketId}' conflicts with committed consensus entry (epoch=${expectedEpochId}, auth=${expectedAuthId}, binding=${expectedBinding})`,
        "RECEIPT_CONFLICT",
      );
    }
  }

  public async verifyBootstrapTrustConsistency(epochId: string): Promise<void> {
    if (!this.bootstrapTrustedKeys || this.bootstrapTrustedKeys.length === 0) {
      return;
    }
    const localDigest = computeBootstrapTrustDigest(this.clusterId, this.bootstrapTrustedKeys);
    const res = await this.pool.query(
      `SELECT DISTINCT bootstrap_trust_digest
       FROM witness_trusted_keys
       WHERE cluster_id = $1 AND epoch_id = $2`,
      [this.clusterId, epochId],
    );
    for (const row of res.rows) {
      if (String(row.bootstrap_trust_digest).toLowerCase() !== localDigest.toLowerCase()) {
        throw new ConsensusStoreError(
          `TRUST_ROOT_DIGEST_MISMATCH: Local bootstrapTrustDigest '${localDigest}' differs from persisted '${row.bootstrap_trust_digest}' for (${this.clusterId}, ${epochId})`,
          "TRUST_ROOT_DIGEST_MISMATCH",
        );
      }
    }
  }

  private async projectTrustedKeyRow(
    client: PoolClient,
    params: {
      epochId: string;
      witnessId: string;
      publicKeyHex: string;
      keyFingerprint: string;
      bootstrapTrustDigest: string;
      activatedAtSeconds: number;
      sourceLogIndex: bigint;
    },
  ): Promise<void> {
    const existing = await client.query(
      `SELECT public_key_hex, key_fingerprint, bootstrap_trust_digest
       FROM witness_trusted_keys
       WHERE cluster_id = $1 AND epoch_id = $2 AND witness_id = $3
       FOR UPDATE`,
      [this.clusterId, params.epochId, params.witnessId],
    );
    if (existing.rows.length > 0) {
      const row = existing.rows[0];
      if (
        String(row.public_key_hex).toLowerCase() !== params.publicKeyHex.toLowerCase() ||
        String(row.key_fingerprint).toLowerCase() !== params.keyFingerprint.toLowerCase() ||
        String(row.bootstrap_trust_digest).toLowerCase() !== params.bootstrapTrustDigest.toLowerCase()
      ) {
        throw new ConsensusStoreError(
          `TRUST_ANCHOR_CONFLICT: Conflicting witness_trusted_keys record for (${this.clusterId}, ${params.epochId}, ${params.witnessId})`,
          "TRUST_ANCHOR_CONFLICT",
        );
      }
      return;
    }
    await client.query(
      `INSERT INTO witness_trusted_keys (
         cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint,
         bootstrap_trust_digest, activated_at_seconds, source_log_index
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        this.clusterId,
        params.epochId,
        params.witnessId,
        params.publicKeyHex,
        params.keyFingerprint,
        params.bootstrapTrustDigest,
        params.activatedAtSeconds,
        params.sourceLogIndex.toString(),
      ],
    );
  }

  private mapRaftStateRow(row: Record<string, unknown>): PersistedRaftStateRecord {
    return {
      clusterId: String(row.cluster_id),
      epochId: String(row.epoch_id),
      lastAppliedIndex: BigInt(row.last_applied_index as string | number),
      lastAppliedTerm: BigInt(row.last_applied_term as string | number),
      lastAppliedHash: String(row.last_applied_hash ?? ""),
      updatedAtSeconds: Number(row.updated_at_seconds),
      lastAppliedEtcdRevision: BigInt(row.last_applied_etcd_revision as string | number),
      lastAppliedSubIndex: Number(row.last_applied_sub_index),
      lastConsecutivePersistedIndex: BigInt(
        row.last_consecutive_persisted_index as string | number
      ),
      lastSnapshotIndex: BigInt(row.last_snapshot_index as string | number),
      lastSnapshotHash: String(row.last_snapshot_hash ?? ""),
      etcdClusterId: row.etcd_cluster_id ? String(row.etcd_cluster_id) : null,
    };
  }
}
