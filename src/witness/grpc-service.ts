/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: Core gRPC Witness Service Implementation
 *
 * Implements the 6 RPC handlers with strict ACID guarantees, global Level 1 epoch row locking,
 * monotonic fencing generations, out-of-order sequence resolution, recursive hash chaining,
 * and fail-closed budget conservation.
 */

import { createHash, randomUUID } from "node:crypto";
import type pg from "pg";
import { LocalEpochCircuitBreaker } from "./circuit-breaker.js";
import { IdempotencyFingerprinter } from "./idempotency.js";
import { PeerAuthorizer, type AuthenticatedPeer } from "./auth.js";
import { PostgresConnectionDisposalAdapter } from "./disposal-adapter.js";
import type { WitnessSigner, ReceiptPreimageData } from "./signing.js";
import { formatCanonicalPreimage, normalizeBudgetWindowType } from "./signing.js";
import { PG_SQLSTATE } from "./postgres-store.js";
import {
  HybridAdmissionController,
  type AdmissionControlConfig,
  type AdmissionDrainResult,
  type AdmissionMetricsSnapshot,
} from "./admission-control.js";

/**
 * Outbox signing lease duration in seconds.
 * Strictly exceeds CloudKmsWitnessSigner HARD_MAX_TIMEOUT_MS (8,000 ms), so active
 * runtime lease renewal is intentionally unnecessary for single-call signing.
 */
export const OUTBOX_LEASE_TTL_SECONDS = 15;

export class StaleWorkerFencedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StaleWorkerFencedError";
  }
}

export type PredecessorTimeoutReason =
  | "activeLease"
  | "expiredLease"
  | "missingOutbox";

export type FencingReason =
  | "phase2SigningFailure"
  | "phase3TransactionFailure"
  | "predecessorLeaseExpired"
  | "periodicLeaseSweeper"
  | "startupOutboxReconciliation"
  | "other";

export class PredecessorResolutionError extends Error {
  readonly code = 14; // gRPC UNAVAILABLE
  readonly retryAfterMs: number;
  readonly predecessorReason: PredecessorTimeoutReason;

  constructor(
    message: string,
    predecessorReason: PredecessorTimeoutReason,
    retryAfterMs: number,
  ) {
    super(message);
    this.name = "PredecessorResolutionError";
    this.predecessorReason = predecessorReason;
    this.retryAfterMs = retryAfterMs;
  }
}

export class PredecessorActiveLeaseError extends PredecessorResolutionError {
  constructor(message: string, retryAfterMs: number) {
    super(message, "activeLease", retryAfterMs);
    this.name = "PredecessorActiveLeaseError";
  }
}

export class PredecessorLeaseExpiredError extends PredecessorResolutionError {
  constructor(message: string, retryAfterMs = 250) {
    super(message, "expiredLease", retryAfterMs);
    this.name = "PredecessorLeaseExpiredError";
  }
}

export class PredecessorMissingOutboxError extends PredecessorResolutionError {
  constructor(message: string, retryAfterMs = 250) {
    super(message, "missingOutbox", retryAfterMs);
    this.name = "PredecessorMissingOutboxError";
  }
}

export interface PartitionMetrics {
  reservesSucceeded: number;
  commitsSucceeded: number;
}

export interface WitnessServiceMetricsSnapshot {
  reservesSucceeded: number;
  commitsSucceeded: number;
  predecessorWait: {
    samples: number;
    totalMs: number;
    maxMs: number;
    timeouts: number;
    pollIterations: number;
    connectionsCheckedOut: number;
  };
  predecessorTimeoutReasons: {
    activeLease: number;
    expiredLease: number;
    missingOutbox: number;
    receiptResolved: number;
    sequenceGapResolved: number;
  };
  lockContentionRetries: number;
  postgres40001Retries: number;
  postgres55P03Retries: number;
  postgres40P01Retries: number;
  grpcUnavailableCount: number;
  grpcDeadlineExceededCount: number;
  fencing: {
    attempts: number;
    succeeded: number;
    failed: number;
    totalMs: number;
    maxMs: number;
    connectMs: number;
    sqlTxMs: number;
    backoffMs: number;
    retries: number;
    coalesced: number;
    outcomes: {
      committed: number;
      alreadyTerminal: number;
      casRejected: number;
      retryExhausted: number;
      failed: number;
    };
    byReason: Record<FencingReason, { attempts: number; succeeded: number; failed: number }>;
  };
  poolConnect: {
    count: number;
    totalMs: number;
    maxMs: number;
    byOperation: Record<string, { count: number; totalMs: number; maxMs: number }>;
  };
  sqlStateByOperation: Record<string, { pg40001: number; pg55P03: number; pg40P01: number }>;
  sweeper: {
    runs: number;
    totalMs: number;
    maxMs: number;
    attempts: number;
    fenced: number;
    alreadyResolved: number;
    failed: number;
  };
  phase2Failures: number;
  quarantinedCount: number;
  sweeperFencedCount: number;
  pgPool: {
    totalCount: number;
    idleCount: number;
    waitingCount: number;
  };
  perPartition: Record<string, PartitionMetrics>;
  admission: AdmissionMetricsSnapshot;
}

export interface GrpcWitnessServiceConfig {
  pool: pg.Pool;
  signer: WitnessSigner;
  circuitBreaker?: LocalEpochCircuitBreaker;
  /**
   * When true, ReserveTicket routes requests to policy-partitioned epochs
   * and requires a non-empty valid policy_id. Default false preserves legacy behavior.
   */
  enablePolicyPartitioning?: boolean;
  /** Maximum predecessor wait in ms (default 150, bounded 10..500). */
  predecessorMaxWaitMs?: number;
  /** Short predecessor polling interval in ms (default 10, bounded 5..50). */
  predecessorPollIntervalMs?: number;
  /**
   * Maximum active (unexpired) RESERVED tickets allowed per policy partition (default 32 when
   * policy partitioning is enabled; disabled in legacy unpartitioned mode).
   */
  maxPendingReservedPerPartition?: number;
  /**
   * P7.3A: When true, moves the per-partition active RESERVED depth check out of
   * SERIALIZABLE into a READ COMMITTED pre-check before BEGIN SERIALIZABLE.
   */
  enablePreTxReservedDepthCheck?: boolean;
  /**
   * P7.3B: When > 0, replaces FOR UPDATE NOWAIT on witness_accumulators in ReserveTicket/ReleaseTicket
   * with transaction-local SET LOCAL lock_timeout = '<N>ms' + FOR UPDATE.
   */
  accumulatorLockTimeoutMs?: number;
  /**
   * 5I.26B (Candidate 3): When true, resolvePredecessorSequence() releases PostgreSQL
   * connections between polling iterations and before invoking executeTerminalFencing().
   */
  releasePredecessorPoolConnBetweenPolls?: boolean;
  /**
   * 5I.26C (Candidate 1): When true, coalesces identical in-flight executeTerminalFencing()
   * calls keyed by (epochId, sequenceNumber, expectedGeneration) without caching results.
   */
  enableFencingSingleFlight?: boolean;
  /**
   * 5I.26D (Candidate 4): When true, acquires executeTerminalFencing() locks in canonical order:
   * witness_epochs -> witness_tickets -> witness_signing_outbox -> witness_accumulators.
   */
  enableUnifiedFencingLockOrder?: boolean;
  /**
   * 5I.27B (Candidate B): When true, CommitTicket does not self-fence allocatedSeq when
   * resolvePredecessorSequence() fails with PredecessorActiveLeaseError, and allows client
   * retry/replay to resume Phase 3 (or sweeper to recover on abandonment).
   */
  deferActiveLeaseSuccessorFencing?: boolean;
  /**
   * 5I.31 (Candidate A1): When true, moves the Phase 1 witness_accumulators read used for
   * cumulative_spent_after to READ COMMITTED/autocommit immediately before BEGIN SERIALIZABLE
   * inside executeWithRetry so each retry gets a fresh snapshot without holding SIREAD locks.
   */
  enablePreTxAccumulatorRead?: boolean;
  /**
   * 5I.33A (E2): When true, releases CommitTicket's preCheckClient before the 500ms
   * COR-D2-02 polling sleep (and before outbox re-sign/fencing), reacquiring per poll.
   */
  releaseCommitPreCheckConnBetweenPolls?: boolean;
  /**
   * 5I.34 (E3): When true, enables Hybrid Local Pre-Pool Admission Control
   * (Option D) ahead of pg.Pool.connect() for ReserveTicket and CommitTicket,
   * with a separate bounded recovery semaphore for recovery/cleanup paths.
   */
  enablePreTxAdmissionControl?: boolean;
  admissionControlConfig?: AdmissionControlConfig;
}

export class GrpcWitnessServiceImpl {
  private pool: pg.Pool;
  private signer: WitnessSigner;
  private circuitBreaker: LocalEpochCircuitBreaker;
  private enablePolicyPartitioning: boolean;
  private predecessorMaxWaitMs: number;
  private predecessorPollIntervalMs: number;
  private maxPendingReservedPerPartition: number | null;
  private enablePreTxReservedDepthCheck: boolean;
  private accumulatorLockTimeoutMs: number;
  private releasePredecessorPoolConnBetweenPolls: boolean;
  private enableFencingSingleFlight: boolean;
  private enableUnifiedFencingLockOrder: boolean;
  private deferActiveLeaseSuccessorFencing: boolean;
  private enablePreTxAccumulatorRead: boolean;
  private releaseCommitPreCheckConnBetweenPolls: boolean;
  private admissionController: HybridAdmissionController;
  private inFlightFencing = new Map<string, Promise<boolean>>();
  private inFlightCommitTickets = new Set<string>();
  private pendingActiveLeaseCommits = new Map<
    string,
    {
      allocatedSeq: string;
      epochId: string;
      windowId: string | null;
      requestedAmt: string;
      signedGen: number;
      finalReceipt: any;
    }
  >();

  private metricsReservesSucceeded = 0;
  private metricsCommitsSucceeded = 0;
  private metricsPredSamples = 0;
  private metricsPredTotalMs = 0;
  private metricsPredMaxMs = 0;
  private metricsPredTimeouts = 0;
  private metricsPredPollIterations = 0;
  private metricsPredConnectionsCheckedOut = 0;
  private metricsPredReasons = {
    activeLease: 0,
    expiredLease: 0,
    missingOutbox: 0,
    receiptResolved: 0,
    sequenceGapResolved: 0,
  };
  private metricsLockRetries = 0;
  private metricsPg40001Retries = 0;
  private metricsPg55P03Retries = 0;
  private metricsPg40P01Retries = 0;
  private metricsGrpcUnavailableCount = 0;
  private metricsGrpcDeadlineExceededCount = 0;
  private metricsFenceAttempts = 0;
  private metricsFenceSucceeded = 0;
  private metricsFenceFailed = 0;
  private metricsFenceTotalMs = 0;
  private metricsFenceMaxMs = 0;
  private metricsFenceConnectMs = 0;
  private metricsFenceSqlTxMs = 0;
  private metricsFenceBackoffMs = 0;
  private metricsFenceRetries = 0;
  private metricsFenceCoalesced = 0;
  private metricsFenceOutcomes = {
    committed: 0,
    alreadyTerminal: 0,
    casRejected: 0,
    retryExhausted: 0,
    failed: 0,
  };
  private metricsFenceByReason: Record<FencingReason, { attempts: number; succeeded: number; failed: number }> = {
    phase2SigningFailure: { attempts: 0, succeeded: 0, failed: 0 },
    phase3TransactionFailure: { attempts: 0, succeeded: 0, failed: 0 },
    predecessorLeaseExpired: { attempts: 0, succeeded: 0, failed: 0 },
    periodicLeaseSweeper: { attempts: 0, succeeded: 0, failed: 0 },
    startupOutboxReconciliation: { attempts: 0, succeeded: 0, failed: 0 },
    other: { attempts: 0, succeeded: 0, failed: 0 },
  };
  private metricsPoolConnectCount = 0;
  private metricsPoolConnectTotalMs = 0;
  private metricsPoolConnectMaxMs = 0;
  private metricsPoolConnectByOp = new Map<string, { count: number; totalMs: number; maxMs: number }>();
  private metricsSqlStateByOp = new Map<string, { pg40001: number; pg55P03: number; pg40P01: number }>();
  private metricsSweeperRuns = 0;
  private metricsSweeperTotalMs = 0;
  private metricsSweeperMaxMs = 0;
  private metricsSweeperAttempts = 0;
  private metricsSweeperAlreadyResolved = 0;
  private metricsSweeperFailed = 0;
  private metricsPhase2Failures = 0;
  private metricsQuarantinedCount = 0;
  private metricsSweeperFencedCount = 0;
  private metricsPerPartition = new Map<string, PartitionMetrics>();

  constructor(config: GrpcWitnessServiceConfig) {
    this.pool = config.pool;
    this.signer = config.signer;
    this.circuitBreaker = config.circuitBreaker || LocalEpochCircuitBreaker.getInstance();
    this.enablePolicyPartitioning = Boolean(config.enablePolicyPartitioning);
    const rawMaxWait = config.predecessorMaxWaitMs ?? (this.enablePolicyPartitioning ? 150 : 500);
    this.predecessorMaxWaitMs = Math.max(10, Math.min(500, rawMaxWait));
    const rawPoll = config.predecessorPollIntervalMs ?? 10;
    this.predecessorPollIntervalMs = Math.max(5, Math.min(50, rawPoll));
    if (this.enablePolicyPartitioning) {
      const rawMaxReserved = config.maxPendingReservedPerPartition ?? 32;
      this.maxPendingReservedPerPartition = Math.max(1, Math.floor(rawMaxReserved));
    } else {
      this.maxPendingReservedPerPartition = null;
    }
    this.enablePreTxReservedDepthCheck = Boolean(config.enablePreTxReservedDepthCheck);
    const rawAccLockMs = config.accumulatorLockTimeoutMs ?? 0;
    this.accumulatorLockTimeoutMs = Number.isFinite(rawAccLockMs) && rawAccLockMs > 0 ? Math.floor(rawAccLockMs) : 0;
    this.releasePredecessorPoolConnBetweenPolls = Boolean(config.releasePredecessorPoolConnBetweenPolls);
    this.enableFencingSingleFlight = Boolean(config.enableFencingSingleFlight);
    this.enableUnifiedFencingLockOrder = Boolean(config.enableUnifiedFencingLockOrder);
    this.deferActiveLeaseSuccessorFencing = Boolean(config.deferActiveLeaseSuccessorFencing);
    this.enablePreTxAccumulatorRead = Boolean(config.enablePreTxAccumulatorRead);
    this.releaseCommitPreCheckConnBetweenPolls = Boolean(config.releaseCommitPreCheckConnBetweenPolls);
    this.admissionController = new HybridAdmissionController(
      Boolean(config.enablePreTxAdmissionControl),
      config.admissionControlConfig,
    );
  }

  shutdownAdmission(): void {
    this.admissionController.shutdown();
  }

  async drainAdmission(drainGraceMs = 2000): Promise<AdmissionDrainResult> {
    return await this.admissionController.drainAndShutdown(drainGraceMs);
  }

  getActiveAdmissionScopeCount(): number {
    return this.admissionController.getActiveScopeCount();
  }

  whenAdmissionScopesReleased(): Promise<void> {
    return this.admissionController.whenAllScopesReleased();
  }

  private recordPartitionMetric(epochId: string, field: "reservesSucceeded" | "commitsSucceeded"): void {
    if (field === "reservesSucceeded") {
      this.metricsReservesSucceeded++;
    } else {
      this.metricsCommitsSucceeded++;
    }
    let entry = this.metricsPerPartition.get(epochId);
    if (!entry) {
      if (this.metricsPerPartition.size >= 4096) {
        return;
      }
      entry = { reservesSucceeded: 0, commitsSucceeded: 0 };
      this.metricsPerPartition.set(epochId, entry);
    }
    entry[field]++;
  }

  private async connectWithTiming(operationName: string): Promise<{ client: pg.PoolClient; connectMs: number }> {
    const t0 = performance.now();
    const client = await this.pool.connect();
    const connectMs = performance.now() - t0;
    this.metricsPoolConnectCount++;
    this.metricsPoolConnectTotalMs += connectMs;
    if (connectMs > this.metricsPoolConnectMaxMs) this.metricsPoolConnectMaxMs = connectMs;
    let opEntry = this.metricsPoolConnectByOp.get(operationName);
    if (!opEntry && this.metricsPoolConnectByOp.size < 64) {
      opEntry = { count: 0, totalMs: 0, maxMs: 0 };
      this.metricsPoolConnectByOp.set(operationName, opEntry);
    }
    if (opEntry) {
      opEntry.count++;
      opEntry.totalMs += connectMs;
      if (connectMs > opEntry.maxMs) opEntry.maxMs = connectMs;
    }
    return { client, connectMs };
  }

  private recordSqlStateByOp(operationName: string, code: string): void {
    let entry = this.metricsSqlStateByOp.get(operationName);
    if (!entry && this.metricsSqlStateByOp.size < 64) {
      entry = { pg40001: 0, pg55P03: 0, pg40P01: 0 };
      this.metricsSqlStateByOp.set(operationName, entry);
    }
    if (!entry) return;
    if (code === PG_SQLSTATE.SERIALIZATION_FAILURE) entry.pg40001++;
    else if (code === PG_SQLSTATE.LOCK_NOT_AVAILABLE) entry.pg55P03++;
    else if (code === PG_SQLSTATE.DEADLOCK_DETECTED) entry.pg40P01++;
  }

  getMetricsSnapshot(): WitnessServiceMetricsSnapshot {
    const poolAny = this.pool as any;
    const perPartition: Record<string, PartitionMetrics> = {};
    for (const [k, v] of this.metricsPerPartition.entries()) {
      perPartition[k] = { ...v };
    }
    const poolByOp: Record<string, { count: number; totalMs: number; maxMs: number }> = {};
    for (const [k, v] of this.metricsPoolConnectByOp.entries()) {
      poolByOp[k] = {
        count: v.count,
        totalMs: Number(v.totalMs.toFixed(3)),
        maxMs: Number(v.maxMs.toFixed(3)),
      };
    }
    const sqlStateByOperation: Record<string, { pg40001: number; pg55P03: number; pg40P01: number }> = {};
    for (const [k, v] of this.metricsSqlStateByOp.entries()) {
      sqlStateByOperation[k] = { ...v };
    }
    return {
      reservesSucceeded: this.metricsReservesSucceeded,
      commitsSucceeded: this.metricsCommitsSucceeded,
      predecessorWait: {
        samples: this.metricsPredSamples,
        totalMs: Number(this.metricsPredTotalMs.toFixed(3)),
        maxMs: Number(this.metricsPredMaxMs.toFixed(3)),
        timeouts: this.metricsPredTimeouts,
        pollIterations: this.metricsPredPollIterations,
        connectionsCheckedOut: this.metricsPredConnectionsCheckedOut,
      },
      predecessorTimeoutReasons: { ...this.metricsPredReasons },
      lockContentionRetries: this.metricsLockRetries,
      postgres40001Retries: this.metricsPg40001Retries,
      postgres55P03Retries: this.metricsPg55P03Retries,
      postgres40P01Retries: this.metricsPg40P01Retries,
      grpcUnavailableCount: this.metricsGrpcUnavailableCount,
      grpcDeadlineExceededCount: this.metricsGrpcDeadlineExceededCount,
      fencing: {
        attempts: this.metricsFenceAttempts,
        succeeded: this.metricsFenceSucceeded,
        failed: this.metricsFenceFailed,
        totalMs: Number(this.metricsFenceTotalMs.toFixed(3)),
        maxMs: Number(this.metricsFenceMaxMs.toFixed(3)),
        connectMs: Number(this.metricsFenceConnectMs.toFixed(3)),
        sqlTxMs: Number(this.metricsFenceSqlTxMs.toFixed(3)),
        backoffMs: Number(this.metricsFenceBackoffMs.toFixed(3)),
        retries: this.metricsFenceRetries,
        coalesced: this.metricsFenceCoalesced,
        outcomes: { ...this.metricsFenceOutcomes },
        byReason: {
          phase2SigningFailure: { ...this.metricsFenceByReason.phase2SigningFailure },
          phase3TransactionFailure: { ...this.metricsFenceByReason.phase3TransactionFailure },
          predecessorLeaseExpired: { ...this.metricsFenceByReason.predecessorLeaseExpired },
          periodicLeaseSweeper: { ...this.metricsFenceByReason.periodicLeaseSweeper },
          startupOutboxReconciliation: { ...this.metricsFenceByReason.startupOutboxReconciliation },
          other: { ...this.metricsFenceByReason.other },
        },
      },
      poolConnect: {
        count: this.metricsPoolConnectCount,
        totalMs: Number(this.metricsPoolConnectTotalMs.toFixed(3)),
        maxMs: Number(this.metricsPoolConnectMaxMs.toFixed(3)),
        byOperation: poolByOp,
      },
      sqlStateByOperation,
      sweeper: {
        runs: this.metricsSweeperRuns,
        totalMs: Number(this.metricsSweeperTotalMs.toFixed(3)),
        maxMs: Number(this.metricsSweeperMaxMs.toFixed(3)),
        attempts: this.metricsSweeperAttempts,
        fenced: this.metricsSweeperFencedCount,
        alreadyResolved: this.metricsSweeperAlreadyResolved,
        failed: this.metricsSweeperFailed,
      },
      phase2Failures: this.metricsPhase2Failures,
      quarantinedCount: this.metricsQuarantinedCount,
      sweeperFencedCount: this.metricsSweeperFencedCount,
      pgPool: {
        totalCount: Number(poolAny.totalCount ?? 0),
        idleCount: Number(poolAny.idleCount ?? 0),
        waitingCount: Number(poolAny.waitingCount ?? 0),
      },
      perPartition,
      admission: this.admissionController.getMetricsSnapshot(),
    };
  }

  async initializeSigner(): Promise<void> {
    if (typeof this.signer.initialize === "function") {
      await this.signer.initialize();
    }
  }

  async closeSigner(drainTimeoutMs?: number): Promise<void> {
    if (typeof this.signer.close === "function") {
      await this.signer.close(drainTimeoutMs);
    }
  }

  getSigner(): WitnessSigner {
    return this.signer;
  }

  getPool(): pg.Pool {
    return this.pool;
  }

  // ==========================================================================
  // Helper: SHA-256
  // ==========================================================================
  private sha256(data: string | Buffer): string {
    return createHash("sha256").update(data).digest("hex");
  }

  private validatePartitionPolicyId(rawPolicyId: unknown): string {
    if (typeof rawPolicyId !== "string") {
      const err = new Error("INVALID_ARGUMENT: Non-empty policy_id is required when policy partitioning is enabled");
      (err as any).code = 3;
      throw err;
    }
    const trimmed = rawPolicyId.trim();
    if (trimmed.length === 0 || trimmed.length > 128 || !/^[a-zA-Z0-9._:/-]+$/.test(trimmed)) {
      const err = new Error(
        "INVALID_ARGUMENT: policy_id must be 1-128 characters matching [a-zA-Z0-9._:/-] when policy partitioning is enabled",
      );
      (err as any).code = 3;
      throw err;
    }
    return trimmed;
  }

  private derivePolicyPartitionEpochId(policyId: string, epochHeight: string | number | bigint): string {
    return `ep-${this.sha256(policyId).slice(0, 20)}-${String(epochHeight)}`;
  }

  /**
   * Ensures an initial epoch row exists for `policyId` in READ COMMITTED isolation
   * before entering ReserveTicket's SERIALIZABLE transaction, preventing snapshot
   * invisibility races when concurrent callers initialize the same new policy.
   * Never creates a replacement epoch if the policy's latest epoch is FROZEN/QUARANTINED.
   */
  private async ensureInitialPolicyEpoch(policyId: string): Promise<void> {
    const client = await this.pool.connect();
    try {
      for (let attempt = 0; attempt < 5; attempt++) {
        const existing = await client.query(
          `SELECT epoch_id, state FROM witness_epochs
           WHERE partition_key = $1
           ORDER BY epoch_height DESC
           LIMIT 1`,
          [policyId],
        );
        if (existing.rows.length > 0) {
          return;
        }

        const heightRes = await client.query(`SELECT nextval('witness_epoch_height_seq') AS next_h`);
        const epochHeight = String(heightRes.rows[0].next_h);
        const epochId = this.derivePolicyPartitionEpochId(policyId, epochHeight);
        const now = Math.floor(Date.now() / 1000);

        try {
          await client.query(
            `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, partition_key)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (partition_key) WHERE partition_key IS NOT NULL AND state = 'ACTIVE' DO NOTHING`,
            [epochId, epochHeight, now, policyId],
          );
          await client.query(`SELECT get_or_create_epoch_sequence($1)`, [epochId]);
          return;
        } catch (err: any) {
          // If epoch_height collided with a manually registered height, resync sequence and retry
          if (err?.code === "23505") {
            await client.query(
              `SELECT setval('witness_epoch_height_seq', GREATEST(COALESCE((SELECT MAX(epoch_height) FROM witness_epochs), 0), 1), true)`,
            );
            continue;
          }
          throw err;
        }
      }
      throw new Error(`INTERNAL: Exhausted retries initializing partition epoch for policy ${policyId}`);
    } finally {
      client.release();
    }
  }

  /**
   * Explicitly creates a replacement ACTIVE epoch for a policy whose latest epoch
   * is FROZEN, QUARANTINED, or RETIRED (or never existed). Never reuses or reactivates
   * historical epoch IDs.
   */
  async rotatePolicyEpoch(
    rawPolicyId: string,
  ): Promise<{ previousEpochId: string | null; newEpochId: string; epochHeight: string }> {
    const policyId = this.validatePartitionPolicyId(rawPolicyId);
    return await this.executeWithRetry("RotatePolicyEpoch", policyId, async (client) => {
      await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

      const prevRes = await client.query(
        `SELECT epoch_id, state FROM witness_epochs
         WHERE partition_key = $1
         ORDER BY epoch_height DESC
         LIMIT 1
         FOR UPDATE NOWAIT`,
        [policyId],
      );

      let previousEpochId: string | null = null;
      if (prevRes.rows.length > 0) {
        previousEpochId = prevRes.rows[0].epoch_id;
        const prevState = String(prevRes.rows[0].state);
        if (prevState === "ACTIVE") {
          await client.query("ROLLBACK");
          const err = new Error(
            `FAILED_PRECONDITION: Partition ${policyId} already has ACTIVE epoch ${previousEpochId}; freeze or quarantine before rotating`,
          );
          (err as any).code = 9;
          throw err;
        }
      }

      const heightRes = await client.query(
        `SELECT setval(
           'witness_epoch_height_seq',
           GREATEST(nextval('witness_epoch_height_seq'), COALESCE((SELECT MAX(epoch_height) FROM witness_epochs), 0) + 1),
           true
         ) AS next_h`,
      );
      const epochHeight = String(heightRes.rows[0].next_h);
      const newEpochId = this.derivePolicyPartitionEpochId(policyId, epochHeight);
      const now = Math.floor(Date.now() / 1000);

      await client.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, partition_key, state)
         VALUES ($1, $2, $3, $4, 'ACTIVE')`,
        [newEpochId, epochHeight, now, policyId],
      );
      await client.query(`SELECT get_or_create_epoch_sequence($1)`, [newEpochId]);

      await client.query("COMMIT");
      return { previousEpochId, newEpochId, epochHeight };
    });
  }

  private async resolvePolicyEpochInTx(
    client: pg.PoolClient,
    policyId: string,
  ): Promise<{ epochId: string; state: string }> {
    const existing = await client.query(
      `SELECT epoch_id, state FROM witness_epochs
       WHERE partition_key = $1
       ORDER BY epoch_height DESC
       LIMIT 1
       FOR SHARE`,
      [policyId],
    );
    if (existing.rows.length === 0) {
      const err = new Error(`SERIALIZATION_RETRY: Partition epoch for ${policyId} not yet visible`);
      (err as any).code = PG_SQLSTATE.SERIALIZATION_FAILURE;
      throw err;
    }
    return { epochId: existing.rows[0].epoch_id, state: existing.rows[0].state };
  }

  private async withRpcTelemetry<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (err: any) {
      if (err?.code === 14) {
        this.metricsGrpcUnavailableCount++;
      } else if (err?.code === 4) {
        this.metricsGrpcDeadlineExceededCount++;
      }
      throw err;
    }
  }

  // ==========================================================================
  // Helper: Bounded Retry for Transient Concurrency Contention (Section 1.5.2)
  // ==========================================================================
  private async executeWithRetry<T>(
    operationName: string,
    epochId: string,
    fn: (client: pg.PoolClient) => Promise<T>,
    maxRetries = 10,
    hook?: {
      acquirePermit?: () => Promise<() => void>;
      onConnect?: (ms: number) => void;
      onSqlAttempt?: (ms: number) => void;
      onRetry?: (delayMs: number) => void;
    },
  ): Promise<T> {
    let attempt = 0;
    while (true) {
      attempt++;
      const releasePermit = hook?.acquirePermit ? await hook.acquirePermit() : null;
      let client: pg.PoolClient | null = null;
      let retryDelayMs: number | null = null;
      try {
        const { client: acquiredClient, connectMs } = await this.connectWithTiming(operationName);
        client = acquiredClient;
        hook?.onConnect?.(connectMs);
        const sqlT0 = performance.now();
        try {
          const result = await fn(client);
          hook?.onSqlAttempt?.(performance.now() - sqlT0);
          return result;
        } catch (err: any) {
          hook?.onSqlAttempt?.(performance.now() - sqlT0);
          const isTainted =
            !(client as any)._queryable ||
            Boolean((client as any)._ending) ||
            Boolean((client as any).connection?.stream?.destroyed);

          if (isTainted) {
            PostgresConnectionDisposalAdapter.emergencyEvictAndDestroy(this.pool, client, err);
          } else {
            try {
              await client.query("ROLLBACK");
            } catch (rbErr: any) {
              PostgresConnectionDisposalAdapter.emergencyEvictAndDestroy(this.pool, client, rbErr);
            }
          }

          const code = err?.code;
          if (
            code === PG_SQLSTATE.LOCK_NOT_AVAILABLE ||
            code === PG_SQLSTATE.SERIALIZATION_FAILURE ||
            code === PG_SQLSTATE.DEADLOCK_DETECTED
          ) {
            this.metricsLockRetries++;
            this.recordSqlStateByOp(operationName, code);
            if (code === PG_SQLSTATE.LOCK_NOT_AVAILABLE) {
              this.metricsPg55P03Retries++;
            } else if (code === PG_SQLSTATE.SERIALIZATION_FAILURE) {
              this.metricsPg40001Retries++;
            } else if (code === PG_SQLSTATE.DEADLOCK_DETECTED) {
              this.metricsPg40P01Retries++;
            }
            if (attempt <= maxRetries) {
              const delay = Math.min(250, Math.floor(15 * Math.pow(1.5, attempt - 1) + Math.random() * 30));
              hook?.onRetry?.(delay);
              retryDelayMs = delay;
            } else {
              this.circuitBreaker.tripContention(epochId, 500);
            }
          }
          if (retryDelayMs === null) {
            throw err;
          }
        }
      } finally {
        if (client && (client as any)._queryable && !((client as any).connection?.stream?.destroyed)) {
          client.release();
        }
        if (releasePermit) {
          releasePermit();
        }
      }
      if (retryDelayMs !== null) {
        await new Promise((r) => setTimeout(r, retryDelayMs));
      }
    }
  }

  // ==========================================================================
  // 1. GetSyncStatus
  // ==========================================================================
  async getSyncStatus(call: any, peer: AuthenticatedPeer): Promise<any> {
    return await this.withRpcTelemetry(async () => {
    PeerAuthorizer.assertRolePermission(peer, "GetSyncStatus");
    const req = call.request || call;

    let lastSeenSeqBig: bigint | null = null;
    if (req.last_seen_sequence_number !== undefined && req.last_seen_sequence_number !== "") {
      const seqStr = String(req.last_seen_sequence_number);
      if (!/^\d+$/.test(seqStr)) {
        const err = new Error("INVALID_ARGUMENT: last_seen_sequence_number must be a non-negative integer string");
        (err as any).code = 3;
        throw err;
      }
      lastSeenSeqBig = BigInt(seqStr);
    }

    const releaseSyncPermit = await this.admissionController.acquireRecoveryPermit("GetSyncStatus");
    let client: pg.PoolClient;
    try {
      client = await this.pool.connect();
      try {
        if (req.last_seen_epoch_id) {
        const res = await client.query(
          `SELECT epoch_id, epoch_height, chain_head_hash, last_sequence_number, state, partition_key
           FROM witness_epochs
           WHERE epoch_id = $1`,
          [req.last_seen_epoch_id],
        );

        if (res.rows.length === 0) {
          return {
            healthy: false,
            epoch_id: req.last_seen_epoch_id,
            sequence_number: "0",
            divergence_detected: true,
            reason: `UNKNOWN_EPOCH: Epoch ${req.last_seen_epoch_id} does not exist`,
          };
        }

        const row = res.rows[0];
        const epochId = row.epoch_id;
        const currentSeq = String(row.last_sequence_number || "0");
        const currentSeqBig = BigInt(currentSeq);
        const clientAhead = lastSeenSeqBig !== null && lastSeenSeqBig > currentSeqBig;

        if (row.partition_key) {
          const newerRes = await client.query(
            `SELECT epoch_id FROM witness_epochs
             WHERE partition_key = $1 AND epoch_height > $2 AND state = 'ACTIVE'
             ORDER BY epoch_height DESC LIMIT 1`,
            [row.partition_key, row.epoch_height],
          );
          if (newerRes.rows.length > 0) {
            return {
              healthy: false,
              epoch_id: epochId,
              sequence_number: currentSeq,
              divergence_detected: true,
              reason: `EPOCH_MISMATCH: Partition ${row.partition_key} rotated to ${newerRes.rows[0].epoch_id} (client on ${epochId})`,
            };
          }
        }

        if (row.state !== "ACTIVE") {
          return {
            healthy: false,
            epoch_id: epochId,
            sequence_number: currentSeq,
            divergence_detected: clientAhead,
            reason: clientAhead
              ? `CLIENT_AHEAD_OF_SERVER: Client seq ${req.last_seen_sequence_number} > server seq ${currentSeq}; EPOCH_NOT_ACTIVE: ${row.state}`
              : `EPOCH_NOT_ACTIVE: ${row.state}`,
          };
        }

        if (clientAhead) {
          return {
            healthy: true,
            epoch_id: epochId,
            sequence_number: currentSeq,
            divergence_detected: true,
            reason: `CLIENT_AHEAD_OF_SERVER: Client seq ${req.last_seen_sequence_number} > server seq ${currentSeq}`,
          };
        }

        return {
          healthy: true,
          epoch_id: epochId,
          sequence_number: currentSeq,
          divergence_detected: false,
          reason: "HEALTHY",
        };
      }

      // Aggregate health probe when last_seen_epoch_id is omitted:
      // Evaluate only the latest epoch per partition (plus unpartitioned legacy epochs),
      // so superseded historical frozen/quarantined epochs do not mask healthy active rotations.
      const allRes = await client.query(
        `WITH latest_per_partition AS (
           SELECT DISTINCT ON (COALESCE(partition_key, epoch_id))
             epoch_id, epoch_height, last_sequence_number, state, partition_key
           FROM witness_epochs
           ORDER BY COALESCE(partition_key, epoch_id), epoch_height DESC
         )
         SELECT epoch_id, epoch_height, last_sequence_number, state, partition_key
         FROM latest_per_partition
         ORDER BY epoch_height DESC`,
      );

      if (allRes.rows.length === 0) {
        return {
          healthy: false,
          epoch_id: "",
          sequence_number: "0",
          divergence_detected: false,
          reason: "NO_ACTIVE_EPOCHS_FOUND",
        };
      }

      const unhealthy = allRes.rows.find(
        (r: any) => r.state === "FROZEN" || String(r.state).includes("QUARANTIN"),
      );
      if (unhealthy) {
        return {
          healthy: false,
          epoch_id: unhealthy.epoch_id,
          sequence_number: String(unhealthy.last_sequence_number || "0"),
          divergence_detected: false,
          reason: `PARTITION_UNHEALTHY: ${unhealthy.epoch_id} (${unhealthy.state})`,
        };
      }

      const activeEpochs = allRes.rows.filter((r: any) => r.state === "ACTIVE");
      if (activeEpochs.length === 0) {
        const latest = allRes.rows[0];
        return {
          healthy: false,
          epoch_id: latest.epoch_id,
          sequence_number: String(latest.last_sequence_number || "0"),
          divergence_detected: false,
          reason: `EPOCH_NOT_ACTIVE: ${latest.state}`,
        };
      }

      const primary = activeEpochs[0];
      const currentSeq = String(primary.last_sequence_number || "0");
      const clientAhead =
        allRes.rows.length === 1 &&
        lastSeenSeqBig !== null &&
        lastSeenSeqBig > BigInt(currentSeq);

      return {
        healthy: true,
        epoch_id: primary.epoch_id,
        sequence_number: currentSeq,
        divergence_detected: clientAhead,
        reason: clientAhead
          ? `CLIENT_AHEAD_OF_SERVER: Client seq ${req.last_seen_sequence_number} > server seq ${currentSeq}`
          : "HEALTHY",
      };
    } finally {
      client.release();
    }
    } finally {
      releaseSyncPermit();
    }
    });
  }

  // ==========================================================================
  // 2. ReserveTicket
  // ==========================================================================
  async reserveTicket(call: any, peer: AuthenticatedPeer): Promise<any> {
    return await this.withRpcTelemetry(async () => {
    PeerAuthorizer.assertRolePermission(peer, "ReserveTicket");
    const req = call.request || call;

    if (!req.idempotency_key) {
      const err = new Error("INVALID_ARGUMENT: idempotency_key is mandatory for ReserveTicket");
      (err as any).code = 3; // INVALID_ARGUMENT
      throw err;
    }

    const validatedPolicyId = this.enablePolicyPartitioning
      ? this.validatePartitionPolicyId(req.policy_id)
      : (req.policy_id || null);

    const fingerprint = IdempotencyFingerprinter.computeReserveFingerprint({
      authorizationId: req.authorization_id,
      bindingDigest: req.binding_digest,
      policyId: req.policy_id,
      policyRevision: req.policy_revision,
      budgetWindows: req.budget_windows?.map((w: any) => ({
        windowType: w.window_type,
        windowStartSeconds: w.window_start_seconds,
        requestedAmount: w.requested_amount,
        maxCumulativeAmount: w.max_cumulative_amount,
      })),
      idempotencyKey: req.idempotency_key,
      leaseTtlSeconds: req.lease_ttl_seconds,
    });

    const reserveScope = this.admissionController.beginOrdinaryOperationScope("ReserveTicket");
    try {
      if (this.enablePolicyPartitioning) {
        const releaseInitPermit = await this.admissionController.acquireOrdinaryPermit("ReserveTicket", {
          scope: reserveScope,
        });
        try {
          await this.ensureInitialPolicyEpoch(validatedPolicyId!);
        } finally {
          releaseInitPermit();
        }
      }

      return await this.executeWithRetry("ReserveTicket", "unknown", async (client) => {
      // Step A: Check existing ticket by authorization_id or idempotency_key
      const existing = await client.query(
        `SELECT ticket_id, authorization_id, state, expires_at_seconds, request_fingerprint, owner_identity
         FROM witness_tickets
         WHERE authorization_id = $1 OR idempotency_key = $2`,
        [req.authorization_id, req.idempotency_key],
      );

      if (existing.rows.length > 0) {
        const row = existing.rows[0];
        if (row.request_fingerprint === fingerprint) {
          // Exact match: return cached replay
          return {
            decision: "DECISION_ALLOW",
            ticket_id: row.ticket_id,
            state: row.state,
            reasons: ["CACHED_IDEMPOTENT_REPLAY"],
            lease_expires_at_seconds: Number(row.expires_at_seconds),
          };
        } else {
          // Payload mismatch under same idempotency key or duplicate authId
          const err = new Error(
            "ALREADY_EXISTS: Idempotency key or authorization ID already bound to different payload",
          );
          (err as any).code = 6; // ALREADY_EXISTS
          throw err;
        }
      }

      // P7.3A: Optional READ COMMITTED pre-check before entering SERIALIZABLE (soft admission guard)
      if (
        this.enablePolicyPartitioning &&
        this.maxPendingReservedPerPartition !== null &&
        this.enablePreTxReservedDepthCheck
      ) {
        const preEpochRes = await client.query(
          `SELECT epoch_id, state FROM witness_epochs
           WHERE partition_key = $1
           ORDER BY epoch_height DESC
           LIMIT 1`,
          [validatedPolicyId!],
        );
        if (preEpochRes.rows.length > 0 && preEpochRes.rows[0].state === "ACTIVE") {
          const preEpochId = preEpochRes.rows[0].epoch_id;
          const depthRes = await client.query(
            `SELECT COUNT(*)::int AS cnt
             FROM witness_tickets
             WHERE epoch_id = $1
               AND state = 'RESERVED'
               AND expires_at_seconds >= EXTRACT(EPOCH FROM clock_timestamp())::BIGINT`,
            [preEpochId],
          );
          const activeReserved = Number(depthRes.rows[0]?.cnt ?? 0);
          if (activeReserved >= this.maxPendingReservedPerPartition) {
            const err = new Error(
              `RESOURCE_EXHAUSTED: PARTITION_RESERVED_DEPTH_EXCEEDED: Partition ${preEpochId} has ${activeReserved} active RESERVED tickets (limit ${this.maxPendingReservedPerPartition})`,
            );
            (err as any).code = 8; // gRPC RESOURCE_EXHAUSTED
            throw err;
          }
        }
      }

      // Step B: Fresh reservation inside SERIALIZABLE transaction
      await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

      // 1. Get active epoch (Level 1 Lock)
      let epochId: string;
      let epochState: string;
      if (this.enablePolicyPartitioning) {
        const resolved = await this.resolvePolicyEpochInTx(client, validatedPolicyId!);
        epochId = resolved.epochId;
        epochState = resolved.state;
      } else {
        const epochRes = await client.query(
          `SELECT epoch_id, state FROM witness_epochs ORDER BY epoch_height DESC LIMIT 1 FOR SHARE`,
        );
        if (epochRes.rows.length === 0) {
          await client.query("ROLLBACK");
          const err = new Error("FAILED_PRECONDITION: No active epoch registered in witness database");
          (err as any).code = 9;
          throw err;
        }
        epochId = epochRes.rows[0].epoch_id;
        epochState = epochRes.rows[0].state;
      }

      if (epochState !== "ACTIVE") {
        await client.query("ROLLBACK");
        const err = new Error(`FAILED_PRECONDITION: Target epoch ${epochId} is not ACTIVE (state=${epochState})`);
        (err as any).code = 9;
        throw err;
      }
      this.circuitBreaker.assertCanMutate(epochId);

      // P5: Enforce bounded active RESERVED depth per partition (in-TX when P7.3A pre-check is off)
      if (
        this.enablePolicyPartitioning &&
        this.maxPendingReservedPerPartition !== null &&
        !this.enablePreTxReservedDepthCheck
      ) {
        const depthRes = await client.query(
          `SELECT COUNT(*)::int AS cnt
           FROM witness_tickets
           WHERE epoch_id = $1
             AND state = 'RESERVED'
             AND expires_at_seconds >= EXTRACT(EPOCH FROM clock_timestamp())::BIGINT`,
          [epochId],
        );
        const activeReserved = Number(depthRes.rows[0]?.cnt ?? 0);
        if (activeReserved >= this.maxPendingReservedPerPartition) {
          await client.query("ROLLBACK");
          const err = new Error(
            `RESOURCE_EXHAUSTED: PARTITION_RESERVED_DEPTH_EXCEEDED: Partition ${epochId} has ${activeReserved} active RESERVED tickets (limit ${this.maxPendingReservedPerPartition})`,
          );
          (err as any).code = 8; // gRPC RESOURCE_EXHAUSTED
          throw err;
        }
      }

      // 2. Budget window validation & reservation (Level 3 Lock on witness_accumulators)
      let requestedAmt = "0";
      let windowId: string | null = null;
      if (req.budget_windows && req.budget_windows.length > 0) {
        const bw = req.budget_windows[0];
        windowId = `${bw.window_type}_${bw.window_start_seconds}`;
        requestedAmt = String(bw.requested_amount || "0");
        const maxLimit = String(bw.max_cumulative_amount || "1000000000");

        // Ensure accumulator exists
        await client.query(
          `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
           VALUES ($1, $2, $3, 0, 0, $4)
           ON CONFLICT (window_id) DO NOTHING`,
          [windowId, String(bw.window_type), bw.window_start_seconds, maxLimit],
        );

        // Lock accumulator row (NOWAIT by default, or bounded SET LOCAL lock_timeout in P7.3B)
        if (this.accumulatorLockTimeoutMs > 0) {
          await client.query(`SET LOCAL lock_timeout = '${this.accumulatorLockTimeoutMs}ms'`);
        }
        const accRes = await client.query(
          this.accumulatorLockTimeoutMs > 0
            ? `SELECT current_amount, held_amount, max_limit
               FROM witness_accumulators
               WHERE window_id = $1
               FOR UPDATE`
            : `SELECT current_amount, held_amount, max_limit
               FROM witness_accumulators
               WHERE window_id = $1
               FOR UPDATE NOWAIT`,
          [windowId],
        );
        if (this.accumulatorLockTimeoutMs > 0) {
          await client.query(`SET LOCAL lock_timeout = '2500ms'`);
        }

        const acc = accRes.rows[0];
        const cur = BigInt(acc.current_amount);
        const held = BigInt(acc.held_amount);
        const max = BigInt(acc.max_limit);
        const reqBig = BigInt(requestedAmt);

        if (cur + held + reqBig > max) {
          await client.query("ROLLBACK");
          return {
            decision: "DECISION_DENY",
            ticket_id: "",
            state: "TICKET_STATE_UNSPECIFIED",
            reasons: ["BUDGET_CAPACITY_EXCEEDED"],
            lease_expires_at_seconds: 0,
          };
        }

        // Increment held budget
        await client.query(
          `UPDATE witness_accumulators 
           SET held_amount = held_amount + $1 
           WHERE window_id = $2`,
          [requestedAmt, windowId],
        );
      }

      // 3. Insert fresh ticket into witness_tickets using authoritative PostgreSQL clock_timestamp()
      const ticketId = randomUUID();
      const ttl = req.lease_ttl_seconds ? Number(req.lease_ttl_seconds) : 300;
      const dbTimeRes = await client.query(
        `SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now`,
      );
      const now = Number(dbTimeRes.rows[0].db_now);
      const expiresAt = now + ttl;

      await client.query(
        `INSERT INTO witness_tickets (
           ticket_id, authorization_id, epoch_id, state, binding_digest,
           expires_at_seconds, created_at_seconds, updated_at_seconds,
           idempotency_key, request_fingerprint, owner_identity,
           policy_id, policy_revision, window_id, requested_amount
         ) VALUES ($1, $2, $3, 'RESERVED', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
        [
          ticketId,
          req.authorization_id,
          epochId,
          req.binding_digest,
          expiresAt,
          now,
          now,
          req.idempotency_key,
          fingerprint,
          peer.identity,
          req.policy_id ? String(validatedPolicyId) : null,
          req.policy_revision || null,
          windowId,
          requestedAmt,
        ],
      );

      // 4. Audit Log
      await client.query(
        `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
         VALUES ($1, $2, 'ReserveTicket', NULL, 'RESERVED', $3, $4)`,
        [ticketId, req.authorization_id, peer.identity, JSON.stringify({ windowId, requestedAmt })],
      );

      await client.query("COMMIT");
      this.recordPartitionMetric(epochId, "reservesSucceeded");

      return {
        decision: "DECISION_ALLOW",
        ticket_id: ticketId,
        state: "TICKET_STATE_RESERVED",
        reasons: ["RESERVATION_GRANTED"],
        lease_expires_at_seconds: expiresAt,
      };
    }, 10, {
      acquirePermit: () =>
        this.admissionController.acquireOrdinaryPermit("ReserveTicket", { scope: reserveScope }),
    });
    } finally {
      reserveScope.release();
    }
    });
  }

  // ==========================================================================
  // 3. CommitTicket (Phase 1 Intent, Phase 2 Sign, Phase 3 Finalize)
  // ==========================================================================
  async commitTicket(call: any, peer: AuthenticatedPeer): Promise<any> {
    return await this.withRpcTelemetry(async () => {
    PeerAuthorizer.assertRolePermission(peer, "CommitTicket");
    const req = call.request || call;

    if (!req.idempotency_key) {
      const err = new Error("INVALID_ARGUMENT: idempotency_key is mandatory for CommitTicket");
      (err as any).code = 3;
      throw err;
    }

    const fingerprint = IdempotencyFingerprinter.computeCommitFingerprint({
      ticketId: req.ticket_id,
      authorizationId: req.authorization_id,
      bindingDigest: req.binding_digest,
      idempotencyKey: req.idempotency_key,
    });

    // Check if ticket is already COMMITTED (IDEM-D2-01) or in-progress (COR-D2-02)
    const releasePreCheckPermit = await this.admissionController.acquireOrdinaryPermit("CommitTicket");
    let preCheckClient: pg.PoolClient | null = null;
    let preTicket: any;
    let resumeState: {
      allocatedSeq: string;
      epochId: string;
      windowId: string | null;
      requestedAmt: string;
      signedGen: number;
      finalReceipt: any;
    } | null = null;
    try {
      preCheckClient = await this.pool.connect();
      const receiptRes = await preCheckClient.query(
        `SELECT receipt_json, authorization_id, binding_digest FROM witness_receipts WHERE ticket_id = $1`,
        [req.ticket_id],
      );
      if (receiptRes.rows.length > 0) {
        const row = receiptRes.rows[0];
        const parsed = JSON.parse(row.receipt_json);
        if (
          row.authorization_id !== req.authorization_id ||
          row.binding_digest !== req.binding_digest
        ) {
          const err = new Error(
            `ALREADY_EXISTS: Ticket ${req.ticket_id} is already committed with conflicting authorization ID or binding digest`,
          );
          (err as any).code = 6; // gRPC ALREADY_EXISTS / 409 Conflict
          throw err;
        }
        return {
          decision: "DECISION_ALLOW",
          receipt: parsed,
          reasons: ["CACHED_RECEIPT_REPLAY"],
          already_committed: true,
        };
      }

      // Pre-check ticket state, identity, and fingerprint
      const ticketPreCheck = await preCheckClient.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds,
                owner_identity, policy_id, policy_revision, window_id, requested_amount, sequence_number
         FROM witness_tickets
         WHERE ticket_id = $1`,
        [req.ticket_id],
      );

      if (ticketPreCheck.rows.length === 0) {
        const err = new Error(`NOT_FOUND: Ticket ${req.ticket_id} does not exist`);
        (err as any).code = 5;
        throw err;
      }

      preTicket = ticketPreCheck.rows[0];
      PeerAuthorizer.assertTicketOwnership(peer, preTicket.owner_identity);

      if (
        preTicket.authorization_id !== req.authorization_id ||
        preTicket.binding_digest !== req.binding_digest
      ) {
        const err = new Error(
          `ALREADY_EXISTS: Ticket ${req.ticket_id} is bound to a conflicting authorization ID or binding digest`,
        );
        (err as any).code = 6;
        throw err;
      }

      if (preTicket.state === "COMMITTING_SIGNING_PENDING") {
        // COR-D2-02: Ticket is actively IN_PROGRESS. Do NOT allocate a new sequence!
        const outboxCheck = await preCheckClient.query(
          `SELECT intent_id, sequence_number, status, request_fingerprint, lease_expires_at_seconds,
                  fencing_generation, preimage, window_id, requested_amount,
                  EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now
           FROM witness_signing_outbox
           WHERE ticket_id = $1`,
          [req.ticket_id],
        );

        if (
          outboxCheck.rows.length > 0 &&
          outboxCheck.rows[0].request_fingerprint &&
          outboxCheck.rows[0].request_fingerprint !== fingerprint
        ) {
          const err = new Error(
            `ALREADY_EXISTS: In-progress commit request fingerprint mismatch for ticket ${req.ticket_id}`,
          );
          (err as any).code = 6;
          throw err;
        }

        const outboxRow = outboxCheck.rows[0];
        if (
          this.deferActiveLeaseSuccessorFencing &&
          !this.inFlightCommitTickets.has(req.ticket_id) &&
          outboxRow &&
          (outboxRow.status === "PENDING" || outboxRow.status === "SIGNING") &&
          Number(outboxRow.db_now) <= Number(outboxRow.lease_expires_at_seconds)
        ) {
          const cached = this.pendingActiveLeaseCommits.get(req.ticket_id);
          if (cached && cached.allocatedSeq === String(outboxRow.sequence_number)) {
            resumeState = cached;
          } else {
            if (this.releaseCommitPreCheckConnBetweenPolls && preCheckClient) {
              preCheckClient.release();
              preCheckClient = null;
            }
            const parsedPreimage = JSON.parse(outboxRow.preimage);
            const gen = Number(outboxRow.fencing_generation);
            let sigHex: string;
            let sGen: number;
            try {
              const sr = await this.signer.signReceipt(outboxRow.preimage, gen);
              sigHex = sr.signatureHex;
              sGen = sr.generation;
            } catch (signErr: any) {
              this.metricsPhase2Failures++;
              await this.executeTerminalFencing(
                preTicket.epoch_id,
                String(outboxRow.sequence_number),
                gen,
                req.ticket_id,
                `PHASE2_SIGN_FAILED:${signErr?.reason || signErr?.name || "UNKNOWN"}`,
                "phase2SigningFailure",
              );
              throw signErr;
            }
            resumeState = {
              allocatedSeq: String(outboxRow.sequence_number),
              epochId: preTicket.epoch_id,
              windowId: outboxRow.window_id || preTicket.window_id || null,
              requestedAmt: String(outboxRow.requested_amount || preTicket.requested_amount || "0"),
              signedGen: sGen,
              finalReceipt: {
                version: 1,
                witness_id: parsedPreimage.witness_id,
                epoch_id: parsedPreimage.epoch_id,
                sequence_number: String(parsedPreimage.sequence_number),
                ticket_id: parsedPreimage.ticket_id,
                authorization_id: parsedPreimage.authorization_id,
                binding_digest: parsedPreimage.binding_digest,
                policy_id: parsedPreimage.policy_id,
                policy_revision: parsedPreimage.policy_revision,
                debited_amount: parsedPreimage.debited_amount,
                budget_windows: parsedPreimage.budget_windows,
                committed_at_seconds: parsedPreimage.committed_at_seconds,
                signature: sigHex,
                witnessId: parsedPreimage.witness_id,
                epochId: parsedPreimage.epoch_id,
                sequenceNumber: String(parsedPreimage.sequence_number),
                ticketId: parsedPreimage.ticket_id,
                authorizationId: parsedPreimage.authorization_id,
                bindingDigest: parsedPreimage.binding_digest,
                policyId: parsedPreimage.policy_id,
                policyRevision: parsedPreimage.policy_revision,
                debitedAmount: parsedPreimage.debited_amount,
                budgetWindows: (parsedPreimage.budget_windows || []).map((bw: any) => ({
                  windowType: normalizeBudgetWindowType(bw.window_type ?? bw.windowType),
                  windowStart: Number(bw.window_start_seconds ?? bw.windowStart ?? 0),
                  cumulativeSpentAfter: String(bw.cumulative_spent_after ?? bw.cumulativeSpentAfter ?? "0"),
                })),
                committedAtSeconds: parsedPreimage.committed_at_seconds,
              },
            };
          }
        } else {
          // Bounded poll up to 500ms for concurrent worker Phase 3 resolution
          const startPoll = Date.now();
          while (Date.now() - startPoll < 500) {
            if (this.releaseCommitPreCheckConnBetweenPolls && preCheckClient) {
              preCheckClient.release();
              preCheckClient = null;
            }
            await new Promise((r) => setTimeout(r, 50));
            let rCheck: pg.QueryResult<any>;
            if (this.releaseCommitPreCheckConnBetweenPolls) {
              const { client: pollClient } = await this.connectWithTiming("CommitPreCheckPoll");
              try {
                rCheck = await pollClient.query(
                  `SELECT receipt_json FROM witness_receipts WHERE ticket_id = $1`,
                  [req.ticket_id],
                );
              } finally {
                pollClient.release();
              }
            } else {
              rCheck = await preCheckClient!.query(
                `SELECT receipt_json FROM witness_receipts WHERE ticket_id = $1`,
                [req.ticket_id],
              );
            }
            if (rCheck.rows.length > 0) {
              const parsed = JSON.parse(rCheck.rows[0].receipt_json);
              return {
                decision: "DECISION_ALLOW",
                receipt: parsed,
                reasons: ["CACHED_RECEIPT_REPLAY"],
                already_committed: true,
              };
            }
          }

          // Still in progress: return retryable UNAVAILABLE with retry-after-ms: 250
          const inProgErr = new Error(
            `UNAVAILABLE: Ticket ${req.ticket_id} commitment is actively IN_PROGRESS under sequence ${preTicket.sequence_number}`,
          );
          (inProgErr as any).code = 14;
          (inProgErr as any).retryAfterMs = 250;
          throw inProgErr;
        }
      }

      if (!resumeState && preTicket.state !== "RESERVED") {
        const err = new Error(`FAILED_PRECONDITION: Ticket in invalid state ${preTicket.state} for commit`);
        (err as any).code = 9;
        throw err;
      }
    } finally {
      if (preCheckClient) {
        preCheckClient.release();
        preCheckClient = null;
      }
      releasePreCheckPermit();
    }

    this.inFlightCommitTickets.add(req.ticket_id);
    try {
    if (resumeState) {
      const { allocatedSeq, epochId, windowId, requestedAmt, signedGen, finalReceipt } = resumeState;
      const nowCommitted = finalReceipt.committed_at_seconds;
      try {
        await this.resolvePredecessorSequence(epochId, BigInt(allocatedSeq));
        const res = await this.finalizePhase3({
          ticketId: req.ticket_id,
          authorizationId: req.authorization_id,
          bindingDigest: req.binding_digest,
          peerIdentity: peer.identity,
          epochId,
          allocatedSeq,
          windowId,
          requestedAmt,
          signedGen,
          signatureHex: finalReceipt.signature,
          nowCommitted,
          finalReceipt,
        });
        this.pendingActiveLeaseCommits.delete(req.ticket_id);
        return res;
      } catch (phase3Err: any) {
        if (phase3Err instanceof PredecessorActiveLeaseError) {
          (phase3Err as any).activeLeaseRetryable = true;
          this.pendingActiveLeaseCommits.set(req.ticket_id, resumeState);
        } else if (!(phase3Err instanceof StaleWorkerFencedError)) {
          this.pendingActiveLeaseCommits.delete(req.ticket_id);
          await this.executeTerminalFencing(
            epochId,
            allocatedSeq,
            signedGen,
            req.ticket_id,
            `PHASE3_OR_PREDECESSOR_FAILED:${phase3Err?.message?.slice(0, 80) || "UNKNOWN"}`,
            phase3Err instanceof PredecessorLeaseExpiredError
              ? "predecessorLeaseExpired"
              : "phase3TransactionFailure",
          );
        }
        throw phase3Err;
      }
    }

    // PHASE 1: Durable Intent & Sequence Allocation
    let allocatedSeq: string;
    let epochId = preTicket.epoch_id;
    let windowId: string | null = preTicket.window_id || null;
    let requestedAmt: string = String(preTicket.requested_amount || "0");
    let intentId = randomUUID();
    const fencingGen = 1;

    const phase1Result = await this.executeWithRetry("CommitTicketPhase1", epochId, async (phase1Client) => {
      // 5I.31 (Candidate A1): Optional READ COMMITTED pre-TX accumulator read inside executeWithRetry
      // so every retry obtains a fresh snapshot without acquiring a SERIALIZABLE SIREAD lock.
      let preTxAccRow: { window_type: string; window_start: number; current_amount: string } | null = null;
      if (this.enablePreTxAccumulatorRead && windowId) {
        const preAccRes = await phase1Client.query(
          `SELECT window_type, window_start, current_amount FROM witness_accumulators WHERE window_id = $1`,
          [windowId],
        );
        if (preAccRes.rows.length > 0) {
          preTxAccRow = {
            window_type: preAccRes.rows[0].window_type,
            window_start: Number(preAccRes.rows[0].window_start),
            current_amount: String(preAccRes.rows[0].current_amount),
          };
        }
      }

      await phase1Client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

      // ARC-D2-01: Acquire Level 1 Lock on witness_epochs FIRST
      await phase1Client.query(
        `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR SHARE`,
        [epochId],
      );

      // ARC-D2-01: Acquire Level 4 Lock on witness_tickets SECOND
      const ticketRes = await phase1Client.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds,
                owner_identity, policy_id, policy_revision, window_id, requested_amount
         FROM witness_tickets
         WHERE ticket_id = $1
         FOR UPDATE NOWAIT`,
        [req.ticket_id],
      );

      if (ticketRes.rows.length === 0) {
        const err = new Error(`NOT_FOUND: Ticket ${req.ticket_id} does not exist`);
        (err as any).code = 5;
        throw err;
      }

      const ticket = ticketRes.rows[0];
      PeerAuthorizer.assertTicketOwnership(peer, ticket.owner_identity);

      if (ticket.state !== "RESERVED") {
        const err = new Error(`FAILED_PRECONDITION: Ticket in invalid state ${ticket.state} for commit`);
        (err as any).code = 9;
        throw err;
      }

      const dbTimeRes = await phase1Client.query(
        `SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now`,
      );
      const now = Number(dbTimeRes.rows[0].db_now);
      if (now > Number(ticket.expires_at_seconds)) {
        return {
          denied: true,
          denyResponse: {
            decision: "DECISION_DENY",
            receipt: null,
            reasons: ["LEASE_EXPIRED"],
            already_committed: false,
          },
        };
      }

      this.circuitBreaker.assertCanMutate(epochId);

      // Allocate per-epoch sequence; account for any burned sequence if this SERIALIZABLE tx rolls back
      let burnedSeqOnRollback: string | null = null;
      try {
        const seqNameRes = await phase1Client.query(`SELECT get_or_create_epoch_sequence($1)`, [epochId]);
        const seqName = seqNameRes.rows[0].get_or_create_epoch_sequence;
        const seqRes = await phase1Client.query(`SELECT nextval($1) AS seq`, [seqName]);
        const currentAllocatedSeq = String(seqRes.rows[0].seq);
        burnedSeqOnRollback = currentAllocatedSeq;

      // Update ticket to COMMITTING_SIGNING_PENDING
      await phase1Client.query(
        `UPDATE witness_tickets 
         SET state = 'COMMITTING_SIGNING_PENDING',
             sequence_number = $1,
             updated_at_seconds = $2
         WHERE ticket_id = $3`,
        [currentAllocatedSeq, now, req.ticket_id],
      );

      // PERF-D2-01: Direct budget window retrieval from ticket, with indexed audit log fallback
      let resolvedWindowId = windowId;
      let resolvedRequestedAmt = requestedAmt;
      if (!resolvedWindowId && ticket.window_id) {
        resolvedWindowId = ticket.window_id;
        resolvedRequestedAmt = String(ticket.requested_amount || "0");
      }
      if (!resolvedWindowId) {
        const auditRes = await phase1Client.query(
          `SELECT details FROM witness_audit_log WHERE ticket_id = $1 AND action = 'ReserveTicket' ORDER BY log_id DESC LIMIT 1`,
          [req.ticket_id],
        );
        if (auditRes.rows.length > 0 && auditRes.rows[0].details) {
          resolvedWindowId = auditRes.rows[0].details.windowId || null;
          resolvedRequestedAmt = String(auditRes.rows[0].details.requestedAmt || "0");
        }
      }

      const resolvedPolicyId = ticket.policy_id || "default-policy";
      const resolvedPolicyRevision = ticket.policy_revision ? Number(ticket.policy_revision) : 1;

      let resolvedWindowType: string | number = 1;
      let resolvedWindowStart = now;
      let cumulativeSpentAfter = resolvedRequestedAmt;
      if (preTxAccRow && resolvedWindowId === windowId) {
        resolvedWindowType = preTxAccRow.window_type;
        resolvedWindowStart = preTxAccRow.window_start;
        cumulativeSpentAfter = (BigInt(preTxAccRow.current_amount) + BigInt(resolvedRequestedAmt)).toString();
      } else if (resolvedWindowId) {
        const accRes = await phase1Client.query(
          `SELECT window_type, window_start, current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`,
          [resolvedWindowId],
        );
        if (accRes.rows.length > 0) {
          resolvedWindowType = accRes.rows[0].window_type;
          resolvedWindowStart = Number(accRes.rows[0].window_start);
          cumulativeSpentAfter = (BigInt(accRes.rows[0].current_amount) + BigInt(resolvedRequestedAmt)).toString();
        }
      }

      const leaseExpiresAt = now + OUTBOX_LEASE_TTL_SECONDS;
      const preimageData: ReceiptPreimageData = {
        version: 1,
        witness_id: this.signer.getWitnessId(),
        epoch_id: epochId,
        sequence_number: currentAllocatedSeq,
        ticket_id: req.ticket_id,
        authorization_id: req.authorization_id,
        binding_digest: req.binding_digest,
        policy_id: resolvedPolicyId,
        policy_revision: resolvedPolicyRevision,
        debited_amount: resolvedRequestedAmt,
        budget_windows: resolvedWindowId
          ? [
              {
                window_type: resolvedWindowType,
                window_start_seconds: resolvedWindowStart,
                cumulative_spent_after: cumulativeSpentAfter,
              },
            ]
          : [],
        committed_at_seconds: now,
      };

      const canonicalPreimage = formatCanonicalPreimage(preimageData);

      // Insert outbox intent
      await phase1Client.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage,
           status, fencing_generation, owner_worker_id, lease_expires_at_seconds,
           request_fingerprint, window_id, requested_amount,
           created_at_seconds, updated_at_seconds
         ) VALUES ($1, $2, $3, $4, $5, 'PENDING', $6, $7, $8, $9, $10, $11, $12, $13)`,
        [
          intentId,
          req.ticket_id,
          epochId,
          currentAllocatedSeq,
          canonicalPreimage,
          fencingGen,
          peer.identity,
          leaseExpiresAt,
          fingerprint,
          resolvedWindowId,
          resolvedRequestedAmt,
          now,
          now,
        ],
      );

        await phase1Client.query("COMMIT");
        burnedSeqOnRollback = null;

        return {
          denied: false,
          allocatedSeq: currentAllocatedSeq,
          windowId: resolvedWindowId,
          requestedAmt: resolvedRequestedAmt,
          policyId: resolvedPolicyId,
          policyRevision: resolvedPolicyRevision,
          preimageData,
          canonicalPreimage,
          nowCommitted: now,
        };
      } catch (phase1Err) {
        if (burnedSeqOnRollback !== null) {
          try {
            await this.pool.query(
              `INSERT INTO witness_sequence_gaps (
                 epoch_id, sequence_number, gap_reason, ticket_id, gap_hash, detected_at_seconds, details
               ) VALUES ($1, $2, 'PHASE1_ROLLBACK', $3, '', $4, $5)
               ON CONFLICT (epoch_id, sequence_number) DO NOTHING`,
              [
                epochId,
                burnedSeqOnRollback,
                req.ticket_id,
                now,
                JSON.stringify({ code: (phase1Err as any)?.code || "UNKNOWN" }),
              ],
            );
          } catch {}
        }
        throw phase1Err;
      }
    }, 10, {
      acquirePermit: () => this.admissionController.acquireOrdinaryPermit("CommitTicket"),
    });

    if (phase1Result.denied) {
      return phase1Result.denyResponse;
    }

    allocatedSeq = phase1Result.allocatedSeq!;
    windowId = phase1Result.windowId!;
    requestedAmt = phase1Result.requestedAmt!;
    const preimageData = phase1Result.preimageData!;
    const canonicalPreimage = phase1Result.canonicalPreimage!;
    const nowCommitted = phase1Result.nowCommitted!;

    // PHASE 2: Signature Generation (fail-closed immediate terminal fencing on failure)
    let signatureHex: string;
    let signedGen: number;
    try {
      const signResult = await this.signer.signReceipt(
        canonicalPreimage,
        fencingGen,
      );
      signatureHex = signResult.signatureHex;
      signedGen = signResult.generation;
    } catch (signErr: any) {
      this.metricsPhase2Failures++;
      await this.executeTerminalFencing(
        epochId,
        allocatedSeq,
        fencingGen,
        req.ticket_id,
        `PHASE2_SIGN_FAILED:${signErr?.reason || signErr?.name || "UNKNOWN"}`,
        "phase2SigningFailure",
      );
      throw signErr;
    }

    // PHASE 3: Receipt Finalization & Recursive Hash-Chain Advancement
    const finalReceipt = {
      version: 1,
      witness_id: this.signer.getWitnessId(),
      epoch_id: epochId,
      sequence_number: allocatedSeq,
      ticket_id: req.ticket_id,
      authorization_id: req.authorization_id,
      binding_digest: req.binding_digest,
      policy_id: preimageData.policy_id,
      policy_revision: preimageData.policy_revision,
      debited_amount: requestedAmt,
      budget_windows: preimageData.budget_windows,
      committed_at_seconds: nowCommitted,
      signature: signatureHex,
      // camelCase fields for direct SDK and cryptographic verification
      witnessId: this.signer.getWitnessId(),
      epochId,
      sequenceNumber: allocatedSeq,
      ticketId: req.ticket_id,
      authorizationId: req.authorization_id,
      bindingDigest: req.binding_digest,
      policyId: preimageData.policy_id,
      policyRevision: preimageData.policy_revision,
      debitedAmount: requestedAmt,
      budgetWindows: (preimageData.budget_windows || []).map((bw: any) => ({
        windowType: normalizeBudgetWindowType(bw.window_type ?? bw.windowType),
        windowStart: Number(bw.window_start_seconds ?? bw.windowStart ?? 0),
        cumulativeSpentAfter: String(bw.cumulative_spent_after ?? bw.cumulativeSpentAfter ?? "0"),
      })),
      committedAtSeconds: nowCommitted,
    };

    // Ensure predecessor resolution and chain ordering; if predecessor wait or Phase 3 fails
    // before committing, immediately fence this allocated sequence so it cannot poison successors
    // with a 15-second COMMITTING_SIGNING_PENDING head-of-line stall.
    try {
      await this.resolvePredecessorSequence(epochId, BigInt(allocatedSeq));
      const res = await this.finalizePhase3({
        ticketId: req.ticket_id,
        authorizationId: req.authorization_id,
        bindingDigest: req.binding_digest,
        peerIdentity: peer.identity,
        epochId,
        allocatedSeq,
        windowId,
        requestedAmt,
        signedGen,
        signatureHex,
        nowCommitted,
        finalReceipt,
      });
      this.pendingActiveLeaseCommits.delete(req.ticket_id);
      return res;
    } catch (phase3Err: any) {
      if (this.deferActiveLeaseSuccessorFencing && phase3Err instanceof PredecessorActiveLeaseError) {
        (phase3Err as any).activeLeaseRetryable = true;
        if (this.pendingActiveLeaseCommits.size >= 4096) {
          const oldestKey = this.pendingActiveLeaseCommits.keys().next().value;
          if (oldestKey !== undefined) this.pendingActiveLeaseCommits.delete(oldestKey);
        }
        this.pendingActiveLeaseCommits.set(req.ticket_id, {
          allocatedSeq,
          epochId,
          windowId,
          requestedAmt,
          signedGen,
          finalReceipt,
        });
      } else if (!(phase3Err instanceof StaleWorkerFencedError)) {
        this.pendingActiveLeaseCommits.delete(req.ticket_id);
        await this.executeTerminalFencing(
          epochId,
          allocatedSeq,
          signedGen,
          req.ticket_id,
          `PHASE3_OR_PREDECESSOR_FAILED:${phase3Err?.message?.slice(0, 80) || "UNKNOWN"}`,
          phase3Err instanceof PredecessorLeaseExpiredError
            ? "predecessorLeaseExpired"
            : "phase3TransactionFailure",
        );
      }
      throw phase3Err;
    }
    } finally {
      this.inFlightCommitTickets.delete(req.ticket_id);
    }
    });
  }

  private async finalizePhase3(params: {
    ticketId: string;
    authorizationId: string;
    bindingDigest: string;
    peerIdentity: string;
    epochId: string;
    allocatedSeq: string;
    windowId: string | null;
    requestedAmt: string;
    signedGen: number;
    signatureHex: string;
    nowCommitted: number;
    finalReceipt: any;
  }): Promise<any> {
    const {
      ticketId,
      authorizationId,
      bindingDigest,
      peerIdentity,
      epochId,
      allocatedSeq,
      windowId,
      requestedAmt,
      signedGen,
      signatureHex,
      nowCommitted,
      finalReceipt,
    } = params;
    // Execute Phase 3 Transaction with bounded retry on transient contention
    return await this.executeWithRetry("CommitTicketPhase3", epochId, async (phase3Client) => {
      await phase3Client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

      // Step 1 (Rank 1 Lock): Lock epoch row
      const epochLockRes = await phase3Client.query(
        `SELECT epoch_id, chain_head_hash, last_sequence_number 
         FROM witness_epochs 
         WHERE epoch_id = $1 
         FOR UPDATE NOWAIT`,
        [epochId],
      );
      const priorChainHead = epochLockRes.rows[0].chain_head_hash;

      // Step 2 (Rank 2 Lock): Lock ticket row with NOWAIT BEFORE inserting receipt.
      const ticketRes = await phase3Client.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, sequence_number, binding_digest
         FROM witness_tickets
         WHERE ticket_id = $1
         FOR UPDATE NOWAIT`,
        [ticketId],
      );

      if (ticketRes.rows.length === 0) {
        const err = new Error(`NOT_FOUND: Ticket ${ticketId} does not exist`);
        (err as any).code = 5;
        throw err;
      }

      const ticketRow = ticketRes.rows[0];
      if (ticketRow.state === "COMMITTED") {
        const receiptCheck = await phase3Client.query(
          `SELECT receipt_json FROM witness_receipts WHERE ticket_id = $1`,
          [ticketId],
        );
        await phase3Client.query("COMMIT");
        if (receiptCheck.rows.length > 0) {
          return {
            decision: "DECISION_ALLOW",
            receipt: JSON.parse(receiptCheck.rows[0].receipt_json),
            reasons: ["CACHED_RECEIPT_REPLAY"],
            already_committed: true,
          };
        }
      }

      if (ticketRow.state !== "COMMITTING_SIGNING_PENDING") {
        const err = new Error(`FAILED_PRECONDITION: Cannot finalize Phase 3 for ticket in state ${ticketRow.state}`);
        (err as any).code = 9;
        throw err;
      }

      // Step 3 (Rank 3 Lock): Lock outbox row & validate fencing generation
      const outboxRes = await phase3Client.query(
        `SELECT intent_id, fencing_generation, status, ticket_id
         FROM witness_signing_outbox
         WHERE epoch_id = $1 AND sequence_number = $2
         FOR UPDATE NOWAIT`,
        [epochId, allocatedSeq],
      );

      if (outboxRes.rows.length === 0) {
        throw new StaleWorkerFencedError("FENCED: Outbox row vanished");
      }

      const outboxRow = outboxRes.rows[0];
      if (
        Number(outboxRow.fencing_generation) !== signedGen ||
        (outboxRow.status !== "PENDING" && outboxRow.status !== "SIGNING")
      ) {
        throw new StaleWorkerFencedError(
          `FENCED: Outbox fencing generation changed (expected ${signedGen}, got ${outboxRow.fencing_generation}, status ${outboxRow.status})`,
        );
      }

      // Step 4: Compute recursive chain hash H_s = SHA256(priorChainHead || canonicalReceipt)
      const receiptJson = JSON.stringify(finalReceipt);
      const receiptChainHash = this.sha256(`${priorChainHead}:${receiptJson}`);

      // Step 5: Durably insert receipt (Rank 5).
      await phase3Client.query(
        `INSERT INTO witness_receipts (
           ticket_id, authorization_id, epoch_id, sequence_number,
           witness_timestamp_seconds, binding_digest, signature,
           receipt_json, receipt_chain_hash
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          ticketId,
          authorizationId,
          epochId,
          allocatedSeq,
          nowCommitted,
          bindingDigest,
          Buffer.from(signatureHex, "hex"),
          receiptJson,
          receiptChainHash,
        ],
      );

      // Step 6: Advance epoch chain-head hash (Rank 1)
      await phase3Client.query(
        `UPDATE witness_epochs
         SET chain_head_hash = $1,
             last_sequence_number = $2,
             updated_at_seconds = $3
         WHERE epoch_id = $4`,
        [receiptChainHash, allocatedSeq, nowCommitted, epochId],
      );

      // Step 7: Shift budget from held to committed (Rank 4)
      if (windowId && BigInt(requestedAmt) > 0n) {
        await phase3Client.query(
          `UPDATE witness_accumulators
           SET held_amount = held_amount - $1,
               current_amount = current_amount + $1
           WHERE window_id = $2`,
          [requestedAmt, windowId],
        );
      }

      // Step 8: Transition ticket to COMMITTED (Rank 2)
      await phase3Client.query(
        `UPDATE witness_tickets
         SET state = 'COMMITTED',
             updated_at_seconds = $1
         WHERE ticket_id = $2`,
        [nowCommitted, ticketId],
      );

      // Step 9: Mark outbox COMPLETED (Rank 3)
      await phase3Client.query(
        `UPDATE witness_signing_outbox
         SET status = 'COMPLETED',
             updated_at_seconds = $1
         WHERE epoch_id = $2 AND sequence_number = $3 AND fencing_generation = $4`,
        [nowCommitted, epochId, allocatedSeq, signedGen],
      );

      // Step 10: Audit Log (Rank 7)
      await phase3Client.query(
        `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
         VALUES ($1, $2, 'CommitTicket', 'COMMITTING_SIGNING_PENDING', 'COMMITTED', $3, $4)`,
        [ticketId, authorizationId, peerIdentity, JSON.stringify({ sequenceNumber: allocatedSeq, receiptChainHash })],
      );

      await phase3Client.query("COMMIT");
      this.recordPartitionMetric(epochId, "commitsSucceeded");

      return {
        decision: "DECISION_ALLOW",
        receipt: finalReceipt,
        reasons: ["AUTHORIZATION_COMMITTED"],
        already_committed: false,
      };
    }, 8);
  }

  // ==========================================================================
  // Helper: Predecessor Resolution & Successor Wait / Terminal Fencing (COR-D2-01)
  // ==========================================================================
  private async resolvePredecessorSequence(epochId: string, currentSeq: bigint): Promise<void> {
    if (currentSeq <= 1n) {
      return; // Genesis sequence 1 has no predecessor
    }

    const predecessorSeq = currentSeq - 1n;

    if (this.releasePredecessorPoolConnBetweenPolls) {
      const withShortConn = async <T>(fn: (c: pg.PoolClient) => Promise<T>): Promise<T> => {
        const { client } = await this.connectWithTiming("ResolvePredecessor");
        this.metricsPredConnectionsCheckedOut++;
        try {
          return await fn(client);
        } finally {
          client.release();
        }
      };

      const checkTerminal = async (): Promise<"receipt" | "gap" | null> => {
        return await withShortConn(async (c) => {
          const receiptRes = await c.query(
            `SELECT sequence_number FROM witness_receipts WHERE epoch_id = $1 AND sequence_number = $2`,
            [epochId, predecessorSeq.toString()],
          );
          if (receiptRes.rows.length > 0) return "receipt";
          const gapRes = await c.query(
            `SELECT sequence_number FROM witness_sequence_gaps WHERE epoch_id = $1 AND sequence_number = $2`,
            [epochId, predecessorSeq.toString()],
          );
          return gapRes.rows.length > 0 ? "gap" : null;
        });
      };

      const recordResolved = (kind: "receipt" | "gap") => {
        if (kind === "receipt") this.metricsPredReasons.receiptResolved++;
        else this.metricsPredReasons.sequenceGapResolved++;
      };

      this.metricsPredPollIterations++;
      const initTerm = await checkTerminal();
      if (initTerm) {
        recordResolved(initTerm);
        return;
      }

      const waitStartPerf = performance.now();
      while (performance.now() - waitStartPerf < this.predecessorMaxWaitMs) {
        const pollJitter = this.predecessorPollIntervalMs + Math.floor(Math.random() * 4);
        await new Promise((r) => setTimeout(r, pollJitter));
        this.metricsPredPollIterations++;
        const term = await checkTerminal();
        if (term) {
          const waitedMs = performance.now() - waitStartPerf;
          this.metricsPredSamples++;
          this.metricsPredTotalMs += waitedMs;
          if (waitedMs > this.metricsPredMaxMs) this.metricsPredMaxMs = waitedMs;
          recordResolved(term);
          return;
        }
      }

      const timedOutMs = performance.now() - waitStartPerf;
      this.metricsPredSamples++;
      this.metricsPredTotalMs += timedOutMs;
      if (timedOutMs > this.metricsPredMaxMs) this.metricsPredMaxMs = timedOutMs;
      this.metricsPredTimeouts++;

      const outboxRow = await withShortConn(async (c) => {
        const outboxRes = await c.query(
          `SELECT intent_id, ticket_id, fencing_generation, lease_expires_at_seconds, status,
                  EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now
           FROM witness_signing_outbox
           WHERE epoch_id = $1 AND sequence_number = $2`,
          [epochId, predecessorSeq.toString()],
        );
        return outboxRes.rows[0] ?? null;
      });

      if (outboxRow) {
        const now = Number(outboxRow.db_now);
        if (now > Number(outboxRow.lease_expires_at_seconds)) {
          this.metricsPredReasons.expiredLease++;
          await this.executeTerminalFencing(
            epochId,
            predecessorSeq.toString(),
            Number(outboxRow.fencing_generation),
            outboxRow.ticket_id,
            "SUCCESSOR_WAIT_TIMEOUT_LEASE_EXPIRED",
            "predecessorLeaseExpired",
          );
          const postTerm = await checkTerminal();
          if (postTerm) return;
          throw new PredecessorLeaseExpiredError(
            `UNAVAILABLE: Predecessor sequence ${predecessorSeq} lease expired and remains unresolved; successor sequence ${currentSeq} cannot finalize out-of-order`,
            250,
          );
        } else {
          this.metricsPredReasons.activeLease++;
          const remainingLease = Number(outboxRow.lease_expires_at_seconds) - now;
          throw new PredecessorActiveLeaseError(
            `UNAVAILABLE: Predecessor sequence ${predecessorSeq} is in-flight with active lease (${remainingLease}s remaining); successor sequence ${currentSeq} cannot finalize out-of-order`,
            Math.min(500, Math.max(100, remainingLease * 1000)),
          );
        }
      }

      const finalTerm = await checkTerminal();
      if (finalTerm) {
        recordResolved(finalTerm);
        return;
      }

      this.metricsPredReasons.missingOutbox++;
      throw new PredecessorMissingOutboxError(
        `UNAVAILABLE: Predecessor sequence ${predecessorSeq} is unresolved; successor sequence ${currentSeq} cannot finalize out-of-order`,
        250,
      );
    }

    const { client } = await this.connectWithTiming("ResolvePredecessor");
    this.metricsPredConnectionsCheckedOut++;
    try {
      const checkTerminal = async (): Promise<"receipt" | "gap" | null> => {
        const receiptRes = await client.query(
          `SELECT sequence_number FROM witness_receipts WHERE epoch_id = $1 AND sequence_number = $2`,
          [epochId, predecessorSeq.toString()],
        );
        if (receiptRes.rows.length > 0) return "receipt";

        const gapRes = await client.query(
          `SELECT sequence_number FROM witness_sequence_gaps WHERE epoch_id = $1 AND sequence_number = $2`,
          [epochId, predecessorSeq.toString()],
        );
        return gapRes.rows.length > 0 ? "gap" : null;
      };

      const recordResolved = (kind: "receipt" | "gap") => {
        if (kind === "receipt") this.metricsPredReasons.receiptResolved++;
        else this.metricsPredReasons.sequenceGapResolved++;
      };

      this.metricsPredPollIterations++;
      const initTerm = await checkTerminal();
      if (initTerm) {
        recordResolved(initTerm);
        return;
      }

      // Predecessor is still in-flight. Bounded short-interval jittered polling (default 150ms / 10ms).
      const waitStartPerf = performance.now();
      while (performance.now() - waitStartPerf < this.predecessorMaxWaitMs) {
        const pollJitter = this.predecessorPollIntervalMs + Math.floor(Math.random() * 4);
        await new Promise((r) => setTimeout(r, pollJitter));
        this.metricsPredPollIterations++;
        const term = await checkTerminal();
        if (term) {
          const waitedMs = performance.now() - waitStartPerf;
          this.metricsPredSamples++;
          this.metricsPredTotalMs += waitedMs;
          if (waitedMs > this.metricsPredMaxMs) this.metricsPredMaxMs = waitedMs;
          recordResolved(term);
          return;
        }
      }
      const timedOutMs = performance.now() - waitStartPerf;
      this.metricsPredSamples++;
      this.metricsPredTotalMs += timedOutMs;
      if (timedOutMs > this.metricsPredMaxMs) this.metricsPredMaxMs = timedOutMs;
      this.metricsPredTimeouts++;

      // Bounded predecessor wait expired! Trigger recovery evaluation using authoritative PostgreSQL clock_timestamp().
      const outboxRes = await client.query(
        `SELECT intent_id, ticket_id, fencing_generation, lease_expires_at_seconds, status,
                EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now
         FROM witness_signing_outbox
         WHERE epoch_id = $1 AND sequence_number = $2`,
        [epochId, predecessorSeq.toString()],
      );

      if (outboxRes.rows.length > 0) {
        const row = outboxRes.rows[0];
        const now = Number(row.db_now);
        // Only fence if lease has physically expired!
        if (now > Number(row.lease_expires_at_seconds)) {
          this.metricsPredReasons.expiredLease++;
          await this.executeTerminalFencing(
            epochId,
            predecessorSeq.toString(),
            Number(row.fencing_generation),
            row.ticket_id,
            "SUCCESSOR_WAIT_TIMEOUT_LEASE_EXPIRED",
            "predecessorLeaseExpired",
          );
          const postTerm = await checkTerminal();
          if (postTerm) return;
          throw new PredecessorLeaseExpiredError(
            `UNAVAILABLE: Predecessor sequence ${predecessorSeq} lease expired and remains unresolved; successor sequence ${currentSeq} cannot finalize out-of-order`,
            250,
          );
        } else {
          // COR-D2-01: Lease has NOT expired. Unexpired predecessor MUST NOT be skipped!
          this.metricsPredReasons.activeLease++;
          const remainingLease = Number(row.lease_expires_at_seconds) - now;
          throw new PredecessorActiveLeaseError(
            `UNAVAILABLE: Predecessor sequence ${predecessorSeq} is in-flight with active lease (${remainingLease}s remaining); successor sequence ${currentSeq} cannot finalize out-of-order`,
            Math.min(500, Math.max(100, remainingLease * 1000)),
          );
        }
      }

      const finalTerm = await checkTerminal();
      if (finalTerm) {
        recordResolved(finalTerm);
        return;
      }

      // If predecessor is still not terminal, fail closed with UNAVAILABLE
      this.metricsPredReasons.missingOutbox++;
      throw new PredecessorMissingOutboxError(
        `UNAVAILABLE: Predecessor sequence ${predecessorSeq} is unresolved; successor sequence ${currentSeq} cannot finalize out-of-order`,
        250,
      );
    } finally {
      client.release();
    }
  }

  // ==========================================================================
  // Atomic Terminal Fencing Transaction (Deliverable 3 & Section 1.3)
  // ==========================================================================
  async executeTerminalFencing(
    epochId: string,
    sequenceNumber: string,
    expectedGeneration: number,
    ticketId?: string,
    fencedBy = "supervisor-recovery",
    fencingReason: FencingReason = "other",
  ): Promise<boolean> {
    if (this.enableFencingSingleFlight) {
      const sfKey = JSON.stringify([epochId, String(sequenceNumber), expectedGeneration]);
      const existing = this.inFlightFencing.get(sfKey);
      if (existing) {
        this.metricsFenceAttempts++;
        this.metricsFenceCoalesced++;
        return await existing;
      }
      const p = this.executeTerminalFencingInternal(
        epochId,
        sequenceNumber,
        expectedGeneration,
        ticketId,
        fencedBy,
        fencingReason,
      );
      this.inFlightFencing.set(sfKey, p);
      try {
        return await p;
      } finally {
        this.inFlightFencing.delete(sfKey);
      }
    }
    return await this.executeTerminalFencingInternal(
      epochId,
      sequenceNumber,
      expectedGeneration,
      ticketId,
      fencedBy,
      fencingReason,
    );
  }

  private async executeTerminalFencingInternal(
    epochId: string,
    sequenceNumber: string,
    expectedGeneration: number,
    ticketId?: string,
    fencedBy = "supervisor-recovery",
    fencingReason: FencingReason = "other",
  ): Promise<boolean> {
    this.metricsFenceAttempts++;
    const reasonBucket = this.metricsFenceByReason[fencingReason] ?? this.metricsFenceByReason.other;
    reasonBucket.attempts++;
    const fenceStart = performance.now();
    let outcomeKind: "committed" | "alreadyTerminal" | "casRejected" | null = null;
    try {
      const ok = await this.executeWithRetry(
        "ExecuteTerminalFencing",
        epochId,
        async (client) => {
          await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

          // Level 1 Lock on witness_epochs
          const epochRes = await client.query(
            `SELECT epoch_id, chain_head_hash, last_sequence_number
             FROM witness_epochs
             WHERE epoch_id = $1
             FOR UPDATE NOWAIT`,
            [epochId],
          );
          if (epochRes.rows.length === 0) {
            await client.query("ROLLBACK");
            outcomeKind = "alreadyTerminal";
            return false;
          }
          const priorChainHead = epochRes.rows[0].chain_head_hash;

          let outboxRes: pg.QueryResult<any>;
          let actualTicketId: string | undefined;

          if (this.enableUnifiedFencingLockOrder) {
            // Canonical lock order: witness_epochs -> witness_tickets -> witness_signing_outbox -> witness_accumulators
            let lockTicketId = ticketId;
            if (!lockTicketId) {
              const ticketLookup = await client.query(
                `SELECT ticket_id FROM witness_signing_outbox WHERE epoch_id = $1 AND sequence_number = $2`,
                [epochId, sequenceNumber],
              );
              lockTicketId = ticketLookup.rows[0]?.ticket_id ?? undefined;
            }
            if (lockTicketId) {
              await client.query(
                `SELECT state FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
                [lockTicketId],
              );
            }

            // Level 3 (unified) Lock on witness_signing_outbox
            outboxRes = await client.query(
              `SELECT intent_id, fencing_generation, status, ticket_id, window_id, requested_amount,
                      EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now
               FROM witness_signing_outbox
               WHERE epoch_id = $1 AND sequence_number = $2
               FOR UPDATE NOWAIT`,
              [epochId, sequenceNumber],
            );

            if (outboxRes.rows.length === 0) {
              await client.query("ROLLBACK");
              outcomeKind = "alreadyTerminal";
              return false;
            }

            const outboxCheck = outboxRes.rows[0];
            if (outboxCheck.status !== "PENDING" && outboxCheck.status !== "SIGNING") {
              await client.query("ROLLBACK");
              outcomeKind = "alreadyTerminal";
              return false;
            }
            if (Number(outboxCheck.fencing_generation) !== expectedGeneration) {
              await client.query("ROLLBACK");
              outcomeKind = "casRejected";
              return false;
            }

            actualTicketId = outboxCheck.ticket_id || lockTicketId;
            if (actualTicketId && actualTicketId !== lockTicketId) {
              await client.query(
                `SELECT state FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
                [actualTicketId],
              );
            }

            // Level 4 (unified) Lock on witness_accumulators (if budget window attributed)
            if (outboxCheck.window_id && BigInt(outboxCheck.requested_amount || "0") > 0n) {
              await client.query(
                `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
                [outboxCheck.window_id],
              );
            }
          } else {
            // Level 2 Lock on witness_signing_outbox
            outboxRes = await client.query(
              `SELECT intent_id, fencing_generation, status, ticket_id, window_id, requested_amount,
                      EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now
               FROM witness_signing_outbox
               WHERE epoch_id = $1 AND sequence_number = $2
               FOR UPDATE NOWAIT`,
              [epochId, sequenceNumber],
            );

            if (outboxRes.rows.length === 0) {
              await client.query("ROLLBACK");
              outcomeKind = "alreadyTerminal";
              return false;
            }

            const outboxCheck = outboxRes.rows[0];
            if (outboxCheck.status !== "PENDING" && outboxCheck.status !== "SIGNING") {
              await client.query("ROLLBACK");
              outcomeKind = "alreadyTerminal";
              return false;
            }
            if (Number(outboxCheck.fencing_generation) !== expectedGeneration) {
              await client.query("ROLLBACK");
              outcomeKind = "casRejected";
              return false;
            }

            // ARC-D2-01 Level 3 Lock on witness_accumulators (if budget window attributed)
            if (outboxCheck.window_id && BigInt(outboxCheck.requested_amount || "0") > 0n) {
              await client.query(
                `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
                [outboxCheck.window_id],
              );
            }

            // ARC-D2-01 Level 4 Lock on witness_tickets
            actualTicketId = outboxCheck.ticket_id || ticketId;
            if (actualTicketId) {
              await client.query(
                `SELECT state FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
                [actualTicketId],
              );
            }
          }

          const outbox = outboxRes.rows[0];

        const newGen = Number(outbox.fencing_generation) + 1;
        const now = Number(outbox.db_now);

        // Step 2: Atomic generation increment & FAILED transition (Level 2)
        await client.query(
          `UPDATE witness_signing_outbox
           SET status = 'FAILED',
               fencing_generation = $1,
               last_error = $2,
               updated_at_seconds = $3
           WHERE epoch_id = $4 AND sequence_number = $5 AND fencing_generation = $6 AND status IN ('PENDING', 'SIGNING')`,
          [newGen, `FENCED: ${fencedBy}`, now, epochId, sequenceNumber, expectedGeneration],
        );

        // Step 3: Insert sequence gap record linked to predecessor chain head (Level 5)
        const gapHash = this.sha256(`${priorChainHead}:GAP:${epochId}:${sequenceNumber}`);
        await client.query(
          `INSERT INTO witness_sequence_gaps (
             epoch_id, sequence_number, gap_reason, ticket_id, gap_hash, detected_at_seconds, details
           ) VALUES ($1, $2, 'OUTBOX_FENCED', $3, $4, $5, $6)
           ON CONFLICT (epoch_id, sequence_number) DO NOTHING`,
          [
            epochId,
            sequenceNumber,
            outbox.ticket_id || ticketId,
            gapHash,
            now,
            JSON.stringify({ fencedGeneration: newGen, fencedBy }),
          ],
        );

        // Step 4: Advance epoch chain-head to the gap hash (Level 1)
        await client.query(
          `UPDATE witness_epochs
           SET chain_head_hash = $1,
               last_sequence_number = $2,
               updated_at_seconds = $3
           WHERE epoch_id = $4`,
          [gapHash, sequenceNumber, now, epochId],
        );

        // Step 5: Refund held budget (Level 3)
        if (outbox.window_id && BigInt(outbox.requested_amount || "0") > 0n) {
          await client.query(
            `UPDATE witness_accumulators
             SET held_amount = held_amount - $1
             WHERE window_id = $2`,
            [outbox.requested_amount, outbox.window_id],
          );
        }

        // Step 6: Quarantine ticket to QUARANTINED_BLOCKED (Level 4)
        if (actualTicketId) {
          await client.query(
            `UPDATE witness_tickets
             SET state = 'QUARANTINED_BLOCKED',
                 updated_at_seconds = $1
             WHERE ticket_id = $2`,
            [now, actualTicketId],
          );
        }

          await client.query("COMMIT");
          outcomeKind = "committed";
          return true;
        },
        8,
        {
          acquirePermit: () => this.admissionController.acquireRecoveryPermit("ExecuteTerminalFencing"),
          onConnect: (ms) => {
            this.metricsFenceConnectMs += ms;
          },
          onSqlAttempt: (ms) => {
            this.metricsFenceSqlTxMs += ms;
          },
          onRetry: (delayMs) => {
            this.metricsFenceRetries++;
            this.metricsFenceBackoffMs += delayMs;
          },
        },
      );
      const elapsed = performance.now() - fenceStart;
      this.metricsFenceTotalMs += elapsed;
      if (elapsed > this.metricsFenceMaxMs) this.metricsFenceMaxMs = elapsed;
      if (ok) {
        this.metricsFenceSucceeded++;
        reasonBucket.succeeded++;
        this.metricsQuarantinedCount++;
        this.metricsFenceOutcomes.committed++;
      } else if (outcomeKind === "casRejected") {
        this.metricsFenceOutcomes.casRejected++;
      } else {
        this.metricsFenceOutcomes.alreadyTerminal++;
      }
      return ok;
    } catch (err: any) {
      const elapsed = performance.now() - fenceStart;
      this.metricsFenceTotalMs += elapsed;
      if (elapsed > this.metricsFenceMaxMs) this.metricsFenceMaxMs = elapsed;
      this.metricsFenceFailed++;
      reasonBucket.failed++;
      const code = err?.code;
      if (
        code === PG_SQLSTATE.LOCK_NOT_AVAILABLE ||
        code === PG_SQLSTATE.SERIALIZATION_FAILURE ||
        code === PG_SQLSTATE.DEADLOCK_DETECTED
      ) {
        this.metricsFenceOutcomes.retryExhausted++;
      } else {
        this.metricsFenceOutcomes.failed++;
      }
      return false;
    }
  }

  // ==========================================================================
  // 4. ReleaseTicket (ARC-D2-01, PERF-D2-01, SAF-D2-01)
  // ==========================================================================
  async releaseTicket(call: any, peer: AuthenticatedPeer): Promise<any> {
    return await this.withRpcTelemetry(async () => {
    PeerAuthorizer.assertRolePermission(peer, "ReleaseTicket");
    const req = call.request || call;

    if (!req.ticket_id) {
      const err = new Error("INVALID_ARGUMENT: ticket_id is mandatory for ReleaseTicket");
      (err as any).code = 3;
      throw err;
    }

    return await this.executeWithRetry("ReleaseTicket", "unknown", async (client) => {
      // Non-locking pre-read of ticket to determine epoch and budget window
      const preRes = await client.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, owner_identity, window_id, requested_amount
         FROM witness_tickets
         WHERE ticket_id = $1`,
        [req.ticket_id],
      );

      if (preRes.rows.length === 0) {
        const err = new Error(`NOT_FOUND: Ticket ${req.ticket_id} does not exist`);
        (err as any).code = 5;
        throw err;
      }

      const preTicket = preRes.rows[0];
      PeerAuthorizer.assertTicketOwnership(peer, preTicket.owner_identity);

      if (preTicket.state === "COMMITTED") {
        const err = new Error("ALREADY_EXISTS: Ticket is already COMMITTED; cannot release committed authorization");
        (err as any).code = 6;
        throw err;
      }

      if (preTicket.state === "RELEASED") {
        return {
          success: true,
          previous_state: "TICKET_STATE_RELEASED",
          reasons: ["ALREADY_RELEASED"],
        };
      }

      if (preTicket.state !== "RESERVED") {
        const err = new Error(
          `FAILED_PRECONDITION: Cannot release ticket in non-reservable state ${preTicket.state}`,
        );
        (err as any).code = 9;
        throw err;
      }

      // PERF-D2-01: Direct budget window attribution from ticket, indexed audit log fallback
      let windowId = preTicket.window_id;
      let requestedAmt = String(preTicket.requested_amount || "0");
      if (!windowId) {
        const auditRes = await client.query(
          `SELECT details FROM witness_audit_log WHERE ticket_id = $1 AND action = 'ReserveTicket' ORDER BY log_id DESC LIMIT 1`,
          [req.ticket_id],
        );
        if (auditRes.rows.length > 0 && auditRes.rows[0].details) {
          windowId = auditRes.rows[0].details.windowId || null;
          requestedAmt = String(auditRes.rows[0].details.requestedAmt || "0");
        }
      }

      await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

      // Step 1 (Rank 1 Lock): Acquire Level 1 Lock on witness_epochs
      await client.query(
        `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR SHARE`,
        [preTicket.epoch_id],
      );

      // Step 2 (Rank 2 Lock): Acquire Level 2 Lock on witness_tickets BEFORE accumulators
      const ticketRes = await client.query(
        `SELECT ticket_id, authorization_id, state, window_id, requested_amount
         FROM witness_tickets
         WHERE ticket_id = $1
         FOR UPDATE NOWAIT`,
        [req.ticket_id],
      );

      if (ticketRes.rows.length === 0) {
        await client.query("ROLLBACK");
        const err = new Error(`NOT_FOUND: Ticket ${req.ticket_id} does not exist`);
        (err as any).code = 5;
        throw err;
      }

      const ticket = ticketRes.rows[0];

      if (ticket.state === "COMMITTED") {
        await client.query("ROLLBACK");
        const err = new Error("ALREADY_EXISTS: Ticket is already COMMITTED; cannot release committed authorization");
        (err as any).code = 6;
        throw err;
      }

      if (ticket.state === "RELEASED") {
        await client.query("COMMIT");
        return {
          success: true,
          previous_state: "TICKET_STATE_RELEASED",
          reasons: ["ALREADY_RELEASED"],
        };
      }

      if (ticket.state !== "RESERVED") {
        await client.query("ROLLBACK");
        const err = new Error(
          `FAILED_PRECONDITION: Cannot release ticket in non-reservable state ${ticket.state}`,
        );
        (err as any).code = 9;
        throw err;
      }

      // Step 3 (Rank 4 Lock): Budget Refund on witness_accumulators using locked ticket attribution
      const effectiveWindowId = ticket.window_id || windowId;
      const effectiveRequestedAmt = ticket.requested_amount ? String(ticket.requested_amount) : requestedAmt;

      if (effectiveWindowId && BigInt(effectiveRequestedAmt || "0") > 0n) {
        if (this.accumulatorLockTimeoutMs > 0) {
          await client.query(`SET LOCAL lock_timeout = '${this.accumulatorLockTimeoutMs}ms'`);
        }
        await client.query(
          this.accumulatorLockTimeoutMs > 0
            ? `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`
            : `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
          [effectiveWindowId],
        );
        if (this.accumulatorLockTimeoutMs > 0) {
          await client.query(`SET LOCAL lock_timeout = '2500ms'`);
        }
        await client.query(
          `UPDATE witness_accumulators 
           SET held_amount = held_amount - $1 
           WHERE window_id = $2`,
          [effectiveRequestedAmt, effectiveWindowId],
        );
      }

      const dbTimeRes = await client.query(
        `SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now`,
      );
      const now = Number(dbTimeRes.rows[0].db_now);
      await client.query(
        `UPDATE witness_tickets 
         SET state = 'RELEASED', updated_at_seconds = $1 
         WHERE ticket_id = $2`,
        [now, req.ticket_id],
      );

      await client.query(
        `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
         VALUES ($1, $2, 'ReleaseTicket', $3, 'RELEASED', $4, $5)`,
        [req.ticket_id, ticket.authorization_id, ticket.state, peer.identity, JSON.stringify({ reason: req.reason })],
      );

      await client.query("COMMIT");

      return {
        success: true,
        previous_state: `TICKET_STATE_${ticket.state}`,
        reasons: ["TICKET_VOLUNTARILY_RELEASED"],
      };
    }, 10, {
      acquirePermit: () => this.admissionController.acquireRecoveryPermit("ReleaseTicket"),
    });
    });
  }

  // ==========================================================================
  // 5. ReconcileTicket
  // ==========================================================================
  async reconcileTicket(call: any, peer: AuthenticatedPeer): Promise<any> {
    return await this.withRpcTelemetry(async () => {
    PeerAuthorizer.assertRolePermission(peer, "ReconcileTicket");
    const req = call.request || call;

    const releaseReconcilePermit = await this.admissionController.acquireRecoveryPermit("ReconcileTicket");
    let client: pg.PoolClient;
    try {
      client = await this.pool.connect();
      try {
        const ticketRes = await client.query(
        `SELECT ticket_id, authorization_id, state, owner_identity, sequence_number
         FROM witness_tickets
         WHERE ticket_id = $1 OR authorization_id = $2`,
        [req.ticket_id, req.authorization_id],
      );

      if (ticketRes.rows.length === 0) {
        const err = new Error("NOT_FOUND: Ticket not found for reconciliation");
        (err as any).code = 5;
        throw err;
      }

      const ticket = ticketRes.rows[0];
      PeerAuthorizer.assertTicketOwnership(peer, ticket.owner_identity);

      // Check if receipt exists
      const receiptRes = await client.query(
        `SELECT receipt_json FROM witness_receipts WHERE ticket_id = $1`,
        [ticket.ticket_id],
      );

      let receipt = null;
      if (receiptRes.rows.length > 0) {
        receipt = JSON.parse(receiptRes.rows[0].receipt_json);
      }

      return {
        ticket_id: ticket.ticket_id,
        state: `TICKET_STATE_${ticket.state}`,
        receipt,
        reasons: ["RECONCILIATION_QUERY_SUCCESSFUL"],
      };
    } finally {
      client.release();
    }
    } finally {
      releaseReconcilePermit();
    }
    });
  }

  // ==========================================================================
  // 6. ListUnfinalizedTickets
  // ==========================================================================
  async listUnfinalizedTickets(call: any, peer: AuthenticatedPeer): Promise<any> {
    return await this.withRpcTelemetry(async () => {
    PeerAuthorizer.assertRolePermission(peer, "ListUnfinalizedTickets");
    const req = call.request || call;

    const limit = Math.min(Number(req.limit || 100), 500);
    const cursorTime = Number(req.cursor_created_at_seconds || 0);
    const cursorId = req.cursor_ticket_id || "";

    const client = await this.pool.connect();
    try {
      const res = await client.query(
        `SELECT ticket_id, authorization_id, epoch_id, binding_digest, state,
                created_at_seconds, expires_at_seconds, owner_identity
         FROM witness_tickets
         WHERE state IN ('RESERVED', 'COMMITTING_SIGNING_PENDING', 'QUARANTINED_UNCONFIRMED')
           AND (created_at_seconds > $1 OR (created_at_seconds = $1 AND ticket_id > $2))
         ORDER BY created_at_seconds ASC, ticket_id ASC
         LIMIT $3`,
        [cursorTime, cursorId, limit + 1],
      );

      const hasMore = res.rows.length > limit;
      const rows = res.rows.slice(0, limit);

      const tickets = rows.map((r) => ({
        ticket_id: r.ticket_id,
        authorization_id: r.authorization_id,
        epoch_id: r.epoch_id,
        binding_digest: r.binding_digest,
        state: `TICKET_STATE_${r.state}`,
        reserved_at_seconds: Number(r.created_at_seconds),
        expires_at_seconds: Number(r.expires_at_seconds),
        owner_identity: r.owner_identity,
      }));

      const last = rows[rows.length - 1];
      return {
        tickets,
        next_cursor_created_at_seconds: last ? Number(last.created_at_seconds) : 0,
        next_cursor_ticket_id: last ? last.ticket_id : "",
        has_more: hasMore,
      };
    } finally {
      client.release();
    }
    });
  }

  // ==========================================================================
  // Startup & Periodic Outbox Lease Sweeper (clock_timestamp() authoritative)
  // ==========================================================================
  private sweeperTimer: ReturnType<typeof setTimeout> | null = null;
  private sweeperStopped = true;
  private sweeperInFlight: Promise<void> | null = null;

  async startupOutboxReconciliationSweep(): Promise<{ reconciledCount: number; fencedCount: number }> {
    let reconciledCount = 0;
    let fencedCount = 0;

    let unfinalizedRows: any[];
    const releaseStartupPermit = await this.admissionController.acquireRecoveryPermit("StartupReconciliation");
    try {
      const client = await this.pool.connect();
      try {
        const unfinalized = await client.query(
          `SELECT intent_id, ticket_id, epoch_id, sequence_number, fencing_generation, lease_expires_at_seconds,
                  EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now
           FROM witness_signing_outbox
           WHERE status IN ('PENDING', 'SIGNING')
           ORDER BY epoch_id ASC, sequence_number ASC`,
        );
        unfinalizedRows = unfinalized.rows;
      } finally {
        client.release();
      }
    } finally {
      releaseStartupPermit();
    }

    for (const row of unfinalizedRows) {
      if (Number(row.db_now) > Number(row.lease_expires_at_seconds)) {
        const success = await this.executeTerminalFencing(
          row.epoch_id,
          String(row.sequence_number),
          Number(row.fencing_generation),
          row.ticket_id,
          "STARTUP_OUTBOX_RECONCILIATION_SWEEP",
          "startupOutboxReconciliation",
        );
        if (success) fencedCount++;
      } else {
        reconciledCount++;
      }
    }

    return { reconciledCount, fencedCount };
  }

  async sweepExpiredOutboxLeases(limit = 100): Promise<{ scannedCount: number; fencedCount: number }> {
    const swpStart = performance.now();
    this.metricsSweeperRuns++;
    let fencedCount = 0;
    let rows: any[];
    const releaseSweeperPermit = await this.admissionController.acquireRecoveryPermit("SweeperScan");
    try {
      const { client } = await this.connectWithTiming("SweeperScan");
      try {
        const res = await client.query(
          `SELECT intent_id, ticket_id, epoch_id, sequence_number, fencing_generation
           FROM witness_signing_outbox
           WHERE status IN ('PENDING', 'SIGNING')
             AND lease_expires_at_seconds < EXTRACT(EPOCH FROM clock_timestamp())::BIGINT
           ORDER BY epoch_id ASC, sequence_number ASC
           LIMIT $1`,
          [limit],
        );
        rows = res.rows;
      } finally {
        client.release();
      }
    } finally {
      releaseSweeperPermit();
    }

    for (const row of rows) {
      this.metricsSweeperAttempts++;
      const fenced = await this.executeTerminalFencing(
        row.epoch_id,
        String(row.sequence_number),
        Number(row.fencing_generation),
        row.ticket_id,
        "PERIODIC_LEASE_SWEEPER",
        "periodicLeaseSweeper",
      );
      if (fenced) {
        fencedCount++;
        this.metricsSweeperFencedCount++;
      } else {
        this.metricsSweeperAlreadyResolved++;
      }
    }

    const swpElapsed = performance.now() - swpStart;
    this.metricsSweeperTotalMs += swpElapsed;
    if (swpElapsed > this.metricsSweeperMaxMs) this.metricsSweeperMaxMs = swpElapsed;

    return { scannedCount: rows.length, fencedCount };
  }

  startLeaseSweeper(baseIntervalMs = 1000, jitterMs = 1000): void {
    if (!this.sweeperStopped) return;
    this.sweeperStopped = false;

    const scheduleNext = () => {
      if (this.sweeperStopped) return;
      const delay = baseIntervalMs + Math.floor(Math.random() * (jitterMs + 1));
      this.sweeperTimer = setTimeout(() => {
        if (this.sweeperStopped) return;
        this.sweeperInFlight = this.sweepExpiredOutboxLeases()
          .catch(() => {})
          .then(() => {})
          .finally(() => {
            this.sweeperInFlight = null;
            scheduleNext();
          });
      }, delay);
      if (typeof this.sweeperTimer.unref === "function") {
        this.sweeperTimer.unref();
      }
    };

    scheduleNext();
  }

  async stopLeaseSweeper(): Promise<void> {
    this.sweeperStopped = true;
    if (this.sweeperTimer) {
      clearTimeout(this.sweeperTimer);
      this.sweeperTimer = null;
    }
    if (this.sweeperInFlight) {
      await this.sweeperInFlight;
    }
  }
}
