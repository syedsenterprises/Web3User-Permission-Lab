/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: Core gRPC Witness Service Implementation
 *
 * Implements the 6 RPC handlers with strict ACID guarantees, global Level 1 epoch row locking,
 * monotonic fencing generations, out-of-order sequence resolution, recursive hash chaining,
 * and fail-closed budget conservation.
 */

import { createHash, createPublicKey, randomUUID, verify as verifyEd25519 } from "node:crypto";
import type pg from "pg";
import { LocalEpochCircuitBreaker } from "./circuit-breaker.js";
import { IdempotencyFingerprinter } from "./idempotency.js";
import { PeerAuthorizer, type AuthenticatedPeer } from "./auth.js";
import { PostgresConnectionDisposalAdapter } from "./disposal-adapter.js";
import type { WitnessSigner, ReceiptPreimageData } from "./signing.js";
import { formatCanonicalPreimage, normalizeBudgetWindowType } from "./signing.js";
import { computeCanonicalWindowId, parseAndValidatePolicyDefinition } from "./state-machine.js";
import {
  ConsensusCoordinator,
  ConsensusProposalFailedError,
  ConsensusProposalIndeterminateError,
} from "./consensus-coordinator.js";
import type { TicketCommitPayload } from "./state-machine-types.js";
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
export const MAX_RESERVATION_TTL_SECONDS = 300;
export const RECOVERY_CLOCK_SKEW_BUFFER_SECONDS = 60;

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
  /**
   * BLK-05 Phase 3B-1 (Decision 2): Explicit opt-in to enforce authoritative witness_policies
   * in PG-only mode. Defaults to false to preserve BLK-02 default compatibility.
   */
  enableStrictAuthoritativePolicyInPgOnly?: boolean;
  clusterId?: string;
  /**
   * BLK-05 Phase 3B-2D: Consensus mode. Defaults to "pg-only" to preserve BLK-02 behavior.
   */
  consensusMode?: "pg-only" | "etcd-consensus";
  /**
   * Required when consensusMode === "etcd-consensus".
   */
  consensusCoordinator?: ConsensusCoordinator;
  /**
   * Outbox lease TTL in seconds for etcd-consensus mode (enforced >= 30s, default 30s).
   */
  etcdConsensusLeaseTtlSeconds?: number;
}

function parseOutboxPreimage(rawPreimage: string): Record<string, any> {
  if (typeof rawPreimage !== "string" || rawPreimage.length === 0) {
    throw new Error("Empty outbox preimage");
  }
  const canonicalPrefix = "web3user-witness-receipt-v1\n";
  if (!rawPreimage.startsWith(canonicalPrefix)) {
    return JSON.parse(rawPreimage);
  }
  const fields = new Map<string, string>();
  const buf = Buffer.from(rawPreimage, "utf8");
  let offset = Buffer.byteLength(canonicalPrefix, "utf8");
  while (offset < buf.length) {
    const colon1 = buf.indexOf(0x3a, offset); // ':'
    if (colon1 <= offset) throw new Error("Malformed canonical preimage field name");
    const name = buf.subarray(offset, colon1).toString("utf8");
    const colon2 = buf.indexOf(0x3a, colon1 + 1);
    if (colon2 <= colon1 + 1) throw new Error("Malformed canonical preimage field length");
    const lenStr = buf.subarray(colon1 + 1, colon2).toString("utf8");
    if (!/^\d+$/.test(lenStr)) throw new Error("Invalid canonical preimage byte length");
    const byteLen = Number(lenStr);
    const valStart = colon2 + 1;
    const valEnd = valStart + byteLen;
    if (valEnd >= buf.length || buf[valEnd] !== 0x0a) {
      throw new Error("Truncated canonical preimage field");
    }
    fields.set(name, buf.subarray(valStart, valEnd).toString("utf8"));
    offset = valEnd + 1;
  }
  const rawWin = fields.get("budget.windows") ?? "";
  const budget_windows = rawWin.length === 0
    ? []
    : rawWin.split(";").map((entry) => {
        const parts = entry.split(":");
        if (parts.length !== 3) throw new Error("Malformed canonical preimage budget window");
        return {
          window_type: parts[0],
          window_start_seconds: Number(parts[1]),
          cumulative_spent_after: parts[2],
        };
      });
  return {
    version: Number(fields.get("witness.version")),
    witness_id: fields.get("witness.witnessId"),
    epoch_id: fields.get("witness.epochId"),
    sequence_number: fields.get("witness.sequenceNumber"),
    ticket_id: fields.get("ticket.ticketId"),
    authorization_id: fields.get("artifact.authorizationId"),
    binding_digest: fields.get("artifact.bindingDigest"),
    policy_id: fields.get("policy.policyId"),
    policy_revision: Number(fields.get("policy.policyRevision")),
    debited_amount: fields.get("budget.debitedAmount"),
    budget_windows,
    committed_at_seconds: Number(fields.get("witness.committedAtSeconds")),
  };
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
  private enableStrictAuthoritativePolicyInPgOnly: boolean;
  private clusterId: string;
  private consensusMode: "pg-only" | "etcd-consensus";
  private consensusCoordinator: ConsensusCoordinator | null;
  private etcdConsensusLeaseTtlSeconds: number;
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
  private cachedHasCanonicalAccumulatorCols: boolean | null = null;

  private async hasCanonicalAccumulatorCols(client: pg.PoolClient): Promise<boolean> {
    if (this.cachedHasCanonicalAccumulatorCols !== null) {
      return this.cachedHasCanonicalAccumulatorCols;
    }
    const res = await client.query(
      `SELECT COUNT(*)::int AS cnt
       FROM information_schema.columns
       WHERE table_schema = current_schema()
         AND table_name = 'witness_accumulators'
         AND column_name IN ('cluster_id', 'policy_id', 'policy_revision')`,
    );
    this.cachedHasCanonicalAccumulatorCols = Number(res.rows[0]?.cnt ?? 0) === 3;
    return this.cachedHasCanonicalAccumulatorCols;
  }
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
    this.enableStrictAuthoritativePolicyInPgOnly = Boolean(
      config.enableStrictAuthoritativePolicyInPgOnly,
    );
    this.clusterId = config.clusterId ?? "default-cluster";
    this.consensusMode = config.consensusMode ?? "pg-only";
    if (this.consensusMode === "etcd-consensus") {
      if (config.deferActiveLeaseSuccessorFencing) {
        throw new Error(
          "deferActiveLeaseSuccessorFencing cannot be enabled when consensusMode is 'etcd-consensus'",
        );
      }
      if (!config.consensusCoordinator) {
        throw new Error("consensusCoordinator is required when consensusMode is 'etcd-consensus'");
      }
      this.consensusCoordinator = config.consensusCoordinator;
      this.etcdConsensusLeaseTtlSeconds = Math.max(
        30,
        Math.floor(config.etcdConsensusLeaseTtlSeconds ?? 30),
      );
    } else {
      this.consensusCoordinator = null;
      this.etcdConsensusLeaseTtlSeconds = 30;
    }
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

      // 2. Authoritative policy resolution (Rank 1) + Ticket insertion (Rank 2) BEFORE Budget Accumulator lock (Rank 4)
      let requestedAmt = "0";
      let windowId: string | null = null;
      let resolvedMaxLimit = "1000000000";
      let resolvedPolicyRev: number | null = req.policy_revision || null;
      let normalizedWinType: string | null = null;
      let winStartSec = 0;
      let canonicalColsPresent = false;
      let resolvedPolicyIdForAcc = req.policy_id ? String(validatedPolicyId).trim() : "default";
      let resolvedPolicyRevForAcc = req.policy_revision ? Number(req.policy_revision) : 1;

      if (req.budget_windows && req.budget_windows.length > 1) {
        await client.query("ROLLBACK");
        const err = new Error("INVALID_ARGUMENT: Only one budget_window per ticket is supported");
        (err as any).code = 3;
        throw err;
      }

      if (req.budget_windows && req.budget_windows.length > 0) {
        const bw = req.budget_windows[0];
        requestedAmt = String(bw.requested_amount || "0");
        if (BigInt(requestedAmt) <= 0n) {
          await client.query("ROLLBACK");
          const err = new Error("INVALID_ARGUMENT: Budgeted ticket requested_amount must be > 0");
          (err as any).code = 3;
          throw err;
        }
        winStartSec = Number(bw.window_start_seconds);

        if (this.enableStrictAuthoritativePolicyInPgOnly || this.consensusMode === "etcd-consensus") {
          const normType = normalizeBudgetWindowType(bw.window_type);
          normalizedWinType = normType;
          const pId = req.policy_id ? String(validatedPolicyId).trim() : "";
          if (!pId) {
            await client.query("ROLLBACK");
            const err = new Error("INVALID_ARGUMENT: policy_id is required when strict authoritative policy is enabled");
            (err as any).code = 3;
            throw err;
          }
          const reqRev = Number(req.policy_revision);
          if (
            req.policy_revision === undefined ||
            req.policy_revision === null ||
            !Number.isSafeInteger(reqRev) ||
            reqRev < 1
          ) {
            await client.query("ROLLBACK");
            const err = new Error("INVALID_ARGUMENT: positive integer policy_revision is required when strict authoritative policy is enabled");
            (err as any).code = 3;
            throw err;
          }
          const polRes = await client.query(
            `SELECT revision, policy_hash, definition_json
             FROM witness_policies
             WHERE cluster_id = $1 AND policy_id = $2
             ORDER BY revision DESC
             LIMIT 1
             FOR SHARE`,
            [this.clusterId, pId],
          );
          if (polRes.rows.length === 0) {
            await client.query("ROLLBACK");
            const err = new Error(`FAILED_PRECONDITION: Authoritative policy '${pId}' not found in witness_policies`);
            (err as any).code = 9;
            throw err;
          }
          const activeRev = Number(polRes.rows[0].revision);
          if (reqRev !== activeRev) {
            await client.query("ROLLBACK");
            const err = new Error(
              `FAILED_PRECONDITION: Policy '${pId}' revision mismatch: requested ${reqRev}, active is ${activeRev}`,
            );
            (err as any).code = 9;
            throw err;
          }
          const defJsonStr =
            typeof polRes.rows[0].definition_json === "string"
              ? polRes.rows[0].definition_json
              : JSON.stringify(polRes.rows[0].definition_json);
          let parsedDef;
          try {
            parsedDef = parseAndValidatePolicyDefinition(
              pId,
              activeRev,
              defJsonStr,
              String(polRes.rows[0].policy_hash),
            );
          } catch (valErr) {
            await client.query("ROLLBACK");
            const err = new Error(
              `FAILED_PRECONDITION: Malformed authoritative policy '${pId}' rev ${activeRev}: ${valErr instanceof Error ? valErr.message : String(valErr)}`,
            );
            (err as any).code = 9;
            throw err;
          }
          const authLimit = parsedDef.windowLimits.get(normType);
          if (authLimit === undefined) {
            await client.query("ROLLBACK");
            const err = new Error(`FAILED_PRECONDITION: Policy '${pId}' rev ${activeRev} does not define limit for ${normType}`);
            (err as any).code = 9;
            throw err;
          }
          resolvedPolicyRev = activeRev;
          resolvedPolicyIdForAcc = pId;
          resolvedPolicyRevForAcc = activeRev;
          resolvedMaxLimit = authLimit.toString();
          windowId = computeCanonicalWindowId(this.clusterId, pId, normType, winStartSec);
          canonicalColsPresent = true;
        } else {
          canonicalColsPresent = await this.hasCanonicalAccumulatorCols(client);
          if (canonicalColsPresent) {
            const normType = normalizeBudgetWindowType(bw.window_type);
            normalizedWinType = normType;
            const otherPolicyRes = await client.query(
              `SELECT 1 FROM witness_accumulators WHERE cluster_id = $1 AND policy_id <> $2 LIMIT 1`,
              [this.clusterId, resolvedPolicyIdForAcc],
            );
            if (otherPolicyRes.rows.length > 0) {
              await client.query("ROLLBACK");
              const err = new Error(
                `FAILED_PRECONDITION: MULTI_POLICY_REQUIRES_STRICT_AUTHORITATIVE_POLICY: Multiple policy IDs detected in cluster '${this.clusterId}'; enableStrictAuthoritativePolicyInPgOnly=true is required for multi-policy authorization`,
              );
              (err as any).code = 9;
              throw err;
            }
            windowId = computeCanonicalWindowId(
              this.clusterId,
              resolvedPolicyIdForAcc,
              normType,
              winStartSec,
            );
          } else {
            windowId = `${bw.window_type}_${bw.window_start_seconds}`;
          }
          resolvedMaxLimit = String(bw.max_cumulative_amount || "1000000000");
        }
      }

      // Rank 2: Insert fresh ticket into witness_tickets using authoritative PostgreSQL clock_timestamp()
      const ticketId = randomUUID();
      let ttl = 300;
      if (req.lease_ttl_seconds !== undefined && req.lease_ttl_seconds !== null && req.lease_ttl_seconds !== "") {
        const parsedTtl = Number(req.lease_ttl_seconds);
        if (!Number.isSafeInteger(parsedTtl) || parsedTtl <= 0 || parsedTtl > MAX_RESERVATION_TTL_SECONDS) {
          await client.query("ROLLBACK");
          const ttlErr = new Error(
            `INVALID_ARGUMENT: lease_ttl_seconds must be an integer between 1 and ${MAX_RESERVATION_TTL_SECONDS}`,
          );
          (ttlErr as any).code = 3;
          throw ttlErr;
        }
        ttl = parsedTtl;
      }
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
          resolvedPolicyRev,
          windowId,
          requestedAmt,
        ],
      );

      // Rank 4: Budget window validation & reservation (Level 3 Lock on witness_accumulators)
      if (req.budget_windows && req.budget_windows.length > 0 && windowId) {
        const bw = req.budget_windows[0];

        if (canonicalColsPresent) {
          await client.query(
            `INSERT INTO witness_accumulators (
               window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit
             ) VALUES ($1, $2, $3, $4, $5, $6, 0, 0, $7)
             ON CONFLICT DO NOTHING`,
            [
              windowId,
              this.clusterId,
              resolvedPolicyIdForAcc,
              resolvedPolicyRevForAcc,
              normalizedWinType,
              winStartSec,
              resolvedMaxLimit,
            ],
          );
        } else {
          await client.query(
            `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
             VALUES ($1, $2, $3, 0, 0, $4)
             ON CONFLICT (window_id) DO NOTHING`,
            [windowId, String(bw.window_type), bw.window_start_seconds, resolvedMaxLimit],
          );
        }

        // Lock accumulator row (NOWAIT by default, or bounded SET LOCAL lock_timeout in P7.3B)
        if (this.accumulatorLockTimeoutMs > 0) {
          await client.query(`SET LOCAL lock_timeout = '${this.accumulatorLockTimeoutMs}ms'`);
        }
        const fenceColRes = await client.query(
          `SELECT 1 FROM information_schema.columns
           WHERE table_schema = current_schema()
             AND table_name = 'witness_accumulators'
             AND column_name = 'recovery_fenced'
           LIMIT 1`,
        );
        const hasFenceCols = (fenceColRes.rowCount ?? 0) > 0;
        const fenceSelectCols = hasFenceCols
          ? `, recovery_fenced, recovery_hold_until_seconds, operator_reconciled, quarantine_detail_status`
          : ``;
        const accRes = await client.query(
          canonicalColsPresent
            ? this.accumulatorLockTimeoutMs > 0
              ? `SELECT window_id, current_amount, held_amount, max_limit, quarantined_amount${fenceSelectCols}
                 FROM witness_accumulators
                 WHERE cluster_id = $1 AND policy_id = $2 AND window_type = $3 AND window_start = $4
                 FOR UPDATE`
              : `SELECT window_id, current_amount, held_amount, max_limit, quarantined_amount${fenceSelectCols}
                 FROM witness_accumulators
                 WHERE cluster_id = $1 AND policy_id = $2 AND window_type = $3 AND window_start = $4
                 FOR UPDATE NOWAIT`
            : this.accumulatorLockTimeoutMs > 0
              ? `SELECT window_id, current_amount, held_amount, max_limit, quarantined_amount${fenceSelectCols}
                 FROM witness_accumulators
                 WHERE window_id = $1
                 FOR UPDATE`
              : `SELECT window_id, current_amount, held_amount, max_limit, quarantined_amount${fenceSelectCols}
                 FROM witness_accumulators
                 WHERE window_id = $1
                 FOR UPDATE NOWAIT`,
          canonicalColsPresent
            ? [this.clusterId, resolvedPolicyIdForAcc, normalizedWinType, winStartSec]
            : [windowId],
        );
        if (this.accumulatorLockTimeoutMs > 0) {
          await client.query(`SET LOCAL lock_timeout = '2500ms'`);
        }

        const acc = accRes.rows[0];
        const lockedWindowId = String(acc.window_id);
        if (hasFenceCols && acc.recovery_fenced) {
          const holdUntil = Number(acc.recovery_hold_until_seconds ?? 0);
          const reconciled = Boolean(acc.operator_reconciled);
          if (!reconciled || now < holdUntil) {
            await client.query("ROLLBACK");
            const fenceErr = new Error(
              `UNAVAILABLE: WINDOW_RECOVERY_HOLD_UNCERTAIN: Window '${lockedWindowId}' is fenced until ${holdUntil} (db_now=${now})`,
            );
            (fenceErr as any).code = 14;
            (fenceErr as any).retryAfterMs = Math.max(1000, (holdUntil - now) * 1000);
            throw fenceErr;
          }
        }
        const cur = BigInt(acc.current_amount);
        const held = BigInt(acc.held_amount);
        const max = BigInt(acc.max_limit);
        const quar = BigInt(acc.quarantined_amount ?? 0);
        const reqBig = BigInt(requestedAmt);

        if (quar > 0n) {
          await client.query("ROLLBACK");
          const err = new Error(
            `FAILED_PRECONDITION: WINDOW_QUARANTINED_LEGACY_COMMITTED_TICKET: Window '${lockedWindowId}' has ${quar.toString()} quarantined_amount awaiting operator reconciliation`,
          );
          (err as any).code = 9;
          throw err;
        }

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
          [requestedAmt, lockedWindowId],
        );

        // B-1.1: Reconcile ticket.window_id if Rank 4 matched a legacy migrated accumulator row
        if (lockedWindowId !== windowId) {
          await client.query(
            `UPDATE witness_tickets
             SET window_id = $1
             WHERE ticket_id = $2`,
            [lockedWindowId, ticketId],
          );
          windowId = lockedWindowId;
        }
      }

      // Rank 5: Audit Log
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
        if (this.consensusMode === "etcd-consensus" && outboxRow) {
          const proposalOutcome =
            await this.consensusCoordinator!.inspectOrFencePendingTicketProposal({
              epochId: preTicket.epoch_id,
              ticketId: req.ticket_id,
              allocatedSeq: String(outboxRow.sequence_number),
            });

          if (proposalOutcome === "CONFIRMED_COMMITTED") {
            const cached = this.pendingActiveLeaseCommits.get(req.ticket_id);
            const signingEvidence =
              cached && cached.allocatedSeq === String(outboxRow.sequence_number)
                ? {
                    signatureHex: String(cached.finalReceipt.signature),
                    fencingGeneration: cached.signedGen,
                  }
                : undefined;
            try {
              const recovered = await this.finalizeCommittedTicketFromRecovery({
                epochId: preTicket.epoch_id,
                ticketId: req.ticket_id,
                allocatedSeq: String(outboxRow.sequence_number),
                expectedFencingGen: Number(outboxRow.fencing_generation),
                peerIdentity: peer.identity,
                signingEvidence,
              });
              return {
                decision: "DECISION_ALLOW",
                receipt: recovered.receipt,
                reasons: ["RECOVERED_COMMITTED_TICKET"],
                already_committed: true,
              };
            } catch (recErr: any) {
              if ((recErr as any).code === undefined) {
                (recErr as any).code = 9;
              }
              throw recErr;
            }
          }

          if (proposalOutcome === "CONFIRMED_FAILED") {
            await this.executeTerminalFencing(
              preTicket.epoch_id,
              String(outboxRow.sequence_number),
              Number(outboxRow.fencing_generation),
              req.ticket_id,
              "ETCD_CONFIRMED_FAILED_ON_RETRY",
              "phase3TransactionFailure",
            );
            const failErr = new Error(
              `FAILED_PRECONDITION: Ticket ${req.ticket_id} consensus proposal was fenced as CONFIRMED_FAILED`,
            );
            (failErr as any).code = 9;
            throw failErr;
          }

          const indetErr = new Error(
            `UNAVAILABLE: Ticket ${req.ticket_id} consensus outcome is INDETERMINATE under sequence ${preTicket.sequence_number}`,
          );
          (indetErr as any).code = 14;
          (indetErr as any).retryAfterMs = 250;
          throw indetErr;
        }

        if (
          this.consensusMode === "pg-only" &&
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
            const parsedPreimage = parseOutboxPreimage(outboxRow.preimage);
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
    if (resumeState && this.consensusMode === "pg-only") {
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

      const effectiveLeaseTtl =
        this.consensusMode === "etcd-consensus"
          ? this.etcdConsensusLeaseTtlSeconds
          : OUTBOX_LEASE_TTL_SECONDS;
      const leaseExpiresAt = now + effectiveLeaseTtl;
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

    // PHASE 3: Consensus Commit (if etcd-consensus) + Receipt Finalization & Recursive Hash-Chain Advancement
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
      policyId: preimageData.policy_id || "default-policy",
      policyRevision: Number(preimageData.policy_revision ?? 1),
      debitedAmount: requestedAmt,
      budgetWindows: (preimageData.budget_windows || []).map((bw: any) => ({
        windowType: normalizeBudgetWindowType(bw.window_type ?? bw.windowType),
        windowStart: Number(bw.window_start_seconds ?? bw.windowStart ?? 0),
        cumulativeSpentAfter: String(bw.cumulative_spent_after ?? bw.cumulativeSpentAfter ?? "0"),
      })),
      committedAtSeconds: nowCommitted,
    };

    if (this.consensusMode === "etcd-consensus") {
      try {
        // PHASE 2.5: Persist durable signing evidence atomically before etcd proposal
        const signerPubHex = this.signer.getPublicKeyHex().toLowerCase();
        const signerKeyId =
          typeof (this.signer as any).getKeyId === "function"
            ? String((this.signer as any).getKeyId())
            : this.signer.getWitnessId();
        const persistEvRes = await this.pool.query(
          `UPDATE witness_signing_outbox
           SET signature_hex = $1,
               signer_key_id = $2,
               signer_public_key_hex = $3,
               signing_generation = $4,
               status = 'SIGNING',
               lease_expires_at_seconds = EXTRACT(EPOCH FROM clock_timestamp())::BIGINT + $5,
               updated_at_seconds = EXTRACT(EPOCH FROM clock_timestamp())::BIGINT
           WHERE epoch_id = $6
             AND sequence_number = $7
             AND fencing_generation = $8
             AND status = 'PENDING'
             AND signature_hex IS NULL
           RETURNING lease_expires_at_seconds`,
          [
            signatureHex,
            signerKeyId,
            signerPubHex,
            signedGen,
            this.etcdConsensusLeaseTtlSeconds,
            epochId,
            allocatedSeq,
            signedGen,
          ],
        );
        if (persistEvRes.rowCount !== 1) {
          throw new StaleWorkerFencedError(
            `FENCED: Unable to persist Phase 2.5 signing evidence for (${epochId}, ${allocatedSeq}, gen=${signedGen})`,
          );
        }

        const res = await this.commitViaEtcdConsensus({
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
          preimageData,
          finalReceipt,
        });
        this.pendingActiveLeaseCommits.delete(req.ticket_id);
        return res;
      } catch (consensusErr: any) {
        if (consensusErr instanceof ConsensusProposalFailedError) {
          // Safe to terminally fence & release hold only with valid atomic etcd fence proof
          await this.executeTerminalFencing(
            epochId,
            allocatedSeq,
            signedGen,
            req.ticket_id,
            `ETCD_CONFIRMED_FAILED:${consensusErr.message.slice(0, 80)}`,
            "phase3TransactionFailure",
          );
        }
        // StaleWorkerFencedError, ConsensusProposalIndeterminateError, or post-etcd PG failure:
        // NEVER terminally fence or release held_amount!
        throw consensusErr;
      }
    }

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
      if (
        this.consensusMode === "pg-only" &&
        this.deferActiveLeaseSuccessorFencing &&
        phase3Err instanceof PredecessorActiveLeaseError
      ) {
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
        const accUpd = await phase3Client.query(
          `UPDATE witness_accumulators
           SET held_amount = held_amount - $1,
               current_amount = current_amount + $1
           WHERE window_id = $2`,
          [requestedAmt, windowId],
        );
        if (accUpd.rowCount !== 1) {
          await phase3Client.query("ROLLBACK");
          const err = new Error(
            `FAILED_PRECONDITION: Accumulator window '${windowId}' missing during CommitTicket settlement`,
          );
          (err as any).code = 9;
          throw err;
        }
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

  private async renewOutboxLeaseConditionally(
    epochId: string,
    allocatedSeq: string,
    expectedFencingGen: number,
    ttlSeconds: number,
  ): Promise<void> {
    const res = await this.pool.query(
      `UPDATE witness_signing_outbox
       SET lease_expires_at_seconds = EXTRACT(EPOCH FROM clock_timestamp())::BIGINT + $1,
           updated_at_seconds = EXTRACT(EPOCH FROM clock_timestamp())::BIGINT
       WHERE epoch_id = $2
         AND sequence_number = $3
         AND fencing_generation = $4
         AND status IN ('PENDING', 'SIGNING')
       RETURNING lease_expires_at_seconds`,
      [ttlSeconds, epochId, allocatedSeq, expectedFencingGen],
    );
    if (res.rowCount !== 1) {
      throw new StaleWorkerFencedError(
        `FENCED: Outbox lease expired or fencing_generation changed from ${expectedFencingGen} before etcd proposal`,
      );
    }
  }

  private async commitViaEtcdConsensus(params: {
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
    preimageData: ReceiptPreimageData;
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
      preimageData,
      finalReceipt,
    } = params;

    // 1. Conditional outbox lease renewal before etcd proposal
    await this.renewOutboxLeaseConditionally(
      epochId,
      allocatedSeq,
      signedGen,
      this.etcdConsensusLeaseTtlSeconds,
    );

    // 2. Resolve authoritative epochHeight and max_limit for the consensus payload
    const epochMeta = await this.pool.query(
      `SELECT epoch_height FROM witness_epochs WHERE epoch_id = $1`,
      [epochId],
    );
    if (epochMeta.rows.length === 0) {
      const err = new Error(`FAILED_PRECONDITION: Epoch '${epochId}' not found`);
      (err as any).code = 9;
      throw err;
    }
    const epochHeight = Number(epochMeta.rows[0].epoch_height);

    let authoritativeMaxLimit: bigint | undefined;
    if (windowId) {
      const accMeta = await this.pool.query(
        `SELECT max_limit FROM witness_accumulators WHERE window_id = $1`,
        [windowId],
      );
      if (accMeta.rows.length > 0) {
        authoritativeMaxLimit = BigInt(String(accMeta.rows[0].max_limit));
      }
    }

    const tcPayload: TicketCommitPayload = {
      ticketId,
      epochId,
      authorizationId,
      bindingDigest,
      policyId: preimageData.policy_id || "default-policy",
      policyRevision: Number(preimageData.policy_revision ?? 1),
      debitedAmount: BigInt(requestedAmt),
      budgetWindows: (preimageData.budget_windows || []).map((bw: any) => ({
        windowType: normalizeBudgetWindowType(bw.window_type ?? bw.windowType),
        windowStart: Number(bw.window_start_seconds ?? bw.windowStart ?? 0),
        cumulativeSpentAfter: BigInt(String(bw.cumulative_spent_after ?? bw.cumulativeSpentAfter ?? "0")),
        ...(authoritativeMaxLimit !== undefined ? { maxLimit: authoritativeMaxLimit } : {}),
      })),
    };

    const coordResult = await this.consensusCoordinator!.proposeAndCommit({
      epochId,
      epochHeight,
      raftTerm: 1n,
      commandType: "TICKET_COMMIT",
      proposalIdentityKey: `${ticketId}:${epochId}:${allocatedSeq}`,
      payload: tcPayload,
      committedAtSeconds: nowCommitted,
      expectedReceipt: {
        ticketId,
        authorizationId,
        bindingDigest,
        epochId,
        sequenceNumber: allocatedSeq,
      },
      onBeforePgCommit: async (phase3Client) => {
        await this.insertReceiptAndFinalizeTicketTx(phase3Client, {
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
          auditAction: "CommitTicket",
        });
      },
    });

    this.recordPartitionMetric(epochId, "commitsSucceeded");
    return {
      decision: "DECISION_ALLOW",
      receipt: finalReceipt,
      reasons: coordResult.duplicateDetected ? ["CACHED_IDEMPOTENT_REPLAY"] : ["AUTHORIZATION_COMMITTED"],
      already_committed: coordResult.duplicateDetected,
    };
  }

  private async insertReceiptAndFinalizeTicketTx(
    phase3Client: pg.PoolClient,
    params: {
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
      auditAction: string;
      skipReceiptInsert?: boolean;
    },
  ): Promise<void> {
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
      auditAction,
      skipReceiptInsert,
    } = params;

    // Lock epoch, ticket, and outbox inside SERIALIZABLE tx in canonical global lock order
    const epochLockRes = await phase3Client.query(
      `SELECT epoch_id, chain_head_hash FROM witness_epochs WHERE epoch_id = $1 FOR UPDATE NOWAIT`,
      [epochId],
    );
    if (epochLockRes.rows.length === 0) {
      throw new Error(`FAILED_PRECONDITION: Epoch '${epochId}' missing during PG finalization`);
    }
    const priorChainHead = epochLockRes.rows[0].chain_head_hash;

    const ticketRes = await phase3Client.query(
      `SELECT ticket_id, state FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
      [ticketId],
    );
    if (ticketRes.rows.length === 0) {
      throw new Error(`NOT_FOUND: Ticket '${ticketId}' missing during PG finalization`);
    }
    if (ticketRes.rows[0].state !== "COMMITTING_SIGNING_PENDING") {
      throw new Error(
        `FAILED_PRECONDITION: Ticket '${ticketId}' in invalid state '${ticketRes.rows[0].state}'`,
      );
    }

    const outboxRes = await phase3Client.query(
      `SELECT fencing_generation, status FROM witness_signing_outbox
       WHERE epoch_id = $1 AND sequence_number = $2 FOR UPDATE NOWAIT`,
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
        `FENCED: Outbox fencing_generation changed (expected ${signedGen}, got ${outboxRow.fencing_generation}, status ${outboxRow.status})`,
      );
    }

    let nextChainHead = priorChainHead;
    if (!skipReceiptInsert) {
      const receiptJson = JSON.stringify(finalReceipt);
      const receiptChainHash = this.sha256(`${priorChainHead}:${receiptJson}`);
      nextChainHead = receiptChainHash;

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

      await phase3Client.query(
        `UPDATE witness_epochs
         SET chain_head_hash = $1,
             last_sequence_number = $2,
             updated_at_seconds = $3
         WHERE epoch_id = $4`,
        [receiptChainHash, allocatedSeq, nowCommitted, epochId],
      );
    }

    if (windowId && BigInt(requestedAmt) > 0n) {
      const accUpd = await phase3Client.query(
        `UPDATE witness_accumulators
         SET held_amount = held_amount - $1
         WHERE window_id = $2`,
        [requestedAmt, windowId],
      );
      if (accUpd.rowCount !== 1) {
        throw new Error(
          `FAILED_PRECONDITION: Accumulator window '${windowId}' missing during held_amount settlement`,
        );
      }
    }

    await phase3Client.query(
      `UPDATE witness_tickets
       SET state = 'COMMITTED',
           updated_at_seconds = $1
       WHERE ticket_id = $2`,
      [nowCommitted, ticketId],
    );

    await phase3Client.query(
      `UPDATE witness_signing_outbox
       SET status = 'COMPLETED',
           updated_at_seconds = $1
       WHERE epoch_id = $2 AND sequence_number = $3 AND fencing_generation = $4`,
      [nowCommitted, epochId, allocatedSeq, signedGen],
    );

    await phase3Client.query(
      `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
       VALUES ($1, $2, $3, 'COMMITTING_SIGNING_PENDING', 'COMMITTED', $4, $5)`,
      [
        ticketId,
        authorizationId,
        auditAction,
        peerIdentity,
        JSON.stringify({ sequenceNumber: allocatedSeq, receiptChainHash: nextChainHead }),
      ],
    );
  }

  private verifyEd25519PreimageSignature(
    preimage: string,
    signatureHex: string,
    publicKeyHex: string,
  ): boolean {
    if (!/^[0-9a-fA-F]{128}$/.test(signatureHex) || !/^[0-9a-fA-F]{64}$/.test(publicKeyHex)) {
      return false;
    }
    try {
      const spki = Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"),
        Buffer.from(publicKeyHex, "hex"),
      ]);
      const pubKey = createPublicKey({ key: spki, format: "der", type: "spki" });
      return verifyEd25519(
        null,
        Buffer.from(preimage, "utf8"),
        pubKey,
        Buffer.from(signatureHex, "hex"),
      );
    } catch {
      return false;
    }
  }

  /**
   * Shared, deterministic, idempotent PostgreSQL finalization path for an already-committed
   * etcd TICKET_COMMIT proposal. Never double-debits current_amount and never marks COMMITTED
   * without verifiable signing evidence or an already-persisted valid receipt.
   */
  public async finalizeCommittedTicketFromRecovery(params: {
    epochId: string;
    ticketId: string;
    allocatedSeq: string;
    expectedFencingGen: number;
    peerIdentity: string;
    signingEvidence?: {
      signatureHex: string;
      fencingGeneration?: number;
      publicKeyHex?: string;
    };
  }): Promise<{ receipt: any; alreadyFinalized: boolean }> {
    const {
      epochId,
      ticketId,
      allocatedSeq,
      expectedFencingGen,
      peerIdentity,
      signingEvidence,
    } = params;

    if (this.consensusCoordinator) {
      await this.consensusCoordinator.reconcileCommittedEpoch(epochId);
    }

    return this.executeWithRetry(
      "FinalizeCommittedTicketRecovery",
      epochId,
      async (client) => {
        await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

        // 1. Validate committed consensus entry in witness_consensus_log
        const logRes = await client.query(
          `SELECT payload_type, payload
           FROM witness_consensus_log
           WHERE epoch_id = $1
             AND payload_type = 'TICKET_COMMIT'
             AND payload->>'ticketId' = $2
           LIMIT 1`,
          [epochId, ticketId],
        );
        if (logRes.rows.length === 0) {
          throw new Error(
            `FAILED_PRECONDITION: Committed TICKET_COMMIT entry missing in witness_consensus_log for (${epochId}, ${ticketId})`,
          );
        }

        // 2. Inspect ticket and outbox identity
        const tRes = await client.query(
          `SELECT ticket_id, authorization_id, binding_digest, epoch_id, state, sequence_number, window_id, requested_amount
           FROM witness_tickets
           WHERE ticket_id = $1
           FOR UPDATE NOWAIT`,
          [ticketId],
        );
        if (tRes.rows.length === 0) {
          throw new Error(`NOT_FOUND: Ticket '${ticketId}' missing during committed-ticket recovery`);
        }
        const tRow = tRes.rows[0];
        if (tRow.epoch_id !== epochId || String(tRow.sequence_number) !== String(allocatedSeq)) {
          throw new Error(
            `FAILED_PRECONDITION: Ticket '${ticketId}' identity mismatch during recovery`,
          );
        }

        const cPayload = logRes.rows[0].payload as {
          ticketId?: string;
          epochId?: string;
          authorizationId?: string;
          bindingDigest?: string;
        };
        if (
          cPayload.ticketId !== ticketId ||
          cPayload.epochId !== epochId ||
          cPayload.authorizationId !== tRow.authorization_id ||
          cPayload.bindingDigest !== tRow.binding_digest
        ) {
          throw new Error(
            `FAILED_PRECONDITION: Consensus entry identity mismatch against ticket '${ticketId}'`,
          );
        }

        // 3. Check existing durable receipt
        const rRes = await client.query(
          `SELECT authorization_id, binding_digest, epoch_id, sequence_number, signature, receipt_json
           FROM witness_receipts
           WHERE ticket_id = $1`,
          [ticketId],
        );

        if (rRes.rows.length > 0) {
          const rRow = rRes.rows[0];
          if (
            rRow.authorization_id !== tRow.authorization_id ||
            rRow.binding_digest !== tRow.binding_digest ||
            rRow.epoch_id !== epochId ||
            String(rRow.sequence_number) !== String(allocatedSeq)
          ) {
            throw new Error(
              `COMMITTED_TICKET_RECEIPT_CONFLICT: Existing receipt conflicts with ticket '${ticketId}'`,
            );
          }

          if (tRow.state === "COMMITTED") {
            await client.query("COMMIT");
            return { receipt: JSON.parse(rRow.receipt_json), alreadyFinalized: true };
          }

          const outboxRes = await client.query(
            `SELECT preimage, fencing_generation, window_id, requested_amount
             FROM witness_signing_outbox
             WHERE epoch_id = $1 AND sequence_number = $2
             FOR UPDATE NOWAIT`,
            [epochId, allocatedSeq],
          );
          const outboxRow = outboxRes.rows[0];
          const parsedReceipt = JSON.parse(rRow.receipt_json);
          const existingSigHex = Buffer.isBuffer(rRow.signature)
            ? rRow.signature.toString("hex")
            : String(parsedReceipt.signature ?? "");

          await this.insertReceiptAndFinalizeTicketTx(client, {
            ticketId,
            authorizationId: tRow.authorization_id,
            bindingDigest: tRow.binding_digest,
            peerIdentity,
            epochId,
            allocatedSeq,
            windowId: outboxRow?.window_id ?? tRow.window_id ?? null,
            requestedAmt: String(outboxRow?.requested_amount ?? tRow.requested_amount ?? "0"),
            signedGen: Number(outboxRow?.fencing_generation ?? expectedFencingGen),
            signatureHex: existingSigHex,
            nowCommitted: Number(parsedReceipt.committed_at_seconds ?? Math.floor(Date.now() / 1000)),
            finalReceipt: parsedReceipt,
            auditAction: "CommitTicketRecovery",
            skipReceiptInsert: true,
          });
          await client.query("COMMIT");
          return { receipt: parsedReceipt, alreadyFinalized: false };
        }

        if (tRow.state === "COMMITTED") {
          throw new Error(
            `COMMITTED_TICKET_MISSING_RECEIPT: Ticket '${ticketId}' is COMMITTED without durable receipt`,
          );
        }

        // 4. Validate durable signing evidence before creating receipt & finalizing
        const outboxRes = await client.query(
          `SELECT preimage, fencing_generation, window_id, requested_amount,
                  signature_hex, signer_key_id, signer_public_key_hex, signing_generation
           FROM witness_signing_outbox
           WHERE epoch_id = $1 AND sequence_number = $2
           FOR UPDATE NOWAIT`,
          [epochId, allocatedSeq],
        );
        if (outboxRes.rows.length === 0) {
          throw new Error(
            `COMMITTED_TICKET_MISSING_SIGNING_EVIDENCE: Outbox row missing for (${epochId}, ${allocatedSeq})`,
          );
        }
        const outboxRow = outboxRes.rows[0];
        let parsedPreimage: any;
        try {
          parsedPreimage = parseOutboxPreimage(outboxRow.preimage);
        } catch {
          throw new Error(
            `COMMITTED_TICKET_INVALID_SIGNING_EVIDENCE: Malformed outbox preimage for ticket '${ticketId}'`,
          );
        }

        if (
          !parsedPreimage ||
          parsedPreimage.ticket_id !== ticketId ||
          parsedPreimage.epoch_id !== epochId ||
          String(parsedPreimage.sequence_number) !== String(allocatedSeq) ||
          parsedPreimage.authorization_id !== tRow.authorization_id ||
          parsedPreimage.binding_digest !== tRow.binding_digest
        ) {
          throw new Error(
            `COMMITTED_TICKET_INVALID_SIGNING_EVIDENCE: Preimage identity mismatch for ticket '${ticketId}'`,
          );
        }

        const effectiveEvidence =
          signingEvidence && signingEvidence.signatureHex
            ? signingEvidence
            : outboxRow.signature_hex
              ? {
                  signatureHex: String(outboxRow.signature_hex),
                  fencingGeneration: Number(outboxRow.signing_generation),
                  publicKeyHex: String(outboxRow.signer_public_key_hex),
                }
              : undefined;

        if (!effectiveEvidence || !effectiveEvidence.signatureHex) {
          throw new Error(
            `COMMITTED_TICKET_MISSING_SIGNING_EVIDENCE: Ticket '${ticketId}' committed in etcd without durable persisted signature`,
          );
        }

        // Trusted-key provenance: in etcd-consensus mode, witness_trusted_keys is mandatory
        // (never allow outbox.signer_public_key_hex to serve as its own trust anchor).
        const trustedRes = await client.query(
          `SELECT public_key_hex, key_fingerprint
           FROM witness_trusted_keys
           WHERE cluster_id = $1 AND epoch_id = $2 AND witness_id = $3`,
          [this.clusterId, epochId, String(parsedPreimage.witness_id ?? "")],
        );
        if (trustedRes.rows.length > 1) {
          throw new Error(
            `COMMITTED_TICKET_AMBIGUOUS_TRUSTED_KEY: Multiple witness_trusted_keys rows for (${this.clusterId}, ${epochId}, ${parsedPreimage.witness_id})`,
          );
        }
        let verifierPubKeyHex = effectiveEvidence.publicKeyHex;
        if (trustedRes.rows.length === 1) {
          const trustedPub = String(trustedRes.rows[0].public_key_hex).toLowerCase();
          const trustedFp = String(trustedRes.rows[0].key_fingerprint).toLowerCase();
          const computedFp = createHash("sha256").update(Buffer.from(trustedPub, "hex")).digest("hex").toLowerCase();
          if (computedFp !== trustedFp) {
            throw new Error(
              `COMMITTED_TICKET_TRUSTED_KEY_CORRUPT: witness_trusted_keys fingerprint mismatch for (${this.clusterId}, ${epochId}, ${parsedPreimage.witness_id})`,
            );
          }
          if (verifierPubKeyHex && verifierPubKeyHex.toLowerCase() !== trustedPub) {
            throw new Error(
              `COMMITTED_TICKET_INVALID_SIGNING_EVIDENCE: Outbox public key does not match witness_trusted_keys for (${epochId}, ${parsedPreimage.witness_id})`,
            );
          }
          verifierPubKeyHex = trustedPub;
        } else if (this.consensusMode === "etcd-consensus") {
          throw new Error(
            `COMMITTED_TICKET_MISSING_TRUSTED_KEY: No witness_trusted_keys record for (${this.clusterId}, ${epochId}, ${parsedPreimage.witness_id})`,
          );
        } else if (!verifierPubKeyHex) {
          try {
            verifierPubKeyHex = this.signer.getPublicKeyHex();
          } catch (keyErr: any) {
            throw new Error(
              `COMMITTED_TICKET_SIGNING_KEY_UNAVAILABLE: Unable to obtain public key to verify signing evidence for '${ticketId}': ${keyErr?.message ?? String(keyErr)}`,
            );
          }
        }

        if (
          !this.verifyEd25519PreimageSignature(
            outboxRow.preimage,
            effectiveEvidence.signatureHex,
            verifierPubKeyHex,
          )
        ) {
          throw new Error(
            `COMMITTED_TICKET_INVALID_SIGNING_EVIDENCE: Signature verification failed for ticket '${ticketId}'`,
          );
        }

        const signedGen = Number(
          effectiveEvidence.fencingGeneration ?? outboxRow.fencing_generation ?? expectedFencingGen,
        );
        const nowCommitted = Number(
          parsedPreimage.committed_at_seconds ?? Math.floor(Date.now() / 1000),
        );
        const finalReceipt = {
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
          committed_at_seconds: nowCommitted,
          signature: effectiveEvidence.signatureHex,
          witnessId: parsedPreimage.witness_id,
          epochId: parsedPreimage.epoch_id,
          sequenceNumber: String(parsedPreimage.sequence_number),
          ticketId: parsedPreimage.ticket_id,
          authorizationId: parsedPreimage.authorization_id,
          bindingDigest: parsedPreimage.binding_digest,
          policyId: parsedPreimage.policy_id || "default-policy",
          policyRevision: Number(parsedPreimage.policy_revision ?? 1),
          debitedAmount: parsedPreimage.debited_amount,
          budgetWindows: (parsedPreimage.budget_windows || []).map((bw: any) => ({
            windowType: normalizeBudgetWindowType(bw.window_type ?? bw.windowType),
            windowStart: Number(bw.window_start_seconds ?? bw.windowStart ?? 0),
            cumulativeSpentAfter: String(
              bw.cumulative_spent_after ?? bw.cumulativeSpentAfter ?? "0",
            ),
          })),
          committedAtSeconds: nowCommitted,
        };

        await this.insertReceiptAndFinalizeTicketTx(client, {
          ticketId,
          authorizationId: tRow.authorization_id,
          bindingDigest: tRow.binding_digest,
          peerIdentity,
          epochId,
          allocatedSeq,
          windowId: outboxRow.window_id ?? tRow.window_id ?? null,
          requestedAmt: String(outboxRow.requested_amount ?? tRow.requested_amount ?? "0"),
          signedGen,
          signatureHex: effectiveEvidence.signatureHex,
          nowCommitted,
          finalReceipt,
          auditAction: "CommitTicketRecovery",
        });

        await client.query("COMMIT");
        return { receipt: finalReceipt, alreadyFinalized: false };
      },
      10,
    );
  }

  /**
   * Migration 008 Operator Reconciliation Path A:
   * Imports an independently verified archived receipt for a QUARANTINED_UNCONFIRMED ticket.
   * Never double-debits current_amount and never touches held_amount; decrements quarantined_amount once.
   */
  public async reconcileQuarantinedTicketWithArchivedReceipt(params: {
    ticketId: string;
    epochId: string;
    archivedReceipt: any;
    reconciliationIdempotencyKey: string;
    operatorId: string;
  }): Promise<{ status: "COMMITTED"; alreadyReconciled: boolean; receipt: any }> {
    const { ticketId, epochId, archivedReceipt, reconciliationIdempotencyKey, operatorId } = params;
    return this.executeWithRetry(
      "OperatorReconcileArchivedReceipt",
      epochId,
      async (client) => {
        await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

        const epochLock = await client.query(
          `SELECT epoch_id, chain_head_hash FROM witness_epochs WHERE epoch_id = $1 FOR UPDATE NOWAIT`,
          [epochId],
        );
        if (epochLock.rows.length === 0) {
          throw new Error(`FAILED_PRECONDITION: Epoch '${epochId}' not found`);
        }
        const priorChainHead = String(epochLock.rows[0].chain_head_hash ?? "");

        const tRes = await client.query(
          `SELECT ticket_id, authorization_id, binding_digest, epoch_id, state, sequence_number, window_id, requested_amount
           FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
          [ticketId],
        );
        if (tRes.rows.length === 0) {
          throw new Error(`NOT_FOUND: Ticket '${ticketId}' not found`);
        }
        const tRow = tRes.rows[0];
        if (tRow.state === "COMMITTED") {
          const rCheck = await client.query(`SELECT receipt_json FROM witness_receipts WHERE ticket_id = $1`, [ticketId]);
          if (rCheck.rows.length > 0) {
            await client.query("COMMIT");
            return { status: "COMMITTED", alreadyReconciled: true, receipt: JSON.parse(rCheck.rows[0].receipt_json) };
          }
        }
        if (tRow.state !== "QUARANTINED_UNCONFIRMED") {
          throw new Error(`FAILED_PRECONDITION: Ticket '${ticketId}' is in state '${tRow.state}', expected 'QUARANTINED_UNCONFIRMED'`);
        }

        const outboxRes = await client.query(
          `SELECT preimage, status, window_id, requested_amount
           FROM witness_signing_outbox WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
          [ticketId],
        );
        if (outboxRes.rows.length === 0 || outboxRes.rows[0].status !== "QUARANTINED") {
          throw new Error(`FAILED_PRECONDITION: Outbox row for '${ticketId}' is not in 'QUARANTINED' status`);
        }
        const outboxRow = outboxRes.rows[0];
        const parsedPreimage = parseOutboxPreimage(outboxRow.preimage);

        // Verify archived receipt signature against witness_trusted_keys (mandatory in etcd-consensus mode)
        const trustedRes = await client.query(
          `SELECT public_key_hex, key_fingerprint FROM witness_trusted_keys
           WHERE cluster_id = $1 AND epoch_id = $2 AND witness_id = $3`,
          [this.clusterId, epochId, String(parsedPreimage.witness_id ?? archivedReceipt?.witness_id ?? "")],
        );
        if (trustedRes.rows.length > 1) {
          throw new Error(`COMMITTED_TICKET_AMBIGUOUS_TRUSTED_KEY: Multiple trusted keys for '${ticketId}'`);
        }
        let pubKeyHex: string;
        if (trustedRes.rows.length === 1) {
          pubKeyHex = String(trustedRes.rows[0].public_key_hex).toLowerCase();
          const fpHex = String(trustedRes.rows[0].key_fingerprint).toLowerCase();
          const computedFp = createHash("sha256").update(Buffer.from(pubKeyHex, "hex")).digest("hex").toLowerCase();
          if (computedFp !== fpHex) {
            throw new Error(`COMMITTED_TICKET_TRUSTED_KEY_CORRUPT: Fingerprint mismatch for '${ticketId}'`);
          }
        } else if (this.consensusMode === "etcd-consensus") {
          throw new Error(`COMMITTED_TICKET_MISSING_TRUSTED_KEY: No witness_trusted_keys record for '${ticketId}'`);
        } else {
          pubKeyHex = this.signer.getPublicKeyHex();
        }
        const sigHex = String(archivedReceipt?.signature ?? "");
        if (!this.verifyEd25519PreimageSignature(outboxRow.preimage, sigHex, pubKeyHex)) {
          throw new Error(`INVALID_ARCHIVED_RECEIPT: Archived receipt signature failed verification for '${ticketId}'`);
        }

        const windowId = outboxRow.window_id ?? tRow.window_id ?? null;
        const outboxAmtStr = outboxRow.requested_amount !== null && outboxRow.requested_amount !== undefined
          ? String(outboxRow.requested_amount).trim()
          : "";
        const ticketAmtStr = tRow.requested_amount !== null && tRow.requested_amount !== undefined
          ? String(tRow.requested_amount).trim()
          : "";
        const outboxValidPos = /^\d+$/.test(outboxAmtStr) && BigInt(outboxAmtStr) > 0n;
        const ticketValidPos = /^\d+$/.test(ticketAmtStr) && BigInt(ticketAmtStr) > 0n;
        if (outboxValidPos && ticketValidPos && BigInt(outboxAmtStr) !== BigInt(ticketAmtStr)) {
          throw new Error(
            `FAILED_PRECONDITION: Inconsistent requested_amount between outbox (${outboxAmtStr}) and ticket (${ticketAmtStr}) for '${ticketId}'`,
          );
        }
        const requestedAmt = outboxValidPos
          ? outboxAmtStr
          : ticketValidPos
            ? ticketAmtStr
            : "0";
        const receiptDebitedRaw = archivedReceipt?.debitedAmount ?? archivedReceipt?.debited_amount;
        if (receiptDebitedRaw !== undefined && receiptDebitedRaw !== null) {
          const receiptDebitedStr = String(receiptDebitedRaw).trim();
          if (!/^\d+$/.test(receiptDebitedStr) || BigInt(receiptDebitedStr) !== BigInt(requestedAmt)) {
            throw new Error(
              `FAILED_PRECONDITION: Archived receipt debitedAmount (${receiptDebitedStr}) disagrees with resolved requested_amount (${requestedAmt}) for '${ticketId}'`,
            );
          }
        }
        if (windowId && BigInt(requestedAmt) > 0n) {
          const accLock = await client.query(
            `SELECT quarantined_amount, quarantine_detail_status FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
            [windowId],
          );
          if (accLock.rows.length !== 1) {
            throw new Error(`FAILED_PRECONDITION: Missing accumulator '${windowId}'`);
          }
          const detailStatus = String(accLock.rows[0].quarantine_detail_status ?? "COMPLETE");
          const qRec = await client.query(
            `SELECT ticket_id, evidence_status FROM witness_quarantine_records WHERE ticket_id = $1 FOR UPDATE`,
            [ticketId],
          );
          const hasQuarantineRecord = qRec.rows.length > 0;
          if (detailStatus === "PARTIAL_UNKNOWN_PRE_SNAPSHOT" && !hasQuarantineRecord) {
            // Never decrement an unknown aggregate; record verified receipt without touching quarantined_amount.
            // Migration 014+ allows app_log_index = NULL for ARCHIVED_RECEIPT_RECONCILED placeholders so multiple
            // tickets in the same (cluster_id, epoch_id) never collide on uq_quarantine_epoch_log.
            const nullableIdxCheck = await client.query(
              `SELECT is_nullable
               FROM information_schema.columns
               WHERE table_schema = current_schema()
                 AND table_name = 'witness_quarantine_records'
                 AND column_name = 'app_log_index'
               LIMIT 1`,
            );
            const appLogIdxNullable = nullableIdxCheck.rows[0]?.is_nullable === "YES";
            let placeholderAppLogIndex: string | null = null;
            if (!appLogIdxNullable) {
              const maxIdxRes = await client.query(
                `SELECT COALESCE(MAX(app_log_index), 1000000000)::TEXT AS max_idx
                 FROM witness_quarantine_records
                 WHERE cluster_id = $1 AND epoch_id = $2`,
                [this.clusterId, epochId],
              );
              placeholderAppLogIndex = (BigInt(String(maxIdxRes.rows[0].max_idx)) + 1n).toString();
            }
            const nowArchSec = Math.floor(Date.now() / 1000);
            await client.query(
              `INSERT INTO witness_quarantine_records (
                 ticket_id, cluster_id, epoch_id, window_id, requested_amount,
                 app_log_index, consensus_entry_hash, post_application_chain_head_hash,
                 quarantine_reason, evidence_status, created_at_seconds, updated_at_seconds
               ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'ARCHIVED_RECEIPT_RECONCILED', 'COMMITTED_VIA_ARCHIVE', $9, $9)`,
              [
                ticketId,
                this.clusterId,
                epochId,
                windowId,
                requestedAmt,
                placeholderAppLogIndex,
                "0".repeat(64),
                "0".repeat(64),
                nowArchSec,
              ],
            );
          } else {
            if (BigInt(accLock.rows[0].quarantined_amount) < BigInt(requestedAmt)) {
              throw new Error(`FAILED_PRECONDITION: Insufficient quarantined_amount on '${windowId}'`);
            }
            await client.query(
              `UPDATE witness_accumulators SET quarantined_amount = quarantined_amount - $1 WHERE window_id = $2`,
              [requestedAmt, windowId],
            );
            if (hasQuarantineRecord) {
              await client.query(
                `UPDATE witness_quarantine_records
                 SET evidence_status = 'COMMITTED_VIA_ARCHIVE',
                     updated_at_seconds = GREATEST(updated_at_seconds, EXTRACT(EPOCH FROM clock_timestamp())::BIGINT)
                 WHERE ticket_id = $1`,
                [ticketId],
              );
            }
          }
        }

        const nowSec = Math.floor(Date.now() / 1000);
        const receiptJson = JSON.stringify(archivedReceipt);
        const receiptChainHash = this.sha256(`${priorChainHead}:${receiptJson}`);
        await client.query(
          `INSERT INTO witness_receipts (
             ticket_id, authorization_id, epoch_id, sequence_number,
             witness_timestamp_seconds, binding_digest, signature,
             receipt_json, receipt_chain_hash
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
          [
            ticketId,
            tRow.authorization_id,
            epochId,
            tRow.sequence_number,
            Number(archivedReceipt.committed_at_seconds ?? nowSec),
            tRow.binding_digest,
            Buffer.from(sigHex, "hex"),
            receiptJson,
            receiptChainHash,
          ],
        );
        await client.query(
          `UPDATE witness_epochs SET chain_head_hash = $1, last_sequence_number = $2, updated_at_seconds = $3 WHERE epoch_id = $4`,
          [receiptChainHash, tRow.sequence_number, nowSec, epochId],
        );
        await client.query(
          `UPDATE witness_tickets SET state = 'COMMITTED', updated_at_seconds = $1 WHERE ticket_id = $2`,
          [nowSec, ticketId],
        );
        await client.query(
          `UPDATE witness_signing_outbox SET status = 'COMPLETED', updated_at_seconds = $1 WHERE ticket_id = $2`,
          [nowSec, ticketId],
        );
        await client.query(
          `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
           VALUES ($1, $2, 'OperatorReconcileArchivedReceipt', 'QUARANTINED_UNCONFIRMED', 'COMMITTED', $3, $4)`,
          [ticketId, tRow.authorization_id, operatorId, JSON.stringify({ reconciliationIdempotencyKey })],
        );

        await client.query("COMMIT");
        return { status: "COMMITTED", alreadyReconciled: false, receipt: archivedReceipt };
      },
      10,
    );
  }

  /**
   * Migration 008 Operator Reconciliation Path B:
   * Manual audit settlement when historical signing key/receipt is permanently unavailable.
   * Transitions ticket to RELEASED_AFTER_AUDIT (never COMMITTED, never fabricates a receipt).
   */
  public async reconcileQuarantinedTicketByAudit(params: {
    ticketId: string;
    epochId: string;
    reconciliationIdempotencyKey: string;
    auditReason: string;
    operatorId: string;
  }): Promise<{ status: "RELEASED_AFTER_AUDIT"; alreadyReconciled: boolean }> {
    const { ticketId, epochId, reconciliationIdempotencyKey, auditReason, operatorId } = params;
    return this.executeWithRetry(
      "OperatorManualAuditSettlement",
      epochId,
      async (client) => {
        await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");

        const epochLock = await client.query(
          `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR UPDATE NOWAIT`,
          [epochId],
        );
        if (epochLock.rows.length === 0) {
          throw new Error(`FAILED_PRECONDITION: Epoch '${epochId}' not found`);
        }

        const tRes = await client.query(
          `SELECT ticket_id, authorization_id, state, window_id, requested_amount
           FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
          [ticketId],
        );
        if (tRes.rows.length === 0) {
          throw new Error(`NOT_FOUND: Ticket '${ticketId}' not found`);
        }
        const tRow = tRes.rows[0];
        if (tRow.state === "RELEASED_AFTER_AUDIT") {
          await client.query("COMMIT");
          return { status: "RELEASED_AFTER_AUDIT", alreadyReconciled: true };
        }
        if (tRow.state !== "QUARANTINED_UNCONFIRMED") {
          throw new Error(`FAILED_PRECONDITION: Ticket '${ticketId}' is in state '${tRow.state}', expected 'QUARANTINED_UNCONFIRMED'`);
        }

        const outboxRes = await client.query(
          `SELECT status, window_id, requested_amount
           FROM witness_signing_outbox WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
          [ticketId],
        );
        if (outboxRes.rows.length === 0 || outboxRes.rows[0].status !== "QUARANTINED") {
          throw new Error(`FAILED_PRECONDITION: Outbox row for '${ticketId}' is not in 'QUARANTINED' status`);
        }

        const windowId = outboxRes.rows[0].window_id ?? tRow.window_id ?? null;
        const outboxAmt = outboxRes.rows[0].requested_amount;
        const requestedAmt =
          outboxAmt !== null && outboxAmt !== undefined && BigInt(outboxAmt) > 0n
            ? String(outboxAmt)
            : String(tRow.requested_amount ?? "0");
        if (windowId && BigInt(requestedAmt) > 0n) {
          const accLock = await client.query(
            `SELECT quarantined_amount, quarantine_detail_status FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
            [windowId],
          );
          if (accLock.rows.length !== 1) {
            throw new Error(`FAILED_PRECONDITION: Missing accumulator '${windowId}'`);
          }
          const detailStatus = String(accLock.rows[0].quarantine_detail_status ?? "COMPLETE");
          const qRec = await client.query(
            `SELECT ticket_id FROM witness_quarantine_records WHERE ticket_id = $1 FOR UPDATE`,
            [ticketId],
          );
          if (detailStatus === "PARTIAL_UNKNOWN_PRE_SNAPSHOT" && qRec.rows.length === 0) {
            throw new Error(
              `QUARANTINE_AGGREGATE_UNKNOWN_CANNOT_DECREMENT: Window '${windowId}' has PARTIAL_UNKNOWN_PRE_SNAPSHOT status and ticket '${ticketId}' is absent from witness_quarantine_records`,
            );
          }
          if (BigInt(accLock.rows[0].quarantined_amount) < BigInt(requestedAmt)) {
            throw new Error(`FAILED_PRECONDITION: Insufficient quarantined_amount on '${windowId}'`);
          }
          await client.query(
            `UPDATE witness_accumulators SET quarantined_amount = quarantined_amount - $1 WHERE window_id = $2`,
            [requestedAmt, windowId],
          );
          if (qRec.rows.length > 0) {
            await client.query(
              `UPDATE witness_quarantine_records
               SET evidence_status = 'RELEASED_AFTER_AUDIT',
                   updated_at_seconds = GREATEST(updated_at_seconds, EXTRACT(EPOCH FROM clock_timestamp())::BIGINT)
               WHERE ticket_id = $1`,
              [ticketId],
            );
          }
        }

        const nowSec = Math.floor(Date.now() / 1000);
        await client.query(
          `UPDATE witness_tickets SET state = 'RELEASED_AFTER_AUDIT', updated_at_seconds = $1 WHERE ticket_id = $2`,
          [nowSec, ticketId],
        );
        await client.query(
          `UPDATE witness_signing_outbox
           SET last_error = $1, updated_at_seconds = $2
           WHERE ticket_id = $3`,
          [`OPERATOR_AUDIT_SETTLED:${reconciliationIdempotencyKey}`, nowSec, ticketId],
        );
        await client.query(
          `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
           VALUES ($1, $2, 'OperatorManualAuditSettlement', 'QUARANTINED_UNCONFIRMED', 'RELEASED_AFTER_AUDIT', $3, $4)`,
          [
            ticketId,
            tRow.authorization_id,
            operatorId,
            JSON.stringify({ reconciliationIdempotencyKey, auditReason, settledAmount: requestedAmt }),
          ],
        );

        await client.query("COMMIT");
        return { status: "RELEASED_AFTER_AUDIT", alreadyReconciled: false };
      },
      10,
    );
  }

  /**
   * Phase 4C: Clears PARTIAL_UNKNOWN_PRE_SNAPSHOT on a window only when an authenticated
   * complete pre-snapshot quarantine ledger reconciles the exact aggregate quarantined_amount
   * against current_amount and suffix quarantine records.
   */
  public async reconcilePartialQuarantineLedger(params: {
    windowId: string;
    epochId: string;
    operatorId: string;
    records: ReadonlyArray<{
      ticketId: string;
      requestedAmount: string;
      appLogIndex: string;
      consensusEntryHash: string;
      postApplicationChainHeadHash: string;
      quarantineReason: string;
      evidenceStatus: "NO_OUTBOX_EVIDENCE" | "ARCHIVED_RECEIPT_PENDING" | "COMMITTED_VIA_ARCHIVE" | "RELEASED_AFTER_AUDIT";
    }>;
  }): Promise<{ windowId: string; quarantinedAmount: string; quarantineDetailStatus: "COMPLETE" }> {
    return this.executeWithRetry(
      "ReconcilePartialQuarantineLedger",
      params.epochId,
      async (client) => {
        await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';");
        const accRes = await client.query(
          `SELECT current_amount, quarantined_amount, quarantine_detail_status
           FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
          [params.windowId],
        );
        if (accRes.rows.length !== 1) {
          throw new Error(`NOT_FOUND: Accumulator '${params.windowId}' not found`);
        }
        const curAmt = BigInt(accRes.rows[0].current_amount);
        const nowSec = Math.floor(Date.now() / 1000);
        for (const rec of [...params.records].sort((a, b) => a.ticketId.localeCompare(b.ticketId))) {
          const existingQ = await client.query(
            `SELECT ticket_id, cluster_id, epoch_id, window_id, requested_amount,
                    app_log_index, consensus_entry_hash, post_application_chain_head_hash,
                    quarantine_reason, evidence_status
             FROM witness_quarantine_records
             WHERE ticket_id = $1
             FOR UPDATE`,
            [rec.ticketId],
          );
          if (existingQ.rows.length > 0) {
            const qRow = existingQ.rows[0];
            const isArchivedPlaceholder =
              String(qRow.evidence_status) === "COMMITTED_VIA_ARCHIVE" &&
              String(qRow.quarantine_reason) === "ARCHIVED_RECEIPT_RECONCILED" &&
              (qRow.app_log_index === null || BigInt(qRow.app_log_index) === 1n) &&
              String(qRow.consensus_entry_hash) === "0".repeat(64) &&
              String(qRow.post_application_chain_head_hash) === "0".repeat(64);
            const identityMismatch =
              String(qRow.cluster_id) !== this.clusterId ||
              String(qRow.epoch_id) !== params.epochId ||
              (qRow.window_id ?? null) !== params.windowId ||
              BigInt(qRow.requested_amount) !== BigInt(rec.requestedAmount);
            const provenanceMismatch =
              !isArchivedPlaceholder &&
              (qRow.app_log_index === null ||
                BigInt(qRow.app_log_index) !== BigInt(rec.appLogIndex) ||
                String(qRow.consensus_entry_hash).toLowerCase() !== rec.consensusEntryHash.toLowerCase() ||
                String(qRow.post_application_chain_head_hash).toLowerCase() !==
                  rec.postApplicationChainHeadHash.toLowerCase() ||
                String(qRow.quarantine_reason) !== rec.quarantineReason);
            if (identityMismatch || provenanceMismatch) {
              throw new Error(
                `QUARANTINE_RECORD_CONFLICT: Conflicting witness_quarantine_records entry for ticket '${rec.ticketId}'`,
              );
            }
            continue;
          }
          await client.query(
            `INSERT INTO witness_quarantine_records (
               ticket_id, cluster_id, epoch_id, window_id, requested_amount,
               app_log_index, consensus_entry_hash, post_application_chain_head_hash,
               quarantine_reason, evidence_status, created_at_seconds, updated_at_seconds
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)`,
            [
              rec.ticketId,
              this.clusterId,
              params.epochId,
              params.windowId,
              rec.requestedAmount,
              rec.appLogIndex,
              rec.consensusEntryHash,
              rec.postApplicationChainHeadHash,
              rec.quarantineReason,
              rec.evidenceStatus,
              nowSec,
            ],
          );
        }
        const sumRes = await client.query(
          `SELECT COALESCE(SUM(requested_amount), 0)::text AS active_quar
           FROM witness_quarantine_records
           WHERE window_id = $1 AND evidence_status IN ('NO_OUTBOX_EVIDENCE', 'ARCHIVED_RECEIPT_PENDING')`,
          [params.windowId],
        );
        const activeQuar = BigInt(sumRes.rows[0].active_quar);
        if (activeQuar > curAmt) {
          throw new Error(
            `QUARANTINE_LEDGER_EXCEEDS_CURRENT: Active quarantine sum ${activeQuar.toString()} exceeds current_amount ${curAmt.toString()}`,
          );
        }
        await client.query(
          `UPDATE witness_accumulators
           SET quarantined_amount = $1,
               quarantine_detail_status = 'COMPLETE',
               operator_reconciled = TRUE
           WHERE window_id = $2`,
          [activeQuar.toString(), params.windowId],
        );
        await client.query(
          `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
           VALUES (NULL, $1, 'ReconcilePartialQuarantineLedger', 'PARTIAL_UNKNOWN_PRE_SNAPSHOT', 'COMPLETE', $2, $3)`,
          [params.windowId, params.operatorId, JSON.stringify({ activeQuar: activeQuar.toString() })],
        );
        await client.query("COMMIT");
        return {
          windowId: params.windowId,
          quarantinedAmount: activeQuar.toString(),
          quarantineDetailStatus: "COMPLETE",
        };
      },
      10,
    );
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
        const accSel = await client.query(
          this.accumulatorLockTimeoutMs > 0
            ? `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`
            : `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
          [effectiveWindowId],
        );
        if (this.accumulatorLockTimeoutMs > 0) {
          await client.query(`SET LOCAL lock_timeout = '2500ms'`);
        }
        if (accSel.rows.length === 0) {
          await client.query("ROLLBACK");
          const err = new Error(
            `FAILED_PRECONDITION: Accumulator window '${effectiveWindowId}' missing during ReleaseTicket`,
          );
          (err as any).code = 9;
          throw err;
        }
        const accUpd = await client.query(
          `UPDATE witness_accumulators 
           SET held_amount = held_amount - $1 
           WHERE window_id = $2`,
          [effectiveRequestedAmt, effectiveWindowId],
        );
        if (accUpd.rowCount !== 1) {
          await client.query("ROLLBACK");
          const err = new Error(
            `FAILED_PRECONDITION: Accumulator window '${effectiveWindowId}' update failed during ReleaseTicket`,
          );
          (err as any).code = 9;
          throw err;
        }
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
        const success = await this.reconcileOrFenceOutboxRow(
          row,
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

  private async reconcileOrFenceOutboxRow(
    row: {
      epoch_id: string;
      sequence_number: string | number | bigint;
      fencing_generation: string | number;
      ticket_id: string;
    },
    reason: string,
    source: FencingReason,
  ): Promise<boolean> {
    if (this.consensusMode === "etcd-consensus") {
      let outcome: "CONFIRMED_COMMITTED" | "CONFIRMED_FAILED" | "INDETERMINATE";
      try {
        outcome = await this.consensusCoordinator!.inspectOrFencePendingTicketProposal({
          epochId: row.epoch_id,
          ticketId: row.ticket_id,
          allocatedSeq: String(row.sequence_number),
        });
      } catch (err: any) {
        this.metricsSweeperFailed++;
        console.error(
          JSON.stringify({
            event: "outbox_consensus_inspection_failed",
            source,
            epochId: row.epoch_id,
            ticketId: row.ticket_id,
            sequenceNumber: String(row.sequence_number),
            error: err?.message ?? String(err),
          }),
        );
        // Fail closed: never terminally fence if consensus inspection itself errors.
        return false;
      }

      if (outcome === "CONFIRMED_COMMITTED") {
        try {
          await this.finalizeCommittedTicketFromRecovery({
            epochId: row.epoch_id,
            ticketId: row.ticket_id,
            allocatedSeq: String(row.sequence_number),
            expectedFencingGen: Number(row.fencing_generation),
            peerIdentity: source,
          });
        } catch (catchUpErr: any) {
          this.metricsSweeperFailed++;
          console.error(
            JSON.stringify({
              event: "outbox_committed_ticket_finalization_failed",
              source,
              epochId: row.epoch_id,
              ticketId: row.ticket_id,
              sequenceNumber: String(row.sequence_number),
              error: catchUpErr?.message ?? String(catchUpErr),
            }),
          );
        }
        // Never terminally fence or release held_amount for a confirmed committed proposal.
        return false;
      }

      if (outcome !== "CONFIRMED_FAILED") {
        this.metricsSweeperFailed++;
        console.error(
          JSON.stringify({
            event: "outbox_consensus_indeterminate",
            source,
            epochId: row.epoch_id,
            ticketId: row.ticket_id,
            sequenceNumber: String(row.sequence_number),
            outcome,
          }),
        );
        // Never terminally fence or release held_amount when etcd outcome is INDETERMINATE.
        return false;
      }
    }
    return this.executeTerminalFencing(
      row.epoch_id,
      String(row.sequence_number),
      Number(row.fencing_generation),
      row.ticket_id,
      reason,
      source,
    );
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
      const fenced = await this.reconcileOrFenceOutboxRow(
        row,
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
