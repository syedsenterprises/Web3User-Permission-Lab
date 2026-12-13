/**
 * Web3User BLK-03 Stage 5I.34 (E3)
 * Hybrid Local Pre-Pool Admission Controller & Bounded Recovery Semaphore.
 */

export type OrdinaryAdmissionOp = "ReserveTicket" | "CommitTicket";
export type RecoveryAdmissionOp =
  | "ReleaseTicket"
  | "ExecuteTerminalFencing"
  | "SweeperScan"
  | "StartupReconciliation"
  | "ReconcileTicket"
  | "GetSyncStatus";

export type AdmissionShutdownState = "RUNNING" | "DRAINING" | "DRAINED" | "FORCED";

export interface AdmissionDrainResult {
  state: AdmissionShutdownState;
  drained: boolean;
  remainingScopes: number;
  elapsedMs: number;
}

const SCOPE_BRAND = Symbol("AdmissionOperationScope");

export interface AdmissionOperationScope {
  readonly [SCOPE_BRAND]: true;
  readonly id: number;
  readonly operation: OrdinaryAdmissionOp;
  release(): void;
}

interface InternalScopeState {
  id: number;
  op: OrdinaryAdmissionOp;
  admitted: boolean;
  released: boolean;
  deadlineMs?: number;
  signal?: AbortSignal;
}

export type AdmissionRejectionReason =
  | "ADMISSION_LIMIT_EXCEEDED"
  | "ADMISSION_QUEUE_FULL"
  | "ADMISSION_QUEUE_TIMEOUT"
  | "ADMISSION_DEADLINE_EXCEEDED"
  | "ADMISSION_CANCELLED"
  | "ADMISSION_SHUTDOWN";

export class AdmissionLimitExceededError extends Error {
  readonly code = 8; // gRPC RESOURCE_EXHAUSTED
  readonly admissionReason: string = "ADMISSION_LIMIT_EXCEEDED";
  readonly detailReason: AdmissionRejectionReason;
  readonly retryable: boolean;
  readonly retryAfterMs?: number;

  constructor(
    message: string,
    detailReason: AdmissionRejectionReason = "ADMISSION_LIMIT_EXCEEDED",
    retryAfterMs?: number,
    retryable?: boolean,
  ) {
    super(message);
    this.name = "AdmissionLimitExceededError";
    this.detailReason = detailReason;
    this.retryable =
      retryable ??
      (detailReason === "ADMISSION_QUEUE_FULL" ||
        detailReason === "ADMISSION_QUEUE_TIMEOUT" ||
        detailReason === "ADMISSION_LIMIT_EXCEEDED");
    if (this.retryable && typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs > 0) {
      this.retryAfterMs = retryAfterMs;
    }
  }
}

export interface AdmissionControlConfig {
  /** Maximum ordinary mutating DB-phase permits (default 24, valid 1..1000). */
  maxOrdinaryPermits?: number;
  /** Maximum concurrent ReserveTicket permits (default 16, valid 1..maxOrdinaryPermits). */
  maxReservePermits?: number;
  /** Maximum queued ReserveTicket waiters (default 32, valid 0..10000). */
  maxQueueDepth?: number;
  /** Maximum ReserveTicket queue wait in ms (default 75, valid 0..5000). */
  maxQueueWaitMs?: number;
  /** 5I.43A: Independent maximum queued CommitTicket waiters (default 32, valid 0..10000). */
  maxCommitQueueDepth?: number;
  /** 5I.43A: Independent maximum CommitTicket queue wait in ms (default 400, valid 0..5000). */
  maxCommitQueueWaitMs?: number;
  /** Separate bounded concurrency budget for recovery operations (default 6, valid 1..100). */
  maxRecoveryConcurrency?: number;
}

export interface AdmissionMetricsSnapshot {
  enabled: boolean;
  admittedByOperation: Record<string, number>;
  rejectedByOperation: Record<string, number>;
  queuedByOperation: Record<string, number>;
  queueTimeoutsByOperation: Record<string, number>;
  rejectionReasons: Record<string, number>;
  currentInFlight: number;
  peakInFlight: number;
  currentReserveInFlight: number;
  peakReserveInFlight: number;
  currentQueueDepth: number;
  maxQueueDepthObserved: number;
  reserveQueueDepth: number;
  commitQueueDepth: number;
  commitQueueMaxDepth: number;
  commitQueueWaitMs: {
    count: number;
    totalMs: number;
    maxMs: number;
  };
  commitQueueRejected: number;
  commitQueueTimedOut: number;
  waitDurationMs: {
    count: number;
    totalMs: number;
    maxMs: number;
    p50: number;
    p95: number;
    p99: number;
  };
  permitHoldDurationMs: {
    count: number;
    totalMs: number;
    maxMs: number;
  };
  recoveryConcurrency: {
    current: number;
    peak: number;
    admitted: number;
    queued: number;
  };
}

interface QueuedWaiter {
  op: OrdinaryAdmissionOp;
  admittedScope?: InternalScopeState;
  resolve: (release: () => void) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout> | null;
  enqueuedAt: number;
  cleanupAbort?: () => void;
  settled: boolean;
}

function validatePositiveInt(name: string, val: number, min: number, max: number): number {
  if (typeof val !== "number" || !Number.isFinite(val) || !Number.isInteger(val) || val < min || val > max) {
    throw new Error(`INVALID_ADMISSION_CONFIG: ${name} must be a finite integer in [${min}, ${max}], got ${val}`);
  }
  return val;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

export class HybridAdmissionController {
  readonly maxOrdinaryPermits: number;
  readonly maxReservePermits: number;
  readonly maxQueueDepth: number;
  readonly maxQueueWaitMs: number;
  readonly maxCommitQueueDepth: number;
  readonly maxCommitQueueWaitMs: number;
  readonly maxRecoveryConcurrency: number;

  private enabled: boolean;
  private shutdownState: AdmissionShutdownState = "RUNNING";
  private nextScopeId = 1;
  private activeScopes = new Map<AdmissionOperationScope, InternalScopeState>();
  private drainPromise: Promise<AdmissionDrainResult> | null = null;
  private drainWaiters: Array<() => void> = [];
  private allScopesReleasedWaiters: Array<() => void> = [];

  private inFlight = 0;
  private reserveInFlight = 0;
  private peakInFlight = 0;
  private peakReserveInFlight = 0;
  private maxQueueDepthObserved = 0;
  private commitQueueMaxDepthObserved = 0;

  // Independent bounded queues: CommitTicket waiters are drained before ReserveTicket waiters
  private commitQueue: QueuedWaiter[] = [];
  private reserveQueue: QueuedWaiter[] = [];

  private admittedByOp = new Map<string, number>();
  private rejectedByOp = new Map<string, number>();
  private queuedByOp = new Map<string, number>();
  private queueTimeoutsByOp = new Map<string, number>();
  private rejectionReasons = new Map<string, number>();

  private waitSamples: number[] = [];
  private waitCount = 0;
  private waitTotalMs = 0;
  private waitMaxMs = 0;
  private commitWaitCount = 0;
  private commitWaitTotalMs = 0;
  private commitWaitMaxMs = 0;
  private commitQueueRejectedCount = 0;
  private commitQueueTimedOutCount = 0;

  private holdCount = 0;
  private holdTotalMs = 0;
  private holdMaxMs = 0;

  // Separate bounded recovery semaphore
  private recoveryInFlight = 0;
  private recoveryPeak = 0;
  private recoveryAdmitted = 0;
  private recoveryQueued = 0;
  private recoveryWaiters: Array<(release: () => void) => void> = [];

  constructor(enabled: boolean, config: AdmissionControlConfig = {}) {
    this.enabled = enabled;
    const maxOrd = config.maxOrdinaryPermits ?? 24;
    const maxRes = config.maxReservePermits ?? 16;
    const maxQ = config.maxQueueDepth ?? 32;
    const maxWait = config.maxQueueWaitMs ?? 75;
    const maxCommitQ = config.maxCommitQueueDepth ?? 32;
    const maxCommitWait = config.maxCommitQueueWaitMs ?? 400;
    const maxRec = config.maxRecoveryConcurrency ?? 6;

    this.maxOrdinaryPermits = validatePositiveInt("maxOrdinaryPermits", maxOrd, 1, 1000);
    this.maxReservePermits = validatePositiveInt("maxReservePermits", maxRes, 1, this.maxOrdinaryPermits);
    this.maxQueueDepth = validatePositiveInt("maxQueueDepth", maxQ, 0, 10000);
    this.maxQueueWaitMs = validatePositiveInt("maxQueueWaitMs", maxWait, 0, 5000);
    this.maxCommitQueueDepth = validatePositiveInt("maxCommitQueueDepth", maxCommitQ, 0, 10000);
    this.maxCommitQueueWaitMs = validatePositiveInt("maxCommitQueueWaitMs", maxCommitWait, 0, 5000);
    this.maxRecoveryConcurrency = validatePositiveInt("maxRecoveryConcurrency", maxRec, 1, 100);
  }

  private incMap(map: Map<string, number>, key: string): void {
    map.set(key, (map.get(key) ?? 0) + 1);
  }

  private recordWait(op: OrdinaryAdmissionOp, ms: number): void {
    this.waitCount++;
    this.waitTotalMs += ms;
    if (ms > this.waitMaxMs) this.waitMaxMs = ms;
    if (this.waitSamples.length < 4096) {
      this.waitSamples.push(ms);
    }
    if (op === "CommitTicket") {
      this.commitWaitCount++;
      this.commitWaitTotalMs += ms;
      if (ms > this.commitWaitMaxMs) this.commitWaitMaxMs = ms;
    }
  }

  private recordHold(ms: number): void {
    this.holdCount++;
    this.holdTotalMs += ms;
    if (ms > this.holdMaxMs) this.holdMaxMs = ms;
  }

  private canAdmitImmediately(op: OrdinaryAdmissionOp): boolean {
    if (this.inFlight >= this.maxOrdinaryPermits) return false;
    if (op === "ReserveTicket" && this.reserveInFlight >= this.maxReservePermits) return false;
    return true;
  }

  private grantPermit(op: OrdinaryAdmissionOp): () => void {
    this.inFlight++;
    if (this.inFlight > this.peakInFlight) this.peakInFlight = this.inFlight;
    if (op === "ReserveTicket") {
      this.reserveInFlight++;
      if (this.reserveInFlight > this.peakReserveInFlight) this.peakReserveInFlight = this.reserveInFlight;
    }
    this.incMap(this.admittedByOp, op);
    const acquiredAt = performance.now();
    let released = false;

    return () => {
      if (released) return; // Double-release safe guard
      released = true;
      this.recordHold(performance.now() - acquiredAt);
      this.inFlight--;
      if (op === "ReserveTicket") {
        this.reserveInFlight--;
      }
      this.drainQueue();
    };
  }

  private drainQueue(): void {
    if (this.shutdownState === "FORCED") return;
    // Independent bounded queues: admit CommitTicket waiters before ReserveTicket waiters
    while (this.commitQueue.length > 0 && this.canAdmitImmediately("CommitTicket")) {
      const waiter = this.commitQueue.shift()!;
      if (waiter.settled) continue;
      waiter.settled = true;
      if (waiter.timer) clearTimeout(waiter.timer);
      waiter.cleanupAbort?.();
      if (waiter.admittedScope) waiter.admittedScope.admitted = true;
      this.recordWait("CommitTicket", performance.now() - waiter.enqueuedAt);
      waiter.resolve(this.grantPermit("CommitTicket"));
    }
    while (this.reserveQueue.length > 0 && this.canAdmitImmediately("ReserveTicket")) {
      const waiter = this.reserveQueue.shift()!;
      if (waiter.settled) continue;
      waiter.settled = true;
      if (waiter.timer) clearTimeout(waiter.timer);
      waiter.cleanupAbort?.();
      if (waiter.admittedScope) waiter.admittedScope.admitted = true;
      this.recordWait("ReserveTicket", performance.now() - waiter.enqueuedAt);
      waiter.resolve(this.grantPermit("ReserveTicket"));
    }
  }

  getShutdownState(): AdmissionShutdownState {
    return this.shutdownState;
  }

  getActiveScopeCount(): number {
    return this.activeScopes.size;
  }

  beginOrdinaryOperationScope(
    op: OrdinaryAdmissionOp,
    opts?: { signal?: AbortSignal; deadlineMs?: number },
  ): AdmissionOperationScope {
    if (this.enabled && this.shutdownState !== "RUNNING") {
      this.incMap(this.rejectedByOp, op);
      this.incMap(this.rejectionReasons, "ADMISSION_SHUTDOWN");
      throw new AdmissionLimitExceededError(
        `RESOURCE_EXHAUSTED: Admission controller shutting down (${op})`,
        "ADMISSION_SHUTDOWN",
        undefined,
        false,
      );
    }
    if (opts?.signal?.aborted) {
      this.incMap(this.rejectedByOp, op);
      this.incMap(this.rejectionReasons, "ADMISSION_CANCELLED");
      throw new AdmissionLimitExceededError(
        `RESOURCE_EXHAUSTED: Request cancelled before admission (${op})`,
        "ADMISSION_CANCELLED",
        undefined,
        false,
      );
    }
    if (opts?.deadlineMs !== undefined && Date.now() >= opts.deadlineMs) {
      this.incMap(this.rejectedByOp, op);
      this.incMap(this.rejectionReasons, "ADMISSION_DEADLINE_EXCEEDED");
      throw new AdmissionLimitExceededError(
        `RESOURCE_EXHAUSTED: Caller deadline expired before admission (${op})`,
        "ADMISSION_DEADLINE_EXCEEDED",
        undefined,
        false,
      );
    }

    const id = this.nextScopeId++;
    const state: InternalScopeState = {
      id,
      op,
      admitted: false,
      released: false,
      deadlineMs: opts?.deadlineMs,
      signal: opts?.signal,
    };

    const scope: AdmissionOperationScope = {
      [SCOPE_BRAND]: true,
      id,
      operation: op,
      release: () => {
        if (state.released) return;
        state.released = true;
        this.activeScopes.delete(scope);
        if (this.activeScopes.size === 0) {
          if (this.drainWaiters.length > 0) {
            const waiters = this.drainWaiters.splice(0, this.drainWaiters.length);
            for (const notify of waiters) notify();
          }
          if (this.allScopesReleasedWaiters.length > 0) {
            const relWaiters = this.allScopesReleasedWaiters.splice(0, this.allScopesReleasedWaiters.length);
            for (const notify of relWaiters) notify();
          }
        }
      },
    };
    this.activeScopes.set(scope, state);
    return scope;
  }

  async acquireOrdinaryPermit(
    op: OrdinaryAdmissionOp,
    opts?: { signal?: AbortSignal; deadlineMs?: number; scope?: AdmissionOperationScope },
  ): Promise<() => void> {
    let scopeState: InternalScopeState | undefined;
    if (opts?.scope !== undefined) {
      scopeState = this.activeScopes.get(opts.scope);
      if (!scopeState || scopeState.released || scopeState.op !== op || opts.scope[SCOPE_BRAND] !== true) {
        this.incMap(this.rejectedByOp, op);
        this.incMap(this.rejectionReasons, "ADMISSION_LIMIT_EXCEEDED");
        throw new AdmissionLimitExceededError(
          `RESOURCE_EXHAUSTED: Invalid or expired admission operation scope (${op})`,
          "ADMISSION_LIMIT_EXCEEDED",
          undefined,
          false,
        );
      }
    }

    const effectiveSignal = opts?.signal ?? scopeState?.signal;
    const effectiveDeadlineMs =
      opts?.deadlineMs !== undefined && scopeState?.deadlineMs !== undefined
        ? Math.min(opts.deadlineMs, scopeState.deadlineMs)
        : (opts?.deadlineMs ?? scopeState?.deadlineMs);

    if (!this.enabled) {
      if (effectiveSignal?.aborted) {
        throw new AdmissionLimitExceededError(
          `RESOURCE_EXHAUSTED: Request cancelled before admission (${op})`,
          "ADMISSION_CANCELLED",
          undefined,
          false,
        );
      }
      if (scopeState) scopeState.admitted = true;
      return () => {};
    }

    const isAdmittedContinuation = Boolean(scopeState?.admitted);
    if (
      this.shutdownState === "FORCED" ||
      this.shutdownState === "DRAINED" ||
      (this.shutdownState === "DRAINING" && !isAdmittedContinuation)
    ) {
      this.incMap(this.rejectedByOp, op);
      this.incMap(this.rejectionReasons, "ADMISSION_SHUTDOWN");
      throw new AdmissionLimitExceededError(
        `RESOURCE_EXHAUSTED: Admission controller shutting down (${op})`,
        "ADMISSION_SHUTDOWN",
        undefined,
        false,
      );
    }
    if (effectiveSignal?.aborted) {
      this.incMap(this.rejectedByOp, op);
      this.incMap(this.rejectionReasons, "ADMISSION_CANCELLED");
      throw new AdmissionLimitExceededError(
        `RESOURCE_EXHAUSTED: Request cancelled before admission (${op})`,
        "ADMISSION_CANCELLED",
        undefined,
        false,
      );
    }
    if (effectiveDeadlineMs !== undefined && Date.now() >= effectiveDeadlineMs) {
      this.incMap(this.rejectedByOp, op);
      this.incMap(this.rejectionReasons, "ADMISSION_DEADLINE_EXCEEDED");
      throw new AdmissionLimitExceededError(
        `RESOURCE_EXHAUSTED: Caller deadline expired before admission (${op})`,
        "ADMISSION_DEADLINE_EXCEEDED",
        undefined,
        false,
      );
    }

    // Immediate grant only if no higher-priority CommitTicket is waiting (or if this IS CommitTicket)
    if (
      this.canAdmitImmediately(op) &&
      (op === "CommitTicket" || this.commitQueue.length === 0)
    ) {
      if (scopeState) scopeState.admitted = true;
      this.recordWait(op, 0);
      return this.grantPermit(op);
    }

    const targetQueue = op === "CommitTicket" ? this.commitQueue : this.reserveQueue;
    const opMaxDepth = op === "CommitTicket" ? this.maxCommitQueueDepth : this.maxQueueDepth;
    const opMaxWaitMs = op === "CommitTicket" ? this.maxCommitQueueWaitMs : this.maxQueueWaitMs;

    if (opMaxDepth === 0 || opMaxWaitMs === 0 || targetQueue.length >= opMaxDepth) {
      this.incMap(this.rejectedByOp, op);
      if (op === "CommitTicket") this.commitQueueRejectedCount++;
      const reason: AdmissionRejectionReason =
        targetQueue.length >= opMaxDepth ? "ADMISSION_QUEUE_FULL" : "ADMISSION_LIMIT_EXCEEDED";
      this.incMap(this.rejectionReasons, reason);
      throw new AdmissionLimitExceededError(
        `RESOURCE_EXHAUSTED: ${reason} for ${op} (inFlight=${this.inFlight}/${this.maxOrdinaryPermits}, queued=${targetQueue.length}/${opMaxDepth})`,
        reason,
        Math.min(100, Math.max(25, opMaxWaitMs || 75)),
        true,
      );
    }

    const effectiveWaitMs =
      effectiveDeadlineMs !== undefined
        ? Math.min(opMaxWaitMs, Math.max(1, effectiveDeadlineMs - Date.now()))
        : opMaxWaitMs;

    this.incMap(this.queuedByOp, op);

    return await new Promise<() => void>((resolve, reject) => {
      const waiter: QueuedWaiter = {
        op,
        admittedScope: scopeState,
        resolve,
        reject,
        timer: null,
        enqueuedAt: performance.now(),
        settled: false,
      };

      const removeFromQueue = () => {
        const idx = targetQueue.indexOf(waiter);
        if (idx >= 0) targetQueue.splice(idx, 1);
      };

      if (effectiveSignal) {
        const onAbort = () => {
          if (waiter.settled) return;
          waiter.settled = true;
          if (waiter.timer) clearTimeout(waiter.timer);
          removeFromQueue();
          this.recordWait(op, performance.now() - waiter.enqueuedAt);
          this.incMap(this.rejectedByOp, op);
          this.incMap(this.rejectionReasons, "ADMISSION_CANCELLED");
          reject(
            new AdmissionLimitExceededError(
              `RESOURCE_EXHAUSTED: Queued request cancelled (${op})`,
              "ADMISSION_CANCELLED",
              undefined,
              false,
            ),
          );
        };
        effectiveSignal.addEventListener("abort", onAbort, { once: true });
        waiter.cleanupAbort = () => effectiveSignal?.removeEventListener("abort", onAbort);
      }

      waiter.timer = setTimeout(() => {
        if (waiter.settled) return;
        waiter.settled = true;
        waiter.cleanupAbort?.();
        removeFromQueue();
        this.recordWait(op, performance.now() - waiter.enqueuedAt);
        const callerDeadlineExpired = effectiveDeadlineMs !== undefined && Date.now() >= effectiveDeadlineMs;
        if (callerDeadlineExpired) {
          this.incMap(this.rejectedByOp, op);
          this.incMap(this.rejectionReasons, "ADMISSION_DEADLINE_EXCEEDED");
          reject(
            new AdmissionLimitExceededError(
              `RESOURCE_EXHAUSTED: Caller deadline expired while queued (${op})`,
              "ADMISSION_DEADLINE_EXCEEDED",
              undefined,
              false,
            ),
          );
          return;
        }
        this.incMap(this.queueTimeoutsByOp, op);
        this.incMap(this.rejectedByOp, op);
        if (op === "CommitTicket") {
          this.commitQueueRejectedCount++;
          this.commitQueueTimedOutCount++;
        }
        this.incMap(this.rejectionReasons, "ADMISSION_QUEUE_TIMEOUT");
        reject(
          new AdmissionLimitExceededError(
            `RESOURCE_EXHAUSTED: Admission queue wait exceeded ${effectiveWaitMs}ms for ${op}`,
            "ADMISSION_QUEUE_TIMEOUT",
            Math.min(100, Math.max(25, opMaxWaitMs)),
            true,
          ),
        );
      }, effectiveWaitMs);
      if (typeof waiter.timer.unref === "function") {
        waiter.timer.unref();
      }

      targetQueue.push(waiter);
      const qLen = this.commitQueue.length + this.reserveQueue.length;
      if (qLen > this.maxQueueDepthObserved) this.maxQueueDepthObserved = qLen;
      if (op === "CommitTicket" && this.commitQueue.length > this.commitQueueMaxDepthObserved) {
        this.commitQueueMaxDepthObserved = this.commitQueue.length;
      }
    });
  }

  async acquireRecoveryPermit(_op: RecoveryAdmissionOp): Promise<() => void> {
    if (!this.enabled) {
      return () => {};
    }
    if (this.recoveryInFlight < this.maxRecoveryConcurrency) {
      return this.grantRecoveryPermit();
    }
    this.recoveryQueued++;
    return await new Promise<() => void>((resolve) => {
      this.recoveryWaiters.push(resolve);
    });
  }

  private grantRecoveryPermit(): () => void {
    this.recoveryInFlight++;
    if (this.recoveryInFlight > this.recoveryPeak) this.recoveryPeak = this.recoveryInFlight;
    this.recoveryAdmitted++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.recoveryInFlight--;
      const next = this.recoveryWaiters.shift();
      if (next) {
        next(this.grantRecoveryPermit());
      }
    };
  }

  private rejectQueuedWaitersForShutdown(includeAdmittedScopes: boolean): void {
    for (const q of [this.commitQueue, this.reserveQueue]) {
      const remaining: QueuedWaiter[] = [];
      while (q.length > 0) {
        const w = q.shift()!;
        if (w.settled) continue;
        if (!includeAdmittedScopes && w.admittedScope?.admitted) {
          remaining.push(w);
          continue;
        }
        w.settled = true;
        if (w.timer) clearTimeout(w.timer);
        w.cleanupAbort?.();
        this.incMap(this.rejectedByOp, w.op);
        this.incMap(this.rejectionReasons, "ADMISSION_SHUTDOWN");
        w.reject(
          new AdmissionLimitExceededError(
            `RESOURCE_EXHAUSTED: Admission controller shutting down (${w.op})`,
            "ADMISSION_SHUTDOWN",
            undefined,
            false,
          ),
        );
      }
      for (const keep of remaining) q.push(keep);
    }
  }

  whenAllScopesReleased(): Promise<void> {
    if (this.activeScopes.size === 0) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      this.allScopesReleasedWaiters.push(resolve);
    });
  }

  shutdown(): void {
    if (this.shutdownState === "RUNNING") {
      this.shutdownState = "DRAINING";
    }
    this.rejectQueuedWaitersForShutdown(true);
    if (this.shutdownState === "DRAINING" && this.activeScopes.size === 0) {
      this.shutdownState = "DRAINED";
    }
  }

  async drainAndShutdown(drainGraceMs = 2000): Promise<AdmissionDrainResult> {
    if (this.drainPromise) {
      return await this.drainPromise;
    }
    const boundedGrace =
      typeof drainGraceMs === "number" && Number.isFinite(drainGraceMs) && drainGraceMs >= 0
        ? Math.floor(drainGraceMs)
        : 2000;

    this.drainPromise = (async (): Promise<AdmissionDrainResult> => {
      const start = performance.now();
      if (this.shutdownState === "RUNNING") {
        this.shutdownState = "DRAINING";
      }
      // Immediately reject queued callers that do not hold an already-admitted scope
      this.rejectQueuedWaitersForShutdown(false);

      if (this.activeScopes.size === 0) {
        if (this.shutdownState === "DRAINING") {
          this.shutdownState = "DRAINED";
        }
        return {
          state: this.shutdownState,
          drained: this.shutdownState === "DRAINED",
          remainingScopes: 0,
          elapsedMs: Number((performance.now() - start).toFixed(3)),
        };
      }

      if (boundedGrace > 0) {
        await new Promise<void>((resolve) => {
          let timer: ReturnType<typeof setTimeout>;
          const onAllDrained = () => {
            clearTimeout(timer);
            resolve();
          };
          this.drainWaiters.push(onAllDrained);
          timer = setTimeout(() => {
            const idx = this.drainWaiters.indexOf(onAllDrained);
            if (idx >= 0) this.drainWaiters.splice(idx, 1);
            resolve();
          }, boundedGrace);
          if (typeof timer.unref === "function") timer.unref();
        });
      }

      if (this.activeScopes.size === 0) {
        if (this.shutdownState === "DRAINING") {
          this.shutdownState = "DRAINED";
        }
        return {
          state: this.shutdownState,
          drained: true,
          remainingScopes: 0,
          elapsedMs: Number((performance.now() - start).toFixed(3)),
        };
      }

      this.shutdownState = "FORCED";
      this.rejectQueuedWaitersForShutdown(true);
      return {
        state: "FORCED",
        drained: false,
        remainingScopes: this.activeScopes.size,
        elapsedMs: Number((performance.now() - start).toFixed(3)),
      };
    })();

    return await this.drainPromise;
  }

  getMetricsSnapshot(): AdmissionMetricsSnapshot {
    const sortedWaits = [...this.waitSamples].sort((a, b) => a - b);
    const toRec = (m: Map<string, number>) => {
      const out: Record<string, number> = {};
      for (const [k, v] of m.entries()) out[k] = v;
      return out;
    };
    return {
      enabled: this.enabled,
      admittedByOperation: toRec(this.admittedByOp),
      rejectedByOperation: toRec(this.rejectedByOp),
      queuedByOperation: toRec(this.queuedByOp),
      queueTimeoutsByOperation: toRec(this.queueTimeoutsByOp),
      rejectionReasons: toRec(this.rejectionReasons),
      currentInFlight: this.inFlight,
      peakInFlight: this.peakInFlight,
      currentReserveInFlight: this.reserveInFlight,
      peakReserveInFlight: this.peakReserveInFlight,
      currentQueueDepth: this.commitQueue.length + this.reserveQueue.length,
      maxQueueDepthObserved: this.maxQueueDepthObserved,
      reserveQueueDepth: this.reserveQueue.length,
      commitQueueDepth: this.commitQueue.length,
      commitQueueMaxDepth: this.commitQueueMaxDepthObserved,
      commitQueueWaitMs: {
        count: this.commitWaitCount,
        totalMs: Number(this.commitWaitTotalMs.toFixed(3)),
        maxMs: Number(this.commitWaitMaxMs.toFixed(3)),
      },
      commitQueueRejected: this.commitQueueRejectedCount,
      commitQueueTimedOut: this.commitQueueTimedOutCount,
      waitDurationMs: {
        count: this.waitCount,
        totalMs: Number(this.waitTotalMs.toFixed(3)),
        maxMs: Number(this.waitMaxMs.toFixed(3)),
        p50: percentile(sortedWaits, 50),
        p95: percentile(sortedWaits, 95),
        p99: percentile(sortedWaits, 99),
      },
      permitHoldDurationMs: {
        count: this.holdCount,
        totalMs: Number(this.holdTotalMs.toFixed(3)),
        maxMs: Number(this.holdMaxMs.toFixed(3)),
      },
      recoveryConcurrency: {
        current: this.recoveryInFlight,
        peak: this.recoveryPeak,
        admitted: this.recoveryAdmitted,
        queued: this.recoveryQueued,
      },
    };
  }
}
