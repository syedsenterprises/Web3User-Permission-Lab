/**
 * Web3User Permission Lab — BLK-05 Phase 3B-2C
 * ConsensusCoordinator: Atomic etcd Proposal + PostgreSQL Application Orchestrator
 *
 * Responsibilities:
 * - In-process FIFO mutex (local optimization only; cross-replica safety relies on etcd CAS).
 * - Advisory cursor/anchor cache (updated only after both etcd and PG succeed; never authoritative).
 * - Bounded CAS-refresh retries (max 3) with deterministic, immutable proposal identity.
 * - Phase 3B-2A atomic fence outcome handling (CONFIRMED_COMMITTED / CONFIRMED_FAILED / INDETERMINATE).
 * - Bounded PostgreSQL SQLSTATE 40001 serialization retries on applyEntry().
 * - Strict duplicate receipt verification and single-TX onBeforePgCommit projection.
 */

import { createHash } from "node:crypto";
import {
  AmbiguousConsensusOutcomeError,
  EtcdConsensusLogWriter,
  getClusterAnchorPath,
  getConsensusLogKey,
  getEpochLogPrefix,
  getProposalFenceKey,
  type CursorAnchorPayload,
} from "./cross-store-recovery.js";
import {
  PostgresConsensusStore,
  type ConsensusBeforeCommitContext,
  type ConsensusExpectedReceipt,
} from "./consensus-store.js";
import {
  EtcdTransactionConflictError,
  normalizeUint64ClusterId,
  type EtcdKeyValue,
  type IEtcdClientAdapter,
} from "./etcd-client-adapter.js";
import { PG_SQLSTATE } from "./postgres-store.js";
import { computeCanonicalPayloadHash } from "./state-machine.js";
import type {
  CommittedConsensusEntry,
  ConsensusCommandType,
} from "./state-machine-types.js";
import type { PoolClient } from "pg";

export const MAX_COORDINATOR_CAS_RETRIES = 3;

export class ConsensusCasExhaustedError extends Error {
  public readonly attempts: number;
  constructor(attempts: number, message: string) {
    super(message);
    this.name = "ConsensusCasExhaustedError";
    this.attempts = attempts;
  }
}

export class ConsensusProposalFailedError extends Error {
  public readonly outcome = "CONFIRMED_FAILED" as const;
  public readonly proposalId: string;
  constructor(proposalId: string, details: string) {
    super(`Consensus proposal '${proposalId}' confirmed failed via atomic fence: ${details}`);
    this.name = "ConsensusProposalFailedError";
    this.proposalId = proposalId;
  }
}

export class ConsensusProposalIndeterminateError extends Error {
  public readonly outcome = "INDETERMINATE" as const;
  public readonly proposalId: string;
  constructor(proposalId: string, details: string) {
    super(`Consensus proposal '${proposalId}' outcome is INDETERMINATE (fail-closed, hold preserved): ${details}`);
    this.name = "ConsensusProposalIndeterminateError";
    this.proposalId = proposalId;
  }
}

export interface ConsensusCoordinatorConfig {
  readonly clusterId: string;
  readonly etcd: IEtcdClientAdapter;
  readonly consensusStore: PostgresConsensusStore;
  readonly writer?: EtcdConsensusLogWriter;
  /** Maximum CAS-refresh retries after anchor CAS conflict (default 3, capped at 3). */
  readonly maxCasRetries?: number;
  /** Maximum PostgreSQL transient error retries (40001, 55P03, 40P01; default 5). */
  readonly maxPgSerializationRetries?: number;
  readonly etcdTimeoutMs?: number;
}

export interface ProposeAndCommitInput<T extends ConsensusCommandType = ConsensusCommandType> {
  readonly epochId: string;
  readonly epochHeight: number;
  readonly raftTerm: bigint;
  readonly commandType: T;
  readonly payload: CommittedConsensusEntry<T>["payload"];
  /** Deterministic proposal ID; if omitted, derived deterministically from proposalIdentityKey. */
  readonly proposalId?: string;
  /** Used to derive deterministic proposalId when proposalId is omitted. */
  readonly proposalIdentityKey?: string;
  readonly committedAtSeconds?: number;
  readonly canonicalizationVersion?: 1 | 2;
  /** Optional SQL-only hook executed inside PostgresConsensusStore's SERIALIZABLE tx. */
  readonly onBeforePgCommit?: (
    client: PoolClient,
    context: ConsensusBeforeCommitContext,
  ) => Promise<void>;
  /** Expected receipt metadata for strict duplicate TICKET_COMMIT verification. */
  readonly expectedReceipt?: ConsensusExpectedReceipt;
  /** Optional cancellation signal checked before proposals/retries and during backoff. */
  readonly signal?: AbortSignal;
}

export interface ProposeAndCommitResult {
  readonly entry: CommittedConsensusEntry;
  readonly anchorModRevision: bigint;
  readonly recoveredFromAmbiguousTxn: boolean;
  readonly casRetriesUsed: number;
  readonly pgSerializationRetriesUsed: number;
  readonly duplicateDetected: boolean;
}

export interface AdvisoryCursorCache {
  readonly epochId: string | null;
  readonly expectedAnchorModRevision: bigint | null;
  readonly nextAppLogIndex: bigint | null;
}

const RETRYABLE_PG_SQLSTATES: ReadonlySet<string> = new Set([
  PG_SQLSTATE.SERIALIZATION_FAILURE, // 40001
  PG_SQLSTATE.LOCK_NOT_AVAILABLE, // 55P03
  PG_SQLSTATE.DEADLOCK_DETECTED, // 40P01
]);

function isTransientPgRetryableError(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; depth < 4 && cur && typeof cur === "object"; depth++) {
    const code = (cur as Record<string, unknown>).code;
    if (typeof code === "string" && RETRYABLE_PG_SQLSTATES.has(code)) {
      return true;
    }
    cur = (cur as Record<string, unknown>).originalError ?? (cur as Record<string, unknown>).cause;
  }
  return false;
}

function parseAnchorKv(kv: EtcdKeyValue | null): CursorAnchorPayload | null {
  if (!kv) return null;
  try {
    const parsed = JSON.parse(kv.value) as Partial<CursorAnchorPayload>;
    if (
      !parsed ||
      typeof parsed.clusterId !== "string" ||
      typeof parsed.epochId !== "string" ||
      typeof parsed.lastAppliedAppIndex !== "string"
    ) {
      return null;
    }
    return parsed as CursorAnchorPayload;
  } catch {
    return null;
  }
}

export class ConsensusCoordinator {
  private readonly clusterId: string;
  private readonly etcd: IEtcdClientAdapter;
  private readonly consensusStore: PostgresConsensusStore;
  private readonly writer: EtcdConsensusLogWriter;
  private readonly maxCasRetries: number;
  private readonly maxPgSerializationRetries: number;
  private readonly etcdTimeoutMs: number;

  // In-process FIFO mutex (local optimization only; NOT a distributed leadership lock)
  private mutexTail: Promise<void> = Promise.resolve();
  private closed = false;
  private readonly closeWaiters = new Set<() => void>();

  // Strictly advisory cache; never authoritative
  private cachedEpochId: string | null = null;
  private cachedAnchorModRevision: bigint | null = null;
  private cachedNextAppLogIndex: bigint | null = null;
  private cachedEtcdClusterId: string | undefined = undefined;

  constructor(config: ConsensusCoordinatorConfig) {
    if (!config.clusterId || config.clusterId.trim().length === 0) {
      throw new Error("ConsensusCoordinator requires a non-empty clusterId");
    }
    this.clusterId = config.clusterId;
    this.etcd = config.etcd;
    this.consensusStore = config.consensusStore;
    this.writer = config.writer ?? new EtcdConsensusLogWriter(config.etcd, config.clusterId);
    const requestedCas = config.maxCasRetries ?? MAX_COORDINATOR_CAS_RETRIES;
    this.maxCasRetries = Math.max(0, Math.min(MAX_COORDINATOR_CAS_RETRIES, requestedCas));
    this.maxPgSerializationRetries = Math.max(0, config.maxPgSerializationRetries ?? 5);
    this.etcdTimeoutMs = config.etcdTimeoutMs ?? 5000;
  }

  public static deriveDeterministicProposalId(
    clusterId: string,
    epochId: string,
    commandType: ConsensusCommandType,
    identityKey: string,
  ): string {
    if (!clusterId || clusterId.trim().length === 0) {
      throw new Error("deriveDeterministicProposalId requires non-empty clusterId");
    }
    if (!epochId || epochId.trim().length === 0) {
      throw new Error("deriveDeterministicProposalId requires non-empty epochId");
    }
    if (!identityKey || identityKey.trim().length === 0) {
      throw new Error("deriveDeterministicProposalId requires non-empty identityKey");
    }
    const canonical = JSON.stringify([
      "w3u-proposal-v1",
      clusterId,
      epochId,
      commandType,
      identityKey,
    ]);
    return `prop-${createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 32)}`;
  }

  public getAdvisoryCursorCache(): AdvisoryCursorCache {
    return {
      epochId: this.cachedEpochId,
      expectedAnchorModRevision: this.cachedAnchorModRevision,
      nextAppLogIndex: this.cachedNextAppLogIndex,
    };
  }

  public isClosed(): boolean {
    return this.closed;
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const wake of [...this.closeWaiters]) {
      wake();
    }
    this.closeWaiters.clear();
  }

  private assertNotClosedOrAborted(signal?: AbortSignal): void {
    if (this.closed) {
      throw new Error("ConsensusCoordinator is closed");
    }
    if (signal?.aborted) {
      const reason = signal.reason;
      throw reason instanceof Error ? reason : new Error(`Operation cancelled: ${String(reason ?? "AbortError")}`);
    }
  }

  private async sleepBackoff(delayMs: number, signal?: AbortSignal): Promise<void> {
    this.assertNotClosedOrAborted(signal);
    if (delayMs <= 0) return;
    await new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | null = null;
      const cleanup = () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        this.closeWaiters.delete(onCancel);
        signal?.removeEventListener("abort", onCancel);
      };
      const onCancel = () => {
        cleanup();
        try {
          this.assertNotClosedOrAborted(signal);
          reject(new Error("ConsensusCoordinator backoff cancelled"));
        } catch (err) {
          reject(err);
        }
      };
      this.closeWaiters.add(onCancel);
      signal?.addEventListener("abort", onCancel, { once: true });
      timer = setTimeout(() => {
        cleanup();
        resolve();
      }, delayMs);
    });
  }

  private invalidateAdvisoryCache(): void {
    this.cachedEpochId = null;
    this.cachedAnchorModRevision = null;
    this.cachedNextAppLogIndex = null;
    this.cachedEtcdClusterId = undefined;
  }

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
   * Refreshes authoritative cursor state from etcd anchor + PostgreSQL durable state,
   * catching up any committed etcd suffix entries into PostgreSQL if another replica advanced.
   */
  private async refreshAuthoritativeCursor(
    epochId: string,
    commandType?: ConsensusCommandType,
    signal?: AbortSignal,
  ): Promise<{
    expectedAnchorModRevision: bigint;
    nextAppLogIndex: bigint;
    etcdClusterId?: string;
  }> {
    this.assertNotClosedOrAborted(signal);
    const pgState = await this.consensusStore.recover(epochId);
    this.assertNotClosedOrAborted(signal);
    const pgRaft = await this.consensusStore.getRaftState(epochId);
    const pgEtcdClusterId = normalizeUint64ClusterId(pgRaft?.etcdClusterId);
    if (pgState.lastAppliedAppIndex > 0n && !pgEtcdClusterId) {
      throw new Error(
        `LEGACY_ETCD_CLUSTER_ID_MISSING: Populated legacy witness_raft_state row for (${this.clusterId}, ${epochId}) has NULL etcd_cluster_id; explicit operator reconciliation required`,
      );
    }
    const health = await this.etcd.healthCheck(this.etcdTimeoutMs);
    const connectedEtcdClusterId = normalizeUint64ClusterId(health.clusterId);
    if (connectedEtcdClusterId && pgEtcdClusterId && connectedEtcdClusterId !== pgEtcdClusterId) {
      throw new Error(
        `etcd cluster_id mismatch between connected etcd ('${connectedEtcdClusterId}') and PostgreSQL witness_raft_state ('${pgEtcdClusterId}')`,
      );
    }

    const anchorPath = getClusterAnchorPath(this.clusterId);
    const anchorKv = await this.etcd.get(anchorPath, {
      serializable: false,
      timeoutMs: this.etcdTimeoutMs,
    });

    if (!anchorKv) {
      if (pgState.lastAppliedAppIndex > 0n) {
        throw new Error(
          `Authoritative etcd anchor '${anchorPath}' missing while PostgreSQL holds index ${pgState.lastAppliedAppIndex.toString()}`,
        );
      }
      return {
        expectedAnchorModRevision: 0n,
        nextAppLogIndex: 1n,
        etcdClusterId: connectedEtcdClusterId,
      };
    }

    const anchor = parseAnchorKv(anchorKv);
    if (!anchor || anchor.clusterId !== this.clusterId) {
      throw new Error(`Invalid or mismatched etcd cursor anchor at '${anchorPath}'`);
    }
    const anchorEtcdClusterId = normalizeUint64ClusterId(anchor.etcdClusterId);
    if (pgEtcdClusterId && !anchorEtcdClusterId) {
      throw new Error(
        `Cursor anchor at '${anchorPath}' is missing etcdClusterId while PostgreSQL has bound etcd_cluster_id '${pgEtcdClusterId}'`,
      );
    }
    if (pgEtcdClusterId && !connectedEtcdClusterId) {
      throw new Error(
        `Connected etcd cluster_id is missing while PostgreSQL has bound etcd_cluster_id '${pgEtcdClusterId}'`,
      );
    }
    if (connectedEtcdClusterId && anchorEtcdClusterId && connectedEtcdClusterId !== anchorEtcdClusterId) {
      throw new Error(
        `etcd cluster_id mismatch between connected etcd ('${connectedEtcdClusterId}') and cursor anchor ('${anchorEtcdClusterId}')`,
      );
    }
    if (pgEtcdClusterId && anchorEtcdClusterId && pgEtcdClusterId !== anchorEtcdClusterId) {
      throw new Error(
        `etcd cluster_id mismatch between PostgreSQL ('${pgEtcdClusterId}') and cursor anchor ('${anchorEtcdClusterId}')`,
      );
    }

    if (anchor.epochId !== epochId && commandType !== "EPOCH_ADVANCE") {
      throw new Error(
        `Authoritative etcd anchor epoch '${anchor.epochId}' does not match requested epoch '${epochId}'`,
      );
    }

    const anchorIndex = BigInt(anchor.lastAppliedAppIndex);
    if (anchor.epochId === epochId && anchorIndex > pgState.lastAppliedAppIndex) {
      // Catch up PostgreSQL from committed etcd log entries written by another replica
      for (let idx = pgState.lastAppliedAppIndex + 1n; idx <= anchorIndex; idx += 1n) {
        this.assertNotClosedOrAborted(signal);
        const logKey = getConsensusLogKey(this.clusterId, epochId, idx);
        const logKv = await this.etcd.get(logKey, {
          serializable: false,
          timeoutMs: this.etcdTimeoutMs,
        });
        this.assertNotClosedOrAborted(signal);
        if (!logKv) {
          throw new Error(`Missing etcd consensus log key '${logKey}' during CAS refresh`);
        }
        const rec = JSON.parse(logKv.value) as {
          epochId: string;
          appLogIndex: string;
          raftTerm: string;
          commandType: ConsensusCommandType;
          proposalId: string;
          payloadHash: string;
          canonicalizationVersion: 1 | 2;
          committedAtSeconds: number;
          payload: CommittedConsensusEntry["payload"];
        };
        const deserializedPayload = deserializeBigInts(rec.payload);
        await this.applyToPostgresWithRetry(
          {
            epochId: rec.epochId,
            appLogIndex: BigInt(rec.appLogIndex),
            raftTerm: BigInt(rec.raftTerm),
            commandType: rec.commandType,
            proposalId: rec.proposalId,
            payloadHash: rec.payloadHash,
            canonicalizationVersion: rec.canonicalizationVersion,
            committedAtSeconds: rec.committedAtSeconds,
            payload: deserializedPayload,
            physicalCursor: {
              etcdRevision: anchorKv.modRevision,
              subIndex: 0,
            },
          },
          {},
          signal,
        );
      }
    }

    return {
      expectedAnchorModRevision: anchorKv.modRevision,
      nextAppLogIndex: anchorIndex + 1n,
    };
  }

  /**
   * Proposes a consensus command to etcd and applies it atomically to PostgreSQL.
   * Uses a single deterministic `proposalId` across CAS-refresh retries and PG 40001 retries.
   */
  public async proposeAndCommit<T extends ConsensusCommandType>(
    input: ProposeAndCommitInput<T>,
  ): Promise<ProposeAndCommitResult> {
    const proposalId =
      input.proposalId ??
      (input.proposalIdentityKey
        ? ConsensusCoordinator.deriveDeterministicProposalId(
            this.clusterId,
            input.epochId,
            input.commandType,
            input.proposalIdentityKey,
          )
        : "");
    if (!proposalId || proposalId.trim().length === 0) {
      throw new Error("ConsensusCoordinator requires proposalId or proposalIdentityKey");
    }

    const canonVersion: 1 | 2 = input.canonicalizationVersion ?? 2;
    const committedAtSeconds = input.committedAtSeconds ?? Math.floor(Date.now() / 1000);
    // Validate canonical payload hash upfront so payload identity is immutable across retries
    computeCanonicalPayloadHash(input.payload, canonVersion);

    return this.withMutex(async () => {
      this.assertNotClosedOrAborted(input.signal);
      let casRetriesUsed = 0;

      // Initialize advisory cursor from cache if matching epoch, otherwise refresh from etcd+PG
      let cursor: { expectedAnchorModRevision: bigint; nextAppLogIndex: bigint; etcdClusterId?: string };
      if (
        this.cachedEpochId === input.epochId &&
        this.cachedAnchorModRevision !== null &&
        this.cachedNextAppLogIndex !== null
      ) {
        cursor = {
          expectedAnchorModRevision: this.cachedAnchorModRevision,
          nextAppLogIndex: this.cachedNextAppLogIndex,
          etcdClusterId: this.cachedEtcdClusterId,
        };
      } else {
        cursor = await this.refreshAuthoritativeCursor(input.epochId, input.commandType, input.signal);
      }

      let writerResult;
      while (true) {
        this.assertNotClosedOrAborted(input.signal);
        try {
          writerResult = await this.writer.commitEntry({
            epochId: input.epochId,
            epochHeight: input.epochHeight,
            appLogIndex: cursor.nextAppLogIndex,
            raftTerm: input.raftTerm,
            commandType: input.commandType,
            payload: input.payload,
            proposalId,
            committedAtSeconds,
            canonicalizationVersion: canonVersion,
            expectedPriorAnchorModRevision: cursor.expectedAnchorModRevision,
            etcdClusterId: cursor.etcdClusterId,
            timeoutMs: this.etcdTimeoutMs,
          });
          break;
        } catch (err) {
          if (err instanceof AmbiguousConsensusOutcomeError) {
            this.invalidateAdvisoryCache();
            if (err.outcome === "CONFIRMED_FAILED") {
              throw new ConsensusProposalFailedError(proposalId, err.details);
            }
            throw new ConsensusProposalIndeterminateError(proposalId, err.details);
          }

          if (err instanceof EtcdTransactionConflictError) {
            this.invalidateAdvisoryCache();
            if (casRetriesUsed >= this.maxCasRetries) {
              throw new ConsensusCasExhaustedError(
                casRetriesUsed + 1,
                `CAS conflict persisted after ${this.maxCasRetries} refresh retries for proposal '${proposalId}'`,
              );
            }
            casRetriesUsed += 1;
            this.assertNotClosedOrAborted(input.signal);
            cursor = await this.refreshAuthoritativeCursor(input.epochId, input.commandType, input.signal);
            continue;
          }

          this.invalidateAdvisoryCache();
          throw err;
        }
      }

      // etcd commit succeeded; apply to PostgreSQL (never advance cache if PG fails!)
      try {
        const { applyResult, pgRetriesUsed } = await this.applyToPostgresWithRetry(
          writerResult.entry,
          {
            onBeforePgCommit: input.onBeforePgCommit,
            expectedReceipt: input.expectedReceipt,
            requireReceiptOnDuplicateCommit: input.commandType === "TICKET_COMMIT",
            refreshAuthoritativeStateOnDuplicate: true,
            etcdClusterId: cursor.etcdClusterId,
          },
          input.signal,
        );

        // Update advisory cache ONLY after both etcd AND PostgreSQL succeed
        this.cachedEpochId = input.epochId;
        this.cachedAnchorModRevision = writerResult.anchorModRevision;
        this.cachedNextAppLogIndex = writerResult.entry.appLogIndex + 1n;
        this.cachedEtcdClusterId = cursor.etcdClusterId;

        return {
          entry: writerResult.entry,
          anchorModRevision: writerResult.anchorModRevision,
          recoveredFromAmbiguousTxn: writerResult.recoveredFromAmbiguousTxn,
          casRetriesUsed,
          pgSerializationRetriesUsed: pgRetriesUsed,
          duplicateDetected: Boolean(applyResult.duplicateDetected),
        };
      } catch (pgErr) {
        this.invalidateAdvisoryCache();
        throw pgErr;
      }
    });
  }

  /**
   * Applies or reconciles an already-committed consensus entry into PostgreSQL
   * with bounded transient PostgreSQL error retries (40001, 55P03, 40P01) and strict receipt verification.
   */
  public async reconcileCommittedEntry(
    entry: CommittedConsensusEntry,
    options: {
      readonly onBeforePgCommit?: ProposeAndCommitInput["onBeforePgCommit"];
      readonly expectedReceipt?: ConsensusExpectedReceipt;
      readonly signal?: AbortSignal;
    } = {},
  ): Promise<{ pgSerializationRetriesUsed: number; duplicateDetected: boolean }> {
    return this.withMutex(async () => {
      this.assertNotClosedOrAborted(options.signal);
      try {
        const { applyResult, pgRetriesUsed } = await this.applyToPostgresWithRetry(
          entry,
          {
            onBeforePgCommit: options.onBeforePgCommit,
            expectedReceipt: options.expectedReceipt,
            requireReceiptOnDuplicateCommit: entry.commandType === "TICKET_COMMIT",
            refreshAuthoritativeStateOnDuplicate: true,
          },
          options.signal,
        );
        return {
          pgSerializationRetriesUsed: pgRetriesUsed,
          duplicateDetected: Boolean(applyResult.duplicateDetected),
        };
      } catch (err) {
        this.invalidateAdvisoryCache();
        throw err;
      }
    });
  }

  /**
   * BLK-05 Phase 3B-2E: Consensus-aware inspection/fencing for expired outbox rows.
   * Never infers CONFIRMED_FAILED from an expired outbox lease alone.
   *
   * 1. Reads etcd anchor & epoch log linearly.
   * 2. If the ticket's deterministic `proposalId` already committed in etcd -> returns "CONFIRMED_COMMITTED".
   * 3. Otherwise attempts an atomic `txn().if(anchor.Mod == observedMod && fenceKey.Create == 0).then(put fenceKey)`.
   *    Only if the atomic fence succeeds (or `fenceKey` already exists) does it return "CONFIRMED_FAILED".
   * 4. Any etcd unavailability, timeout, or concurrent anchor movement returns "INDETERMINATE".
   */
  public async inspectOrFencePendingTicketProposal(params: {
    readonly epochId: string;
    readonly ticketId: string;
    readonly allocatedSeq: string;
  }): Promise<"CONFIRMED_COMMITTED" | "CONFIRMED_FAILED" | "INDETERMINATE"> {
    const proposalId = ConsensusCoordinator.deriveDeterministicProposalId(
      this.clusterId,
      params.epochId,
      "TICKET_COMMIT",
      `${params.ticketId}:${params.epochId}:${params.allocatedSeq}`,
    );
    const anchorPath = getClusterAnchorPath(this.clusterId);
    const epochPrefix = getEpochLogPrefix(this.clusterId, params.epochId);
    const fenceKey = getProposalFenceKey(this.clusterId, params.epochId, proposalId);

    try {
      const anchorKv = await this.etcd.get(anchorPath, {
        serializable: false,
        timeoutMs: this.etcdTimeoutMs,
      });
      const logKvs = await this.etcd.getRange(epochPrefix, {
        timeoutMs: this.etcdTimeoutMs,
      });

      for (const kv of logKvs) {
        try {
          const parsed = JSON.parse(kv.value) as {
            clusterId?: unknown;
            epochId?: unknown;
            appLogIndex?: unknown;
            commandType?: unknown;
            proposalId?: unknown;
            payloadHash?: unknown;
            payload?: { ticketId?: unknown; epochId?: unknown } | null;
          };
          if (parsed?.proposalId !== proposalId) {
            continue;
          }
          const validCluster = parsed.clusterId === this.clusterId;
          const validEpoch = parsed.epochId === params.epochId;
          const validCommand = parsed.commandType === "TICKET_COMMIT";
          const validIndex = typeof parsed.appLogIndex === "string" && parsed.appLogIndex.length > 0;
          const validHash = typeof parsed.payloadHash === "string" && parsed.payloadHash.length > 0;
          const validPayload =
            Boolean(parsed.payload) &&
            typeof parsed.payload === "object" &&
            parsed.payload?.ticketId === params.ticketId &&
            (parsed.payload?.epochId === undefined || parsed.payload?.epochId === params.epochId);
          if (validCluster && validEpoch && validCommand && validIndex && validHash && validPayload) {
            return "CONFIRMED_COMMITTED";
          }
          // Matched proposalId but malformed/mismatched identity: fail closed.
          return "INDETERMINATE";
        } catch {
          // Ignore unrelated malformed entries here; CrossStoreRecoveryCoordinator fails closed on corrupt log
        }
      }

      const observedAnchorMod = anchorKv ? anchorKv.modRevision : 0n;
      const fencePayload = JSON.stringify({
        clusterId: this.clusterId,
        epochId: params.epochId,
        proposalId,
        ticketId: params.ticketId,
        allocatedSeq: params.allocatedSeq,
        fencedBy: "OUTBOX_SWEEPER",
        fencedAtMs: Date.now(),
      });

      const txnBuilder = this.etcd.txn();
      if (observedAnchorMod === 0n) {
        txnBuilder.if({ key: anchorPath, target: "Create", operator: "==", value: 0n });
      } else {
        txnBuilder.if({ key: anchorPath, target: "Mod", operator: "==", value: observedAnchorMod });
      }
      const txnRes = await txnBuilder
        .and({ key: fenceKey, target: "Create", operator: "==", value: 0n })
        .then({ type: "put", key: fenceKey, value: fencePayload })
        .else({ type: "get", key: fenceKey })
        .commit({ timeoutMs: this.etcdTimeoutMs });

      if (txnRes.succeeded) {
        return "CONFIRMED_FAILED";
      }
      const fenceKv = txnRes.responses[0]?.kv ?? null;
      if (fenceKv) {
        try {
          const tombstone = JSON.parse(fenceKv.value) as {
            clusterId?: unknown;
            epochId?: unknown;
            proposalId?: unknown;
            ticketId?: unknown;
            allocatedSeq?: unknown;
          };
          const validCluster = tombstone?.clusterId === this.clusterId;
          const validEpoch = tombstone?.epochId === params.epochId;
          const validProposal = tombstone?.proposalId === proposalId;
          const validTicket =
            tombstone?.ticketId === undefined || tombstone.ticketId === params.ticketId;
          const validSeq =
            tombstone?.allocatedSeq === undefined ||
            String(tombstone.allocatedSeq) === params.allocatedSeq;
          if (validCluster && validEpoch && validProposal && validTicket && validSeq) {
            return "CONFIRMED_FAILED";
          }
        } catch {
          // Malformed tombstone JSON must fail closed as INDETERMINATE.
        }
        return "INDETERMINATE";
      }
      return "INDETERMINATE";
    } catch {
      return "INDETERMINATE";
    }
  }

  /**
   * Serialized, idempotent catch-up of committed etcd log entries for `epochId`
   * into PostgreSQL via PostgresConsensusStore (no second projection writer).
   */
  public async reconcileCommittedEpoch(
    epochId: string,
    options: { readonly signal?: AbortSignal } = {},
  ): Promise<{ appliedCount: number }> {
    return this.withMutex(async () => {
      this.assertNotClosedOrAborted(options.signal);
      const pgState = await this.consensusStore.recover(epochId);
      const epochPrefix = getEpochLogPrefix(this.clusterId, epochId);
      const logKvs = await this.etcd.getRange(epochPrefix, {
        serializable: false,
        timeoutMs: this.etcdTimeoutMs,
      });

      const entries: Array<{
        appLogIndex: bigint;
        rec: {
          clusterId: string;
          epochId: string;
          appLogIndex: string;
          raftTerm: string;
          commandType: ConsensusCommandType;
          proposalId: string;
          payloadHash: string;
          canonicalizationVersion: 1 | 2;
          committedAtSeconds: number;
          payload: CommittedConsensusEntry["payload"];
        };
        modRevision: bigint;
      }> = [];

      for (const kv of logKvs) {
        const rec = JSON.parse(kv.value) as {
          clusterId: string;
          epochId: string;
          appLogIndex: string;
          raftTerm: string;
          commandType: ConsensusCommandType;
          proposalId: string;
          payloadHash: string;
          canonicalizationVersion: 1 | 2;
          committedAtSeconds: number;
          payload: CommittedConsensusEntry["payload"];
        };
        if (rec.clusterId !== this.clusterId || rec.epochId !== epochId) {
          throw new Error(
            `Mismatched consensus log identity at '${kv.key}': expected (${this.clusterId}, ${epochId})`,
          );
        }
        const idx = BigInt(rec.appLogIndex);
        if (idx > pgState.lastAppliedAppIndex) {
          entries.push({ appLogIndex: idx, rec, modRevision: kv.modRevision });
        }
      }

      entries.sort((a, b) => (a.appLogIndex < b.appLogIndex ? -1 : a.appLogIndex > b.appLogIndex ? 1 : 0));

      let appliedCount = 0;
      for (const item of entries) {
        const deserializedPayload = deserializeBigInts(item.rec.payload);
        await this.applyToPostgresWithRetry(
          {
            epochId: item.rec.epochId,
            appLogIndex: item.appLogIndex,
            raftTerm: BigInt(item.rec.raftTerm),
            commandType: item.rec.commandType,
            proposalId: item.rec.proposalId,
            payloadHash: item.rec.payloadHash,
            canonicalizationVersion: item.rec.canonicalizationVersion,
            committedAtSeconds: item.rec.committedAtSeconds,
            payload: deserializedPayload,
            physicalCursor: {
              etcdRevision: item.modRevision,
              subIndex: 0,
            },
          },
          {},
          options.signal,
        );
        appliedCount++;
      }

      this.invalidateAdvisoryCache();
      return { appliedCount };
    });
  }

  private async applyToPostgresWithRetry(
    entry: CommittedConsensusEntry,
    applyOptions: {
      readonly onBeforePgCommit?: ProposeAndCommitInput["onBeforePgCommit"];
      readonly expectedReceipt?: ConsensusExpectedReceipt;
      readonly requireReceiptOnDuplicateCommit?: boolean;
      readonly refreshAuthoritativeStateOnDuplicate?: boolean;
      readonly etcdClusterId?: string;
    },
    signal?: AbortSignal,
  ) {
    let pgRetriesUsed = 0;
    while (true) {
      this.assertNotClosedOrAborted(signal);
      try {
        const applyResult = await this.consensusStore.applyEntry(entry, applyOptions);
        return { applyResult, pgRetriesUsed };
      } catch (err) {
        if (isTransientPgRetryableError(err) && pgRetriesUsed < this.maxPgSerializationRetries) {
          const delayMs = Math.min(250, Math.floor(15 * Math.pow(2, pgRetriesUsed) + Math.random() * 15));
          pgRetriesUsed += 1;
          await this.sleepBackoff(delayMs, signal);
          continue;
        }
        throw err;
      }
    }
  }
}

function deserializeBigInts<T>(obj: T): T {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj === "string" && /^-?\d+n$/.test(obj)) {
    return BigInt(obj.slice(0, -1)) as unknown as T;
  }
  if (Array.isArray(obj)) {
    return obj.map((item) => deserializeBigInts(item)) as unknown as T;
  }
  if (typeof obj === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (
        (k === "sequenceFloor" ||
          k === "debitedAmount" ||
          k === "cumulativeSpentAfter" ||
          k === "maxLimit") &&
        typeof v === "string" &&
        /^-?\d+$/.test(v)
      ) {
        out[k] = BigInt(v);
      } else {
        out[k] = deserializeBigInts(v);
      }
    }
    return out as T;
  }
  return obj;
}
