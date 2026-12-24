/**
 * Web3User Permission Lab - BLK-05 Phase 2
 * EtcdConsensusLogWriter, CrossStoreCursorVerifier & CrossStoreRecoveryCoordinator
 *
 * Implements the approved atomic event-plus-anchor etcd transaction protocol
 * and fail-closed cross-store cursor verification / recovery state machine:
 * - Anchor path: `/web3user/clusters/<clusterId>/cursor-anchor`
 * - Uses `anchorKv.modRevision` as the authoritative etcd transaction revision
 * - Distinguishes current-value range reads of retained append-only log keys
 *   from historical revision compaction (`EtcdCompactedError`)
 * - Preserves `BLK-02` PG-only operation independent of optional `etcd`
 */

import pg from "pg";
import {
  EtcdCompactedError,
  EtcdTimeoutError,
  EtcdTransactionConflictError,
  EtcdUnavailableError,
  normalizeUint64ClusterId,
  type IEtcdClientAdapter,
  type EtcdKeyValue,
} from "./etcd-client-adapter.js";
import {
  PostgresConsensusStore,
  computeLegacyRecoveryBoundaryId,
  type ConsensusSnapshotLoader,
  type PersistedSnapshotRecord,
} from "./consensus-store.js";
import type { SnapshotManager } from "./snapshot-manager.js";
import {
  verifyCheckpointDescendantBridge,
  verifyEpochTrustBundle,
  verifyExternalCheckpointSignature,
  verifyInitialGenesisAuthorizationV1,
  type AuthorizedEpochKey,
  type CheckpointBridgeAttestationV1,
  type EpochTrustBundle,
  type ExternalCheckpointProvider,
  type ExternalMonotonicityCheckpointV1,
  type OperatorTrustedKeyEntry,
  type SignedInitialGenesisAuthorizationV1,
  type SignedSnapshotManifestV1,
} from "./snapshot-manifest.js";
import type { BootstrapTrustedKeyEntry } from "./state-machine-types.js";
import {
  acquireClusterRecoverySyncSessionLock,
  releaseClusterRecoverySyncSessionLock,
} from "./recovery-execution-guards.js";
import { computeBootstrapTrustDigest, computeCanonicalPayloadHash, computeConsensusEntryHash } from "./state-machine.js";
import type {
  ApplicationState,
  CommittedConsensusEntry,
  ConsensusCommandType,
} from "./state-machine-types.js";

// ============================================================================
// Types & Classifications
// ============================================================================

export type CrossStoreRecoveryState =
  | "CONSISTENT"
  | "ETCD_AHEAD_RECOVERABLE"
  | "PG_AHEAD_DIVERGED"
  | "ANCHOR_MISSING"
  | "ANCHOR_MISMATCH"
  | "COMPACTION_BLOCKED"
  | "ETCD_UNAVAILABLE"
  | "OPERATOR_RECONCILIATION_REQUIRED";

export interface CursorAnchorPayload {
  readonly clusterId: string;
  readonly epochId: string;
  readonly epochHeight: number;
  readonly lastAppliedAppIndex: string;
  readonly lastAppliedProposalId: string;
  readonly lastAppliedPayloadHash: string;
  /** Diagnostic only; authoritative revision of the anchor write is anchorKv.modRevision. */
  readonly priorEtcdRevision: string;
  /** BLK-05 Phase 4D-1: Authoritative uint64 etcd cluster_id bound to this anchor. */
  readonly etcdClusterId?: string;
}

export interface StoredEtcdConsensusRecord {
  readonly clusterId: string;
  readonly epochId: string;
  readonly epochHeight: number;
  readonly appLogIndex: string;
  readonly raftTerm: string;
  readonly commandType: ConsensusCommandType;
  readonly proposalId: string;
  readonly payloadHash: string;
  readonly consensusEntryHash?: string;
  readonly canonicalizationVersion: 1 | 2;
  readonly committedAtSeconds: number;
  readonly payload: Record<string, unknown>;
}

export interface EtcdWriterInput<T extends ConsensusCommandType = ConsensusCommandType> {
  readonly epochId: string;
  readonly epochHeight: number;
  readonly appLogIndex: bigint;
  readonly raftTerm: bigint;
  readonly commandType: T;
  readonly payload: CommittedConsensusEntry<T>["payload"];
  readonly proposalId: string;
  readonly committedAtSeconds?: number;
  readonly canonicalizationVersion?: 1 | 2;
  /**
   * Expected `modRevision` of `/web3user/clusters/<clusterId>/cursor-anchor`.
   * Omit or pass `0n` only for initial cluster bootstrap (`Create == 0`).
   */
  readonly expectedPriorAnchorModRevision?: bigint;
  /** Diagnostic only: prior known etcd revision before this write. */
  readonly priorEtcdRevision?: bigint;
  /** BLK-05 Phase 4D-1: Authoritative uint64 etcd cluster_id to preserve on the anchor. */
  readonly etcdClusterId?: string;
  readonly timeoutMs?: number;
}

export interface EtcdWriterResult {
  readonly entry: CommittedConsensusEntry;
  readonly anchorModRevision: bigint;
  readonly logKey: string;
  readonly anchorPath: string;
  readonly recoveredFromAmbiguousTxn: boolean;
}

export interface CursorVerificationOptions {
  readonly clusterId: string;
  readonly epochId: string;
  /**
   * Explicit verifiable signal that a PostgreSQL PITR rollback occurred.
   * Never inferred solely from etcd being ahead of PostgreSQL.
   */
  readonly pitrRollbackDetected?: boolean;
  /** Explicit operator maintenance hold requiring manual reconciliation. */
  readonly operatorReconciliationRequired?: boolean;
  readonly snapshotLoader?: ConsensusSnapshotLoader;
  readonly snapshotManager?: SnapshotManager;
  readonly bootstrapTrustedKeys?: ReadonlyArray<BootstrapTrustedKeyEntry>;
  readonly epochTrustBundle?: EpochTrustBundle;
  readonly checkpointProvider?: ExternalCheckpointProvider;
  readonly bridgeAttestation?: CheckpointBridgeAttestationV1;
  readonly revokedKeyFingerprints?: ReadonlySet<string>;
  readonly installRecoveryFences?: boolean;
  readonly strictExternalMonotonicity?: boolean;
  /** Explicit opt-in for pre-Phase 4C etcd log records that lack `consensusEntryHash`. */
  readonly allowLegacyPrePhase4CRecords?: boolean;
  /** BLK-05 Phase 4D-1: Require valid uint64 etcd cluster_id binding on etcd, anchor, and PG raft state. */
  readonly requireEtcdClusterId?: boolean;
  /** BLK-05 Phase 4D-1: Independently configured operator public keys for initial genesis authorization. */
  readonly operatorTrustedKeys?: ReadonlyArray<OperatorTrustedKeyEntry>;
  /** BLK-05 Phase 4D-1: Explicit signed one-time authorization required for initial empty-baseline genesis. */
  readonly initialGenesisAuthorization?: SignedInitialGenesisAuthorizationV1;
  /** BLK-05 Phase 4D-1: When true, atomically consume the one-time initial genesis authorization. */
  readonly consumeGenesisAuthorization?: boolean;
  readonly etcdTimeoutMs?: number;
}

export interface SignedManifestRecoveryBundle {
  readonly manifest: SignedSnapshotManifestV1;
  readonly manifestSha256Hex: string;
  readonly authorizedKeys: ReadonlyMap<string, AuthorizedEpochKey>;
  readonly manifestsByDigest: ReadonlyMap<string, { readonly manifest: SignedSnapshotManifestV1; readonly manifestSha256Hex: string }>;
  readonly retainedLogEntries: ReadonlyArray<CommittedConsensusEntry>;
}

export interface CursorVerificationResult {
  readonly status: CrossStoreRecoveryState;
  readonly ready: boolean;
  readonly reason: string;
  readonly pgAppIndex: bigint;
  readonly pgEtcdRevision: bigint;
  readonly pgEpochId: string;
  readonly pgEpochHeight: number | null;
  readonly etcdCurrentRevision?: bigint;
  readonly etcdClusterId?: string;
  readonly anchorModRevision?: bigint;
  readonly anchor?: CursorAnchorPayload;
  readonly missingEntries?: CommittedConsensusEntry[];
  readonly coveringSnapshot?: PersistedSnapshotRecord;
  readonly signedManifestRecovery?: SignedManifestRecoveryBundle;
}

export interface CrossStoreRecoveryResult {
  readonly ready: boolean;
  readonly initialStatus: CrossStoreRecoveryState;
  readonly finalStatus: CrossStoreRecoveryState;
  readonly replayedCount: number;
  readonly recoveredState?: ApplicationState;
  readonly verification: CursorVerificationResult;
}

// ============================================================================
// Key Path & Serialization Helpers
// ============================================================================

export function getClusterAnchorPath(clusterId: string): string {
  if (!clusterId || clusterId.trim().length === 0) {
    throw new Error("clusterId must be non-empty");
  }
  return `/web3user/clusters/${clusterId}/cursor-anchor`;
}

export function getEpochLogPrefix(clusterId: string, epochId: string): string {
  if (!clusterId || !epochId) {
    throw new Error("clusterId and epochId must be non-empty");
  }
  return `/web3user/clusters/${clusterId}/epochs/${epochId}/log/`;
}

export function getConsensusLogKey(clusterId: string, epochId: string, appLogIndex: bigint): string {
  if (appLogIndex <= 0n) {
    throw new Error("appLogIndex must be >= 1");
  }
  return `${getEpochLogPrefix(clusterId, epochId)}${appLogIndex.toString().padStart(20, "0")}`;
}

export function getProposalFenceKey(clusterId: string, epochId: string, proposalId: string): string {
  if (!clusterId || !epochId || !proposalId || proposalId.trim().length === 0) {
    throw new Error("clusterId, epochId, and proposalId must be non-empty");
  }
  return `/web3user/clusters/${clusterId}/fences/${epochId}/${proposalId}`;
}

export class AmbiguousConsensusOutcomeError extends Error {
  public readonly outcome: "CONFIRMED_FAILED" | "INDETERMINATE";
  public readonly details: string;

  constructor(outcome: "CONFIRMED_FAILED" | "INDETERMINATE", details: string) {
    super(`Ambiguous etcd consensus outcome (${outcome}): ${details}`);
    this.name = "AmbiguousConsensusOutcomeError";
    this.outcome = outcome;
    this.details = details;
  }
}

export interface FenceAmbiguousProposalInput {
  readonly epochId: string;
  readonly appLogIndex: bigint;
  readonly proposalId: string;
  readonly expectedPayloadHash: string;
  readonly timeoutMs?: number;
}

export interface FenceAmbiguousProposalResult {
  readonly status: "CONFIRMED_COMMITTED" | "CONFIRMED_FAILED" | "INDETERMINATE";
  readonly anchorModRevision?: bigint;
  readonly fenceKey: string;
  readonly logKey: string;
  readonly details: string;
}

function serializePayloadWithBigInts(payload: unknown): Record<string, unknown> {
  return JSON.parse(
    JSON.stringify(payload, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
  ) as Record<string, unknown>;
}

function parseStrictBigInt(val: unknown, fieldName: string): bigint {
  if (typeof val === "bigint") return val;
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val)) {
      throw new Error(`Invalid integer for ${fieldName}`);
    }
    return BigInt(val);
  }
  if (typeof val === "string" && /^-?\d+$/.test(val)) {
    return BigInt(val);
  }
  throw new Error(`Invalid bigint field ${fieldName}`);
}

function hydrateEntryPayload(
  commandType: ConsensusCommandType,
  raw: Record<string, unknown>,
): CommittedConsensusEntry["payload"] {
  if (commandType === "EPOCH_INITIALIZE") {
    return {
      epochId: String(raw.epochId),
      epochHeight: Number(raw.epochHeight),
      sequenceFloor: parseStrictBigInt(raw.sequenceFloor, "sequenceFloor"),
      createdSeconds: Number(raw.createdSeconds),
    };
  }
  if (commandType === "TICKET_COMMIT") {
    const hydrated: Record<string, unknown> = {
      ...raw,
      debitedAmount: parseStrictBigInt(raw.debitedAmount, "debitedAmount"),
    };
    if (raw.budgetWindows !== undefined) {
      if (!Array.isArray(raw.budgetWindows)) {
        throw new Error("Invalid budgetWindows array in TICKET_COMMIT");
      }
      hydrated.budgetWindows = raw.budgetWindows.map((win: unknown, idx: number) => {
        if (!win || typeof win !== "object" || Array.isArray(win)) {
          throw new Error(`Invalid budgetWindows[${idx}] entry`);
        }
        const w = win as Record<string, unknown>;
        return {
          ...w,
          cumulativeSpentAfter: parseStrictBigInt(
            w.cumulativeSpentAfter,
            `budgetWindows[${idx}].cumulativeSpentAfter`,
          ),
          ...(w.maxLimit !== undefined
            ? { maxLimit: parseStrictBigInt(w.maxLimit, `budgetWindows[${idx}].maxLimit`) }
            : {}),
        };
      });
    }
    return hydrated as unknown as CommittedConsensusEntry<"TICKET_COMMIT">["payload"];
  }
  return raw as unknown as CommittedConsensusEntry["payload"];
}

function parseAnchorPayload(kv: EtcdKeyValue): CursorAnchorPayload | null {
  try {
    const parsed = JSON.parse(kv.value) as Partial<CursorAnchorPayload>;
    if (
      !parsed ||
      typeof parsed !== "object" ||
      typeof parsed.clusterId !== "string" ||
      typeof parsed.epochId !== "string" ||
      typeof parsed.epochHeight !== "number" ||
      !Number.isSafeInteger(parsed.epochHeight) ||
      parsed.epochHeight < 0 ||
      typeof parsed.lastAppliedAppIndex !== "string" ||
      !/^\d+$/.test(parsed.lastAppliedAppIndex) ||
      typeof parsed.lastAppliedProposalId !== "string" ||
      parsed.lastAppliedProposalId.trim().length === 0 ||
      typeof parsed.lastAppliedPayloadHash !== "string" ||
      parsed.lastAppliedPayloadHash.trim().length === 0 ||
      typeof parsed.priorEtcdRevision !== "string"
    ) {
      return null;
    }
    if (parsed.etcdClusterId !== undefined) {
      const norm = normalizeUint64ClusterId(parsed.etcdClusterId);
      if (!norm) return null;
      return { ...(parsed as CursorAnchorPayload), etcdClusterId: norm };
    }
    return parsed as CursorAnchorPayload;
  } catch {
    return null;
  }
}

function parseStoredLogRecord(
  kv: EtcdKeyValue,
  expectedClusterId: string,
  options?: { readonly requireConsensusEntryHash?: boolean },
): CommittedConsensusEntry | null {
  try {
    const rec = JSON.parse(kv.value) as Partial<StoredEtcdConsensusRecord>;
    if (
      !rec ||
      typeof rec !== "object" ||
      rec.clusterId !== expectedClusterId ||
      typeof rec.epochId !== "string" ||
      typeof rec.appLogIndex !== "string" ||
      !/^\d+$/.test(rec.appLogIndex) ||
      typeof rec.raftTerm !== "string" ||
      !/^\d+$/.test(rec.raftTerm) ||
      typeof rec.commandType !== "string" ||
      typeof rec.proposalId !== "string" ||
      rec.proposalId.trim().length === 0 ||
      typeof rec.payloadHash !== "string" ||
      (rec.canonicalizationVersion !== 1 && rec.canonicalizationVersion !== 2) ||
      !rec.payload ||
      typeof rec.payload !== "object"
    ) {
      return null;
    }

    const commandType = rec.commandType as ConsensusCommandType;
    const payload = hydrateEntryPayload(commandType, rec.payload as Record<string, unknown>);
    const computedHash = computeCanonicalPayloadHash(payload, rec.canonicalizationVersion);
    if (computedHash !== rec.payloadHash) {
      return null;
    }

    const mustVerifyEntryHash =
      Boolean(options?.requireConsensusEntryHash) ||
      rec.consensusEntryHash !== undefined ||
      rec.epochHeight !== undefined ||
      rec.committedAtSeconds !== undefined;

    if (mustVerifyEntryHash) {
      if (
        typeof rec.consensusEntryHash !== "string" ||
        !/^[0-9a-f]{64}$/.test(rec.consensusEntryHash) ||
        typeof rec.epochHeight !== "number" ||
        !Number.isSafeInteger(rec.epochHeight) ||
        typeof rec.committedAtSeconds !== "number" ||
        !Number.isSafeInteger(rec.committedAtSeconds)
      ) {
        return null;
      }
      const expectedEntryHash = computeConsensusEntryHash({
        clusterId: rec.clusterId,
        epochId: rec.epochId,
        epochHeight: rec.epochHeight,
        appLogIndex: BigInt(rec.appLogIndex),
        raftTerm: BigInt(rec.raftTerm),
        commandType,
        proposalId: rec.proposalId,
        canonicalizationVersion: rec.canonicalizationVersion,
        payloadHash: computedHash,
        committedAtSeconds: rec.committedAtSeconds,
      });
      if (expectedEntryHash !== rec.consensusEntryHash) {
        return null;
      }
    }

    return {
      epochId: rec.epochId,
      appLogIndex: BigInt(rec.appLogIndex),
      raftTerm: BigInt(rec.raftTerm),
      commandType,
      payload,
      proposalId: rec.proposalId,
      payloadHash: rec.payloadHash,
      canonicalizationVersion: rec.canonicalizationVersion,
      committedAtSeconds: Number(rec.committedAtSeconds ?? 0),
      physicalCursor: {
        etcdRevision: kv.modRevision,
        subIndex: 0,
      },
    };
  } catch {
    return null;
  }
}

// ============================================================================
// Phase 1: EtcdConsensusLogWriter
// ============================================================================

export class EtcdConsensusLogWriter {
  constructor(
    private readonly etcd: IEtcdClientAdapter,
    private readonly clusterId: string,
  ) {
    if (!clusterId || clusterId.trim().length === 0) {
      throw new Error("EtcdConsensusLogWriter requires non-empty clusterId");
    }
  }

  public async commitEntry<T extends ConsensusCommandType>(
    input: EtcdWriterInput<T>,
  ): Promise<EtcdWriterResult> {
    if (!input.proposalId || input.proposalId.trim().length === 0) {
      throw new Error("proposalId must be non-empty");
    }
    if (!Number.isSafeInteger(input.epochHeight) || input.epochHeight < 0) {
      throw new Error(`Invalid epochHeight: ${String(input.epochHeight)}`);
    }
    if (input.appLogIndex <= 0n) {
      throw new Error(`appLogIndex must be >= 1, got ${input.appLogIndex.toString()}`);
    }

    const canonVersion: 1 | 2 = input.canonicalizationVersion ?? 2;
    const payloadHash = computeCanonicalPayloadHash(input.payload, canonVersion);
    const committedAtSeconds = input.committedAtSeconds ?? Math.floor(Date.now() / 1000);
    const consensusEntryHash = computeConsensusEntryHash({
      clusterId: this.clusterId,
      epochId: input.epochId,
      epochHeight: input.epochHeight,
      appLogIndex: input.appLogIndex,
      raftTerm: input.raftTerm,
      commandType: input.commandType,
      proposalId: input.proposalId,
      canonicalizationVersion: canonVersion,
      payloadHash,
      committedAtSeconds,
    });

    const anchorPath = getClusterAnchorPath(this.clusterId);
    const logKey = getConsensusLogKey(this.clusterId, input.epochId, input.appLogIndex);

    const storedRecord: StoredEtcdConsensusRecord = {
      clusterId: this.clusterId,
      epochId: input.epochId,
      epochHeight: input.epochHeight,
      appLogIndex: input.appLogIndex.toString(),
      raftTerm: input.raftTerm.toString(),
      commandType: input.commandType,
      proposalId: input.proposalId,
      payloadHash,
      consensusEntryHash,
      canonicalizationVersion: canonVersion,
      committedAtSeconds,
      payload: serializePayloadWithBigInts(input.payload),
    };
    const logValue = JSON.stringify(storedRecord);

    const timeoutMs = input.timeoutMs ?? 5000;
    let effectiveEtcdClusterId = normalizeUint64ClusterId(input.etcdClusterId);
    if (!effectiveEtcdClusterId) {
      try {
        const health = await this.etcd.healthCheck(timeoutMs);
        effectiveEtcdClusterId = normalizeUint64ClusterId(health.clusterId);
      } catch {
        // Defer to transaction / verifier checks if healthCheck is not available
      }
    }

    const anchorPayload: CursorAnchorPayload = {
      clusterId: this.clusterId,
      epochId: input.epochId,
      epochHeight: input.epochHeight,
      lastAppliedAppIndex: input.appLogIndex.toString(),
      lastAppliedProposalId: input.proposalId,
      lastAppliedPayloadHash: payloadHash,
      priorEtcdRevision: (input.priorEtcdRevision ?? input.expectedPriorAnchorModRevision ?? 0n).toString(),
      ...(effectiveEtcdClusterId ? { etcdClusterId: effectiveEtcdClusterId } : {}),
    };
    const anchorValue = JSON.stringify(anchorPayload);

    const expectedMod = input.expectedPriorAnchorModRevision ?? 0n;
    const fenceKey = getProposalFenceKey(this.clusterId, input.epochId, input.proposalId);
    const builder = this.etcd.txn();
    if (expectedMod === 0n) {
      builder.if({ key: anchorPath, target: "Create", operator: "==", value: 0n });
    } else {
      builder.if({ key: anchorPath, target: "Mod", operator: "==", value: expectedMod });
    }
    builder
      .and({ key: logKey, target: "Create", operator: "==", value: 0n })
      .and({ key: fenceKey, target: "Create", operator: "==", value: 0n })
      .then(
        { type: "put", key: logKey, value: logValue },
        { type: "put", key: anchorPath, value: anchorValue },
      );

    let recovered = false;

    try {
      const txnRes = await builder.commit({ timeoutMs });
      if (!txnRes.succeeded) {
        throw new EtcdTransactionConflictError(
          `CAS conflict committing ${input.commandType} at ${logKey} (expected anchor modRevision=${expectedMod.toString()})`,
        );
      }
    } catch (err) {
      if (err instanceof EtcdTimeoutError || err instanceof EtcdUnavailableError) {
        const fenceResult = await this.fenceAmbiguousProposal({
          epochId: input.epochId,
          appLogIndex: input.appLogIndex,
          proposalId: input.proposalId,
          expectedPayloadHash: payloadHash,
          timeoutMs,
        });
        if (fenceResult.status !== "CONFIRMED_COMMITTED") {
          throw new AmbiguousConsensusOutcomeError(fenceResult.status, fenceResult.details);
        }
        recovered = true;
      } else {
        throw err;
      }
    }

    const anchorKv = await this.etcd.get(anchorPath, { timeoutMs });
    if (!anchorKv) {
      throw new Error(`Committed consensus anchor missing immediately after txn at ${anchorPath}`);
    }

    const entry: CommittedConsensusEntry<T> = {
      epochId: input.epochId,
      appLogIndex: input.appLogIndex,
      raftTerm: input.raftTerm,
      commandType: input.commandType,
      payload: input.payload,
      proposalId: input.proposalId,
      payloadHash,
      canonicalizationVersion: canonVersion,
      committedAtSeconds,
      physicalCursor: {
        etcdRevision: anchorKv.modRevision,
        subIndex: 0,
      },
    };

    return {
      entry,
      anchorModRevision: anchorKv.modRevision,
      logKey,
      anchorPath,
      recoveredFromAmbiguousTxn: recovered,
    };
  }

  /**
   * Phase 3B-2A: Atomic server-side etcd fence & outcome resolution for ambiguous transactions.
   * Never infers CONFIRMED_FAILED from elapsed client deadlines.
   *
   * - `then()`: Atomically writes `fenceKey` when `logKey.Create == 0 && fenceKey.Create == 0`.
   *   Once written, any delayed original `commitEntry()` transaction fails its `fenceKey.Create == 0` guard.
   * - `else()`: Reads `logKey`, `anchorPath`, and `fenceKey` atomically in the same txn response
   *   to distinguish `CONFIRMED_COMMITTED`, idempotent `CONFIRMED_FAILED`, or conflict/`INDETERMINATE`.
   */
  async fenceAmbiguousProposal(
    input: FenceAmbiguousProposalInput,
  ): Promise<FenceAmbiguousProposalResult> {
    const anchorPath = getClusterAnchorPath(this.clusterId);
    const logKey = getConsensusLogKey(this.clusterId, input.epochId, input.appLogIndex);
    const fenceKey = getProposalFenceKey(this.clusterId, input.epochId, input.proposalId);
    const timeoutMs = input.timeoutMs ?? 5000;

    const fencePayload = JSON.stringify({
      clusterId: this.clusterId,
      epochId: input.epochId,
      appLogIndex: input.appLogIndex.toString(),
      proposalId: input.proposalId,
      expectedPayloadHash: input.expectedPayloadHash,
      fencedAtMs: Date.now(),
    });

    let txnRes;
    try {
      txnRes = await this.etcd
        .txn()
        .if({ key: logKey, target: "Create", operator: "==", value: 0n })
        .and({ key: fenceKey, target: "Create", operator: "==", value: 0n })
        .then({ type: "put", key: fenceKey, value: fencePayload })
        .else(
          { type: "get", key: logKey },
          { type: "get", key: anchorPath },
          { type: "get", key: fenceKey },
        )
        .commit({ timeoutMs });
    } catch (err) {
      return {
        status: "INDETERMINATE",
        fenceKey,
        logKey,
        details: `Fence transaction failed or timed out: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    if (txnRes.succeeded) {
      return {
        status: "CONFIRMED_FAILED",
        fenceKey,
        logKey,
        details: `Durable atomic fence committed at ${fenceKey}; delayed original proposal '${input.proposalId}' can never commit`,
      };
    }

    const logKv = txnRes.responses[0]?.kv ?? null;
    const anchorKv = txnRes.responses[1]?.kv ?? null;
    const fenceKv = txnRes.responses[2]?.kv ?? null;

    if (logKv) {
      const parsedLog = parseStoredLogRecord(logKv, this.clusterId);
      if (!parsedLog) {
        return {
          status: "INDETERMINATE",
          fenceKey,
          logKey,
          details: `Observed malformed consensus log record at ${logKey}`,
        };
      }

      if (parsedLog.proposalId !== input.proposalId) {
        return {
          status: "CONFIRMED_FAILED",
          fenceKey,
          logKey,
          details: `Slot ${logKey} already committed to different proposal '${parsedLog.proposalId}' (expected '${input.proposalId}')`,
        };
      }

      if (parsedLog.payloadHash !== input.expectedPayloadHash) {
        return {
          status: "CONFIRMED_FAILED",
          fenceKey,
          logKey,
          details: `Proposal '${input.proposalId}' at ${logKey} committed with different payloadHash '${parsedLog.payloadHash}' (expected '${input.expectedPayloadHash}')`,
        };
      }

      if (parsedLog.epochId !== input.epochId || parsedLog.appLogIndex !== input.appLogIndex) {
        return {
          status: "INDETERMINATE",
          fenceKey,
          logKey,
          details: `Log record metadata mismatch at ${logKey}`,
        };
      }

      if (!anchorKv) {
        return {
          status: "INDETERMINATE",
          fenceKey,
          logKey,
          details: `Log key ${logKey} exists for proposal '${input.proposalId}', but cursor anchor ${anchorPath} is missing`,
        };
      }

      const parsedAnchor = parseAnchorPayload(anchorKv);
      if (!parsedAnchor || parsedAnchor.clusterId !== this.clusterId || parsedAnchor.epochId !== input.epochId) {
        return {
          status: "INDETERMINATE",
          fenceKey,
          logKey,
          details: `Cursor anchor ${anchorPath} invalid or mismatched for cluster '${this.clusterId}' / epoch '${input.epochId}'`,
        };
      }

      const anchorIndex = BigInt(parsedAnchor.lastAppliedAppIndex);
      if (anchorIndex < input.appLogIndex) {
        return {
          status: "INDETERMINATE",
          fenceKey,
          logKey,
          details: `Cursor anchor index (${anchorIndex.toString()}) lags committed log index (${input.appLogIndex.toString()})`,
        };
      }

      if (
        anchorIndex === input.appLogIndex &&
        (parsedAnchor.lastAppliedProposalId !== input.proposalId ||
          parsedAnchor.lastAppliedPayloadHash !== input.expectedPayloadHash)
      ) {
        return {
          status: "CONFIRMED_FAILED",
          fenceKey,
          logKey,
          details: `Cursor anchor at index ${anchorIndex.toString()} disagrees with proposal '${input.proposalId}'`,
        };
      }

      return {
        status: "CONFIRMED_COMMITTED",
        anchorModRevision: anchorKv.modRevision,
        fenceKey,
        logKey,
        details: `Authoritative log ${logKey} and anchor ${anchorPath} confirm proposal '${input.proposalId}' committed`,
      };
    }

    if (fenceKv) {
      return {
        status: "CONFIRMED_FAILED",
        fenceKey,
        logKey,
        details: `Idempotent fence hit: proposal '${input.proposalId}' was already fenced at ${fenceKey}`,
      };
    }

    return {
      status: "INDETERMINATE",
      fenceKey,
      logKey,
      details: `Fence txn else() observed neither logKey nor fenceKey at ${logKey}`,
    };
  }
}

// ============================================================================
// Phase 2: CrossStoreCursorVerifier
// ============================================================================

export class CrossStoreCursorVerifier {
  constructor(
    private readonly pool: pg.Pool,
    private readonly etcd: IEtcdClientAdapter,
  ) {}

  public async verify(options: CursorVerificationOptions): Promise<CursorVerificationResult> {
    const { clusterId, epochId } = options;

    // 1. Read PostgreSQL authoritative state
    const loadPgEpochCursor = async (targetEpochId: string) => {
      const raftRes = await this.pool.query(
        `SELECT last_applied_index, last_applied_etcd_revision, last_consecutive_persisted_index,
                last_snapshot_index, last_snapshot_hash, etcd_cluster_id
         FROM witness_raft_state
         WHERE cluster_id = $1 AND epoch_id = $2`,
        [clusterId, targetEpochId],
      );
      const epochRes = await this.pool.query(
        `SELECT epoch_height FROM witness_epochs WHERE epoch_id = $1`,
        [targetEpochId],
      );
      let height =
        epochRes.rowCount && epochRes.rows[0].epoch_height !== null
          ? Number(epochRes.rows[0].epoch_height)
          : null;
      if (height === null) {
        const logHeightRes = await this.pool.query(
          `SELECT payload_type, payload
           FROM witness_consensus_log
           WHERE (epoch_id = $1 AND payload_type = 'EPOCH_INITIALIZE')
              OR (payload_type = 'EPOCH_ADVANCE' AND payload->>'toEpochId' = $1)
           ORDER BY log_index DESC
           LIMIT 1`,
          [targetEpochId],
        );
        if (logHeightRes.rowCount && logHeightRes.rowCount > 0) {
          const p = logHeightRes.rows[0].payload as Record<string, unknown>;
          const rawH =
            logHeightRes.rows[0].payload_type === "EPOCH_ADVANCE" ? p?.newHeight : p?.epochHeight;
          if (typeof rawH === "number" && Number.isSafeInteger(rawH)) {
            height = rawH;
          }
        }
      }
      const appIdx =
        raftRes.rowCount && raftRes.rows[0].last_consecutive_persisted_index !== null
          ? BigInt(raftRes.rows[0].last_consecutive_persisted_index)
          : 0n;
      const etcdRev =
        raftRes.rowCount && raftRes.rows[0].last_applied_etcd_revision !== null
          ? BigInt(raftRes.rows[0].last_applied_etcd_revision)
          : 0n;
      const snapIdx =
        raftRes.rowCount && raftRes.rows[0].last_snapshot_index !== null
          ? BigInt(raftRes.rows[0].last_snapshot_index)
          : 0n;
      const snapHash =
        raftRes.rowCount && raftRes.rows[0].last_snapshot_hash
          ? String(raftRes.rows[0].last_snapshot_hash)
          : "";
      const rawPgEtcdClusterId =
        raftRes.rowCount && raftRes.rows[0].etcd_cluster_id !== null && raftRes.rows[0].etcd_cluster_id !== undefined
          ? String(raftRes.rows[0].etcd_cluster_id)
          : null;
      return { height, appIdx, etcdRev, snapIdx, snapHash, rawPgEtcdClusterId };
    };

    let effectiveEpochId = epochId;
    let pgCursor = await loadPgEpochCursor(epochId);
    let pgEpochHeight = pgCursor.height;
    let pgAppIndex = pgCursor.appIdx;
    let pgEtcdRevision = pgCursor.etcdRev;
    let pgEtcdClusterId: string | null = null;
    if (pgCursor.rawPgEtcdClusterId !== null) {
      try {
        pgEtcdClusterId = normalizeUint64ClusterId(pgCursor.rawPgEtcdClusterId) ?? null;
      } catch (err) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: `Malformed PostgreSQL witness_raft_state.etcd_cluster_id: ${err instanceof Error ? err.message : String(err)}`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
        };
      }
    }

    const loadPgLatestLog = async (
      targetEpochId: string,
      targetIdx: bigint,
      snapIdx: bigint,
      snapHash: string,
    ): Promise<{ proposalId: string; payloadHash: string } | null> => {
      if (targetIdx <= 0n) return null;
      const logRes = await this.pool.query(
        `SELECT proposal_id, payload_hash
         FROM witness_consensus_log
         WHERE epoch_id = $1 AND log_index = $2`,
        [targetEpochId, targetIdx.toString()],
      );
      if (logRes.rowCount && logRes.rowCount > 0) {
        return {
          proposalId: String(logRes.rows[0].proposal_id),
          payloadHash: String(logRes.rows[0].payload_hash),
        };
      }
      if (options.snapshotLoader && snapIdx === targetIdx && snapHash.length > 0) {
        const snapRes = await this.pool.query(
          `SELECT snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash,
                  chain_head_hash, etcd_revision, sub_index, format_version,
                  canonicalization_version, storage_backend, storage_uri, byte_size,
                  created_at_seconds
           FROM witness_snapshots
           WHERE cluster_id = $1 AND epoch_id = $2 AND snapshot_index = $3
             AND snapshot_hash = $4 AND status = 'COMMITTED'`,
          [clusterId, targetEpochId, targetIdx.toString(), snapHash],
        );
        if (snapRes.rowCount && snapRes.rowCount > 0) {
          const row = snapRes.rows[0];
          const rec: PersistedSnapshotRecord = {
            snapshotId: String(row.snapshot_id),
            clusterId: String(row.cluster_id),
            epochId: String(row.epoch_id),
            snapshotIndex: BigInt(row.snapshot_index),
            snapshotHash: String(row.snapshot_hash),
            chainHeadHash: String(row.chain_head_hash),
            etcdRevision: BigInt(row.etcd_revision),
            subIndex: Number(row.sub_index),
            formatVersion: Number(row.format_version),
            canonicalizationVersion: Number(row.canonicalization_version) === 2 ? 2 : 1,
            storageBackend: String(row.storage_backend),
            storageUri: String(row.storage_uri),
            byteSize: BigInt(row.byte_size),
            createdAtSeconds: Number(row.created_at_seconds),
          };
          if (rec.formatVersion !== 3) {
            return null;
          }
          const loaded = await options.snapshotLoader.loadAndVerify(rec);
          const idxRec = loaded?.appliedIndices.get(targetIdx);
          if (idxRec) {
            return { proposalId: idxRec.proposalId, payloadHash: idxRec.payloadHash };
          }
        }
      }
      return null;
    };

    // 2. Check explicit PITR / operator reconciliation hold
    if (options.operatorReconciliationRequired || options.pitrRollbackDetected) {
      return {
        status: "OPERATOR_RECONCILIATION_REQUIRED",
        ready: false,
        reason: options.pitrRollbackDetected
          ? "Explicit PostgreSQL PITR rollback detected; operator-controlled key/epoch reconciliation required"
          : "Operator reconciliation hold active",
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
      };
    }

    // 3. Probe etcd availability & read cluster-scoped anchor
    const timeoutMs = options.etcdTimeoutMs ?? 5000;
    const anchorPath = getClusterAnchorPath(clusterId);
    let etcdStatus;
    let anchorKv: EtcdKeyValue | null = null;

    try {
      etcdStatus = await this.etcd.healthCheck(timeoutMs);
      if (!etcdStatus.healthy) {
        return {
          status: "ETCD_UNAVAILABLE",
          ready: false,
          reason: `etcd healthCheck unhealthy: ${etcdStatus.error ?? "unknown"}`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
        };
      }
      anchorKv = await this.etcd.get(anchorPath, { timeoutMs });
    } catch (err) {
      return {
        status: "ETCD_UNAVAILABLE",
        ready: false,
        reason: `etcd unreachable during cursor verification: ${err instanceof Error ? err.message : String(err)}`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
      };
    }

    const etcdCurrentRevision = etcdStatus.revision;
    let connectedEtcdClusterId: string | undefined;
    try {
      connectedEtcdClusterId = normalizeUint64ClusterId(etcdStatus.clusterId);
    } catch (err) {
      return {
        status: "ANCHOR_MISMATCH",
        ready: false,
        reason: `Malformed etcd cluster_id in maintenance status: ${err instanceof Error ? err.message : String(err)}`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
      };
    }

    // 4. Empty cluster baseline (requires durable checkpoint provider AND explicit signed one-time genesis authorization)
    if (pgAppIndex === 0n && anchorKv === null) {
      if (
        !options.checkpointProvider ||
        options.checkpointProvider.isDurable !== true ||
        typeof options.checkpointProvider.consumeGenesisAuthorization !== "function"
      ) {
        return {
          status: "OPERATOR_RECONCILIATION_REQUIRED",
          ready: false,
          reason:
            "Empty-baseline initial genesis requires a durable ExternalCheckpointProvider supporting atomic genesis authorization consumption",
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
        };
      }

      let cp: ExternalMonotonicityCheckpointV1 | null;
      try {
        cp = await options.checkpointProvider.getCheckpoint(clusterId);
      } catch (err) {
        return {
          status: "OPERATOR_RECONCILIATION_REQUIRED",
          ready: false,
          reason: `External checkpoint provider unavailable during empty-baseline check: ${err instanceof Error ? err.message : String(err)}`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
        };
      }
      if (cp !== null) {
        const validFormat =
          cp &&
          typeof cp === "object" &&
          cp.checkpointVersion === 1 &&
          cp.clusterId === clusterId &&
          typeof cp.minEpochId === "string" &&
          cp.minEpochId.trim().length > 0 &&
          Number.isSafeInteger(cp.minEpochHeight) &&
          cp.minEpochHeight >= 1 &&
          typeof cp.minAppLogIndex === "string" &&
          /^(0|[1-9]\d*)$/.test(cp.minAppLogIndex) &&
          typeof cp.minChainHeadHash === "string" &&
          /^[0-9a-f]{64}$/.test(cp.minChainHeadHash) &&
          typeof cp.minConsensusEntryHash === "string" &&
          /^[0-9a-f]{64}$/.test(cp.minConsensusEntryHash) &&
          typeof cp.manifestDigest === "string" &&
          /^[0-9a-f]{64}$/.test(cp.manifestDigest) &&
          typeof cp.signatureHex === "string" &&
          /^[0-9a-f]{128}$/.test(cp.signatureHex);
        if (!validFormat) {
          return {
            status: "ANCHOR_MISMATCH",
            ready: false,
            reason: `Malformed or cluster-mismatched external checkpoint for cluster '${clusterId}' at empty baseline`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: epochId,
            pgEpochHeight,
            etcdCurrentRevision,
          };
        }
        if (options.epochTrustBundle && options.bootstrapTrustedKeys) {
          try {
            const authKeys = verifyEpochTrustBundle({
              bundle: options.epochTrustBundle,
              bootstrapTrustedKeys: options.bootstrapTrustedKeys,
              revokedKeyFingerprints: options.revokedKeyFingerprints,
            });
            verifyExternalCheckpointSignature({
              checkpoint: cp,
              authorizedKeys: authKeys,
              revokedKeyFingerprints: options.revokedKeyFingerprints,
            });
          } catch (err) {
            return {
              status: "ANCHOR_MISMATCH",
              ready: false,
              reason: `Invalid external checkpoint signature or trust at empty baseline: ${err instanceof Error ? err.message : String(err)}`,
              pgAppIndex,
              pgEtcdRevision,
              pgEpochId: epochId,
              pgEpochHeight,
              etcdCurrentRevision,
            };
          }
        }
        return {
          status: "ANCHOR_MISSING",
          ready: false,
          reason: `External monotonicity checkpoint exists at (epoch=${cp.minEpochId}, height=${cp.minEpochHeight}, index=${cp.minAppLogIndex}); empty baseline rejected and authenticated recovery required`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
        };
      }

      if (!connectedEtcdClusterId) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: "Connected etcd cluster_id missing; initial genesis authorization requires live etcd cluster_id binding",
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
        };
      }
      if (!options.bootstrapTrustedKeys || options.bootstrapTrustedKeys.length === 0) {
        return {
          status: "OPERATOR_RECONCILIATION_REQUIRED",
          ready: false,
          reason: "No bootstrapTrustedKeys are configured for initial empty-baseline bootstrap",
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          etcdClusterId: connectedEtcdClusterId,
        };
      }
      if (!options.operatorTrustedKeys || options.operatorTrustedKeys.length === 0 || !options.initialGenesisAuthorization) {
        return {
          status: "OPERATOR_RECONCILIATION_REQUIRED",
          ready: false,
          reason: "Initial empty-baseline genesis requires explicit signed initialGenesisAuthorization and operatorTrustedKeys",
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          etcdClusterId: connectedEtcdClusterId,
        };
      }

      const expectedBootstrapTrustDigest = computeBootstrapTrustDigest(clusterId, options.bootstrapTrustedKeys);
      try {
        verifyInitialGenesisAuthorizationV1({
          authorization: options.initialGenesisAuthorization,
          operatorTrustedKeys: options.operatorTrustedKeys,
          expectedClusterId: clusterId,
          expectedEpochId: epochId,
          expectedEtcdClusterId: connectedEtcdClusterId,
          expectedBootstrapTrustDigest,
        });
      } catch (err) {
        return {
          status: "OPERATOR_RECONCILIATION_REQUIRED",
          ready: false,
          reason: `Initial genesis authorization failed verification: ${err instanceof Error ? err.message : String(err)}`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          etcdClusterId: connectedEtcdClusterId,
        };
      }

      if (options.checkpointProvider.isGenesisAuthorizationConsumed) {
        const alreadyConsumed = await options.checkpointProvider.isGenesisAuthorizationConsumed(
          clusterId,
          options.initialGenesisAuthorization.authId,
        );
        if (alreadyConsumed) {
          return {
            status: "OPERATOR_RECONCILIATION_REQUIRED",
            ready: false,
            reason: `Initial genesis authorization '${options.initialGenesisAuthorization.authId}' has already been consumed`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: epochId,
            pgEpochHeight,
            etcdCurrentRevision,
            etcdClusterId: connectedEtcdClusterId,
          };
        }
      }

      if (options.consumeGenesisAuthorization) {
        try {
          await options.checkpointProvider.consumeGenesisAuthorization({
            authId: options.initialGenesisAuthorization.authId,
            clusterId,
            epochId,
            etcdClusterId: connectedEtcdClusterId,
            bootstrapTrustDigest: expectedBootstrapTrustDigest,
            operatorId: options.initialGenesisAuthorization.operatorId,
            operatorKeyFingerprint: options.initialGenesisAuthorization.operatorKeyFingerprint,
            consumedAtSeconds: Math.floor(Date.now() / 1000),
          });
        } catch (err) {
          return {
            status: "OPERATOR_RECONCILIATION_REQUIRED",
            ready: false,
            reason: `Atomic consumption of initial genesis authorization failed: ${err instanceof Error ? err.message : String(err)}`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: epochId,
            pgEpochHeight,
            etcdCurrentRevision,
            etcdClusterId: connectedEtcdClusterId,
          };
        }
      }

      return {
        status: "CONSISTENT",
        ready: true,
        reason: "Initial empty-baseline genesis authorized and bound",
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
      };
    }

    // 5. Missing anchor when PG already has durable history (catches fresh unrelated etcd cluster!)
    if (pgAppIndex > 0n && anchorKv === null) {
      return {
        status: "ANCHOR_MISSING",
        ready: false,
        reason: `etcd anchor '${anchorPath}' is missing while PostgreSQL holds durable index ${pgAppIndex.toString()}`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
      };
    }

    // 6. Validate anchor structure, cluster identity & uint64 etcd cluster_id binding
    const anchor = parseAnchorPayload(anchorKv!);
    if (!anchor || anchor.clusterId !== clusterId) {
      return {
        status: "ANCHOR_MISMATCH",
        ready: false,
        reason: `etcd anchor '${anchorPath}' is malformed or clusterId does not match '${clusterId}'`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
      };
    }

    const requireEtcdClusterId = options.requireEtcdClusterId ?? true;
    if (pgEtcdClusterId) {
      if (!connectedEtcdClusterId) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: `Connected etcd cluster_id missing while PostgreSQL holds bound etcd_cluster_id '${pgEtcdClusterId}'`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }
      if (!anchor.etcdClusterId) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: `etcd anchor '${anchorPath}' is missing etcdClusterId while PostgreSQL holds bound etcd_cluster_id '${pgEtcdClusterId}'`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          etcdClusterId: connectedEtcdClusterId,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }
    }

    if (requireEtcdClusterId) {
      if (!connectedEtcdClusterId) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: "Connected etcd cluster_id missing while requireEtcdClusterId is enabled",
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }
      if (!anchor.etcdClusterId) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: `etcd anchor '${anchorPath}' is missing etcdClusterId while requireEtcdClusterId is enabled`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          etcdClusterId: connectedEtcdClusterId,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }
      if (pgAppIndex > 0n && !pgEtcdClusterId) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: "Populated PostgreSQL witness_raft_state.etcd_cluster_id is missing; explicit authenticated reconciliation is required",
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          etcdClusterId: connectedEtcdClusterId,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }
    }

    if (connectedEtcdClusterId && anchor.etcdClusterId && connectedEtcdClusterId !== anchor.etcdClusterId) {
      return {
        status: "ANCHOR_MISMATCH",
        ready: false,
        reason: `etcd cluster_id mismatch: connected='${connectedEtcdClusterId}', anchor='${anchor.etcdClusterId}'`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
      };
    }
    if (connectedEtcdClusterId && pgEtcdClusterId && connectedEtcdClusterId !== pgEtcdClusterId) {
      return {
        status: "ANCHOR_MISMATCH",
        ready: false,
        reason: `etcd cluster_id mismatch: connected='${connectedEtcdClusterId}', pg='${pgEtcdClusterId}'`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
      };
    }
    if (anchor.etcdClusterId && pgEtcdClusterId && anchor.etcdClusterId !== pgEtcdClusterId) {
      return {
        status: "ANCHOR_MISMATCH",
        ready: false,
        reason: `etcd cluster_id mismatch: anchor='${anchor.etcdClusterId}', pg='${pgEtcdClusterId}'`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
      };
    }

    const anchorAppIndex = BigInt(anchor.lastAppliedAppIndex);

    // 7. Cross-epoch alignment check (never compare application indices across different epochs)
    if (anchor.epochId !== effectiveEpochId) {
      const anchorPgCursor = await loadPgEpochCursor(anchor.epochId);
      const anchorIsNewerInPg =
        anchorPgCursor.appIdx > 0n &&
        (pgCursor.appIdx === 0n ||
          (anchorPgCursor.height !== null &&
            pgCursor.height !== null &&
            anchorPgCursor.height > pgCursor.height));
      if (anchorIsNewerInPg) {
        effectiveEpochId = anchor.epochId;
        pgCursor = anchorPgCursor;
        pgEpochHeight = anchorPgCursor.height;
        pgAppIndex = anchorPgCursor.appIdx;
        pgEtcdRevision = anchorPgCursor.etcdRev;
      }
    }

    const pgLatestLog = await loadPgLatestLog(
      effectiveEpochId,
      pgAppIndex,
      pgCursor.snapIdx,
      pgCursor.snapHash,
    );

    if (anchor.epochId !== effectiveEpochId) {
      if (anchorKv!.modRevision < pgEtcdRevision) {
        return {
          status: "PG_AHEAD_DIVERGED",
          ready: false,
          reason: `etcd anchor (modRev=${anchorKv!.modRevision.toString()}, epoch=${anchor.epochId}) is behind PostgreSQL (etcdRev=${pgEtcdRevision.toString()}, epoch=${effectiveEpochId})`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: effectiveEpochId,
          pgEpochHeight,
          etcdCurrentRevision,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }

      if (pgEpochHeight !== null) {
        if (anchor.epochHeight < pgEpochHeight) {
          return {
            status: "PG_AHEAD_DIVERGED",
            ready: false,
            reason: `etcd anchor epochHeight (${anchor.epochHeight}, epoch=${anchor.epochId}) is behind PostgreSQL epochHeight (${pgEpochHeight}, epoch=${effectiveEpochId})`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: effectiveEpochId,
            pgEpochHeight,
            etcdCurrentRevision,
            anchorModRevision: anchorKv!.modRevision,
            anchor,
          };
        }
        if (anchor.epochHeight === pgEpochHeight) {
          return {
            status: "ANCHOR_MISMATCH",
            ready: false,
            reason: `Conflicting epochId '${anchor.epochId}' at same epochHeight (${anchor.epochHeight}) as PostgreSQL '${effectiveEpochId}'`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: effectiveEpochId,
            pgEpochHeight,
            etcdCurrentRevision,
            anchorModRevision: anchorKv!.modRevision,
            anchor,
          };
        }
      }

      // Collect cross-epoch suffix: remaining entries in effectiveEpochId (including EPOCH_ADVANCE) + entries in anchor.epochId
      const crossEpochMissing: CommittedConsensusEntry[] = [];
      let expectedHeight: number | null = pgEpochHeight;
      let curEpoch = effectiveEpochId;
      let curNextIdx = pgAppIndex + 1n;
      let compactedOrMissing = false;
      let compactionReason = "";

      const readEpochRawMap = async (targetEpoch: string): Promise<Map<string, EtcdKeyValue> | CursorVerificationResult> => {
        try {
          const kvs = await this.etcd.getRange(getEpochLogPrefix(clusterId, targetEpoch), { timeoutMs });
          const m = new Map<string, EtcdKeyValue>();
          for (const kv of kvs) m.set(kv.key, kv);
          return m;
        } catch (err) {
          if (err instanceof EtcdCompactedError) {
            return await this.checkSnapshotFallbackOrBlocked({
              clusterId,
              epochId: anchor.epochId,
              pgAppIndex,
              pgEtcdRevision,
              pgEpochHeight,
              etcdCurrentRevision,
              anchorModRevision: anchorKv!.modRevision,
              anchor,
              snapshotLoader: options.snapshotLoader,
              verificationOptions: options,
              reason: "etcd compacted required cross-epoch range",
            });
          }
          return {
            status: "ETCD_UNAVAILABLE",
            ready: false,
            reason: `Failed reading cross-epoch suffix keys from etcd: ${err instanceof Error ? err.message : String(err)}`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: effectiveEpochId,
            pgEpochHeight,
            etcdCurrentRevision,
            anchorModRevision: anchorKv!.modRevision,
            anchor,
          };
        }
      };

      const oldMapOrErr = await readEpochRawMap(curEpoch);
      if (!(oldMapOrErr instanceof Map)) {
        return oldMapOrErr;
      }

      // Drain remaining entries in curEpoch (if any) looking for EPOCH_ADVANCE
      let transitioned = false;
      for (let hop = 0; hop < 1024; hop++) {
        const key = getConsensusLogKey(clusterId, curEpoch, curNextIdx);
        const rawKv = oldMapOrErr.get(key);
        if (!rawKv) break;
        const parsed = parseStoredLogRecord(rawKv, clusterId, {
          requireConsensusEntryHash:
            Boolean(options.epochTrustBundle || options.strictExternalMonotonicity) &&
            !options.allowLegacyPrePhase4CRecords,
        });
        if (!parsed || parsed.epochId !== curEpoch || parsed.appLogIndex !== curNextIdx) {
          return {
            status: "ANCHOR_MISMATCH",
            ready: false,
            reason: `Corrupt consensus log entry at ${key}`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: effectiveEpochId,
            pgEpochHeight,
            etcdCurrentRevision,
            anchorModRevision: anchorKv!.modRevision,
            anchor,
          };
        }
        crossEpochMissing.push(parsed);
        curNextIdx += 1n;
        if (parsed.commandType === "EPOCH_ADVANCE") {
          const adv = parsed.payload as { toEpochId?: string; newHeight?: number };
          const validHeight =
            typeof adv.newHeight === "number" &&
            (expectedHeight === null ? adv.newHeight >= 2 : adv.newHeight === expectedHeight + 1);
          if (!adv.toEpochId || !validHeight) {
            return {
              status: "ANCHOR_MISMATCH",
              ready: false,
              reason: `Invalid EPOCH_ADVANCE transition at ${key}`,
              pgAppIndex,
              pgEtcdRevision,
              pgEpochId: effectiveEpochId,
              pgEpochHeight,
              etcdCurrentRevision,
              anchorModRevision: anchorKv!.modRevision,
              anchor,
            };
          }
          curEpoch = adv.toEpochId;
          expectedHeight = adv.newHeight!;
          transitioned = true;
          break;
        }
      }

      if (curEpoch !== anchor.epochId) {
        if (!transitioned) {
          // Allow direct transition into anchor.epochId if it starts cleanly at index 1 with EPOCH_INITIALIZE or monotonic index
          curEpoch = anchor.epochId;
        } else {
          return {
            status: "ANCHOR_MISMATCH",
            ready: false,
            reason: `EPOCH_ADVANCE transitioned to '${curEpoch}', which does not match anchor epoch '${anchor.epochId}'`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: effectiveEpochId,
            pgEpochHeight,
            etcdCurrentRevision,
            anchorModRevision: anchorKv!.modRevision,
            anchor,
          };
        }
      }

      const newMapOrErr = await readEpochRawMap(anchor.epochId);
      if (!(newMapOrErr instanceof Map)) {
        return newMapOrErr;
      }

      // Determine starting index in anchor.epochId: monotonic (curNextIdx) if present, else 1n if restarted
      const monotonicKey = getConsensusLogKey(clusterId, anchor.epochId, curNextIdx);
      const restartKey = getConsensusLogKey(clusterId, anchor.epochId, 1n);
      let newEpochStartIdx: bigint;
      if (transitioned && newMapOrErr.has(monotonicKey)) {
        newEpochStartIdx = curNextIdx;
      } else if (newMapOrErr.has(restartKey)) {
        newEpochStartIdx = 1n;
      } else {
        newEpochStartIdx = curNextIdx;
      }

      for (let idx = newEpochStartIdx; idx <= anchorAppIndex; idx += 1n) {
        const key = getConsensusLogKey(clusterId, anchor.epochId, idx);
        const rawKv = newMapOrErr.get(key);
        if (!rawKv) {
          compactedOrMissing = true;
          compactionReason = `Missing cross-epoch consensus log key at ${key}`;
          break;
        }
        const parsed = parseStoredLogRecord(rawKv, clusterId, {
          requireConsensusEntryHash:
            Boolean(options.epochTrustBundle || options.strictExternalMonotonicity) &&
            !options.allowLegacyPrePhase4CRecords,
        });
        if (!parsed || parsed.epochId !== anchor.epochId || parsed.appLogIndex !== idx) {
          return {
            status: "ANCHOR_MISMATCH",
            ready: false,
            reason: `Corrupt consensus log entry at ${key}`,
            pgAppIndex,
            pgEtcdRevision,
            pgEpochId: effectiveEpochId,
            pgEpochHeight,
            etcdCurrentRevision,
            anchorModRevision: anchorKv!.modRevision,
            anchor,
          };
        }
        crossEpochMissing.push(parsed);
      }

      if (compactedOrMissing) {
        return await this.checkSnapshotFallbackOrBlocked({
          clusterId,
          epochId: anchor.epochId,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochHeight,
          etcdCurrentRevision,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
          snapshotLoader: options.snapshotLoader,
          verificationOptions: options,
          reason: compactionReason,
        });
      }

      return {
        status: "ETCD_AHEAD_RECOVERABLE",
        ready: false,
        reason: `etcd ahead across epoch transition (${effectiveEpochId} -> ${anchor.epochId}) by ${crossEpochMissing.length} validated entry/entries`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: effectiveEpochId,
        pgEpochHeight,
        etcdCurrentRevision,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
        missingEntries: crossEpochMissing,
      };
    }

    // 7b. Same-epoch rollback check: detect etcd rollback behind PostgreSQL
    if (anchorKv!.modRevision < pgEtcdRevision || anchorAppIndex < pgAppIndex) {
      return {
        status: "PG_AHEAD_DIVERGED",
        ready: false,
        reason: `etcd anchor (modRev=${anchorKv!.modRevision.toString()}, appIdx=${anchorAppIndex.toString()}) is behind PostgreSQL (etcdRev=${pgEtcdRevision.toString()}, appIdx=${pgAppIndex.toString()})`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: effectiveEpochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
      };
    }

    // 8. Validate epoch height consistency if epoch is already registered in PG
    if (pgEpochHeight !== null && anchor.epochHeight !== pgEpochHeight) {
      return {
        status: "ANCHOR_MISMATCH",
        ready: false,
        reason: `Anchor epochHeight (${anchor.epochHeight}) mismatches PostgreSQL witness_epochs (${pgEpochHeight})`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: effectiveEpochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
      };
    }

    // 9. Exact match check
    if (anchorAppIndex === pgAppIndex) {
      const epochMatches = anchor.epochId === effectiveEpochId;
      const revMatches = anchorKv!.modRevision === pgEtcdRevision;
      const logMatches =
        pgLatestLog !== null &&
        anchor.lastAppliedProposalId === pgLatestLog.proposalId &&
        anchor.lastAppliedPayloadHash === pgLatestLog.payloadHash;

      if (!epochMatches || !revMatches || !logMatches) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: `Anchor at appIndex=${pgAppIndex.toString()} diverges from PostgreSQL durable log/epoch/revision`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }

      return {
        status: "CONSISTENT",
        ready: true,
        reason: "PostgreSQL durable consensus state and etcd anchor match exactly",
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
      };
    }

    // 10. etcd is ahead (anchorAppIndex > pgAppIndex): distinguish retained append-only keys vs true compaction loss
    const epochPrefix = getEpochLogPrefix(clusterId, anchor.epochId);
    let kvs: EtcdKeyValue[];
    try {
      // Current-value range read of retained append-only consensus keys (survives MVCC compaction of old revisions!)
      kvs = await this.etcd.getRange(epochPrefix, { timeoutMs });
    } catch (err) {
      if (err instanceof EtcdCompactedError) {
        return await this.checkSnapshotFallbackOrBlocked({
          clusterId,
          epochId: anchor.epochId,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochHeight,
          etcdCurrentRevision,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
          snapshotLoader: options.snapshotLoader,
          verificationOptions: options,
          reason: "etcd compacted required range",
        });
      }
      return {
        status: "ETCD_UNAVAILABLE",
        ready: false,
        reason: `Failed reading suffix keys from etcd: ${err instanceof Error ? err.message : String(err)}`,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochId: epochId,
        pgEpochHeight,
        etcdCurrentRevision,
        etcdClusterId: connectedEtcdClusterId,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
      };
    }

    const rawByKey = new Map<string, EtcdKeyValue>();
    for (const kv of kvs) {
      rawByKey.set(kv.key, kv);
    }

    const missingEntries: CommittedConsensusEntry[] = [];
    let allSuffixPresent = true;
    for (let idx = pgAppIndex + 1n; idx <= anchorAppIndex; idx += 1n) {
      const expectedKey = getConsensusLogKey(clusterId, anchor.epochId, idx);
      const rawKv = rawByKey.get(expectedKey);
      if (!rawKv) {
        allSuffixPresent = false;
        break;
      }
      const parsed = parseStoredLogRecord(rawKv, clusterId);
      if (!parsed || parsed.epochId !== anchor.epochId || parsed.appLogIndex !== idx) {
        return {
          status: "ANCHOR_MISMATCH",
          ready: false,
          reason: `Corrupt consensus log entry at ${expectedKey}: invalid proposalId, payloadHash, epochId, or appLogIndex`,
          pgAppIndex,
          pgEtcdRevision,
          pgEpochId: epochId,
          pgEpochHeight,
          etcdCurrentRevision,
          anchorModRevision: anchorKv!.modRevision,
          anchor,
        };
      }
      missingEntries.push(parsed);
    }

    if (!allSuffixPresent) {
      return await this.checkSnapshotFallbackOrBlocked({
        clusterId,
        epochId: anchor.epochId,
        pgAppIndex,
        pgEtcdRevision,
        pgEpochHeight,
        etcdCurrentRevision,
        anchorModRevision: anchorKv!.modRevision,
        anchor,
        snapshotLoader: options.snapshotLoader,
        verificationOptions: options,
        reason: `Missing suffix consensus log keys in range (${(pgAppIndex + 1n).toString()}..${anchorAppIndex.toString()})`,
      });
    }

    return {
      status: "ETCD_AHEAD_RECOVERABLE",
      ready: false,
      reason: `etcd ahead by ${missingEntries.length} contiguous validated entry/entries (${(pgAppIndex + 1n).toString()}..${anchorAppIndex.toString()})`,
      pgAppIndex,
      pgEtcdRevision,
      pgEpochId: epochId,
      pgEpochHeight,
      etcdCurrentRevision,
      anchorModRevision: anchorKv!.modRevision,
      anchor,
      missingEntries,
    };
  }

  private async checkSnapshotFallbackOrBlocked(params: {
    clusterId: string;
    epochId: string;
    pgAppIndex: bigint;
    pgEtcdRevision: bigint;
    pgEpochHeight: number | null;
    etcdCurrentRevision?: bigint;
    anchorModRevision: bigint;
    anchor: CursorAnchorPayload;
    snapshotLoader?: ConsensusSnapshotLoader;
    verificationOptions?: CursorVerificationOptions;
    reason: string;
  }): Promise<CursorVerificationResult> {
    if (params.snapshotLoader) {
      const snapRes = await this.pool.query(
        `SELECT snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash,
                chain_head_hash, etcd_revision, sub_index, format_version,
                canonicalization_version, storage_backend, storage_uri, byte_size,
                created_at_seconds
         FROM witness_snapshots
         WHERE cluster_id = $1 AND epoch_id = $2 AND status = 'COMMITTED'
         ORDER BY snapshot_index DESC`,
        [params.clusterId, params.epochId],
      );
      for (const row of snapRes.rows) {
        const rec: PersistedSnapshotRecord = {
          snapshotId: String(row.snapshot_id),
          clusterId: String(row.cluster_id),
          epochId: String(row.epoch_id),
          snapshotIndex: BigInt(row.snapshot_index),
          snapshotHash: String(row.snapshot_hash),
          chainHeadHash: String(row.chain_head_hash),
          etcdRevision: BigInt(row.etcd_revision),
          subIndex: Number(row.sub_index),
          formatVersion: Number(row.format_version),
          canonicalizationVersion: Number(row.canonicalization_version) === 2 ? 2 : 1,
          storageBackend: String(row.storage_backend),
          storageUri: String(row.storage_uri),
          byteSize: BigInt(row.byte_size),
          createdAtSeconds: Number(row.created_at_seconds),
        };
        if (rec.formatVersion !== 3) {
          continue;
        }
        const loaded = await params.snapshotLoader.loadAndVerify(rec);
        if (loaded && rec.snapshotIndex >= BigInt(params.anchor.lastAppliedAppIndex)) {
          return {
            status: "ETCD_AHEAD_RECOVERABLE",
            ready: false,
            reason: "Covered by verified COMMITTED snapshot",
            pgAppIndex: params.pgAppIndex,
            pgEtcdRevision: params.pgEtcdRevision,
            pgEpochId: params.epochId,
            pgEpochHeight: params.pgEpochHeight,
            etcdCurrentRevision: params.etcdCurrentRevision,
            anchorModRevision: params.anchorModRevision,
            anchor: params.anchor,
            coveringSnapshot: rec,
          };
        }
      }
    }

    // Phase 4C: PG-independent signed manifest discovery fallback when PG witness_snapshots is empty/behind
    const vOpts = params.verificationOptions;
    if (vOpts?.snapshotManager && vOpts.bootstrapTrustedKeys && vOpts.epochTrustBundle) {
      try {
        const authorizedKeys = verifyEpochTrustBundle({
          bundle: vOpts.epochTrustBundle,
          bootstrapTrustedKeys: vOpts.bootstrapTrustedKeys,
          revokedKeyFingerprints: vOpts.revokedKeyFingerprints,
        });
        const discovered = await vOpts.snapshotManager.discoverAndVerifyManifests({
          clusterId: params.clusterId,
          epochId: params.epochId,
          authorizedKeys,
          revokedKeyFingerprints: vOpts.revokedKeyFingerprints,
        });
        if (discovered.length > 0) {
          const manifestsByDigest = new Map<string, { manifest: SignedSnapshotManifestV1; manifestSha256Hex: string }>();
          for (const d of discovered) {
            manifestsByDigest.set(d.manifestSha256Hex, { manifest: d.manifest, manifestSha256Hex: d.manifestSha256Hex });
          }
          // Determine backward contiguous etcd /log/ suffix
          const epochPrefix = getEpochLogPrefix(params.clusterId, params.epochId);
          const logKvs = await this.etcd.getRange(epochPrefix, { serializable: false, timeoutMs: vOpts.etcdTimeoutMs ?? 5000 });
          const retainedByIdx = new Map<bigint, CommittedConsensusEntry>();
          for (const kv of logKvs) {
            const parsed = parseStoredLogRecord(kv, params.clusterId, {
              requireConsensusEntryHash: !vOpts.allowLegacyPrePhase4CRecords,
            });
            if (!parsed || parsed.epochId !== params.epochId) {
              throw new Error(`Corrupt etcd log record at '${kv.key}' during manifest recovery`);
            }
            retainedByIdx.set(parsed.appLogIndex, parsed);
          }
          const anchorIdx = BigInt(params.anchor.lastAppliedAppIndex);
          let lowestContiguous = anchorIdx + 1n;
          for (let idx = anchorIdx; idx >= 1n; idx -= 1n) {
            if (retainedByIdx.has(idx)) {
              lowestContiguous = idx;
            } else {
              break;
            }
          }
          for (const k of retainedByIdx.keys()) {
            if (k < lowestContiguous) {
              throw new Error(`Interior log gap detected below index ${lowestContiguous.toString()}`);
            }
          }
          const lastUnavailableIndex = lowestContiguous - 1n;

          // Select highest eligible manifest in [lastUnavailableIndex, anchorIdx]
          for (let i = discovered.length - 1; i >= 0; i -= 1) {
            const cand = discovered[i];
            const sIdx = BigInt(cand.manifest.snapshotIndex);
            if (sIdx > anchorIdx || sIdx < lastUnavailableIndex) {
              continue;
            }
            const suffixEntries: CommittedConsensusEntry[] = [];
            for (let idx = sIdx + 1n; idx <= anchorIdx; idx += 1n) {
              suffixEntries.push(retainedByIdx.get(idx)!);
            }
            if (vOpts.checkpointProvider) {
              const cp = await vOpts.checkpointProvider.getCheckpoint(params.clusterId);
              if (!cp) {
                if (vOpts.strictExternalMonotonicity) {
                  throw new Error("Missing external monotonicity checkpoint in strict mode");
                }
              } else {
                verifyCheckpointDescendantBridge({
                  checkpoint: cp,
                  targetManifest: { manifest: cand.manifest, manifestSha256Hex: cand.manifestSha256Hex },
                  retainedLogEntries: [...retainedByIdx.values()],
                  manifestsByDigest,
                  bridgeAttestation: vOpts.bridgeAttestation,
                  epochTrustBundle: vOpts.epochTrustBundle,
                  authorizedKeys,
                  revokedKeyFingerprints: vOpts.revokedKeyFingerprints,
                  recoveredEpochId: params.epochId,
                  recoveredEpochHeight: cand.manifest.epochHeight,
                  recoveredAppLogIndex: sIdx,
                  recoveredChainHeadHash: cand.manifest.snapshotStateChainHeadHash,
                });
              }
            }
            return {
              status: "ETCD_AHEAD_RECOVERABLE",
              ready: false,
              reason: `Covered by verified signed manifest '${cand.manifest.snapshotId}'`,
              pgAppIndex: params.pgAppIndex,
              pgEtcdRevision: params.pgEtcdRevision,
              pgEpochId: params.epochId,
              pgEpochHeight: params.pgEpochHeight,
              etcdCurrentRevision: params.etcdCurrentRevision,
              anchorModRevision: params.anchorModRevision,
              anchor: params.anchor,
              missingEntries: suffixEntries,
              signedManifestRecovery: {
                manifest: cand.manifest,
                manifestSha256Hex: cand.manifestSha256Hex,
                authorizedKeys,
                manifestsByDigest,
                retainedLogEntries: [...retainedByIdx.values()],
              },
            };
          }
        }
      } catch (err) {
        return {
          status: "COMPACTION_BLOCKED",
          ready: false,
          reason: `Signed manifest recovery failed closed: ${err instanceof Error ? err.message : String(err)}`,
          pgAppIndex: params.pgAppIndex,
          pgEtcdRevision: params.pgEtcdRevision,
          pgEpochId: params.epochId,
          pgEpochHeight: params.pgEpochHeight,
          etcdCurrentRevision: params.etcdCurrentRevision,
          anchorModRevision: params.anchorModRevision,
          anchor: params.anchor,
        };
      }
    }

    return {
      status: "COMPACTION_BLOCKED",
      ready: false,
      reason: `${params.reason}; no covering verified COMMITTED snapshot exists`,
      pgAppIndex: params.pgAppIndex,
      pgEtcdRevision: params.pgEtcdRevision,
      pgEpochId: params.epochId,
      pgEpochHeight: params.pgEpochHeight,
      etcdCurrentRevision: params.etcdCurrentRevision,
      anchorModRevision: params.anchorModRevision,
      anchor: params.anchor,
    };
  }
}

// ============================================================================
// Phase 3: CrossStoreRecoveryCoordinator
// ============================================================================

export class CrossStoreRecoveryCoordinator {
  constructor(
    private readonly pool: pg.Pool,
    private readonly etcd: IEtcdClientAdapter,
    private readonly consensusStore: PostgresConsensusStore,
  ) {}

  public async recoverAndVerify(
    options: CursorVerificationOptions,
  ): Promise<CrossStoreRecoveryResult> {
    const verifier = new CrossStoreCursorVerifier(this.pool, this.etcd);
    const initial = await verifier.verify({
      ...options,
      consumeGenesisAuthorization: options.consumeGenesisAuthorization ?? true,
    });

    if (initial.status === "CONSISTENT") {
      const recoveredState = await this.consensusStore.recover(options.epochId, {
        snapshotLoader: options.snapshotLoader,
      });
      return {
        ready: true,
        initialStatus: initial.status,
        finalStatus: initial.status,
        replayedCount: 0,
        recoveredState,
        verification: initial,
      };
    }

    if (initial.status !== "ETCD_AHEAD_RECOVERABLE") {
      return {
        ready: false,
        initialStatus: initial.status,
        finalStatus: initial.status,
        replayedCount: 0,
        verification: initial,
      };
    }

    // Fail fast before loading snapshots if cluster is bound to RECOVERY_V2 execution history;
    // every authoritative PG write transaction below also re-enforces this guard under FOR UPDATE.
    const fastGuardClient = await this.pool.connect();
    let fastSyncKey: string | null = null;
    let fastLockHealthy = true;
    try {
      fastSyncKey = await acquireClusterRecoverySyncSessionLock(fastGuardClient, options.clusterId);
      await fastGuardClient.query("BEGIN");
      await this.consensusStore.assertNoRecoveryV2HistoryInTx(fastGuardClient);
      await fastGuardClient.query("COMMIT");
    } catch (err) {
      await fastGuardClient.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      fastLockHealthy = await releaseClusterRecoverySyncSessionLock(fastGuardClient, fastSyncKey);
      fastGuardClient.release(!fastLockHealthy);
    }

    // Recover existing PG state first, then apply snapshot catch-up (if coveringSnapshot) and/or replay suffix entries
    let state = await this.consensusStore.recover(options.epochId, {
      snapshotLoader: options.snapshotLoader,
    });
    let replayedCount = 0;

    if (initial.signedManifestRecovery) {
      if (!options.snapshotManager) {
        return {
          ready: false,
          initialStatus: initial.status,
          finalStatus: "COMPACTION_BLOCKED",
          replayedCount: 0,
          recoveredState: state,
          verification: initial,
        };
      }
      const { record, state: loadedSnapState } = await options.snapshotManager.loadAndVerifyFromSignedManifest(
        initial.signedManifestRecovery.manifest,
      );
      const hasExplicitQuarantine = initial.signedManifestRecovery.manifest.quarantinedTickets.length > 0;
      const catchUpRes = await this.consensusStore.applySnapshotCatchUp(record, loadedSnapState, {
        authorizedKeys: initial.signedManifestRecovery.authorizedKeys,
        installRecoveryFences: options.installRecoveryFences ?? true,
        quarantineDetailStatus: hasExplicitQuarantine ? "COMPLETE" : "PARTIAL_UNKNOWN_PRE_SNAPSHOT",
        quarantinedTickets: initial.signedManifestRecovery.manifest.quarantinedTickets,
        persistSnapshotRecord: true,
        etcdClusterId: initial.etcdClusterId ?? initial.anchor?.etcdClusterId,
      });
      state = catchUpRes.state;
      if (catchUpRes.applied) {
        replayedCount += 1;
      }
    } else if (initial.coveringSnapshot) {
      if (!options.snapshotLoader) {
        return {
          ready: false,
          initialStatus: initial.status,
          finalStatus: "COMPACTION_BLOCKED",
          replayedCount: 0,
          recoveredState: state,
          verification: initial,
        };
      }
      const loadedSnapState = await options.snapshotLoader.loadAndVerify(initial.coveringSnapshot);
      if (!loadedSnapState) {
        return {
          ready: false,
          initialStatus: initial.status,
          finalStatus: "COMPACTION_BLOCKED",
          replayedCount: 0,
          recoveredState: state,
          verification: initial,
        };
      }
      const catchUpRes = await this.consensusStore.applySnapshotCatchUp(
        initial.coveringSnapshot,
        loadedSnapState,
        {
          installRecoveryFences: options.installRecoveryFences ?? false,
          etcdClusterId: initial.etcdClusterId ?? initial.anchor?.etcdClusterId,
        },
      );
      state = catchUpRes.state;
      if (catchUpRes.applied) {
        replayedCount += 1;
      }
    }

    const snapFloorIdx = initial.signedManifestRecovery
      ? BigInt(initial.signedManifestRecovery.manifest.snapshotIndex)
      : initial.coveringSnapshot
        ? initial.coveringSnapshot.snapshotIndex
        : 0n;
    if (initial.missingEntries && initial.missingEntries.length > 0) {
      for (const entry of initial.missingEntries) {
        if (entry.appLogIndex <= snapFloorIdx && entry.epochId === state.epochId) {
          continue;
        }
        const res = await this.consensusStore.applyEntry(entry, {
          etcdClusterId: initial.etcdClusterId ?? initial.anchor?.etcdClusterId,
          rejectIfRecoveryV2History: true,
        });
        state = res.state;
        if (res.committedToDatabase) {
          replayedCount += 1;
        }
      }
    }

    // Install recovery fences for any remaining active cluster windows (e.g. suffix-created windows
    // replayed after the snapshot) inside a bounded-retry SERIALIZABLE sorted-lock transaction
    // that enforces RECOVERY_V2 prohibition and preserves operator_reconciled + hold horizons.
    if (options.installRecoveryFences ?? Boolean(initial.signedManifestRecovery)) {
      const legacyRecoveryBoundaryId = computeLegacyRecoveryBoundaryId(
        state.epochId || options.epochId,
        state.lastAppliedAppIndex,
      );
      const maxFenceRetries = 4;
      let fenceCommitted = false;
      for (let attempt = 0; attempt <= maxFenceRetries; attempt += 1) {
        const fenceClient = await this.pool.connect();
        let fenceSyncKey: string | null = null;
        let fenceLockHealthy = true;
        try {
          fenceSyncKey = await acquireClusterRecoverySyncSessionLock(fenceClient, options.clusterId);
          await fenceClient.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
          await this.consensusStore.assertNoRecoveryV2HistoryInTx(fenceClient);

          const fenceColCheck = await fenceClient.query(
            `SELECT 1 FROM information_schema.columns
             WHERE table_schema = current_schema()
               AND table_name = 'witness_accumulators'
               AND column_name = 'recovery_fenced'
             LIMIT 1`,
          );
          if ((fenceColCheck.rowCount ?? 0) > 0) {
            const dbNowRes = await fenceClient.query(
              `SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now`,
            );
            const nowSec = Number(dbNowRes.rows[0].db_now);
            const holdUntilSec = nowSec + 300 + 60;
            const hasIntentColRes = await fenceClient.query(
              `SELECT 1 FROM information_schema.columns
               WHERE table_schema = current_schema()
                 AND table_name = 'witness_accumulators'
                 AND column_name = 'recovery_fence_intent_id'
               LIMIT 1`,
            );
            const hasIntentCol = (hasIntentColRes.rowCount ?? 0) > 0;
            const activeRows = await fenceClient.query(
              `SELECT window_id
               FROM witness_accumulators
               WHERE cluster_id = $1
                 AND (
                   (window_type = 'HOURLY' AND window_start + 3600 > $2)
                   OR (window_type = 'DAILY' AND window_start + 86400 > $2)
                 )
               ORDER BY window_id ASC
               FOR UPDATE`,
              [options.clusterId, nowSec],
            );
            for (const row of activeRows.rows) {
              if (hasIntentCol) {
                await fenceClient.query(
                  `UPDATE witness_accumulators
                   SET recovery_fenced = TRUE,
                       recovery_hold_until_seconds = CASE
                         WHEN witness_accumulators.recovery_fenced = TRUE
                           AND witness_accumulators.recovery_fence_intent_id IS NOT DISTINCT FROM $3
                         THEN witness_accumulators.recovery_hold_until_seconds
                         ELSE GREATEST(witness_accumulators.recovery_hold_until_seconds, $1)
                       END,
                       operator_reconciled = CASE
                         WHEN witness_accumulators.recovery_fenced = FALSE
                           OR witness_accumulators.recovery_fence_intent_id IS DISTINCT FROM $3
                         THEN FALSE
                         ELSE witness_accumulators.operator_reconciled
                       END,
                       recovery_fence_intent_id = $3,
                       recovery_fence_hold_anchor_seconds = CASE
                         WHEN witness_accumulators.recovery_fenced = TRUE
                           AND witness_accumulators.recovery_fence_intent_id IS NOT DISTINCT FROM $3
                         THEN witness_accumulators.recovery_fence_hold_anchor_seconds
                         ELSE $4
                       END
                   WHERE window_id = $2`,
                  [holdUntilSec, String(row.window_id), legacyRecoveryBoundaryId, nowSec],
                );
              } else {
                await fenceClient.query(
                  `UPDATE witness_accumulators
                   SET recovery_fenced = TRUE,
                       recovery_hold_until_seconds = CASE
                         WHEN witness_accumulators.recovery_fenced = TRUE
                         THEN witness_accumulators.recovery_hold_until_seconds
                         ELSE GREATEST(witness_accumulators.recovery_hold_until_seconds, $1)
                       END,
                       operator_reconciled = CASE
                         WHEN witness_accumulators.recovery_fenced = FALSE THEN FALSE
                         ELSE witness_accumulators.operator_reconciled
                       END
                   WHERE window_id = $2`,
                  [holdUntilSec, String(row.window_id)],
                );
              }
            }
          }
          await fenceClient.query("COMMIT");
          fenceCommitted = true;
          break;
        } catch (err) {
          await fenceClient.query("ROLLBACK").catch(() => {});
          const pgCode =
            typeof err === "object" && err !== null && "code" in err
              ? String((err as { code?: unknown }).code ?? "")
              : "";
          if ((pgCode === "40001" || pgCode === "40P01") && attempt < maxFenceRetries) {
            continue;
          }
          throw err;
        } finally {
          fenceLockHealthy = await releaseClusterRecoverySyncSessionLock(fenceClient, fenceSyncKey);
          fenceClient.release(!fenceLockHealthy);
        }
      }
      if (!fenceCommitted) {
        throw new Error(
          `RECOVERY_FENCE_SERIALIZATION_EXHAUSTED: Standalone fence update failed after ${maxFenceRetries + 1} SERIALIZABLE attempts`,
        );
      }
    }

    const postVerify = await verifier.verify({
      ...options,
      epochId: state.epochId || options.epochId,
    });

    return {
      ready: postVerify.status === "CONSISTENT",
      initialStatus: initial.status,
      finalStatus: postVerify.status,
      replayedCount,
      recoveredState: state,
      verification: postVerify,
    };
  }
}
