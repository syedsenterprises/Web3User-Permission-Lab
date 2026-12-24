/**
 * Web3User Permission Lab - Milestone 13-D Phase D3: Stage 2-B.1
 * Pure Deterministic Application State Machine Reducer
 *
 * Implements the deterministic state-machine apply layer:
 *   apply(state, committedEntry) -> StateMachineApplyResult
 *
 * GUARANTEES:
 * 1. Zero external I/O: Pure in-memory calculation; no database, etcd, KMS, or network calls.
 * 2. Strict contiguity: Requires appLogIndex === lastAppliedAppIndex + 1n.
 * 3. Idempotent replay: Replaying an already-applied entry returns ALREADY_APPLIED with no state mutation.
 * 4. Tamper detection: Verifies payload SHA-256 against entry.payloadHash.
 * 5. Full state immutability: State objects, maps, and sets are deeply frozen and throw on mutation attempts.
 * 6. Non-contiguous physical cursors: Safely consumes leaping etcd revisions and multi-event sub-indexes.
 */

import { createHash, createPublicKey, verify as verifyEd25519 } from "node:crypto";
import {
  type ApplicationState,
  type AppliedIndexRecord,
  type BootstrapTrustedKeyEntry,
  type BudgetAccumulatorRecord,
  type BackpressureAction,
  type PolicyDefinitionDocument,
  type BackpressureAlertLevel,
  type BackpressureConfig,
  type BackpressureEvaluation,
  type BackpressureStreamState,
  type CommittedConsensusEntry,
  type CommittedTicketRecord,
  type ConsensusCommandType,
  type EpochAdvancePayload,
  type EpochInitializePayload,
  type EpochQuarantinePayload,
  type DelegationRevokePayload,
  type PhysicalStreamCursor,
  type PolicyRecord,
  type PolicyUpdatePayload,
  type StateMachineApplyOptions,
  type StateMachineApplyResult,
  type TicketCommitPayload,
  BacklogLimitExceededError,
  EpochMismatchError,
  HistoricalIndexConflictError,
  InvalidCommandPayloadError,
  LogicalIndexGapError,
  OutOfOrderIndexError,
  PayloadHashMismatchError,
  QuarantinedEpochError,
  StateMachineError,
  UnverifiableHistoricalEntryError,
} from "./state-machine-types.js";
import { computeCanonicalPayloadHash as computeTTCFPayloadHash } from "./canonical-serializer.js";
import { normalizeBudgetWindowType } from "./signing.js";

// ============================================================================
// Immutable Collection Implementations
// ============================================================================

export class ReadonlyFrozenMap<K, V> extends Map<K, V> {
  private isFrozen = false;

  constructor(entries?: Iterable<readonly [K, V]> | null) {
    super(entries ?? undefined);
    this.isFrozen = true;
    Object.freeze(this);
  }

  override set(key: K, value: V): this {
    if (this.isFrozen) {
      throw new TypeError("Cannot modify a frozen Map");
    }
    return super.set(key, value);
  }

  override delete(key: K): boolean {
    if (this.isFrozen) {
      throw new TypeError("Cannot modify a frozen Map");
    }
    return super.delete(key);
  }

  override clear(): void {
    if (this.isFrozen) {
      throw new TypeError("Cannot modify a frozen Map");
    }
    super.clear();
  }
}

export class ReadonlyFrozenSet<T> extends Set<T> {
  private isFrozen = false;

  constructor(values?: Iterable<T> | null) {
    super(values ?? undefined);
    this.isFrozen = true;
    Object.freeze(this);
  }

  override add(value: T): this {
    if (this.isFrozen) {
      throw new TypeError("Cannot modify a frozen Set");
    }
    return super.add(value);
  }

  override delete(value: T): boolean {
    if (this.isFrozen) {
      throw new TypeError("Cannot modify a frozen Set");
    }
    return super.delete(value);
  }

  override clear(): void {
    if (this.isFrozen) {
      throw new TypeError("Cannot modify a frozen Set");
    }
    super.clear();
  }
}

// ============================================================================
// Helper Utilities
// ============================================================================

export function verifyEd25519HexSignature(
  message: string,
  signatureHex: string,
  publicKeyHex: string,
): boolean {
  if (!/^[0-9a-fA-F]{128}$/.test(signatureHex) || !/^[0-9a-fA-F]{64}$/.test(publicKeyHex)) {
    return false;
  }
  try {
    const spki = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      Buffer.from(publicKeyHex.toLowerCase(), "hex"),
    ]);
    const pubKey = createPublicKey({ key: spki, format: "der", type: "spki" });
    return verifyEd25519(
      null,
      Buffer.from(message, "utf8"),
      pubKey,
      Buffer.from(signatureHex, "hex"),
    );
  } catch {
    return false;
  }
}

export function computeBootstrapTrustDigest(
  clusterId: string,
  keys: ReadonlyArray<BootstrapTrustedKeyEntry>,
): string {
  const normalized = keys
    .map((k) => ({
      witnessId: k.witnessId.trim(),
      publicKeyHex: k.publicKeyHex.trim().toLowerCase(),
      keyFingerprint: k.keyFingerprint.trim().toLowerCase(),
    }))
    .sort((a, b) =>
      a.witnessId !== b.witnessId
        ? a.witnessId.localeCompare(b.witnessId)
        : a.publicKeyHex.localeCompare(b.publicKeyHex),
    );
  const canonical = JSON.stringify([
    "w3u-bootstrap-trust-v1",
    clusterId,
    normalized.map((k) => [k.witnessId, k.publicKeyHex, k.keyFingerprint]),
  ]);
  return sha256(canonical);
}

export function formatEpochInitializeBootstrapMessage(
  clusterId: string,
  payload: {
    epochId: string;
    epochHeight: number;
    sequenceFloor: bigint;
    issuerWitnessId: string;
    issuerPublicKey: string;
    issuerKeyFingerprint: string;
    bootstrapTrustDigest: string;
  },
): string {
  return JSON.stringify([
    "w3u-epoch-initialize-v1",
    clusterId,
    payload.epochId,
    payload.epochHeight,
    payload.sequenceFloor.toString(),
    payload.issuerWitnessId.trim(),
    payload.issuerPublicKey.trim().toLowerCase(),
    payload.issuerKeyFingerprint.trim().toLowerCase(),
    payload.bootstrapTrustDigest.trim().toLowerCase(),
  ]);
}

export function formatEpochAdvanceRotationMessage(
  clusterId: string,
  payload: {
    fromEpochId: string;
    toEpochId: string;
    newHeight: number;
    issuerWitnessId: string;
    issuerPublicKey: string;
    issuerKeyFingerprint: string;
  },
): string {
  return JSON.stringify([
    "w3u-epoch-key-rotation-v1",
    clusterId,
    payload.fromEpochId,
    payload.toEpochId,
    payload.newHeight,
    payload.issuerWitnessId.trim(),
    payload.issuerPublicKey.trim().toLowerCase(),
    payload.issuerKeyFingerprint.trim().toLowerCase(),
  ]);
}

export function verifyEpochInitializeBootstrapAuth(
  clusterId: string,
  payload: EpochInitializePayload,
  bootstrapTrustRoot: ReadonlyArray<BootstrapTrustedKeyEntry>,
): void {
  if (
    !payload.issuerWitnessId ||
    !payload.issuerPublicKey ||
    !payload.issuerKeyFingerprint ||
    !payload.bootstrapTrustDigest ||
    !payload.bootstrapSignatureHex
  ) {
    throw new InvalidCommandPayloadError(
      "EPOCH_INITIALIZE",
      "UNAUTHORIZED_BOOTSTRAP_KEY: Missing cryptographic bootstrap authorization fields",
    );
  }
  const pubHex = payload.issuerPublicKey.trim().toLowerCase();
  const fpHex = payload.issuerKeyFingerprint.trim().toLowerCase();
  const digestHex = payload.bootstrapTrustDigest.trim().toLowerCase();

  if (!/^[0-9a-f]{64}$/.test(pubHex) || !/^[0-9a-f]{64}$/.test(fpHex) || !/^[0-9a-f]{64}$/.test(digestHex)) {
    throw new InvalidCommandPayloadError(
      "EPOCH_INITIALIZE",
      "INVALID_BOOTSTRAP_KEY: Malformed bootstrap public key, fingerprint, or digest",
    );
  }

  const computedFp = sha256Buffer(Buffer.from(pubHex, "hex"));
  if (computedFp !== fpHex) {
    throw new InvalidCommandPayloadError(
      "EPOCH_INITIALIZE",
      "INVALID_BOOTSTRAP_KEY: issuerKeyFingerprint does not match issuerPublicKey",
    );
  }

  const localDigest = computeBootstrapTrustDigest(clusterId, bootstrapTrustRoot);
  if (localDigest !== digestHex) {
    throw new InvalidCommandPayloadError(
      "EPOCH_INITIALIZE",
      `TRUST_ROOT_DIGEST_MISMATCH: expected '${localDigest}', got '${digestHex}'`,
    );
  }

  const trusted = bootstrapTrustRoot.find(
    (k) =>
      k.witnessId.trim() === payload.issuerWitnessId!.trim() &&
      k.publicKeyHex.trim().toLowerCase() === pubHex &&
      k.keyFingerprint.trim().toLowerCase() === fpHex,
  );
  if (!trusted) {
    throw new InvalidCommandPayloadError(
      "EPOCH_INITIALIZE",
      `UNAUTHORIZED_BOOTSTRAP_KEY: (${payload.issuerWitnessId}, ${fpHex}) not in bootstrap trust root`,
    );
  }

  const msg = formatEpochInitializeBootstrapMessage(clusterId, {
    epochId: payload.epochId,
    epochHeight: payload.epochHeight,
    sequenceFloor: payload.sequenceFloor,
    issuerWitnessId: payload.issuerWitnessId,
    issuerPublicKey: pubHex,
    issuerKeyFingerprint: fpHex,
    bootstrapTrustDigest: digestHex,
  });

  if (!verifyEd25519HexSignature(msg, payload.bootstrapSignatureHex, pubHex)) {
    throw new InvalidCommandPayloadError(
      "EPOCH_INITIALIZE",
      "INVALID_BOOTSTRAP_SIGNATURE: EPOCH_INITIALIZE bootstrap signature verification failed",
    );
  }
}

export function verifyEpochAdvanceRotationAuth(
  clusterId: string,
  payload: EpochAdvancePayload,
  priorTrustedPublicKeyHex: string,
): void {
  if (
    !payload.issuerWitnessId ||
    !payload.issuerPublicKey ||
    !payload.issuerKeyFingerprint ||
    !payload.rotationSignatureHex
  ) {
    throw new InvalidCommandPayloadError(
      "EPOCH_ADVANCE",
      "UNAUTHORIZED_KEY_ROTATION: Missing rotation authorization fields",
    );
  }
  const pubHex = payload.issuerPublicKey.trim().toLowerCase();
  const fpHex = payload.issuerKeyFingerprint.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pubHex) || !/^[0-9a-f]{64}$/.test(fpHex)) {
    throw new InvalidCommandPayloadError(
      "EPOCH_ADVANCE",
      "INVALID_ROTATION_KEY: Malformed rotated public key or fingerprint",
    );
  }
  if (sha256Buffer(Buffer.from(pubHex, "hex")) !== fpHex) {
    throw new InvalidCommandPayloadError(
      "EPOCH_ADVANCE",
      "INVALID_ROTATION_KEY: issuerKeyFingerprint does not match issuerPublicKey",
    );
  }

  const msg = formatEpochAdvanceRotationMessage(clusterId, {
    fromEpochId: payload.fromEpochId,
    toEpochId: payload.toEpochId,
    newHeight: payload.newHeight,
    issuerWitnessId: payload.issuerWitnessId,
    issuerPublicKey: pubHex,
    issuerKeyFingerprint: fpHex,
  });

  if (!verifyEd25519HexSignature(msg, payload.rotationSignatureHex, priorTrustedPublicKeyHex)) {
    throw new InvalidCommandPayloadError(
      "EPOCH_ADVANCE",
      "INVALID_ROTATION_SIGNATURE: Key rotation signature failed verification against prior epoch trusted key",
    );
  }
}

function sha256(data: string): string {
  return createHash("sha256").update(data, "utf8").digest("hex");
}

function sha256Buffer(input: Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

/**
 * Deterministically compute the SHA-256 hash of a command payload.
 * Supports version 1 (legacy Canon-v1) and version 2 (TTCF-v1 / Canon-v2).
 */
export function computeCanonicalPayloadHash(payload: unknown, version: 1 | 2 = 1): string {
  return computeTTCFPayloadHash(payload, version);
}

const UINT64_MAX = 18446744073709551615n;

function encodeConsensusField(name: string, value: string): string {
  const buf = Buffer.from(value, "utf8");
  return `${name}:${buf.byteLength}:${value}\n`;
}

function normalizeNonEmptyNfc(val: string, fieldName: string): string {
  if (typeof val !== "string") {
    throw new Error(`computeConsensusEntryHash: ${fieldName} must be a string`);
  }
  const normalized = val.normalize("NFC");
  if (normalized.trim().length === 0) {
    throw new Error(`computeConsensusEntryHash: ${fieldName} must be non-empty`);
  }
  return normalized;
}

export interface ConsensusEntryHashInput {
  readonly clusterId: string;
  readonly epochId: string;
  readonly epochHeight: number;
  readonly appLogIndex: bigint;
  readonly raftTerm: bigint;
  readonly commandType: ConsensusCommandType;
  readonly proposalId: string;
  readonly canonicalizationVersion: 1 | 2;
  readonly payloadHash: string;
  readonly committedAtSeconds: number;
}

/**
 * Computes the complete domain-separated consensus entry hash (`web3user-consensus-entry-v1`).
 * Covers all consensus log metadata + canonical payloadHash in fixed field order.
 */
export function computeConsensusEntryHash(input: ConsensusEntryHashInput): string {
  const clusterId = normalizeNonEmptyNfc(input.clusterId, "clusterId");
  const epochId = normalizeNonEmptyNfc(input.epochId, "epochId");
  const proposalId = normalizeNonEmptyNfc(input.proposalId, "proposalId");
  const commandType = normalizeNonEmptyNfc(input.commandType, "commandType");

  if (!Number.isSafeInteger(input.epochHeight) || input.epochHeight < 0) {
    throw new Error(`computeConsensusEntryHash: invalid epochHeight ${String(input.epochHeight)}`);
  }
  if (typeof input.appLogIndex !== "bigint" || input.appLogIndex < 1n || input.appLogIndex > UINT64_MAX) {
    throw new Error(`computeConsensusEntryHash: appLogIndex out of uint64 [1..2^64-1] bounds`);
  }
  if (typeof input.raftTerm !== "bigint" || input.raftTerm < 0n || input.raftTerm > UINT64_MAX) {
    throw new Error(`computeConsensusEntryHash: raftTerm out of uint64 [0..2^64-1] bounds`);
  }
  if (input.canonicalizationVersion !== 1 && input.canonicalizationVersion !== 2) {
    throw new Error(`computeConsensusEntryHash: invalid canonicalizationVersion`);
  }
  if (!/^[0-9a-f]{64}$/.test(input.payloadHash)) {
    throw new Error(`computeConsensusEntryHash: payloadHash must be 64-char lowercase hex`);
  }
  if (!Number.isSafeInteger(input.committedAtSeconds) || input.committedAtSeconds < 0) {
    throw new Error(`computeConsensusEntryHash: invalid committedAtSeconds ${String(input.committedAtSeconds)}`);
  }

  const preimage = [
    "web3user-consensus-entry-v1\n",
    encodeConsensusField("clusterId", clusterId),
    encodeConsensusField("epochId", epochId),
    encodeConsensusField("epochHeight", String(input.epochHeight)),
    encodeConsensusField("appLogIndex", input.appLogIndex.toString(10)),
    encodeConsensusField("raftTerm", input.raftTerm.toString(10)),
    encodeConsensusField("commandType", commandType),
    encodeConsensusField("proposalId", proposalId),
    encodeConsensusField("canonicalizationVersion", String(input.canonicalizationVersion)),
    encodeConsensusField("payloadHash", input.payloadHash),
    encodeConsensusField("committedAtSeconds", String(input.committedAtSeconds)),
  ].join("");

  return sha256(preimage);
}

// ============================================================================
// Deterministic Backpressure Policy Engine (WP1 / Stage 2-B.2)
// ============================================================================

/**
 * Pure deterministic backpressure and historical retention policy engine.
 * Computes hysteresis thresholds, retention floors, and alert levels without external I/O.
 */
export class BackpressurePolicy {
  public static readonly DEFAULTS: BackpressureConfig = Object.freeze({
    memoryRetentionWindow: 10_000n,
    pauseThreshold: 1_000n,
    resumeThreshold: 500n,
    warningThreshold: 500n,
    maxBacklog: 11_000n,
    criticalAlertTimeoutSeconds: 30,
    maxRetryAttempts: 5,
  });

  /**
   * Deterministically calculates the historical retention floor index:
   *   F_ret = max(1n, min(A_app - W_mem + 1n, L_c_persisted + 1n))
   */
  public static calculateRetentionFloor(
    lastAppliedAppIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint,
    memoryRetentionWindow: bigint = BackpressurePolicy.DEFAULTS.memoryRetentionWindow
  ): bigint {
    if (memoryRetentionWindow <= 0n) {
      throw new StateMachineError(
        "Memory retention window must be strictly positive",
        "INVALID_RETENTION_WINDOW"
      );
    }
    if (lastConsecutivePersistedAppIndex < 0n) {
      throw new StateMachineError(
        "Persistence watermark must be non-negative",
        "INVALID_PERSISTENCE_WATERMARK"
      );
    }

    const windowFloor = lastAppliedAppIndex - memoryRetentionWindow + 1n;
    const persistenceFloor = lastConsecutivePersistedAppIndex + 1n;
    const minFloor = windowFloor < persistenceFloor ? windowFloor : persistenceFloor;

    return minFloor > 1n ? minFloor : 1n;
  }

  /**
   * Pure evaluation of current stream state, persistence lag, and alert conditions.
   *
   * @param currentState Current stream state (STREAMING, BACKPRESSURE_PAUSED, etc.)
   * @param lastAppliedAppIndex Latest applied index in state machine (A_app)
   * @param lastConsecutivePersistedAppIndex Contiguous persistence watermark (L_c_persisted)
   * @param inMemoryEntryCount Total entries currently in memory
   * @param elapsedPauseSeconds Duration current stream state has been paused (seconds)
   * @param retryAttempts Number of failed database write attempts
   * @param configOverride Partial configuration overrides
   */
  public static evaluate(
    currentState: BackpressureStreamState,
    lastAppliedAppIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint,
    inMemoryEntryCount: bigint,
    elapsedPauseSeconds: number = 0,
    retryAttempts: number = 0,
    configOverride: Partial<BackpressureConfig> = {}
  ): BackpressureEvaluation {
    const cfg: BackpressureConfig = {
      ...BackpressurePolicy.DEFAULTS,
      ...configOverride,
    };

    if (cfg.memoryRetentionWindow <= 0n) {
      throw new StateMachineError(
        "Memory retention window must be strictly positive",
        "INVALID_RETENTION_WINDOW"
      );
    }
    if (cfg.pauseThreshold <= 0n || cfg.resumeThreshold <= 0n || cfg.warningThreshold <= 0n) {
      throw new StateMachineError(
        "Backpressure thresholds must be strictly positive",
        "INVALID_BACKPRESSURE_THRESHOLD"
      );
    }
    if (cfg.resumeThreshold >= cfg.pauseThreshold) {
      throw new StateMachineError(
        `Resume threshold (${cfg.resumeThreshold.toString()}) must be strictly less than pause threshold (${cfg.pauseThreshold.toString()}) for hysteresis`,
        "INVALID_HYSTERESIS_THRESHOLDS"
      );
    }

    const persistenceLag =
      lastAppliedAppIndex > lastConsecutivePersistedAppIndex
        ? lastAppliedAppIndex - lastConsecutivePersistedAppIndex
        : 0n;

    const inMemoryBacklog = inMemoryEntryCount;
    const warningTriggered = persistenceLag >= cfg.warningThreshold;
    const retryExhausted = retryAttempts >= cfg.maxRetryAttempts;

    // Stream state transitions under hysteresis
    let streamState: BackpressureStreamState = currentState;
    let action: BackpressureAction = "CONTINUE";
    let reason: string | undefined;

    if (currentState === "STREAMING") {
      if (persistenceLag >= cfg.pauseThreshold) {
        streamState = "BACKPRESSURE_PAUSED";
        action = "PAUSE_STREAM";
        reason = `Persistence lag ${persistenceLag.toString()} exceeded pause threshold ${cfg.pauseThreshold.toString()}`;
      } else {
        action = "CONTINUE";
      }
    } else if (currentState === "BACKPRESSURE_PAUSED") {
      if (persistenceLag <= cfg.resumeThreshold) {
        streamState = "STREAMING";
        action = "RESUME_STREAM";
        reason = `Persistence lag ${persistenceLag.toString()} drained below resume threshold ${cfg.resumeThreshold.toString()}`;
      } else {
        streamState = "BACKPRESSURE_PAUSED";
        action = "CONTINUE";
        reason = `Stream remains paused: lag ${persistenceLag.toString()} > resume threshold ${cfg.resumeThreshold.toString()}`;
      }
    } else {
      action = "CONTINUE";
    }

    // Alert Level determination
    let alertLevel: BackpressureAlertLevel = "NOMINAL";
    const criticalAlertTriggered =
      (streamState === "BACKPRESSURE_PAUSED" || persistenceLag >= cfg.pauseThreshold) &&
      elapsedPauseSeconds >= cfg.criticalAlertTimeoutSeconds;

    if (criticalAlertTriggered) {
      alertLevel = "CRITICAL";
    } else if (warningTriggered) {
      alertLevel = "WARNING";
    }

    // Hard ceiling & retry overrides
    if (inMemoryBacklog > cfg.maxBacklog) {
      action = "ABORT_OVERFLOW";
      reason = `In-memory consensus backlog exceeded hard limit: ${inMemoryBacklog.toString()} > ${cfg.maxBacklog.toString()}`;
    } else if (retryExhausted) {
      action = "HALT_RETRY_EXHAUSTED";
      reason = `Persistence retries exhausted (${retryAttempts} >= ${cfg.maxRetryAttempts}); halting ingestion`;
    }

    return Object.freeze({
      streamState,
      persistenceLag,
      inMemoryBacklog,
      alertLevel,
      isPaused: streamState === "BACKPRESSURE_PAUSED",
      warningTriggered,
      criticalAlertTriggered,
      retryExhausted,
      action,
      reason,
    });
  }
}

/**
 * Deep-freeze an ApplicationState instance.
 */
function freezeState(state: ApplicationState): ApplicationState {
  Object.freeze(state.lastPhysicalCursor);
  return Object.freeze(state);
}

function validateCanonicalIdentityInputs(
  clusterId: string,
  policyId: string,
  windowType: string,
  windowStart: number,
): string {
  if (typeof clusterId !== "string" || clusterId.trim().length === 0) {
    throw new StateMachineError(
      "Canonical accumulator identity requires a non-empty clusterId",
      "INVALID_CANONICAL_IDENTITY",
    );
  }
  if (typeof policyId !== "string" || policyId.trim().length === 0) {
    throw new StateMachineError(
      "Canonical accumulator identity requires a non-empty policyId",
      "INVALID_CANONICAL_IDENTITY",
    );
  }
  if (typeof windowStart !== "number" || !Number.isSafeInteger(windowStart) || windowStart < 0) {
    throw new StateMachineError(
      `Canonical accumulator identity requires a non-negative safe-integer windowStart; received ${String(windowStart)}`,
      "INVALID_CANONICAL_IDENTITY",
    );
  }
  return normalizeBudgetWindowType(windowType);
}

export function getCanonicalAccumulatorKey(
  clusterId: string,
  policyId: string,
  windowType: string,
  windowStart: number,
): string {
  const normType = validateCanonicalIdentityInputs(clusterId, policyId, windowType, windowStart);
  return `${clusterId}:${policyId}:${normType}:${windowStart}`;
}

/**
 * Computes a collision-resistant, fixed 64-character SHA-256 hex `window_id`
 * from an unambiguous canonical JSON tuple of (clusterId, policyId, windowType, windowStart).
 * Fits `witness_accumulators.window_id VARCHAR(64)` without truncation.
 */
export function computeCanonicalWindowId(
  clusterId: string,
  policyId: string,
  windowType: string,
  windowStart: number,
): string {
  const normType = validateCanonicalIdentityInputs(clusterId, policyId, windowType, windowStart);
  const canonicalTuple = JSON.stringify([
    "w3u-window-id-v1",
    clusterId,
    policyId,
    normType,
    windowStart,
  ]);
  return sha256(canonicalTuple);
}

export function parseAndValidatePolicyDefinition(
  policyId: string,
  revision: number,
  definitionJson: string,
  expectedPolicyHash?: string,
): { doc: PolicyDefinitionDocument; windowLimits: Map<string, bigint> } {
  let raw: unknown;
  try {
    raw = JSON.parse(definitionJson);
  } catch (err) {
    throw new InvalidCommandPayloadError(
      "POLICY_UPDATE",
      `definitionJson is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new InvalidCommandPayloadError("POLICY_UPDATE", "definitionJson must be a JSON object");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== 1) {
    throw new InvalidCommandPayloadError(
      "POLICY_UPDATE",
      `Unsupported policy definition schemaVersion: ${String(obj.schemaVersion)}`,
    );
  }
  if (obj.policyId !== policyId) {
    throw new InvalidCommandPayloadError(
      "POLICY_UPDATE",
      `definitionJson.policyId '${String(obj.policyId)}' does not match '${policyId}'`,
    );
  }
  if (obj.revision !== revision) {
    throw new InvalidCommandPayloadError(
      "POLICY_UPDATE",
      `definitionJson.revision (${String(obj.revision)}) does not match (${revision})`,
    );
  }
  if (!obj.windowLimits || typeof obj.windowLimits !== "object" || Array.isArray(obj.windowLimits)) {
    throw new InvalidCommandPayloadError("POLICY_UPDATE", "definitionJson.windowLimits must be an object");
  }
  const limitsMap = new Map<string, bigint>();
  const normalizedLimits: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj.windowLimits as Record<string, unknown>)) {
    if (v === undefined) continue;
    let normType: string;
    try {
      normType = normalizeBudgetWindowType(k);
    } catch (err) {
      throw new InvalidCommandPayloadError(
        "POLICY_UPDATE",
        err instanceof Error ? err.message : `Invalid windowLimits key: ${k}`,
      );
    }
    if (typeof v !== "string" || !/^\d+$/.test(v)) {
      throw new InvalidCommandPayloadError(
        "POLICY_UPDATE",
        `windowLimits.${k} must be a non-negative integer string`,
      );
    }
    limitsMap.set(normType, BigInt(v));
    normalizedLimits[normType] = v;
  }
  if (limitsMap.size === 0) {
    throw new InvalidCommandPayloadError(
      "POLICY_UPDATE",
      "definitionJson.windowLimits must specify at least one HOURLY or DAILY limit",
    );
  }
  const canonicalDoc: PolicyDefinitionDocument = {
    schemaVersion: 1,
    policyId,
    revision,
    windowLimits: normalizedLimits as PolicyDefinitionDocument["windowLimits"],
  };
  if (expectedPolicyHash !== undefined) {
    const computed = computeCanonicalPayloadHash(canonicalDoc, 2);
    const rawComputed = computeCanonicalPayloadHash(raw, 2);
    if (expectedPolicyHash !== computed && expectedPolicyHash !== rawComputed) {
      throw new InvalidCommandPayloadError(
        "POLICY_UPDATE",
        `policyHash '${expectedPolicyHash}' does not match canonical definitionJson digest`,
      );
    }
  }
  return { doc: canonicalDoc, windowLimits: limitsMap };
}

// ============================================================================
// Initial State Factory
// ============================================================================

export function createInitialState(clusterId = "default-cluster"): ApplicationState {
  const initial: ApplicationState = {
    clusterId,
    epochId: "",
    epochHeight: 0,
    epochState: "INITIAL",
    lastAppliedAppIndex: 0n,
    lastAppliedRaftTerm: 0n,
    lastPhysicalCursor: {
      etcdRevision: 0n,
      subIndex: 0,
    },
    chainHeadHash: "",
    lastSequenceNumber: 0n,
    committedTickets: new ReadonlyFrozenMap<string, CommittedTicketRecord>(),
    revokedAuthorizations: new ReadonlyFrozenSet<string>(),
    policies: new ReadonlyFrozenMap<string, PolicyRecord>(),
    budgetAccumulators: new ReadonlyFrozenMap<string, BudgetAccumulatorRecord>(),
    appliedProposals: new ReadonlyFrozenMap<string, bigint>(),
    appliedIndices: new ReadonlyFrozenMap<bigint, AppliedIndexRecord>(),
    retentionFloorIndex: 1n,
    lastConsecutivePersistedAppIndex: 0n,
  };
  return freezeState(initial);
}

// ============================================================================
// Pure State Machine Reducer
// ============================================================================

export class ConsensusStateMachine {
  /**
   * Applies a committed consensus log entry to the application state.
   *
   * @param state The current immutable application state.
   * @param entry The committed consensus log entry to apply.
   * @param options Optional retention window, persistence watermark, and backpressure configurations.
   * @returns StateMachineApplyResult with the new state and execution status.
   */
  public static apply(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    options?: StateMachineApplyOptions
  ): StateMachineApplyResult {
    // ------------------------------------------------------------------------
    // 1. Basic Argument & Integrity Validation
    // ------------------------------------------------------------------------
    if (!entry) {
      throw new StateMachineError("Cannot apply undefined or null consensus entry", "INVALID_ARGUMENT");
    }

    if (entry.appLogIndex <= 0n) {
      throw new StateMachineError(
        `Invalid application log index ${entry.appLogIndex.toString()}: must be strictly positive`,
        "INVALID_LOG_INDEX"
      );
    }

    // Validate retention window options
    const W_mem = options?.memoryRetentionWindow ?? BackpressurePolicy.DEFAULTS.memoryRetentionWindow;
    if (W_mem <= 0n) {
      throw new StateMachineError(
        "Memory retention window must be strictly positive",
        "INVALID_RETENTION_WINDOW"
      );
    }

    // Validate persistence watermark options
    const L_c_persisted = options?.lastConsecutivePersistedAppIndex ?? state.lastConsecutivePersistedAppIndex;
    if (L_c_persisted < 0n) {
      throw new StateMachineError(
        "Persistence watermark must be non-negative",
        "INVALID_PERSISTENCE_WATERMARK"
      );
    }
    if (L_c_persisted < state.lastConsecutivePersistedAppIndex) {
      throw new StateMachineError(
        `Persistence watermark cannot regress backwards: received ${L_c_persisted.toString()}, current ${state.lastConsecutivePersistedAppIndex.toString()}`,
        "PERSISTENCE_WATERMARK_REGRESSION"
      );
    }

    // Version-aware payload hashing (Step 1 Canon-v1 / TTCF-v1 dual routing)
    const canonVersion = entry.canonicalizationVersion ?? 1;
    const computedPayloadHash = computeCanonicalPayloadHash(entry.payload, canonVersion);

    // Verify Payload Hash (Tamper Detection)
    if (entry.payloadHash && entry.payloadHash !== computedPayloadHash) {
      throw new PayloadHashMismatchError(entry.appLogIndex, entry.payloadHash, computedPayloadHash);
    }

    // ------------------------------------------------------------------------
    // 2. Duplicate Replay & Idempotency Check (F-03 / WP1)
    // ------------------------------------------------------------------------
    if (entry.appLogIndex <= state.lastAppliedAppIndex) {
      // Historical retention pruning check
      if (entry.appLogIndex < state.retentionFloorIndex) {
        return {
          status: "HISTORICAL_RECORD_PRUNED",
          appliedAppIndex: state.lastAppliedAppIndex,
          appliedRaftTerm: state.lastAppliedRaftTerm,
          physicalCursor: state.lastPhysicalCursor,
          chainHeadHash: state.chainHeadHash,
          state,
          rejectionReason: `Historical entry at index ${entry.appLogIndex.toString()} was pruned from in-memory history (retention floor is ${state.retentionFloorIndex.toString()})`,
          retentionFloorIndex: state.retentionFloorIndex,
        };
      }

      const historicalRecord = state.appliedIndices.get(entry.appLogIndex);
      if (!historicalRecord) {
        throw new UnverifiableHistoricalEntryError(entry.appLogIndex);
      }

      if (historicalRecord.proposalId !== entry.proposalId) {
        throw new HistoricalIndexConflictError(
          entry.appLogIndex,
          "PROPOSAL_ID",
          `Historical index conflict at index ${entry.appLogIndex.toString()}: recorded proposalId '${historicalRecord.proposalId}', replayed with '${entry.proposalId}'`
        );
      }

      if (historicalRecord.payloadHash !== computedPayloadHash) {
        throw new HistoricalIndexConflictError(
          entry.appLogIndex,
          "PAYLOAD_HASH",
          `Historical index conflict at index ${entry.appLogIndex.toString()}: recorded payloadHash '${historicalRecord.payloadHash}', replayed with '${computedPayloadHash}'`
        );
      }

      // Check proposal ID uniqueness across indices
      const recordedIndexForProposal = state.appliedProposals.get(entry.proposalId);
      if (recordedIndexForProposal !== undefined && recordedIndexForProposal !== entry.appLogIndex) {
        throw new StateMachineError(
          `Proposal ID '${entry.proposalId}' was previously applied at index ${recordedIndexForProposal.toString()}, but replayed at index ${entry.appLogIndex.toString()}`,
          "PROPOSAL_ID_INDEX_CONFLICT"
        );
      }

      // Safe idempotent duplicate replay: return existing state untouched
      return {
        status: "ALREADY_APPLIED",
        appliedAppIndex: state.lastAppliedAppIndex,
        appliedRaftTerm: state.lastAppliedRaftTerm,
        physicalCursor: state.lastPhysicalCursor,
        chainHeadHash: state.chainHeadHash,
        state,
        duplicateDetected: true,
        retentionFloorIndex: state.retentionFloorIndex,
      };
    }

    // ------------------------------------------------------------------------
    // 3. Strict Logical Index Contiguity Check (Gap Detection)
    // ------------------------------------------------------------------------
    if (entry.appLogIndex > state.lastAppliedAppIndex + 1n) {
      throw new LogicalIndexGapError(state.lastAppliedAppIndex + 1n, entry.appLogIndex);
    }

    // ------------------------------------------------------------------------
    // 4. Physical Stream Cursor Regression Check
    // ------------------------------------------------------------------------
    if (entry.physicalCursor.etcdRevision < state.lastPhysicalCursor.etcdRevision) {
      throw new StateMachineError(
        `Physical etcd revision regressed from ${state.lastPhysicalCursor.etcdRevision.toString()} to ${entry.physicalCursor.etcdRevision.toString()} at logical index ${entry.appLogIndex.toString()}`,
        "PHYSICAL_REVISION_REGRESSION"
      );
    }

    if (
      entry.physicalCursor.etcdRevision === state.lastPhysicalCursor.etcdRevision &&
      state.lastPhysicalCursor.etcdRevision > 0n &&
      entry.physicalCursor.subIndex <= state.lastPhysicalCursor.subIndex
    ) {
      throw new StateMachineError(
        `Physical sub-index did not advance on etcd revision ${entry.physicalCursor.etcdRevision.toString()}: prior was ${state.lastPhysicalCursor.subIndex}, received ${entry.physicalCursor.subIndex}`,
        "PHYSICAL_SUBINDEX_REGRESSION"
      );
    }

    // ------------------------------------------------------------------------
    // 5. Epoch Lifecycle & Isolation Validation
    // ------------------------------------------------------------------------
    if (state.epochState === "INITIAL") {
      if (entry.commandType !== "EPOCH_INITIALIZE") {
        throw new StateMachineError(
          `Initial command must be 'EPOCH_INITIALIZE'; received '${entry.commandType}'`,
          "INVALID_INITIAL_COMMAND"
        );
      }
    } else {
      if (entry.commandType === "EPOCH_ADVANCE") {
        const advPayload = entry.payload as EpochAdvancePayload;
        if (advPayload.fromEpochId !== state.epochId) {
          throw new EpochMismatchError(state.epochId, advPayload.fromEpochId);
        }
      } else {
        if (entry.epochId !== state.epochId) {
          throw new EpochMismatchError(state.epochId, entry.epochId);
        }
      }
    }

    if (state.epochState === "QUARANTINED" && entry.commandType !== "EPOCH_ADVANCE") {
      throw new QuarantinedEpochError(state.epochId);
    }

    // Check proposal ID uniqueness for new entries
    const recordedIndexForProposal = state.appliedProposals.get(entry.proposalId);
    if (recordedIndexForProposal !== undefined) {
      throw new StateMachineError(
        `Proposal ID '${entry.proposalId}' was already applied at index ${recordedIndexForProposal.toString()}`,
        "DUPLICATE_PROPOSAL_ID"
      );
    }

    // ------------------------------------------------------------------------
    // 6. Retention Floor & Backpressure Boundary (WP1 / Stage 2-B.2)
    // ------------------------------------------------------------------------
    const rawFret = BackpressurePolicy.calculateRetentionFloor(
      entry.appLogIndex,
      L_c_persisted,
      W_mem
    );
    const retentionFloorIndex = rawFret > state.retentionFloorIndex
      ? rawFret
      : state.retentionFloorIndex;

    // Execute pure command reduction
    const result = this.reduceCommand(
      state,
      entry,
      computedPayloadHash,
      retentionFloorIndex,
      L_c_persisted
    );

    // Enforce hard in-memory backlog ceiling
    const enforceBacklog = options?.enforceBacklogLimit ?? true;
    const maxBacklog =
      options?.backpressureConfig?.maxBacklog ?? BackpressurePolicy.DEFAULTS.maxBacklog;
    if (enforceBacklog && BigInt(result.state.appliedIndices.size) > maxBacklog) {
      throw new BacklogLimitExceededError(BigInt(result.state.appliedIndices.size), maxBacklog);
    }

    return result;
  }

  /**
   * Helper to record proposal ID and application index into immutable collections
   * while atomically evicting historical entries below the retention floor.
   */
  private static recordAppliedEntry(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint
  ): {
    nextProposals: ReadonlyFrozenMap<string, bigint>;
    nextIndices: ReadonlyFrozenMap<bigint, AppliedIndexRecord>;
  } {
    const proposals = new Map(state.appliedProposals);
    proposals.set(entry.proposalId, entry.appLogIndex);

    const indices = new Map(state.appliedIndices);
    const indexRecord: AppliedIndexRecord = Object.freeze({
      proposalId: entry.proposalId,
      payloadHash: computedPayloadHash,
    });
    indices.set(entry.appLogIndex, indexRecord);

    // Dual eviction: prune all entries below retentionFloorIndex
    for (const [idx, rec] of indices.entries()) {
      if (idx < retentionFloorIndex) {
        indices.delete(idx);
        proposals.delete(rec.proposalId);
      }
    }

    return {
      nextProposals: new ReadonlyFrozenMap(proposals),
      nextIndices: new ReadonlyFrozenMap(indices),
    };
  }

  /**
   * Internal pure reducer routing commands to transition helpers.
   */
  private static reduceCommand(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint
  ): StateMachineApplyResult {
    switch (entry.commandType) {
      case "EPOCH_INITIALIZE":
        return this.applyEpochInitialize(
          state,
          entry,
          computedPayloadHash,
          retentionFloorIndex,
          lastConsecutivePersistedAppIndex
        );
      case "EPOCH_ADVANCE":
        return this.applyEpochAdvance(
          state,
          entry,
          computedPayloadHash,
          retentionFloorIndex,
          lastConsecutivePersistedAppIndex
        );
      case "EPOCH_QUARANTINE":
        return this.applyEpochQuarantine(
          state,
          entry,
          computedPayloadHash,
          retentionFloorIndex,
          lastConsecutivePersistedAppIndex
        );
      case "DELEGATION_REVOKE":
        return this.applyDelegationRevoke(
          state,
          entry,
          computedPayloadHash,
          retentionFloorIndex,
          lastConsecutivePersistedAppIndex
        );
      case "POLICY_UPDATE":
        return this.applyPolicyUpdate(
          state,
          entry,
          computedPayloadHash,
          retentionFloorIndex,
          lastConsecutivePersistedAppIndex
        );
      case "TICKET_COMMIT":
        return this.applyTicketCommit(
          state,
          entry,
          computedPayloadHash,
          retentionFloorIndex,
          lastConsecutivePersistedAppIndex
        );
      default: {
        const exhaustiveCheck: never = entry.commandType;
        throw new StateMachineError(`Unrecognized command type: ${String(exhaustiveCheck)}`, "UNKNOWN_COMMAND_TYPE");
      }
    }
  }

  // ==========================================================================
  // Reducer: EPOCH_INITIALIZE
  // ==========================================================================
  private static applyEpochInitialize(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint
  ): StateMachineApplyResult {
    const p = entry.payload as EpochInitializePayload;
    if (!p.epochId || p.epochId.trim().length === 0) {
      throw new InvalidCommandPayloadError("EPOCH_INITIALIZE", "epochId is required");
    }
    if (p.epochHeight < 1) {
      throw new InvalidCommandPayloadError("EPOCH_INITIALIZE", "epochHeight must be >= 1");
    }
    if (p.sequenceFloor < 0n) {
      throw new InvalidCommandPayloadError("EPOCH_INITIALIZE", "sequenceFloor must be non-negative");
    }

    const genesisChainHash = sha256(`GENESIS:${p.epochId}:${p.epochHeight}:${p.sequenceFloor.toString()}`);
    const { nextProposals, nextIndices } = this.recordAppliedEntry(
      state,
      entry,
      computedPayloadHash,
      retentionFloorIndex
    );

    const nextState: ApplicationState = {
      ...state,
      epochId: p.epochId,
      epochHeight: p.epochHeight,
      epochState: "ACTIVE",
      lastAppliedAppIndex: entry.appLogIndex,
      lastAppliedRaftTerm: entry.raftTerm,
      lastPhysicalCursor: { ...entry.physicalCursor },
      chainHeadHash: genesisChainHash,
      lastSequenceNumber: p.sequenceFloor,
      retentionFloorIndex,
      lastConsecutivePersistedAppIndex,
      appliedProposals: nextProposals,
      appliedIndices: nextIndices,
    };

    return {
      status: "APPLIED",
      appliedAppIndex: entry.appLogIndex,
      appliedRaftTerm: entry.raftTerm,
      physicalCursor: entry.physicalCursor,
      chainHeadHash: genesisChainHash,
      state: freezeState(nextState),
      retentionFloorIndex,
    };
  }

  // ==========================================================================
  // Reducer: EPOCH_ADVANCE
  // ==========================================================================
  private static applyEpochAdvance(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint
  ): StateMachineApplyResult {
    const p = entry.payload as EpochAdvancePayload;
    if (!p.toEpochId || p.toEpochId.trim().length === 0) {
      throw new InvalidCommandPayloadError("EPOCH_ADVANCE", "toEpochId is required");
    }
    if (p.newHeight !== state.epochHeight + 1) {
      throw new InvalidCommandPayloadError(
        "EPOCH_ADVANCE",
        `newHeight (${p.newHeight}) must be exactly prior height + 1 (${state.epochHeight + 1})`
      );
    }
    if (p.priorChainHeadHash !== state.chainHeadHash) {
      throw new InvalidCommandPayloadError(
        "EPOCH_ADVANCE",
        `priorChainHeadHash '${p.priorChainHeadHash}' does not match current chainHeadHash '${state.chainHeadHash}'`
      );
    }

    const nextChainHash = sha256(`${state.chainHeadHash}:ADVANCE:${p.toEpochId}:${p.newHeight}`);
    const { nextProposals, nextIndices } = this.recordAppliedEntry(
      state,
      entry,
      computedPayloadHash,
      retentionFloorIndex
    );

    const nextState: ApplicationState = {
      ...state,
      epochId: p.toEpochId,
      epochHeight: p.newHeight,
      epochState: "ACTIVE",
      lastAppliedAppIndex: entry.appLogIndex,
      lastAppliedRaftTerm: entry.raftTerm,
      lastPhysicalCursor: { ...entry.physicalCursor },
      chainHeadHash: nextChainHash,
      retentionFloorIndex,
      lastConsecutivePersistedAppIndex,
      appliedProposals: nextProposals,
      appliedIndices: nextIndices,
    };

    return {
      status: "APPLIED",
      appliedAppIndex: entry.appLogIndex,
      appliedRaftTerm: entry.raftTerm,
      physicalCursor: entry.physicalCursor,
      chainHeadHash: nextChainHash,
      state: freezeState(nextState),
      retentionFloorIndex,
    };
  }

  // ==========================================================================
  // Reducer: EPOCH_QUARANTINE
  // ==========================================================================
  private static applyEpochQuarantine(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint
  ): StateMachineApplyResult {
    const p = entry.payload as EpochQuarantinePayload;
    if (!p.reason || p.reason.trim().length === 0) {
      throw new InvalidCommandPayloadError("EPOCH_QUARANTINE", "quarantine reason is required");
    }

    const nextChainHash = sha256(`${state.chainHeadHash}:QUARANTINE:${p.reason}`);
    const { nextProposals, nextIndices } = this.recordAppliedEntry(
      state,
      entry,
      computedPayloadHash,
      retentionFloorIndex
    );

    const nextState: ApplicationState = {
      ...state,
      epochState: "QUARANTINED",
      lastAppliedAppIndex: entry.appLogIndex,
      lastAppliedRaftTerm: entry.raftTerm,
      lastPhysicalCursor: { ...entry.physicalCursor },
      chainHeadHash: nextChainHash,
      retentionFloorIndex,
      lastConsecutivePersistedAppIndex,
      appliedProposals: nextProposals,
      appliedIndices: nextIndices,
    };

    return {
      status: "APPLIED",
      appliedAppIndex: entry.appLogIndex,
      appliedRaftTerm: entry.raftTerm,
      physicalCursor: entry.physicalCursor,
      chainHeadHash: nextChainHash,
      state: freezeState(nextState),
      retentionFloorIndex,
    };
  }

  // ==========================================================================
  // Reducer: DELEGATION_REVOKE
  // ==========================================================================
  private static applyDelegationRevoke(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint
  ): StateMachineApplyResult {
    const p = entry.payload as DelegationRevokePayload;
    if (!p.authorizationId || p.authorizationId.trim().length === 0) {
      throw new InvalidCommandPayloadError("DELEGATION_REVOKE", "authorizationId is required");
    }

    const nextRevocations = new Set(state.revokedAuthorizations);
    nextRevocations.add(p.authorizationId);

    const nextChainHash = sha256(`${state.chainHeadHash}:REVOKE:${p.authorizationId}`);
    const { nextProposals, nextIndices } = this.recordAppliedEntry(
      state,
      entry,
      computedPayloadHash,
      retentionFloorIndex
    );

    const nextState: ApplicationState = {
      ...state,
      revokedAuthorizations: new ReadonlyFrozenSet(nextRevocations),
      lastAppliedAppIndex: entry.appLogIndex,
      lastAppliedRaftTerm: entry.raftTerm,
      lastPhysicalCursor: { ...entry.physicalCursor },
      chainHeadHash: nextChainHash,
      retentionFloorIndex,
      lastConsecutivePersistedAppIndex,
      appliedProposals: nextProposals,
      appliedIndices: nextIndices,
    };

    return {
      status: "APPLIED",
      appliedAppIndex: entry.appLogIndex,
      appliedRaftTerm: entry.raftTerm,
      physicalCursor: entry.physicalCursor,
      chainHeadHash: nextChainHash,
      state: freezeState(nextState),
      retentionFloorIndex,
    };
  }

  // ==========================================================================
  // Reducer: POLICY_UPDATE
  // ==========================================================================
  private static applyPolicyUpdate(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint
  ): StateMachineApplyResult {
    const p = entry.payload as PolicyUpdatePayload;
    if (!p.policyId || p.policyId.trim().length === 0) {
      throw new InvalidCommandPayloadError("POLICY_UPDATE", "policyId is required");
    }
    if (p.revision < 1) {
      throw new InvalidCommandPayloadError("POLICY_UPDATE", "revision must be >= 1");
    }
    if (!p.policyHash || p.policyHash.trim().length === 0) {
      throw new InvalidCommandPayloadError("POLICY_UPDATE", "policyHash is required");
    }

    const existingPolicy = state.policies.get(p.policyId);
    if (existingPolicy && p.revision <= existingPolicy.revision) {
      throw new InvalidCommandPayloadError(
        "POLICY_UPDATE",
        `policy revision must advance strictly: existing is ${existingPolicy.revision}, received ${p.revision}`
      );
    }

    let parsedLimits: Map<string, bigint> | null = null;
    if (p.definitionJson !== undefined && p.definitionJson !== "{}") {
      const validated = parseAndValidatePolicyDefinition(
        p.policyId,
        p.revision,
        p.definitionJson,
        p.policyHash,
      );
      parsedLimits = validated.windowLimits;
    }

    const nextAccumulators = new Map(state.budgetAccumulators);
    if (parsedLimits) {
      for (const [accKey, acc] of state.budgetAccumulators.entries()) {
        if (acc.clusterId === state.clusterId && acc.policyId === p.policyId) {
          const newLimit = parsedLimits.get(acc.windowType);
          if (newLimit !== undefined) {
            if (newLimit < acc.cumulativeSpent) {
              throw new InvalidCommandPayloadError(
                "POLICY_UPDATE",
                `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD: policy '${p.policyId}' rev ${p.revision} limit ${newLimit.toString()} < committed ${acc.cumulativeSpent.toString()} on '${accKey}'`,
              );
            }
            nextAccumulators.set(
              accKey,
              Object.freeze({
                ...acc,
                policyRevision: p.revision,
                maxLimit: newLimit,
              }),
            );
          }
        }
      }
    }

    // F-02: Freeze individual PolicyRecord instance
    const policyRecord: PolicyRecord = Object.freeze({
      policyId: p.policyId,
      revision: p.revision,
      policyHash: p.policyHash,
      definitionJson: p.definitionJson,
    });

    const nextPolicies = new Map(state.policies);
    nextPolicies.set(p.policyId, policyRecord);

    const nextChainHash = sha256(`${state.chainHeadHash}:POLICY:${p.policyId}:${p.revision}:${p.policyHash}`);
    const { nextProposals, nextIndices } = this.recordAppliedEntry(
      state,
      entry,
      computedPayloadHash,
      retentionFloorIndex
    );

    const nextState: ApplicationState = {
      ...state,
      policies: new ReadonlyFrozenMap(nextPolicies),
      budgetAccumulators: new ReadonlyFrozenMap(nextAccumulators),
      lastAppliedAppIndex: entry.appLogIndex,
      lastAppliedRaftTerm: entry.raftTerm,
      lastPhysicalCursor: { ...entry.physicalCursor },
      chainHeadHash: nextChainHash,
      retentionFloorIndex,
      lastConsecutivePersistedAppIndex,
      appliedProposals: nextProposals,
      appliedIndices: nextIndices,
    };

    return {
      status: "APPLIED",
      appliedAppIndex: entry.appLogIndex,
      appliedRaftTerm: entry.raftTerm,
      physicalCursor: entry.physicalCursor,
      chainHeadHash: nextChainHash,
      state: freezeState(nextState),
      retentionFloorIndex,
    };
  }

  // ==========================================================================
  // Reducer: TICKET_COMMIT
  // ==========================================================================
  private static applyTicketCommit(
    state: ApplicationState,
    entry: CommittedConsensusEntry,
    computedPayloadHash: string,
    retentionFloorIndex: bigint,
    lastConsecutivePersistedAppIndex: bigint
  ): StateMachineApplyResult {
    const p = entry.payload as TicketCommitPayload;
    if (!p.ticketId || p.ticketId.trim().length === 0) {
      throw new InvalidCommandPayloadError("TICKET_COMMIT", "ticketId is required");
    }
    if (!p.authorizationId || p.authorizationId.trim().length === 0) {
      throw new InvalidCommandPayloadError("TICKET_COMMIT", "authorizationId is required");
    }
    if (!p.bindingDigest || p.bindingDigest.trim().length === 0) {
      throw new InvalidCommandPayloadError("TICKET_COMMIT", "bindingDigest is required");
    }

    // Domain Check: Revocation Gate
    if (state.revokedAuthorizations.has(p.authorizationId)) {
      return {
        status: "COMMAND_REJECTED",
        rejectionReason: `Authorization '${p.authorizationId}' has been revoked`,
        appliedAppIndex: state.lastAppliedAppIndex,
        appliedRaftTerm: state.lastAppliedRaftTerm,
        physicalCursor: state.lastPhysicalCursor,
        chainHeadHash: state.chainHeadHash,
        state,
        retentionFloorIndex: state.retentionFloorIndex,
      };
    }

    // Domain Check: Duplicate Ticket Gate
    if (state.committedTickets.has(p.ticketId)) {
      return {
        status: "COMMAND_REJECTED",
        rejectionReason: `Ticket '${p.ticketId}' has already been committed`,
        appliedAppIndex: state.lastAppliedAppIndex,
        appliedRaftTerm: state.lastAppliedRaftTerm,
        physicalCursor: state.lastPhysicalCursor,
        chainHeadHash: state.chainHeadHash,
        state,
        retentionFloorIndex: state.retentionFloorIndex,
      };
    }

    // Monotonic Sequence Number Allocation
    const allocatedSeq = state.lastSequenceNumber + 1n;

    // Recursive Receipt Chain Head Hash
    const nextChainHash = sha256(
      `${state.chainHeadHash}:${state.epochId}:${allocatedSeq.toString()}:${p.ticketId}:${p.bindingDigest}`
    );

    const ticketRecord: CommittedTicketRecord = Object.freeze({
      ticketId: p.ticketId,
      epochId: state.epochId,
      authorizationId: p.authorizationId,
      bindingDigest: p.bindingDigest,
      policyId: p.policyId,
      policyRevision: p.policyRevision,
      sequenceNumber: allocatedSeq,
      debitedAmount: p.debitedAmount ?? 0n,
      committedAtSeconds: entry.committedAtSeconds,
    });

    const nextTickets = new Map(state.committedTickets);
    nextTickets.set(p.ticketId, ticketRecord);

    const nextAccumulators = new Map(state.budgetAccumulators);
    if (p.budgetWindows) {
      for (const bw of p.budgetWindows) {
        let winType: string;
        try {
          winType = normalizeBudgetWindowType(bw.windowType);
        } catch (err) {
          throw new InvalidCommandPayloadError(
            "TICKET_COMMIT",
            err instanceof Error ? err.message : `Invalid budgetWindows.windowType: ${String(bw.windowType)}`,
          );
        }
        if (!Number.isSafeInteger(bw.windowStart) || bw.windowStart < 0) {
          throw new InvalidCommandPayloadError("TICKET_COMMIT", `Invalid budgetWindows.windowStart: ${String(bw.windowStart)}`);
        }
        if (typeof bw.cumulativeSpentAfter !== "bigint" || bw.cumulativeSpentAfter < 0n) {
          throw new InvalidCommandPayloadError("TICKET_COMMIT", "budgetWindows.cumulativeSpentAfter must be a non-negative bigint");
        }
        if (bw.maxLimit !== undefined && (typeof bw.maxLimit !== "bigint" || bw.maxLimit < bw.cumulativeSpentAfter)) {
          throw new InvalidCommandPayloadError(
            "TICKET_COMMIT",
            "budgetWindows.maxLimit must be a bigint >= cumulativeSpentAfter",
          );
        }
        const key = getCanonicalAccumulatorKey(state.clusterId, p.policyId, winType, bw.windowStart);
        const prior = nextAccumulators.get(key);
        if (prior && bw.cumulativeSpentAfter < prior.cumulativeSpent) {
          throw new InvalidCommandPayloadError(
            "TICKET_COMMIT",
            `Budget accumulator regression for '${key}': ${bw.cumulativeSpentAfter.toString()} < ${prior.cumulativeSpent.toString()}`,
          );
        }
        const resolvedMaxLimit = bw.maxLimit ?? prior?.maxLimit;
        nextAccumulators.set(
          key,
          Object.freeze({
            clusterId: state.clusterId,
            policyId: p.policyId,
            policyRevision: p.policyRevision,
            windowType: winType,
            windowStart: bw.windowStart,
            cumulativeSpent: bw.cumulativeSpentAfter,
            ...(resolvedMaxLimit !== undefined ? { maxLimit: resolvedMaxLimit } : {}),
          }),
        );
      }
    }

    const { nextProposals, nextIndices } = this.recordAppliedEntry(
      state,
      entry,
      computedPayloadHash,
      retentionFloorIndex
    );

    const nextState: ApplicationState = {
      ...state,
      committedTickets: new ReadonlyFrozenMap(nextTickets),
      budgetAccumulators: new ReadonlyFrozenMap(nextAccumulators),
      lastSequenceNumber: allocatedSeq,
      lastAppliedAppIndex: entry.appLogIndex,
      lastAppliedRaftTerm: entry.raftTerm,
      lastPhysicalCursor: { ...entry.physicalCursor },
      chainHeadHash: nextChainHash,
      retentionFloorIndex,
      lastConsecutivePersistedAppIndex,
      appliedProposals: nextProposals,
      appliedIndices: nextIndices,
    };

    return {
      status: "APPLIED",
      appliedAppIndex: entry.appLogIndex,
      appliedRaftTerm: entry.raftTerm,
      physicalCursor: entry.physicalCursor,
      chainHeadHash: nextChainHash,
      state: freezeState(nextState),
      retentionFloorIndex,
    };
  }
}
