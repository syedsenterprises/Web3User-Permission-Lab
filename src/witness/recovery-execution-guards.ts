/**
 * Web3User Permission Lab — BLK-05 Phase 4D-3A, Phase 4D-3B & Phase 4D-3C (Gate A)
 *
 * Phase 4D-3A: Operational Recovery Authorization (V1 historical audit only; V2 required for execution).
 *   Independent runtime cryptographic gate distinct from Phase 4D-2 intent approval.
 *
 * Phase 4D-3B: Distributed Recovery Execution Lock (RecoveryExecutionLock / PostgresRecoveryExecutionLock).
 *   Cluster-scoped durable lease with monotonic fencing tokens and transaction-level validation.
 *
 * Phase 4D-3C Gate A:
 *   - OperationalRecoveryAuthorizationV2 preparation, canonical serialization, and pure verification.
 *   - V1 rejection (`UNSUPPORTED_OP_AUTH_VERSION`) for execution paths + historical audit verifier retained.
 *   - Durable Ed25519 operator-key revocation registry (`PostgresOperatorKeyRevocationStore`, Migration 013).
 *
 * NOTE: Does NOT activate `consumeOperationalAuthorization()`, etcd ownership, or Gate B/C/D execution.
 */

import { createHash, randomUUID } from "node:crypto";
import type pg from "pg";
import type { WitnessSigner } from "./signing.js";
import {
  validateOperatorTrustedKeys,
  type OperatorTrustedKeyEntry,
} from "./snapshot-manifest.js";
import { verifyEd25519HexSignature } from "./state-machine.js";
import { normalizeUint64ClusterId } from "./etcd-client-adapter.js";
import type { PersistedRecoveryIntentRecord } from "./recovery-intents.js";

const HEX64_REGEX = /^[0-9a-f]{64}$/;
const HEX128_REGEX = /^[0-9a-f]{128}$/;
const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300;
const UINT64_MAX = 18446744073709551615n;
export const MAX_ETCD_GENERATION_BIGINT = 9223372036854775807n;

function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex").toLowerCase();
}

function assertPositiveUintString(value: unknown, field: string): string {
  if (typeof value !== "string" || !/^[1-9]\d*$/.test(value)) {
    throw new RecoveryExecutionGuardError(`${field} must be a positive canonical decimal uint string`, "INVALID_OP_AUTHORIZATION");
  }
  const parsed = BigInt(value);
  if (parsed < 1n || parsed > UINT64_MAX) {
    throw new RecoveryExecutionGuardError(`${field} out of uint64 bounds`, "INVALID_OP_AUTHORIZATION");
  }
  return value;
}

export function assertPositiveEtcdGenerationBigInt(
  value: unknown,
  field = "etcdGeneration",
): bigint {
  if (typeof value !== "bigint" || value < 1n) {
    throw new RecoveryExecutionGuardError(
      `${field} must be a positive bigint >= 1n`,
      "INVALID_ETCD_GENERATION",
    );
  }
  if (value > MAX_ETCD_GENERATION_BIGINT) {
    throw new RecoveryExecutionGuardError(
      `${field} (${value.toString()}) exceeds PostgreSQL signed BIGINT maximum (${MAX_ETCD_GENERATION_BIGINT.toString()})`,
      "ETCD_GENERATION_OVERFLOW",
    );
  }
  return value;
}

export function assertPositiveEtcdGenerationString(
  value: unknown,
  field = "expectedEtcdGeneration",
): string {
  if (typeof value !== "string" || !/^[1-9]\d*$/.test(value)) {
    throw new RecoveryExecutionGuardError(
      `${field} must be a positive canonical decimal integer string`,
      "INVALID_OP_AUTHORIZATION",
    );
  }
  const parsed = BigInt(value);
  if (parsed > MAX_ETCD_GENERATION_BIGINT) {
    throw new RecoveryExecutionGuardError(
      `${field} (${value}) exceeds PostgreSQL signed BIGINT maximum (${MAX_ETCD_GENERATION_BIGINT.toString()})`,
      "ETCD_GENERATION_OVERFLOW",
    );
  }
  return value;
}

export class RecoveryExecutionGuardError extends Error {
  public readonly code: string;
  constructor(message: string, code: string) {
    super(message);
    this.name = "RecoveryExecutionGuardError";
    this.code = code;
  }
}

function encodeField(name: string, value: string): string {
  const nameBuf = Buffer.from(name, "utf8");
  const valBuf = Buffer.from(value, "utf8");
  return `${nameBuf.length}:${name}=${valBuf.length}:${value};`;
}

function assertNonEmptyNfc(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new RecoveryExecutionGuardError(`${field} must be a string`, "INVALID_OP_AUTHORIZATION");
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed !== value) {
    throw new RecoveryExecutionGuardError(
      `${field} must be non-empty without leading/trailing whitespace`,
      "INVALID_OP_AUTHORIZATION",
    );
  }
  const nfc = value.normalize("NFC");
  if (nfc !== value) {
    throw new RecoveryExecutionGuardError(`${field} must be NFC-normalized`, "INVALID_OP_AUTHORIZATION");
  }
  return value;
}

function assertHex64(value: unknown, field: string): string {
  if (typeof value !== "string" || !HEX64_REGEX.test(value)) {
    throw new RecoveryExecutionGuardError(`${field} must be a 64-char lowercase hex string`, "INVALID_OP_AUTHORIZATION");
  }
  return value;
}

function assertHex128(value: unknown, field: string): string {
  if (typeof value !== "string" || !HEX128_REGEX.test(value)) {
    throw new RecoveryExecutionGuardError(`${field} must be a 128-char lowercase hex string`, "INVALID_OP_AUTHORIZATION");
  }
  return value;
}

function assertSafeNonNegInt(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new RecoveryExecutionGuardError(`${field} must be a non-negative safe integer`, "INVALID_OP_AUTHORIZATION");
  }
  return value;
}

// ============================================================================
// Phase 4D-3A: Operational Recovery Authorization
// ============================================================================

export interface UnsignedOperationalRecoveryAuthorizationV1 {
  readonly schemaVersion: 1;
  readonly purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V1";
  readonly intentId: string;
  readonly clusterId: string;
  readonly proposalDigest: string;
  readonly targetEtcdClusterId: string;
  readonly operatorId: string;
  readonly operatorKeyFingerprint: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export interface SignedOperationalRecoveryAuthorizationV1 extends UnsignedOperationalRecoveryAuthorizationV1 {
  readonly signatureAlgorithm: "ed25519";
  readonly signature: string;
}

export function serializeOperationalRecoveryAuthorizationPreimage(
  auth: UnsignedOperationalRecoveryAuthorizationV1,
): string {
  if (!auth || typeof auth !== "object") {
    throw new RecoveryExecutionGuardError("Operational authorization must be an object", "INVALID_OP_AUTHORIZATION");
  }
  if (auth.schemaVersion !== 1 || auth.purpose !== "RECOVERY_EXECUTION_AUTHORIZATION_V1") {
    throw new RecoveryExecutionGuardError(
      "Unsupported operational authorization schemaVersion or purpose",
      "INVALID_OP_AUTHORIZATION",
    );
  }
  const intentId = assertNonEmptyNfc(auth.intentId, "intentId");
  const clusterId = assertNonEmptyNfc(auth.clusterId, "clusterId");
  const proposalDigest = assertHex64(auth.proposalDigest, "proposalDigest");
  let targetEtcdClusterId: string;
  try {
    const normalized = normalizeUint64ClusterId(auth.targetEtcdClusterId);
    if (!normalized || normalized !== auth.targetEtcdClusterId) {
      throw new Error("Non-canonical targetEtcdClusterId");
    }
    targetEtcdClusterId = normalized;
  } catch (err) {
    throw new RecoveryExecutionGuardError(
      `Invalid targetEtcdClusterId: ${err instanceof Error ? err.message : String(err)}`,
      "INVALID_OP_AUTHORIZATION",
    );
  }
  const operatorId = assertNonEmptyNfc(auth.operatorId, "operatorId");
  const operatorKeyFingerprint = assertHex64(auth.operatorKeyFingerprint, "operatorKeyFingerprint");
  const issuedAt = assertSafeNonNegInt(auth.issuedAt, "issuedAt");
  const expiresAt = assertSafeNonNegInt(auth.expiresAt, "expiresAt");
  if (expiresAt <= issuedAt) {
    throw new RecoveryExecutionGuardError("expiresAt must exceed issuedAt", "INVALID_OP_AUTHORIZATION");
  }

  return [
    "W3U_OPERATIONAL_RECOVERY_AUTHORIZATION_V1",
    encodeField("schemaVersion", "1"),
    encodeField("purpose", "RECOVERY_EXECUTION_AUTHORIZATION_V1"),
    encodeField("intentId", intentId),
    encodeField("clusterId", clusterId),
    encodeField("proposalDigest", proposalDigest),
    encodeField("targetEtcdClusterId", targetEtcdClusterId),
    encodeField("operatorId", operatorId),
    encodeField("operatorKeyFingerprint", operatorKeyFingerprint),
    encodeField("issuedAt", String(issuedAt)),
    encodeField("expiresAt", String(expiresAt)),
  ].join("");
}

/**
 * @deprecated Legacy V1 operational recovery authorization signer retained ONLY for
 * historical audit test fixtures. V1 authorizations are unconditionally rejected for
 * all execution paths (`UNSUPPORTED_OP_AUTH_VERSION`). Use `signOperationalRecoveryAuthorizationV2()`.
 */
export async function signOperationalRecoveryAuthorization(
  unsigned: UnsignedOperationalRecoveryAuthorizationV1,
  signer: WitnessSigner,
): Promise<SignedOperationalRecoveryAuthorizationV1> {
  if (!signer.signManifest) {
    throw new RecoveryExecutionGuardError("Signer does not support signManifest()", "INVALID_OP_SIGNATURE");
  }
  const preimage = serializeOperationalRecoveryAuthorizationPreimage(unsigned);
  const sig = await signer.signManifest(preimage);
  return {
    ...unsigned,
    signatureAlgorithm: "ed25519",
    signature: sig.signatureHex,
  };
}

/**
 * Historical V1 operational authorization audit verifier ONLY.
 * V1 is strictly prohibited for new Phase 4D-3C execution attempts.
 */
export function verifyHistoricalOperationalRecoveryAuthorizationV1(params: {
  authorization: SignedOperationalRecoveryAuthorizationV1;
  intent: PersistedRecoveryIntentRecord;
  targetEtcdClusterId: string;
  operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>;
  revokedKeyFingerprints?: ReadonlySet<string>;
  requireDistinctFromIntentOperators?: boolean;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
}): void {
  const validatedKeys = validateOperatorTrustedKeys(params.operatorTrustedKeys);
  const { authorization, intent } = params;
  const preimage = serializeOperationalRecoveryAuthorizationPreimage(authorization);

  if (authorization.signatureAlgorithm !== "ed25519") {
    throw new RecoveryExecutionGuardError("Unsupported operational authorization signatureAlgorithm", "INVALID_OP_SIGNATURE");
  }
  assertHex128(authorization.signature, "signature");

  if (intent.status !== "APPROVED" || !intent.approval) {
    throw new RecoveryExecutionGuardError(
      `Operational authorization requires an APPROVED intent (got '${intent.status}')`,
      "INTENT_NOT_APPROVED",
    );
  }
  if (
    authorization.intentId !== intent.proposal.intentId ||
    authorization.clusterId !== intent.proposal.clusterId ||
    authorization.proposalDigest !== intent.proposal.proposalDigest
  ) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization does not match target recovery intent",
      "OP_AUTH_INTENT_MISMATCH",
    );
  }

  let normalizedTarget: string | undefined;
  try {
    normalizedTarget = normalizeUint64ClusterId(params.targetEtcdClusterId);
  } catch (err) {
    throw new RecoveryExecutionGuardError(
      `Invalid targetEtcdClusterId: ${err instanceof Error ? err.message : String(err)}`,
      "OP_AUTH_TARGET_MISMATCH",
    );
  }
  if (
    !normalizedTarget ||
    authorization.targetEtcdClusterId !== normalizedTarget ||
    authorization.targetEtcdClusterId !== intent.proposal.expectedEtcdClusterId
  ) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization targetEtcdClusterId does not match expected target cluster",
      "OP_AUTH_TARGET_MISMATCH",
    );
  }

  const nowSec = assertSafeNonNegInt(
    params.nowSeconds ?? Math.floor(Date.now() / 1000),
    "nowSeconds",
  );
  const skew = assertSafeNonNegInt(
    params.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    "maxClockSkewSeconds",
  );
  if (authorization.issuedAt > nowSec + skew) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization issuedAt exceeds allowed clock skew",
      "OP_AUTH_FUTURE_ISSUED",
    );
  }
  if (nowSec > authorization.expiresAt) {
    throw new RecoveryExecutionGuardError("Operational authorization has expired", "OP_AUTH_EXPIRED");
  }

  const authFp = authorization.operatorKeyFingerprint.toLowerCase();
  if (params.revokedKeyFingerprints) {
    for (const fp of params.revokedKeyFingerprints) {
      if (fp.toLowerCase() === authFp) {
        throw new RecoveryExecutionGuardError(
          `Operational recovery operator key '${authFp}' is revoked`,
          "REVOKED_RECOVERY_OPERATOR",
        );
      }
    }
  }

  const requireDistinct = params.requireDistinctFromIntentOperators ?? true;
  if (requireDistinct) {
    const propFp = intent.proposal.proposerKeyFingerprint.toLowerCase();
    const appFp = intent.approval.approverKeyFingerprint.toLowerCase();
    if (
      authorization.operatorId === intent.proposal.proposerOperatorId ||
      authFp === propFp ||
      authorization.operatorId === intent.approval.approverOperatorId ||
      authFp === appFp
    ) {
      throw new RecoveryExecutionGuardError(
        "Operational recovery authorizer must be distinct from intent proposer and approver",
        "OP_AUTH_SEPARATION_VIOLATION",
      );
    }
  }

  const trusted = validatedKeys.find(
    (k) =>
      k.operatorId === authorization.operatorId &&
      k.keyFingerprint.toLowerCase() === authFp,
  );
  if (!trusted) {
    throw new RecoveryExecutionGuardError(
      `Untrusted operational recovery operator '${authorization.operatorId}'`,
      "UNTRUSTED_RECOVERY_OPERATOR",
    );
  }
  if (!verifyEd25519HexSignature(preimage, authorization.signature, trusted.publicKeyHex)) {
    throw new RecoveryExecutionGuardError("Invalid operational recovery Ed25519 signature", "INVALID_OP_SIGNATURE");
  }
}

// ============================================================================
// Phase 4D-3C Gate A: Operational Recovery Authorization V2 & Durable Revocation
// ============================================================================

export type ResumableRecoveryIntentStatus =
  | "APPROVED"
  | "ETCD_SEEDED"
  | "PG_PROJECTED"
  | "CHECKPOINT_ADVANCED";

const RESUMABLE_OP_AUTH_V2_STATUSES = new Set<string>([
  "APPROVED",
  "ETCD_SEEDED",
  "PG_PROJECTED",
  "CHECKPOINT_ADVANCED",
]);

export interface UnsignedOperationalRecoveryAuthorizationV2 {
  readonly schemaVersion: 2;
  readonly purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V2";
  readonly intentId: string;
  readonly clusterId: string;
  readonly proposalDigest: string;
  readonly targetEtcdClusterId: string;
  readonly targetEpochId: string;
  readonly targetEpochHeight: number;
  readonly proposedAppLogIndex: string;
  readonly proposedChainHeadHash: string;
  readonly recoveryCheckpointDigest: string;
  readonly recoveryManifestDigest: string | null;
  readonly expectedEtcdGeneration: string;
  readonly expectedFencingToken: string;
  readonly operatorId: string;
  readonly operatorKeyFingerprint: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export interface SignedOperationalRecoveryAuthorizationV2 extends UnsignedOperationalRecoveryAuthorizationV2 {
  readonly opAuthDigest: string;
  readonly signatureAlgorithm: "ed25519";
  readonly signature: string;
}

export function serializeOperationalRecoveryAuthorizationV2Preimage(
  auth: UnsignedOperationalRecoveryAuthorizationV2,
): string {
  if (!auth || typeof auth !== "object") {
    throw new RecoveryExecutionGuardError("Operational authorization V2 must be an object", "INVALID_OP_AUTHORIZATION");
  }
  if (auth.schemaVersion !== 2 || auth.purpose !== "RECOVERY_EXECUTION_AUTHORIZATION_V2") {
    throw new RecoveryExecutionGuardError(
      "Unsupported operational authorization V2 schemaVersion or purpose",
      "UNSUPPORTED_OP_AUTH_VERSION",
    );
  }
  const intentId = assertNonEmptyNfc(auth.intentId, "intentId");
  const clusterId = assertNonEmptyNfc(auth.clusterId, "clusterId");
  const proposalDigest = assertHex64(auth.proposalDigest, "proposalDigest");
  let targetEtcdClusterId: string;
  try {
    const normalized = normalizeUint64ClusterId(auth.targetEtcdClusterId);
    if (!normalized || normalized !== auth.targetEtcdClusterId) {
      throw new Error("Non-canonical targetEtcdClusterId");
    }
    targetEtcdClusterId = normalized;
  } catch (err) {
    throw new RecoveryExecutionGuardError(
      `Invalid targetEtcdClusterId: ${err instanceof Error ? err.message : String(err)}`,
      "INVALID_OP_AUTHORIZATION",
    );
  }
  const targetEpochId = assertNonEmptyNfc(auth.targetEpochId, "targetEpochId");
  const targetEpochHeight = assertSafeNonNegInt(auth.targetEpochHeight, "targetEpochHeight");
  if (targetEpochHeight < 2) {
    throw new RecoveryExecutionGuardError("targetEpochHeight must be >= 2", "INVALID_OP_AUTHORIZATION");
  }
  const proposedAppLogIndex = assertPositiveUintString(auth.proposedAppLogIndex, "proposedAppLogIndex");
  const proposedChainHeadHash = assertHex64(auth.proposedChainHeadHash, "proposedChainHeadHash");
  const recoveryCheckpointDigest = assertHex64(auth.recoveryCheckpointDigest, "recoveryCheckpointDigest");
  const recoveryManifestDigest =
    auth.recoveryManifestDigest === null ? "" : assertHex64(auth.recoveryManifestDigest, "recoveryManifestDigest");
  const expectedEtcdGeneration = assertPositiveEtcdGenerationString(
    auth.expectedEtcdGeneration,
    "expectedEtcdGeneration",
  );
  const expectedFencingToken = assertPositiveUintString(auth.expectedFencingToken, "expectedFencingToken");
  const operatorId = assertNonEmptyNfc(auth.operatorId, "operatorId");
  const operatorKeyFingerprint = assertHex64(auth.operatorKeyFingerprint, "operatorKeyFingerprint");
  const issuedAt = assertSafeNonNegInt(auth.issuedAt, "issuedAt");
  const expiresAt = assertSafeNonNegInt(auth.expiresAt, "expiresAt");
  if (expiresAt <= issuedAt) {
    throw new RecoveryExecutionGuardError("expiresAt must exceed issuedAt", "INVALID_OP_AUTHORIZATION");
  }

  return [
    "W3U_OPERATIONAL_RECOVERY_AUTHORIZATION_V2",
    encodeField("schemaVersion", "2"),
    encodeField("purpose", "RECOVERY_EXECUTION_AUTHORIZATION_V2"),
    encodeField("intentId", intentId),
    encodeField("clusterId", clusterId),
    encodeField("proposalDigest", proposalDigest),
    encodeField("targetEtcdClusterId", targetEtcdClusterId),
    encodeField("targetEpochId", targetEpochId),
    encodeField("targetEpochHeight", String(targetEpochHeight)),
    encodeField("proposedAppLogIndex", proposedAppLogIndex),
    encodeField("proposedChainHeadHash", proposedChainHeadHash),
    encodeField("recoveryCheckpointDigest", recoveryCheckpointDigest),
    encodeField("recoveryManifestDigest", recoveryManifestDigest),
    encodeField("expectedEtcdGeneration", expectedEtcdGeneration),
    encodeField("expectedFencingToken", expectedFencingToken),
    encodeField("operatorId", operatorId),
    encodeField("operatorKeyFingerprint", operatorKeyFingerprint),
    encodeField("issuedAt", String(issuedAt)),
    encodeField("expiresAt", String(expiresAt)),
  ].join("");
}

export function computeOperationalAuthDigestV2(auth: {
  readonly schemaVersion: 2;
  readonly purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V2";
  readonly intentId: string;
  readonly clusterId: string;
  readonly proposalDigest: string;
  readonly targetEtcdClusterId: string;
  readonly targetEpochId: string;
  readonly targetEpochHeight: number;
  readonly proposedAppLogIndex: string;
  readonly proposedChainHeadHash: string;
  readonly recoveryCheckpointDigest: string;
  readonly recoveryManifestDigest: string | null;
  readonly expectedEtcdGeneration: string;
  readonly expectedFencingToken: string;
  readonly operatorId: string;
  readonly operatorKeyFingerprint: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly signature: string;
}): string {
  const preimage = serializeOperationalRecoveryAuthorizationV2Preimage(auth);
  const signature = assertHex128(auth.signature, "signature");
  return sha256Hex(
    ["W3U_OP_AUTH_DIGEST_V2", encodeField("preimage", preimage), encodeField("signature", signature)].join(""),
  );
}

export async function signOperationalRecoveryAuthorizationV2(
  unsigned: UnsignedOperationalRecoveryAuthorizationV2,
  signer: WitnessSigner,
): Promise<SignedOperationalRecoveryAuthorizationV2> {
  if (!signer.signManifest) {
    throw new RecoveryExecutionGuardError("Signer does not support signManifest()", "INVALID_OP_SIGNATURE");
  }
  const preimage = serializeOperationalRecoveryAuthorizationV2Preimage(unsigned);
  const sig = await signer.signManifest(preimage);
  const signature = sig.signatureHex.toLowerCase();
  const opAuthDigest = computeOperationalAuthDigestV2({ ...unsigned, signature });
  return {
    ...unsigned,
    opAuthDigest,
    signatureAlgorithm: "ed25519",
    signature,
  };
}

/**
 * Pure V2 operational authorization verification (Gate A foundation).
 * Validates V2 schema, digest, Ed25519 signature, target boundary against the
 * intent, mandatory three-party separation of duties (no opt-out), expiry, and
 * revocation set. Does NOT consume `opAuthDigest` or assert live etcd ownership.
 */
export function verifyOperationalRecoveryAuthorizationV2(params: {
  authorization: SignedOperationalRecoveryAuthorizationV2;
  intent: PersistedRecoveryIntentRecord;
  targetEtcdClusterId: string;
  operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>;
  revokedKeyFingerprints?: ReadonlySet<string>;
  expectedEtcdGeneration?: string;
  expectedFencingToken?: string;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
}): { readonly opAuthDigest: string } {
  const validatedKeys = validateOperatorTrustedKeys(params.operatorTrustedKeys);
  const { authorization, intent } = params;
  if (!authorization || typeof authorization !== "object") {
    throw new RecoveryExecutionGuardError("Operational authorization must be an object", "INVALID_OP_AUTHORIZATION");
  }
  if ((authorization as { schemaVersion?: unknown }).schemaVersion !== 2) {
    throw new RecoveryExecutionGuardError(
      `Unsupported operational authorization version '${String((authorization as { schemaVersion?: unknown }).schemaVersion)}' for execution; V2 required`,
      "UNSUPPORTED_OP_AUTH_VERSION",
    );
  }
  const preimage = serializeOperationalRecoveryAuthorizationV2Preimage(authorization);

  if (authorization.signatureAlgorithm !== "ed25519") {
    throw new RecoveryExecutionGuardError("Unsupported operational authorization signatureAlgorithm", "INVALID_OP_SIGNATURE");
  }
  assertHex128(authorization.signature, "signature");
  assertHex64(authorization.opAuthDigest, "opAuthDigest");
  const expectedOpAuthDigest = computeOperationalAuthDigestV2(authorization);
  if (authorization.opAuthDigest !== expectedOpAuthDigest) {
    throw new RecoveryExecutionGuardError("Operational authorization opAuthDigest mismatch", "OP_AUTH_DIGEST_MISMATCH");
  }

  if (!RESUMABLE_OP_AUTH_V2_STATUSES.has(intent.status) || !intent.approval) {
    throw new RecoveryExecutionGuardError(
      `Operational authorization V2 requires an approved/resumable intent (got '${intent.status}')`,
      "INTENT_NOT_APPROVED",
    );
  }

  if (
    authorization.intentId !== intent.proposal.intentId ||
    authorization.clusterId !== intent.proposal.clusterId ||
    authorization.proposalDigest !== intent.proposal.proposalDigest ||
    authorization.targetEpochId !== intent.proposal.targetEpochId ||
    authorization.targetEpochHeight !== intent.proposal.targetEpochHeight ||
    authorization.proposedAppLogIndex !== intent.proposal.proposedAppLogIndex ||
    authorization.proposedChainHeadHash !== intent.proposal.proposedChainHeadHash ||
    authorization.recoveryCheckpointDigest !== intent.proposal.recoveryCheckpointDigest ||
    authorization.recoveryManifestDigest !== intent.proposal.recoveryManifestDigest
  ) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization V2 does not match target recovery intent or boundary",
      "OP_AUTH_INTENT_MISMATCH",
    );
  }

  let normalizedTarget: string | undefined;
  try {
    normalizedTarget = normalizeUint64ClusterId(params.targetEtcdClusterId);
  } catch (err) {
    throw new RecoveryExecutionGuardError(
      `Invalid targetEtcdClusterId: ${err instanceof Error ? err.message : String(err)}`,
      "OP_AUTH_TARGET_MISMATCH",
    );
  }
  if (
    !normalizedTarget ||
    authorization.targetEtcdClusterId !== normalizedTarget ||
    authorization.targetEtcdClusterId !== intent.proposal.expectedEtcdClusterId
  ) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization V2 targetEtcdClusterId does not match expected target cluster",
      "OP_AUTH_TARGET_MISMATCH",
    );
  }

  if (
    params.expectedEtcdGeneration !== undefined &&
    authorization.expectedEtcdGeneration !==
      assertPositiveEtcdGenerationString(params.expectedEtcdGeneration, "expectedEtcdGeneration")
  ) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization V2 expectedEtcdGeneration mismatch",
      "OP_AUTH_GENERATION_MISMATCH",
    );
  }
  if (
    params.expectedFencingToken !== undefined &&
    authorization.expectedFencingToken !== assertPositiveUintString(params.expectedFencingToken, "expectedFencingToken")
  ) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization V2 expectedFencingToken mismatch",
      "OP_AUTH_FENCING_TOKEN_MISMATCH",
    );
  }

  const nowSec = assertSafeNonNegInt(
    params.nowSeconds ?? Math.floor(Date.now() / 1000),
    "nowSeconds",
  );
  const skew = assertSafeNonNegInt(
    params.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    "maxClockSkewSeconds",
  );
  if (authorization.issuedAt > nowSec + skew) {
    throw new RecoveryExecutionGuardError(
      "Operational authorization issuedAt exceeds allowed clock skew",
      "OP_AUTH_FUTURE_ISSUED",
    );
  }
  if (nowSec > authorization.expiresAt) {
    throw new RecoveryExecutionGuardError("Operational authorization has expired", "OP_AUTH_EXPIRED");
  }

  const authFp = authorization.operatorKeyFingerprint.toLowerCase();
  if (params.revokedKeyFingerprints) {
    for (const fp of params.revokedKeyFingerprints) {
      if (fp.toLowerCase() === authFp) {
        throw new RecoveryExecutionGuardError(
          `Operational recovery operator key '${authFp}' is revoked`,
          "REVOKED_RECOVERY_OPERATOR",
        );
      }
    }
  }

  // Mandatory three-party separation of duties (no caller opt-out).
  const propFp = intent.proposal.proposerKeyFingerprint.toLowerCase();
  const appFp = intent.approval.approverKeyFingerprint.toLowerCase();
  if (
    authorization.operatorId === intent.proposal.proposerOperatorId ||
    authFp === propFp ||
    authorization.operatorId === intent.approval.approverOperatorId ||
    authFp === appFp
  ) {
    throw new RecoveryExecutionGuardError(
      "Operational recovery authorizer must be distinct from intent proposer and approver",
      "OP_AUTH_SEPARATION_VIOLATION",
    );
  }

  const trusted = validatedKeys.find(
    (k) =>
      k.operatorId === authorization.operatorId &&
      k.keyFingerprint.toLowerCase() === authFp,
  );
  if (!trusted) {
    throw new RecoveryExecutionGuardError(
      `Untrusted operational recovery operator '${authorization.operatorId}'`,
      "UNTRUSTED_RECOVERY_OPERATOR",
    );
  }
  if (!verifyEd25519HexSignature(preimage, authorization.signature, trusted.publicKeyHex)) {
    throw new RecoveryExecutionGuardError("Invalid operational recovery Ed25519 signature", "INVALID_OP_SIGNATURE");
  }

  return { opAuthDigest: authorization.opAuthDigest };
}

/**
 * Execution-boundary operational authorization verifier.
 * Rejects V1 unconditionally (`UNSUPPORTED_OP_AUTH_VERSION`) per Owner Decision 5 (B1)
 * and delegates V2 to `verifyOperationalRecoveryAuthorizationV2()`.
 */
export function verifyOperationalRecoveryAuthorization(params: {
  authorization: SignedOperationalRecoveryAuthorizationV1 | SignedOperationalRecoveryAuthorizationV2;
  intent: PersistedRecoveryIntentRecord;
  targetEtcdClusterId: string;
  operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>;
  revokedKeyFingerprints?: ReadonlySet<string>;
  expectedEtcdGeneration?: string;
  expectedFencingToken?: string;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
}): { readonly opAuthDigest: string } {
  const auth = params.authorization as { schemaVersion?: unknown } | null | undefined;
  if (!auth || typeof auth !== "object") {
    throw new RecoveryExecutionGuardError("Operational authorization must be an object", "INVALID_OP_AUTHORIZATION");
  }
  if (auth.schemaVersion === 1) {
    throw new RecoveryExecutionGuardError(
      "OperationalRecoveryAuthorizationV1 is rejected for execution; OperationalRecoveryAuthorizationV2 is required",
      "UNSUPPORTED_OP_AUTH_VERSION",
    );
  }
  return verifyOperationalRecoveryAuthorizationV2({
    ...params,
    authorization: params.authorization as SignedOperationalRecoveryAuthorizationV2,
  });
}

export interface OperatorKeyRevocationRecord {
  readonly keyFingerprint: string;
  readonly operatorId: string;
  readonly revocationRevision: bigint;
  readonly reason: string;
  readonly revokedBy: string;
  readonly revokedAtSeconds: number;
}

export interface OperatorRevocationSnapshot {
  readonly currentRevision: bigint;
  readonly revokedFingerprints: ReadonlySet<string>;
  readonly entries: ReadonlyArray<OperatorKeyRevocationRecord>;
}

/**
 * Durable Ed25519 operator-key revocation registry backed by Migration 013
 * (`witness_operator_revocation_state` + `witness_operator_key_revocations`).
 * Fails closed (`REVOCATION_STATE_UNAVAILABLE`) if state cannot be read.
 */
export class PostgresOperatorKeyRevocationStore {
  constructor(private readonly pool: pg.Pool) {}

  private mapEntry(row: Record<string, unknown>): OperatorKeyRevocationRecord {
    return {
      keyFingerprint: String(row.key_fingerprint).toLowerCase(),
      operatorId: String(row.operator_id),
      revocationRevision: BigInt(row.revocation_revision as string | number),
      reason: String(row.reason),
      revokedBy: String(row.revoked_by),
      revokedAtSeconds: Number(row.revoked_at_seconds),
    };
  }

  public async revokeOperatorKey(params: {
    keyFingerprint: string;
    operatorId: string;
    reason: string;
    revokedBy: string;
    revokedAtSeconds?: number;
    maxSerializationRetries?: number;
  }): Promise<OperatorKeyRevocationRecord> {
    const rawFp = assertNonEmptyNfc(params.keyFingerprint, "keyFingerprint").toLowerCase();
    const keyFingerprint = assertHex64(rawFp, "keyFingerprint");
    const operatorId = assertNonEmptyNfc(params.operatorId, "operatorId");
    const reason = assertNonEmptyNfc(params.reason, "reason");
    const revokedBy = assertNonEmptyNfc(params.revokedBy, "revokedBy");
    const revokedAtSeconds = assertSafeNonNegInt(
      params.revokedAtSeconds ?? Math.floor(Date.now() / 1000),
      "revokedAtSeconds",
    );
    const maxRetries = params.maxSerializationRetries ?? 4;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > 20) {
      throw new RecoveryExecutionGuardError(
        "maxSerializationRetries must be an integer between 0 and 20",
        "INVALID_REVOCATION_PARAMS",
      );
    }

    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      let client: pg.PoolClient;
      try {
        client = await this.pool.connect();
      } catch (err) {
        throw new RecoveryExecutionGuardError(
          `Failed to connect to PostgreSQL for operator key revocation: ${
            err instanceof Error ? err.message : String(err)
          }`,
          "REVOCATION_STATE_UNAVAILABLE",
        );
      }

      try {
        await client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
        const stateRes = await client.query(
          `SELECT current_revision FROM witness_operator_revocation_state WHERE id = 1 FOR UPDATE`,
        );
        if (!stateRes.rowCount || stateRes.rowCount === 0) {
          throw new RecoveryExecutionGuardError(
            "Operator revocation state singleton row is missing",
            "REVOCATION_STATE_UNAVAILABLE",
          );
        }
        const existing = await client.query(
          `SELECT key_fingerprint FROM witness_operator_key_revocations WHERE key_fingerprint = $1`,
          [keyFingerprint],
        );
        if (existing.rowCount && existing.rowCount > 0) {
          throw new RecoveryExecutionGuardError(
            `Operator key fingerprint '${keyFingerprint}' is already revoked`,
            "OPERATOR_KEY_ALREADY_REVOKED",
          );
        }

        const nextRevision = BigInt(stateRes.rows[0].current_revision as string | number) + 1n;
        await client.query(
          `UPDATE witness_operator_revocation_state
           SET current_revision = $1, updated_at_seconds = $2
           WHERE id = 1`,
          [nextRevision.toString(), revokedAtSeconds],
        );
        const ins = await client.query(
          `INSERT INTO witness_operator_key_revocations (
             key_fingerprint, operator_id, revocation_revision, reason, revoked_by, revoked_at_seconds
           ) VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING *`,
          [keyFingerprint, operatorId, nextRevision.toString(), reason, revokedBy, revokedAtSeconds],
        );
        await client.query("COMMIT");
        return this.mapEntry(ins.rows[0]);
      } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        if (err instanceof RecoveryExecutionGuardError) {
          throw err;
        }
        const pgCode =
          typeof err === "object" && err !== null && "code" in err
            ? String((err as { code?: unknown }).code ?? "")
            : "";
        if (pgCode === "40001" || pgCode === "40P01") {
          if (attempt < maxRetries) {
            continue;
          }
          throw new RecoveryExecutionGuardError(
            `Operator key revocation failed after ${maxRetries + 1} SERIALIZABLE attempts (SQLSTATE ${pgCode})`,
            "REVOCATION_SERIALIZATION_EXHAUSTED",
          );
        }
        throw new RecoveryExecutionGuardError(
          `Failed to persist operator key revocation: ${err instanceof Error ? err.message : String(err)}`,
          "REVOCATION_STATE_UNAVAILABLE",
        );
      } finally {
        client.release();
      }
    }

    throw new RecoveryExecutionGuardError(
      "Operator key revocation exhausted serialization retries",
      "REVOCATION_SERIALIZATION_EXHAUSTED",
    );
  }

  public async getRevocationSnapshot(clientOverride?: pg.PoolClient): Promise<OperatorRevocationSnapshot> {
    const ownClient = !clientOverride;
    let client: pg.PoolClient;
    try {
      client = clientOverride ?? (await this.pool.connect());
    } catch (err) {
      throw new RecoveryExecutionGuardError(
        `Unable to read operator revocation registry: ${err instanceof Error ? err.message : String(err)}`,
        "REVOCATION_STATE_UNAVAILABLE",
      );
    }
    try {
      if (ownClient) {
        await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
      }
      const stateRes = await client.query(
        `SELECT current_revision FROM witness_operator_revocation_state WHERE id = 1`,
      );
      if (!stateRes.rowCount || stateRes.rowCount === 0) {
        throw new RecoveryExecutionGuardError(
          "Operator revocation state singleton row is missing",
          "REVOCATION_STATE_UNAVAILABLE",
        );
      }
      const currentRevision = BigInt(stateRes.rows[0].current_revision as string | number);
      const rowsRes = await client.query(
        `SELECT * FROM witness_operator_key_revocations ORDER BY revocation_revision ASC`,
      );
      if (ownClient) {
        await client.query("COMMIT");
      }
      const entries = rowsRes.rows.map((r) => this.mapEntry(r));
      const revokedFingerprints = new Set(entries.map((e) => e.keyFingerprint));
      return { currentRevision, revokedFingerprints, entries };
    } catch (err) {
      if (ownClient) {
        await client.query("ROLLBACK").catch(() => {});
      }
      if (err instanceof RecoveryExecutionGuardError) {
        throw err;
      }
      throw new RecoveryExecutionGuardError(
        `Failed to read operator revocation registry: ${err instanceof Error ? err.message : String(err)}`,
        "REVOCATION_STATE_UNAVAILABLE",
      );
    } finally {
      if (ownClient) {
        client.release();
      }
    }
  }

  /**
   * Computes the strict union `durableRevocations ∪ runtimeRevokedKeyFingerprints`
   * and fails closed (`REVOKED_RECOVERY_OPERATOR` or `REVOCATION_STATE_UNAVAILABLE`).
   * A runtime set can only add revocations, never suppress a durable revocation.
   */
  public async assertOperatorKeysNotRevoked(params: {
    fingerprints: ReadonlyArray<string>;
    runtimeRevokedKeyFingerprints?: ReadonlySet<string>;
    client?: pg.PoolClient;
  }): Promise<{ readonly observedRevision: bigint; readonly effectiveRevoked: ReadonlySet<string> }> {
    const snapshot = await this.getRevocationSnapshot(params.client);
    const effective = new Set<string>(snapshot.revokedFingerprints);
    if (params.runtimeRevokedKeyFingerprints) {
      for (const fp of params.runtimeRevokedKeyFingerprints) {
        effective.add(fp.toLowerCase());
      }
    }
    for (const rawFp of params.fingerprints) {
      const fp = assertHex64(rawFp.toLowerCase(), "keyFingerprint");
      if (effective.has(fp)) {
        throw new RecoveryExecutionGuardError(
          `Operator key fingerprint '${fp}' is revoked`,
          "REVOKED_RECOVERY_OPERATOR",
        );
      }
    }
    return { observedRevision: snapshot.currentRevision, effectiveRevoked: effective };
  }
}

// ============================================================================
// Phase 4D-3B: Distributed Recovery Execution Lock
// ============================================================================

export interface RecoveryExecutionLockLease {
  readonly clusterId: string;
  readonly lockId: string;
  readonly intentId: string;
  readonly ownerId: string;
  readonly fencingToken: bigint;
  readonly leaseVersion: bigint;
  readonly acquiredAtSeconds: number;
  readonly expiresAtSeconds: number;
}

export interface RecoveryExecutionLockState {
  readonly clusterId: string;
  readonly lockId: string;
  readonly intentId: string | null;
  readonly ownerId: string | null;
  readonly fencingToken: bigint;
  readonly leaseVersion: bigint;
  readonly acquiredAtSeconds: number | null;
  readonly expiresAtSeconds: number | null;
  readonly releasedAtSeconds: number | null;
}

export interface AmbiguousLockReconciliation {
  readonly status: "HELD_BY_CALLER" | "HELD_BY_OTHER" | "EXPIRED" | "RELEASED" | "ABSENT";
  readonly state: RecoveryExecutionLockState | null;
}

export interface RecoveryExecutionLock {
  acquire(params: {
    clusterId: string;
    intentId: string;
    ownerId: string;
    lockId?: string;
    ttlSeconds: number;
    nowSeconds?: number;
  }): Promise<RecoveryExecutionLockLease>;

  renew(params: {
    clusterId: string;
    ownerId: string;
    lockId: string;
    fencingToken: bigint;
    ttlSeconds: number;
    nowSeconds?: number;
  }): Promise<RecoveryExecutionLockLease>;

  release(params: {
    clusterId: string;
    ownerId: string;
    lockId: string;
    fencingToken: bigint;
    nowSeconds?: number;
  }): Promise<{ released: true; clusterId: string; fencingToken: bigint; leaseVersion: bigint }>;

  getLockState(clusterId: string): Promise<RecoveryExecutionLockState | null>;

  reconcileAmbiguousLockOutcome(params: {
    clusterId: string;
    ownerId: string;
    lockId?: string;
    expectedFencingToken?: bigint;
    nowSeconds?: number;
  }): Promise<AmbiguousLockReconciliation>;
}

/**
 * PostgreSQL-backed durable distributed recovery execution lock (`witness_recovery_execution_locks`).
 *
 * Limitations:
 * - Relies on a single authoritative PostgreSQL primary; if PostgreSQL itself is completely unavailable,
 *   lock acquisition/renewal cannot proceed (fail-closed).
 * - Uses wall-clock `nowSeconds` (defaulting to local epoch seconds); callers in multi-host setups must
 *   synchronize clocks via NTP or pass an authoritative timestamp, and TTLs should exceed max clock skew.
 */
/**
 * Acquires the transaction-scoped cluster recovery synchronization advisory lock.
 *
 * Keyspace separation:
 * - Tag `0x5245` ('RE' = recovery sync) in high 16 bits + 48-bit SHA-256 of
 *   `'w3u:blk05:rec-sync:v1:' || current_schema() || ':' || cluster_id` -> 1-arg bigint lock.
 * - Matches `witness_acquire_cluster_recovery_sync_lock(TEXT)` in Migration 014.
 */
export async function acquireClusterRecoverySyncLockInTx(
  client: pg.PoolClient,
  clusterId: string,
): Promise<void> {
  if (!clusterId || clusterId.trim().length === 0) {
    throw new RecoveryExecutionGuardError(
      "clusterId is required to acquire cluster recovery sync lock",
      "INVALID_CLUSTER_ID",
    );
  }
  await client.query(
    `SELECT pg_advisory_xact_lock(('x5245' || encode(substr(sha256(convert_to('w3u:blk05:rec-sync:v1:' || current_schema() || ':' || $1, 'UTF8')), 1, 6), 'hex'))::bit(64)::bigint)`,
    [clusterId],
  );
}

/**
 * Acquires the cluster recovery sync lock at session scope BEFORE `BEGIN ISOLATION LEVEL SERIALIZABLE`
 * so the SERIALIZABLE transaction's MVCC snapshot is guaranteed to begin strictly AFTER any
 * preceding holder commits, eliminating stale-snapshot absent-row races.
 */
export async function acquireClusterRecoverySyncSessionLock(
  client: pg.PoolClient,
  clusterId: string,
): Promise<string> {
  if (!clusterId || clusterId.trim().length === 0) {
    throw new RecoveryExecutionGuardError(
      "clusterId is required to acquire cluster recovery sync lock",
      "INVALID_CLUSTER_ID",
    );
  }
  const res = await client.query<{ k: string }>(
    `WITH lock_key AS (
       SELECT ('x5245' || encode(substr(sha256(convert_to('w3u:blk05:rec-sync:v1:' || current_schema() || ':' || $1, 'UTF8')), 1, 6), 'hex'))::bit(64)::bigint AS k
     )
     SELECT k::TEXT AS k, pg_advisory_lock(k) FROM lock_key`,
    [clusterId],
  );
  const k = res.rows[0]?.k;
  if (!k) {
    throw new RecoveryExecutionGuardError("Failed to compute cluster recovery sync lock key", "LOCK_KEY_ERROR");
  }
  return k;
}

export async function releaseClusterRecoverySyncSessionLock(
  client: pg.PoolClient,
  lockKey: string | null,
): Promise<boolean> {
  if (!lockKey) return true;
  try {
    await client.query(`SELECT pg_advisory_unlock($1::BIGINT)`, [lockKey]);
    return true;
  } catch {
    return false;
  }
}

export class PostgresRecoveryExecutionLock implements RecoveryExecutionLock {
  constructor(private readonly pool: pg.Pool) {}

  private mapState(row: Record<string, unknown>): RecoveryExecutionLockState {
    return {
      clusterId: String(row.cluster_id),
      lockId: String(row.lock_id),
      intentId: row.intent_id !== null ? String(row.intent_id) : null,
      ownerId: row.owner_id !== null ? String(row.owner_id) : null,
      fencingToken: BigInt(row.fencing_token as string | number),
      leaseVersion: BigInt(row.lease_version as string | number),
      acquiredAtSeconds: row.acquired_at_seconds !== null ? Number(row.acquired_at_seconds) : null,
      expiresAtSeconds: row.expires_at_seconds !== null ? Number(row.expires_at_seconds) : null,
      releasedAtSeconds: row.released_at_seconds !== null ? Number(row.released_at_seconds) : null,
    };
  }

  private toLease(state: RecoveryExecutionLockState): RecoveryExecutionLockLease {
    if (!state.ownerId || !state.intentId || state.acquiredAtSeconds === null || state.expiresAtSeconds === null) {
      throw new RecoveryExecutionGuardError("Lock state is not currently held", "LOCK_NOT_HELD");
    }
    return {
      clusterId: state.clusterId,
      lockId: state.lockId,
      intentId: state.intentId,
      ownerId: state.ownerId,
      fencingToken: state.fencingToken,
      leaseVersion: state.leaseVersion,
      acquiredAtSeconds: state.acquiredAtSeconds,
      expiresAtSeconds: state.expiresAtSeconds,
    };
  }

  private async runSerializableTx<T>(
    clusterId: string,
    fn: (client: pg.PoolClient) => Promise<T>,
  ): Promise<T> {
    const client = await this.pool.connect();
    let syncLockKey: string | null = null;
    let lockHealthy = true;
    try {
      syncLockKey = await acquireClusterRecoverySyncSessionLock(client, clusterId);
      await client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
      const out = await fn(client);
      await client.query("COMMIT");
      return out;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      lockHealthy = await releaseClusterRecoverySyncSessionLock(client, syncLockKey);
      client.release(!lockHealthy);
    }
  }

  private assertLegacyLockAllowed(curRow: Record<string, unknown>, clusterId: string): void {
    const curLockMode = String(curRow.lock_mode ?? "LEGACY");
    const curMaxGenSeen =
      curRow.max_etcd_generation_seen !== undefined && curRow.max_etcd_generation_seen !== null
        ? BigInt(curRow.max_etcd_generation_seen as string | number)
        : 0n;
    if (curLockMode === "RECOVERY_V2" || curMaxGenSeen > 0n) {
      throw new RecoveryExecutionGuardError(
        `LEGACY recovery lock acquisition is prohibited for cluster '${clusterId}' once RECOVERY_V2 generation history exists (legacy execution blocked)`,
        "LEGACY_LOCK_PROHIBITED_FOR_RECOVERY",
      );
    }
  }

  public async getLockState(clusterId: string): Promise<RecoveryExecutionLockState | null> {
    const cleanCluster = assertNonEmptyNfc(clusterId, "clusterId");
    const res = await this.pool.query(
      `SELECT * FROM witness_recovery_execution_locks WHERE cluster_id = $1`,
      [cleanCluster],
    );
    return res.rowCount && res.rowCount > 0 ? this.mapState(res.rows[0]) : null;
  }

  public async acquire(params: {
    clusterId: string;
    intentId: string;
    ownerId: string;
    lockId?: string;
    ttlSeconds: number;
    nowSeconds?: number;
  }): Promise<RecoveryExecutionLockLease> {
    const clusterId = assertNonEmptyNfc(params.clusterId, "clusterId");
    const intentId = assertNonEmptyNfc(params.intentId, "intentId");
    const ownerId = assertNonEmptyNfc(params.ownerId, "ownerId");
    const lockId = params.lockId ? assertNonEmptyNfc(params.lockId, "lockId") : randomUUID();
    if (!Number.isSafeInteger(params.ttlSeconds) || params.ttlSeconds <= 0) {
      throw new RecoveryExecutionGuardError("ttlSeconds must be a positive safe integer", "INVALID_LOCK_PARAMS");
    }
    const nowSec = assertSafeNonNegInt(
      params.nowSeconds ?? Math.floor(Date.now() / 1000),
      "nowSeconds",
    );
    assertSafeNonNegInt(nowSec, "nowSeconds");
    const expiresAt = nowSec + params.ttlSeconds;

    return await this.runSerializableTx(clusterId, async (client) => {
      await acquireClusterRecoverySyncLockInTx(client, clusterId);

      const existing = await client.query(
        `SELECT * FROM witness_recovery_execution_locks WHERE cluster_id = $1 FOR UPDATE`,
        [clusterId],
      );

      if (!existing.rowCount || existing.rowCount === 0) {
        const ins = await client.query(
          `INSERT INTO witness_recovery_execution_locks (
             cluster_id, lock_id, intent_id, owner_id,
             fencing_token, lease_version, acquired_at_seconds, expires_at_seconds, released_at_seconds
           ) VALUES ($1, $2, $3, $4, 1, 1, $5, $6, NULL)
           RETURNING *`,
          [clusterId, lockId, intentId, ownerId, nowSec, expiresAt],
        );
        return this.toLease(this.mapState(ins.rows[0]));
      }

      const curRow = existing.rows[0] as Record<string, unknown>;
      this.assertLegacyLockAllowed(curRow, clusterId);

      const cur = this.mapState(curRow);
      if (cur.ownerId !== null && cur.expiresAtSeconds !== null && nowSec < cur.expiresAtSeconds) {
        // Idempotent retry for ambiguous acquire only when exact same lockId/owner/intent is still active
        if (cur.ownerId === ownerId && cur.intentId === intentId && cur.lockId === lockId) {
          return this.toLease(cur);
        }
        throw new RecoveryExecutionGuardError(
          `Recovery execution lock for cluster '${clusterId}' is held by '${cur.ownerId}' until ${cur.expiresAtSeconds}`,
          "LOCK_HELD_BY_OTHER",
        );
      }

      const nextToken = cur.fencingToken + 1n;
      const nextVersion = cur.leaseVersion + 1n;
      const upd = await client.query(
        `UPDATE witness_recovery_execution_locks
         SET lock_id = $1,
             intent_id = $2,
             owner_id = $3,
             fencing_token = $4,
             lease_version = $5,
             acquired_at_seconds = $6,
             expires_at_seconds = $7,
             released_at_seconds = NULL
         WHERE cluster_id = $8 AND lease_version = $9
         RETURNING *`,
        [
          lockId,
          intentId,
          ownerId,
          nextToken.toString(),
          nextVersion.toString(),
          nowSec,
          expiresAt,
          clusterId,
          cur.leaseVersion.toString(),
        ],
      );
      if (!upd.rowCount || upd.rowCount === 0) {
        throw new RecoveryExecutionGuardError("Concurrent lock modification during acquire", "LOCK_CONTENTION");
      }
      return this.toLease(this.mapState(upd.rows[0]));
    });
  }

  public async renew(params: {
    clusterId: string;
    ownerId: string;
    lockId: string;
    fencingToken: bigint;
    ttlSeconds: number;
    nowSeconds?: number;
  }): Promise<RecoveryExecutionLockLease> {
    const clusterId = assertNonEmptyNfc(params.clusterId, "clusterId");
    const ownerId = assertNonEmptyNfc(params.ownerId, "ownerId");
    const lockId = assertNonEmptyNfc(params.lockId, "lockId");
    if (!Number.isSafeInteger(params.ttlSeconds) || params.ttlSeconds <= 0) {
      throw new RecoveryExecutionGuardError("ttlSeconds must be a positive safe integer", "INVALID_LOCK_PARAMS");
    }
    const nowSec = assertSafeNonNegInt(
      params.nowSeconds ?? Math.floor(Date.now() / 1000),
      "nowSeconds",
    );
    assertSafeNonNegInt(nowSec, "nowSeconds");
    const nextExpiresAt = nowSec + params.ttlSeconds;

    return await this.runSerializableTx(clusterId, async (client) => {
      await acquireClusterRecoverySyncLockInTx(client, clusterId);

      const existing = await client.query(
        `SELECT * FROM witness_recovery_execution_locks WHERE cluster_id = $1 FOR UPDATE`,
        [clusterId],
      );
      if (!existing.rowCount || existing.rowCount === 0) {
        throw new RecoveryExecutionGuardError(`Lock for cluster '${clusterId}' does not exist`, "LOCK_NOT_FOUND");
      }
      const curRow = existing.rows[0] as Record<string, unknown>;
      this.assertLegacyLockAllowed(curRow, clusterId);

      const cur = this.mapState(curRow);
      if (cur.ownerId === null || cur.expiresAtSeconds === null) {
        throw new RecoveryExecutionGuardError(`Lock for cluster '${clusterId}' is released`, "LOCK_NOT_HELD");
      }
      if (
        cur.ownerId !== ownerId ||
        cur.lockId !== lockId ||
        cur.fencingToken !== params.fencingToken
      ) {
        throw new RecoveryExecutionGuardError(
          `Stale owner/fencingToken on renew for cluster '${clusterId}'`,
          "STALE_FENCING_TOKEN",
        );
      }
      if (nowSec >= cur.expiresAtSeconds) {
        throw new RecoveryExecutionGuardError(
          `Cannot renew expired lock for cluster '${clusterId}'`,
          "LEASE_EXPIRED",
        );
      }

      const finalExpiresAt = Math.max(nextExpiresAt, cur.expiresAtSeconds);
      const nextVersion = cur.leaseVersion + 1n;
      const upd = await client.query(
        `UPDATE witness_recovery_execution_locks
         SET expires_at_seconds = $1,
             lease_version = $2
         WHERE cluster_id = $3 AND lease_version = $4
         RETURNING *`,
        [finalExpiresAt, nextVersion.toString(), clusterId, cur.leaseVersion.toString()],
      );
      return this.toLease(this.mapState(upd.rows[0]));
    });
  }

  public async release(params: {
    clusterId: string;
    ownerId: string;
    lockId: string;
    fencingToken: bigint;
    nowSeconds?: number;
  }): Promise<{ released: true; clusterId: string; fencingToken: bigint; leaseVersion: bigint }> {
    const clusterId = assertNonEmptyNfc(params.clusterId, "clusterId");
    const ownerId = assertNonEmptyNfc(params.ownerId, "ownerId");
    const lockId = assertNonEmptyNfc(params.lockId, "lockId");
    const nowSec = assertSafeNonNegInt(
      params.nowSeconds ?? Math.floor(Date.now() / 1000),
      "nowSeconds",
    );
    assertSafeNonNegInt(nowSec, "nowSeconds");

    return await this.runSerializableTx(clusterId, async (client) => {
      await acquireClusterRecoverySyncLockInTx(client, clusterId);

      const existing = await client.query(
        `SELECT * FROM witness_recovery_execution_locks WHERE cluster_id = $1 FOR UPDATE`,
        [clusterId],
      );
      if (!existing.rowCount || existing.rowCount === 0) {
        throw new RecoveryExecutionGuardError(`Lock for cluster '${clusterId}' does not exist`, "LOCK_NOT_FOUND");
      }
      const curRow = existing.rows[0] as Record<string, unknown>;
      this.assertLegacyLockAllowed(curRow, clusterId);

      const cur = this.mapState(curRow);
      if (cur.ownerId === null || cur.expiresAtSeconds === null) {
        throw new RecoveryExecutionGuardError(`Lock for cluster '${clusterId}' is already released`, "LOCK_NOT_HELD");
      }
      if (
        cur.ownerId !== ownerId ||
        cur.lockId !== lockId ||
        cur.fencingToken !== params.fencingToken
      ) {
        throw new RecoveryExecutionGuardError(
          `Stale owner/fencingToken on release for cluster '${clusterId}'`,
          "STALE_FENCING_TOKEN",
        );
      }
      if (nowSec >= cur.expiresAtSeconds) {
        throw new RecoveryExecutionGuardError(
          `Cannot release expired lock for cluster '${clusterId}'`,
          "LEASE_EXPIRED",
        );
      }

      const nextVersion = cur.leaseVersion + 1n;
      await client.query(
        `UPDATE witness_recovery_execution_locks
         SET owner_id = NULL,
             intent_id = NULL,
             acquired_at_seconds = NULL,
             expires_at_seconds = NULL,
             released_at_seconds = $1,
             lease_version = $2
         WHERE cluster_id = $3 AND lease_version = $4`,
        [nowSec, nextVersion.toString(), clusterId, cur.leaseVersion.toString()],
      );
      return {
        released: true as const,
        clusterId,
        fencingToken: cur.fencingToken,
        leaseVersion: nextVersion,
      };
    });
  }

  public async reconcileAmbiguousLockOutcome(params: {
    clusterId: string;
    ownerId: string;
    lockId?: string;
    expectedFencingToken?: bigint;
    nowSeconds?: number;
  }): Promise<AmbiguousLockReconciliation> {
    const nowSec = assertSafeNonNegInt(
      params.nowSeconds ?? Math.floor(Date.now() / 1000),
      "nowSeconds",
    );
    const state = await this.getLockState(params.clusterId);
    if (!state) {
      return { status: "ABSENT", state: null };
    }
    if (state.ownerId === null || state.expiresAtSeconds === null) {
      return { status: "RELEASED", state };
    }
    if (nowSec >= state.expiresAtSeconds) {
      return { status: "EXPIRED", state };
    }
    const ownerMatches =
      state.ownerId === params.ownerId &&
      (params.lockId === undefined || state.lockId === params.lockId) &&
      (params.expectedFencingToken === undefined || state.fencingToken === params.expectedFencingToken);
    return {
      status: ownerMatches ? "HELD_BY_CALLER" : "HELD_BY_OTHER",
      state,
    };
  }

  /**
   * Executes a protected PostgreSQL state transition inside a SERIALIZABLE transaction
   * only after locking the cluster's lock row FOR UPDATE and verifying active fencing-token ownership.
   */
  public async withFencedPgTransaction<T>(
    params: {
      clusterId: string;
      ownerId: string;
      lockId: string;
      fencingToken: bigint;
      nowSeconds?: number;
    },
    fn: (client: pg.PoolClient, lease: RecoveryExecutionLockLease) => Promise<T>,
  ): Promise<T> {
    const clusterId = assertNonEmptyNfc(params.clusterId, "clusterId");
    const ownerId = assertNonEmptyNfc(params.ownerId, "ownerId");
    const lockId = assertNonEmptyNfc(params.lockId, "lockId");
    const nowSec = assertSafeNonNegInt(
      params.nowSeconds ?? Math.floor(Date.now() / 1000),
      "nowSeconds",
    );

    return await this.runSerializableTx(clusterId, async (client) => {
      await acquireClusterRecoverySyncLockInTx(client, clusterId);

      const res = await client.query(
        `SELECT * FROM witness_recovery_execution_locks WHERE cluster_id = $1 FOR UPDATE`,
        [clusterId],
      );
      if (!res.rowCount || res.rowCount === 0) {
        throw new RecoveryExecutionGuardError(`Lock for cluster '${clusterId}' does not exist`, "LOCK_NOT_FOUND");
      }
      const curRow = res.rows[0] as Record<string, unknown>;
      this.assertLegacyLockAllowed(curRow, clusterId);
      const cur = this.mapState(curRow);
      if (cur.ownerId === null || cur.expiresAtSeconds === null) {
        throw new RecoveryExecutionGuardError(`Lock for cluster '${clusterId}' is not held`, "LOCK_NOT_HELD");
      }
      if (cur.ownerId !== ownerId || cur.lockId !== lockId || cur.fencingToken !== params.fencingToken) {
        throw new RecoveryExecutionGuardError(
          `Stale fencing token on protected transition for cluster '${clusterId}'`,
          "STALE_FENCING_TOKEN",
        );
      }
      if (nowSec >= cur.expiresAtSeconds) {
        throw new RecoveryExecutionGuardError(
          `Expired lease cannot execute protected transition for cluster '${clusterId}'`,
          "LEASE_EXPIRED",
        );
      }
      return await fn(client, this.toLease(cur));
    });
  }

  /**
   * Gate B Stage 1: Executes a strict recovery mutation inside a `SERIALIZABLE`
   * PostgreSQL transaction after locking `witness_recovery_execution_locks FOR UPDATE`
   * and verifying:
   * - `lock_mode = 'RECOVERY_V2'` (never LEGACY locks)
   * - Exact `ownerId`, `lockId`, `intentId`, `proposalDigest`, `etcdGeneration`, `fencingToken`
   * - PostgreSQL `clock_timestamp()` lease expiry (`db_now < expires_at_seconds`)
   * - Durable Ed25519 operator-key revocation inside the same transaction
   * - Bounded full-transaction retries on SQLSTATE `40001` and `40P01`
   */
  public async withFencedRecoveryTransaction<T>(
    params: {
      clusterId: string;
      intentId: string;
      proposalDigest: string;
      ownerId: string;
      lockId: string;
      fencingToken: bigint;
      etcdGeneration: bigint;
      expectedActiveOpAuthDigest?: string | null;
      operatorKeyFingerprints?: ReadonlyArray<string>;
      runtimeRevokedKeyFingerprints?: ReadonlySet<string>;
      maxSerializationRetries?: number;
    },
    fn: (fencedClient: FencedRecoveryPgClient) => Promise<T>,
  ): Promise<T> {
    const clusterId = assertNonEmptyNfc(params.clusterId, "clusterId");
    const intentId = assertNonEmptyNfc(params.intentId, "intentId");
    const proposalDigest = assertHex64(params.proposalDigest.toLowerCase(), "proposalDigest");
    const ownerId = assertNonEmptyNfc(params.ownerId, "ownerId");
    const lockId = assertNonEmptyNfc(params.lockId, "lockId");
    const etcdGeneration = assertPositiveEtcdGenerationBigInt(params.etcdGeneration, "etcdGeneration");
    const fencingToken = assertPositiveEtcdGenerationBigInt(params.fencingToken, "fencingToken");
    const maxRetries = params.maxSerializationRetries ?? 4;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > 20) {
      throw new RecoveryExecutionGuardError(
        "maxSerializationRetries must be an integer between 0 and 20",
        "INVALID_LOCK_PARAMS",
      );
    }

    const revocationStore = new PostgresOperatorKeyRevocationStore(this.pool);

    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      const client = await this.pool.connect();
      let txState: FencedRecoveryTxState | null = null;
      let syncLockKey: string | null = null;
      let lockHealthy = true;
      try {
        syncLockKey = await acquireClusterRecoverySyncSessionLock(client, clusterId);
        await client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
        await acquireClusterRecoverySyncLockInTx(client, clusterId);

        const lockRes = await client.query(
          `SELECT cluster_id, lock_id, intent_id, owner_id, fencing_token, lease_version,
                  acquired_at_seconds, expires_at_seconds, released_at_seconds,
                  lock_mode, proposal_digest, etcd_generation, active_op_auth_digest,
                  EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now
           FROM witness_recovery_execution_locks
           WHERE cluster_id = $1
           FOR UPDATE`,
          [clusterId],
        );
        if (!lockRes.rowCount || lockRes.rowCount === 0) {
          throw new RecoveryExecutionGuardError(
            `Recovery lock for cluster '${clusterId}' does not exist`,
            "LOCK_NOT_FOUND",
          );
        }

        const row = lockRes.rows[0] as Record<string, unknown>;
        if (row.owner_id === null || row.expires_at_seconds === null) {
          throw new RecoveryExecutionGuardError(
            `Recovery lock for cluster '${clusterId}' is not currently held`,
            "LOCK_NOT_HELD",
          );
        }

        const rowMode = String(row.lock_mode ?? "LEGACY");
        if (rowMode !== "RECOVERY_V2") {
          throw new RecoveryExecutionGuardError(
            `Recovery lock for cluster '${clusterId}' uses '${rowMode}'; 'RECOVERY_V2' is required`,
            "LEGACY_LOCK_PROHIBITED_FOR_RECOVERY",
          );
        }

        const curToken = BigInt(row.fencing_token as string | number);
        const curGen = row.etcd_generation !== null && row.etcd_generation !== undefined
          ? BigInt(row.etcd_generation as string | number)
          : 0n;
        const curProposal = row.proposal_digest !== null && row.proposal_digest !== undefined
          ? String(row.proposal_digest).toLowerCase()
          : null;
        const curOpAuth = row.active_op_auth_digest !== null && row.active_op_auth_digest !== undefined
          ? String(row.active_op_auth_digest).toLowerCase()
          : null;

        if (
          String(row.owner_id) !== ownerId ||
          String(row.lock_id) !== lockId ||
          String(row.intent_id ?? "") !== intentId ||
          curProposal !== proposalDigest ||
          curToken !== fencingToken ||
          curGen !== etcdGeneration
        ) {
          throw new RecoveryExecutionGuardError(
            `Stale or mismatched RECOVERY_V2 lock binding for cluster '${clusterId}'`,
            "STALE_FENCING_TOKEN",
          );
        }

        if (
          params.expectedActiveOpAuthDigest !== undefined &&
          curOpAuth !== (params.expectedActiveOpAuthDigest?.toLowerCase() ?? null)
        ) {
          throw new RecoveryExecutionGuardError(
            `Recovery lock active_op_auth_digest mismatch for cluster '${clusterId}'`,
            "OP_AUTH_BINDING_MISMATCH",
          );
        }

        const dbNowSeconds = Number(row.db_now);
        const expiresAtSeconds = Number(row.expires_at_seconds);
        if (!Number.isSafeInteger(dbNowSeconds) || dbNowSeconds >= expiresAtSeconds) {
          throw new RecoveryExecutionGuardError(
            `Expired RECOVERY_V2 lease cannot execute protected transition for cluster '${clusterId}' (db_now=${dbNowSeconds}, expires_at=${expiresAtSeconds})`,
            "LEASE_EXPIRED",
          );
        }

        const fingerprintsToCheck = new Set<string>();
        if (params.operatorKeyFingerprints) {
          for (const fp of params.operatorKeyFingerprints) {
            fingerprintsToCheck.add(assertHex64(fp.toLowerCase(), "operatorKeyFingerprint"));
          }
        }
        if (curOpAuth !== null) {
          const consRes = await client.query(
            `SELECT operator_key_fingerprint
             FROM witness_recovery_op_auth_consumptions
             WHERE op_auth_digest = $1`,
            [curOpAuth],
          );
          if (!consRes.rowCount || consRes.rowCount === 0) {
            throw new RecoveryExecutionGuardError(
              `Missing operational authorization consumption record '${curOpAuth}' for active RECOVERY_V2 lock`,
              "OP_AUTH_CONSUMPTION_MISSING",
            );
          }
          fingerprintsToCheck.add(String(consRes.rows[0].operator_key_fingerprint).toLowerCase());
        }

        const revResult = await revocationStore.assertOperatorKeysNotRevoked({
          fingerprints: [...fingerprintsToCheck],
          runtimeRevokedKeyFingerprints: params.runtimeRevokedKeyFingerprints,
          client,
        });

        const context: FencedRecoveryTransactionContext = Object.freeze({
          clusterId,
          lockId,
          intentId,
          proposalDigest,
          ownerId,
          fencingToken,
          leaseVersion: BigInt(row.lease_version as string | number),
          etcdGeneration,
          activeOpAuthDigest: curOpAuth,
          dbNowSeconds,
          expiresAtSeconds,
          observedRevocationRevision: revResult.observedRevision,
        });

        const fencedClient: FencedRecoveryPgClient = Object.freeze({
          client,
          context,
        });
        txState = { context, active: true };
        FENCED_RECOVERY_TX_CLIENTS.set(fencedClient, txState);

        const result = await fn(fencedClient);
        txState.active = false;
        await client.query("COMMIT");
        return result;
      } catch (err) {
        if (txState) {
          txState.active = false;
        }
        await client.query("ROLLBACK").catch(() => {});
        if (err instanceof RecoveryExecutionGuardError) {
          throw err;
        }
        const pgCode =
          typeof err === "object" && err !== null && "code" in err
            ? String((err as { code?: unknown }).code ?? "")
            : "";
        if (pgCode === "40001" || pgCode === "40P01") {
          if (attempt < maxRetries) {
            continue;
          }
          throw new RecoveryExecutionGuardError(
            `Fenced recovery transaction failed after ${maxRetries + 1} SERIALIZABLE attempts (SQLSTATE ${pgCode})`,
            "RECOVERY_SERIALIZATION_EXHAUSTED",
          );
        }
        throw err;
      } finally {
        if (txState) {
          txState.active = false;
        }
        lockHealthy = await releaseClusterRecoverySyncSessionLock(client, syncLockKey);
        client.release(!lockHealthy);
      }
    }

    throw new RecoveryExecutionGuardError(
      "Fenced recovery transaction exited retry loop unexpectedly",
      "RECOVERY_SERIALIZATION_EXHAUSTED",
    );
  }
}

export interface FencedRecoveryTransactionContext {
  readonly clusterId: string;
  readonly lockId: string;
  readonly intentId: string;
  readonly proposalDigest: string;
  readonly ownerId: string;
  readonly fencingToken: bigint;
  readonly leaseVersion: bigint;
  readonly etcdGeneration: bigint;
  readonly activeOpAuthDigest: string | null;
  readonly dbNowSeconds: number;
  readonly expiresAtSeconds: number;
  readonly observedRevocationRevision: bigint;
}

export interface FencedRecoveryPgClient {
  readonly client: pg.PoolClient;
  readonly context: FencedRecoveryTransactionContext;
}

interface FencedRecoveryTxState {
  readonly context: FencedRecoveryTransactionContext;
  active: boolean;
}

const FENCED_RECOVERY_TX_CLIENTS = new WeakMap<object, FencedRecoveryTxState>();

export function assertFencedRecoveryPgClient(
  fencedClient: FencedRecoveryPgClient,
  expected?: {
    clusterId?: string;
    intentId?: string;
    proposalDigest?: string;
    ownerId?: string;
    lockId?: string;
    fencingToken?: bigint;
    etcdGeneration?: bigint;
  },
): FencedRecoveryTransactionContext {
  if (!fencedClient || typeof fencedClient !== "object" || !Object.isFrozen(fencedClient)) {
    throw new RecoveryExecutionGuardError(
      "FencedRecoveryPgClient must originate from withFencedRecoveryTransaction()",
      "FENCED_RECOVERY_TX_REQUIRED",
    );
  }
  const state = FENCED_RECOVERY_TX_CLIENTS.get(fencedClient);
  if (!state) {
    throw new RecoveryExecutionGuardError(
      "Unregistered or forged FencedRecoveryPgClient rejected",
      "FENCED_RECOVERY_TX_REQUIRED",
    );
  }
  if (!state.active) {
    throw new RecoveryExecutionGuardError(
      "FencedRecoveryPgClient transaction scope has already closed",
      "FENCED_RECOVERY_TX_CLOSED",
    );
  }
  const ctx = state.context;
  if (
    (expected?.clusterId !== undefined && ctx.clusterId !== expected.clusterId) ||
    (expected?.intentId !== undefined && ctx.intentId !== expected.intentId) ||
    (expected?.proposalDigest !== undefined && ctx.proposalDigest !== expected.proposalDigest.toLowerCase()) ||
    (expected?.ownerId !== undefined && ctx.ownerId !== expected.ownerId) ||
    (expected?.lockId !== undefined && ctx.lockId !== expected.lockId) ||
    (expected?.fencingToken !== undefined && ctx.fencingToken !== expected.fencingToken) ||
    (expected?.etcdGeneration !== undefined && ctx.etcdGeneration !== expected.etcdGeneration)
  ) {
    throw new RecoveryExecutionGuardError(
      "FencedRecoveryPgClient context does not match target recovery execution binding",
      "FENCED_RECOVERY_CONTEXT_MISMATCH",
    );
  }
  return ctx;
}
