/**
 * Web3User Permission Lab — BLK-05 Phase 4D-2
 * Durable Two-Person Cryptographic Recovery-Intent Workflow (Migration 011).
 *
 * Strictly separates durable authorization & evidence recording from execution:
 * does NOT create/re-seed etcd clusters, write etcd anchors, mutate PG consensus state,
 * or advance external checkpoints.
 */

import { createHash } from "node:crypto";
import type pg from "pg";
import type { WitnessSigner } from "./signing.js";
import {
  validateOperatorTrustedKeys,
  type OperatorTrustedKeyEntry,
} from "./snapshot-manifest.js";
import { verifyEd25519HexSignature } from "./state-machine.js";
import { normalizeUint64ClusterId } from "./etcd-client-adapter.js";
import {
  acquireClusterRecoverySyncLockInTx,
  acquireClusterRecoverySyncSessionLock,
  assertFencedRecoveryPgClient,
  releaseClusterRecoverySyncSessionLock,
  type FencedRecoveryPgClient,
} from "./recovery-execution-guards.js";

const HEX64_REGEX = /^[0-9a-f]{64}$/;
const HEX128_REGEX = /^[0-9a-f]{128}$/;
const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300;

export type RecoveryOperationType = "ETCD_TOTAL_LOSS_RESEED" | "ETCD_QUORUM_REBUILD";

export type RecoveryIntentStatus =
  | "PROPOSED"
  | "APPROVED"
  | "ETCD_SEEDED"
  | "PG_PROJECTED"
  | "CHECKPOINT_ADVANCED"
  | "COMPLETED"
  | "ABORTED";

export class RecoveryIntentError extends Error {
  public readonly code: string;
  constructor(message: string, code = "RECOVERY_INTENT_ERROR") {
    super(message);
    this.name = "RecoveryIntentError";
    this.code = code;
  }
}

function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex").toLowerCase();
}

function encodeField(name: string, value: string): string {
  const buf = Buffer.from(value, "utf8");
  return `${name}:${buf.byteLength}:${value}\n`;
}

function assertNonEmptyNfc(val: unknown, label: string): string {
  if (typeof val !== "string") {
    throw new RecoveryIntentError(`${label} must be a string`, "INVALID_RECOVERY_INTENT");
  }
  const norm = val.normalize("NFC");
  if (norm !== val || norm.trim().length === 0) {
    throw new RecoveryIntentError(`${label} must be a non-empty NFC string`, "INVALID_RECOVERY_INTENT");
  }
  return norm;
}

function assertHex64(val: unknown, label: string): string {
  if (typeof val !== "string" || !HEX64_REGEX.test(val)) {
    throw new RecoveryIntentError(`${label} must be 64-char lowercase hex`, "INVALID_RECOVERY_INTENT");
  }
  return val;
}

function assertHex128(val: unknown, label: string): string {
  if (typeof val !== "string" || !HEX128_REGEX.test(val)) {
    throw new RecoveryIntentError(`${label} must be 128-char lowercase hex`, "INVALID_RECOVERY_SIGNATURE");
  }
  return val;
}

function assertSafeNonNegInt(val: unknown, label: string): number {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 0) {
    throw new RecoveryIntentError(`${label} must be a non-negative safe integer`, "INVALID_RECOVERY_INTENT");
  }
  return val;
}

function assertPositiveUintString(val: unknown, label: string): string {
  if (typeof val !== "string" || !/^[1-9]\d*$/.test(val)) {
    throw new RecoveryIntentError(`${label} must be a positive canonical uint string`, "INVALID_RECOVERY_INTENT");
  }
  const b = BigInt(val);
  if (b < 1n || b > 18446744073709551615n) {
    throw new RecoveryIntentError(`${label} out of uint64 bounds`, "INVALID_RECOVERY_INTENT");
  }
  return val;
}

// ============================================================================
// 1. Canonical Proposal, Approval & Abort Signing Primitives
// ============================================================================

export interface UnsignedRecoveryIntentProposalV1 {
  readonly schemaVersion: 1;
  readonly purpose: "RECOVERY_INTENT_PROPOSAL_V1";
  readonly intentId: string;
  readonly clusterId: string;
  readonly expectedEtcdClusterId: string;
  readonly sourceEpochId: string;
  readonly targetEpochId: string;
  readonly sourceEpochHeight: number;
  readonly targetEpochHeight: number;
  readonly operationType: RecoveryOperationType;
  readonly recoveryCheckpointDigest: string;
  readonly recoveryManifestDigest: string | null;
  readonly proposedAppLogIndex: string;
  readonly proposedChainHeadHash: string;
  readonly proposerOperatorId: string;
  readonly proposerKeyFingerprint: string;
  readonly proposedAtSeconds: number;
  readonly expiresAtSeconds: number;
}

export interface SignedRecoveryIntentProposalV1 extends UnsignedRecoveryIntentProposalV1 {
  readonly proposalDigest: string;
  readonly signatureAlgorithm: "ed25519";
  readonly proposerSignatureHex: string;
}

export interface UnsignedRecoveryIntentApprovalV1 {
  readonly schemaVersion: 1;
  readonly purpose: "RECOVERY_INTENT_APPROVAL_V1";
  readonly intentId: string;
  readonly clusterId: string;
  readonly expectedEtcdClusterId: string;
  readonly proposalDigest: string;
  readonly approverOperatorId: string;
  readonly approverKeyFingerprint: string;
  readonly approvedAtSeconds: number;
  readonly expiresAtSeconds: number;
}

export interface SignedRecoveryIntentApprovalV1 extends UnsignedRecoveryIntentApprovalV1 {
  readonly approvalDigest: string;
  readonly signatureAlgorithm: "ed25519";
  readonly approverSignatureHex: string;
}

export interface UnsignedRecoveryIntentAbortV1 {
  readonly schemaVersion: 1;
  readonly purpose: "RECOVERY_INTENT_ABORT_V1";
  readonly intentId: string;
  readonly clusterId: string;
  readonly proposalDigest: string;
  readonly fromStatus: "PROPOSED" | "APPROVED";
  readonly expectedVersion: string;
  readonly abortOperatorId: string;
  readonly abortKeyFingerprint: string;
  readonly abortReason: string;
  readonly abortedAtSeconds: number;
}

export interface SignedRecoveryIntentAbortV1 extends UnsignedRecoveryIntentAbortV1 {
  readonly signatureAlgorithm: "ed25519";
  readonly abortSignatureHex: string;
}

export function serializeRecoveryIntentProposalPreimage(p: UnsignedRecoveryIntentProposalV1): string {
  if (!p || typeof p !== "object") {
    throw new RecoveryIntentError("Proposal must be an object", "INVALID_RECOVERY_INTENT");
  }
  if (p.schemaVersion !== 1 || p.purpose !== "RECOVERY_INTENT_PROPOSAL_V1") {
    throw new RecoveryIntentError("Unsupported recovery proposal schemaVersion/purpose", "INVALID_RECOVERY_INTENT");
  }
  const intentId = assertNonEmptyNfc(p.intentId, "intentId");
  const clusterId = assertNonEmptyNfc(p.clusterId, "clusterId");
  const expectedEtcdClusterId = normalizeUint64ClusterId(p.expectedEtcdClusterId);
  if (!expectedEtcdClusterId) {
    throw new RecoveryIntentError("expectedEtcdClusterId is required", "INVALID_RECOVERY_INTENT");
  }
  const sourceEpochId = assertNonEmptyNfc(p.sourceEpochId, "sourceEpochId");
  const targetEpochId = assertNonEmptyNfc(p.targetEpochId, "targetEpochId");
  if (sourceEpochId === targetEpochId) {
    throw new RecoveryIntentError("targetEpochId must differ from sourceEpochId", "INVALID_RECOVERY_INTENT");
  }
  const sourceEpochHeight = assertSafeNonNegInt(p.sourceEpochHeight, "sourceEpochHeight");
  const targetEpochHeight = assertSafeNonNegInt(p.targetEpochHeight, "targetEpochHeight");
  if (sourceEpochHeight < 1 || targetEpochHeight !== sourceEpochHeight + 1) {
    throw new RecoveryIntentError("targetEpochHeight must equal sourceEpochHeight + 1", "INVALID_RECOVERY_INTENT");
  }
  if (p.operationType !== "ETCD_TOTAL_LOSS_RESEED" && p.operationType !== "ETCD_QUORUM_REBUILD") {
    throw new RecoveryIntentError(`Unsupported operationType '${String(p.operationType)}'`, "INVALID_RECOVERY_INTENT");
  }
  const recoveryCheckpointDigest = assertHex64(p.recoveryCheckpointDigest, "recoveryCheckpointDigest");
  const recoveryManifestDigest =
    p.recoveryManifestDigest === null ? "" : assertHex64(p.recoveryManifestDigest, "recoveryManifestDigest");
  const proposedAppLogIndex = assertPositiveUintString(p.proposedAppLogIndex, "proposedAppLogIndex");
  const proposedChainHeadHash = assertHex64(p.proposedChainHeadHash, "proposedChainHeadHash");
  const proposerOperatorId = assertNonEmptyNfc(p.proposerOperatorId, "proposerOperatorId");
  const proposerKeyFingerprint = assertHex64(p.proposerKeyFingerprint, "proposerKeyFingerprint");
  const proposedAtSeconds = assertSafeNonNegInt(p.proposedAtSeconds, "proposedAtSeconds");
  const expiresAtSeconds = assertSafeNonNegInt(p.expiresAtSeconds, "expiresAtSeconds");
  if (expiresAtSeconds <= proposedAtSeconds) {
    throw new RecoveryIntentError("expiresAtSeconds must exceed proposedAtSeconds", "INVALID_RECOVERY_INTENT");
  }

  return [
    "W3U_RECOVERY_INTENT_PROPOSAL_V1",
    encodeField("schemaVersion", "1"),
    encodeField("purpose", "RECOVERY_INTENT_PROPOSAL_V1"),
    encodeField("intentId", intentId),
    encodeField("clusterId", clusterId),
    encodeField("expectedEtcdClusterId", expectedEtcdClusterId),
    encodeField("sourceEpochId", sourceEpochId),
    encodeField("targetEpochId", targetEpochId),
    encodeField("sourceEpochHeight", String(sourceEpochHeight)),
    encodeField("targetEpochHeight", String(targetEpochHeight)),
    encodeField("operationType", p.operationType),
    encodeField("recoveryCheckpointDigest", recoveryCheckpointDigest),
    encodeField("recoveryManifestDigest", recoveryManifestDigest),
    encodeField("proposedAppLogIndex", proposedAppLogIndex),
    encodeField("proposedChainHeadHash", proposedChainHeadHash),
    encodeField("proposerOperatorId", proposerOperatorId),
    encodeField("proposerKeyFingerprint", proposerKeyFingerprint),
    encodeField("proposedAtSeconds", String(proposedAtSeconds)),
    encodeField("expiresAtSeconds", String(expiresAtSeconds)),
  ].join("");
}

export function computeRecoveryProposalDigest(p: UnsignedRecoveryIntentProposalV1): string {
  return sha256Hex(serializeRecoveryIntentProposalPreimage(p));
}

export async function signRecoveryIntentProposal(
  unsigned: UnsignedRecoveryIntentProposalV1,
  signer: WitnessSigner,
): Promise<SignedRecoveryIntentProposalV1> {
  if (!signer.signManifest) {
    throw new RecoveryIntentError("Signer does not support signManifest()", "INVALID_RECOVERY_SIGNATURE");
  }
  const preimage = serializeRecoveryIntentProposalPreimage(unsigned);
  const proposalDigest = sha256Hex(preimage);
  const sig = await signer.signManifest(preimage);
  return {
    ...unsigned,
    proposalDigest,
    signatureAlgorithm: "ed25519",
    proposerSignatureHex: sig.signatureHex,
  };
}

export function verifyRecoveryIntentProposal(params: {
  proposal: SignedRecoveryIntentProposalV1;
  operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
  ignoreExpiry?: boolean;
}): void {
  const validatedKeys = validateOperatorTrustedKeys(params.operatorTrustedKeys);
  const { proposal } = params;
  const preimage = serializeRecoveryIntentProposalPreimage(proposal);
  const expectedDigest = sha256Hex(preimage);
  if (proposal.proposalDigest !== expectedDigest) {
    throw new RecoveryIntentError("Recovery proposal digest mismatch", "PROPOSAL_DIGEST_MISMATCH");
  }
  if (proposal.signatureAlgorithm !== "ed25519") {
    throw new RecoveryIntentError("Unsupported proposal signature algorithm", "INVALID_RECOVERY_SIGNATURE");
  }
  assertHex128(proposal.proposerSignatureHex, "proposerSignatureHex");

  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = params.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS;
  if (proposal.proposedAtSeconds > nowSec + skew) {
    throw new RecoveryIntentError("Recovery proposal issuedAt exceeds allowed clock skew", "PROPOSAL_FUTURE_ISSUED");
  }
  if (!params.ignoreExpiry && nowSec > proposal.expiresAtSeconds) {
    throw new RecoveryIntentError("Recovery proposal has expired", "PROPOSAL_EXPIRED");
  }

  const trusted = validatedKeys.find(
    (k) =>
      k.operatorId === proposal.proposerOperatorId &&
      k.keyFingerprint.toLowerCase() === proposal.proposerKeyFingerprint.toLowerCase(),
  );
  if (!trusted) {
    throw new RecoveryIntentError(
      `Untrusted proposer operator '${proposal.proposerOperatorId}'`,
      "UNTRUSTED_RECOVERY_OPERATOR",
    );
  }
  if (!verifyEd25519HexSignature(preimage, proposal.proposerSignatureHex, trusted.publicKeyHex)) {
    throw new RecoveryIntentError("Invalid recovery proposal Ed25519 signature", "INVALID_RECOVERY_SIGNATURE");
  }
}

export function serializeRecoveryIntentApprovalPreimage(a: UnsignedRecoveryIntentApprovalV1): string {
  if (!a || typeof a !== "object") {
    throw new RecoveryIntentError("Approval must be an object", "INVALID_RECOVERY_INTENT");
  }
  if (a.schemaVersion !== 1 || a.purpose !== "RECOVERY_INTENT_APPROVAL_V1") {
    throw new RecoveryIntentError("Unsupported recovery approval schemaVersion/purpose", "INVALID_RECOVERY_INTENT");
  }
  const intentId = assertNonEmptyNfc(a.intentId, "intentId");
  const clusterId = assertNonEmptyNfc(a.clusterId, "clusterId");
  const expectedEtcdClusterId = normalizeUint64ClusterId(a.expectedEtcdClusterId);
  if (!expectedEtcdClusterId) {
    throw new RecoveryIntentError("expectedEtcdClusterId is required", "INVALID_RECOVERY_INTENT");
  }
  const proposalDigest = assertHex64(a.proposalDigest, "proposalDigest");
  const approverOperatorId = assertNonEmptyNfc(a.approverOperatorId, "approverOperatorId");
  const approverKeyFingerprint = assertHex64(a.approverKeyFingerprint, "approverKeyFingerprint");
  const approvedAtSeconds = assertSafeNonNegInt(a.approvedAtSeconds, "approvedAtSeconds");
  const expiresAtSeconds = assertSafeNonNegInt(a.expiresAtSeconds, "expiresAtSeconds");
  if (expiresAtSeconds <= approvedAtSeconds) {
    throw new RecoveryIntentError("Approval expiresAtSeconds must exceed approvedAtSeconds", "INVALID_RECOVERY_INTENT");
  }

  return [
    "W3U_RECOVERY_INTENT_APPROVAL_V1",
    encodeField("schemaVersion", "1"),
    encodeField("purpose", "RECOVERY_INTENT_APPROVAL_V1"),
    encodeField("intentId", intentId),
    encodeField("clusterId", clusterId),
    encodeField("expectedEtcdClusterId", expectedEtcdClusterId),
    encodeField("proposalDigest", proposalDigest),
    encodeField("approverOperatorId", approverOperatorId),
    encodeField("approverKeyFingerprint", approverKeyFingerprint),
    encodeField("approvedAtSeconds", String(approvedAtSeconds)),
    encodeField("expiresAtSeconds", String(expiresAtSeconds)),
  ].join("");
}

export function computeRecoveryApprovalDigest(a: UnsignedRecoveryIntentApprovalV1): string {
  return sha256Hex(serializeRecoveryIntentApprovalPreimage(a));
}

export async function signRecoveryIntentApproval(
  unsigned: UnsignedRecoveryIntentApprovalV1,
  signer: WitnessSigner,
): Promise<SignedRecoveryIntentApprovalV1> {
  if (!signer.signManifest) {
    throw new RecoveryIntentError("Signer does not support signManifest()", "INVALID_RECOVERY_SIGNATURE");
  }
  const preimage = serializeRecoveryIntentApprovalPreimage(unsigned);
  const approvalDigest = sha256Hex(preimage);
  const sig = await signer.signManifest(preimage);
  return {
    ...unsigned,
    approvalDigest,
    signatureAlgorithm: "ed25519",
    approverSignatureHex: sig.signatureHex,
  };
}

export function verifyRecoveryIntentApproval(params: {
  proposal: SignedRecoveryIntentProposalV1;
  approval: SignedRecoveryIntentApprovalV1;
  operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
  ignoreExpiry?: boolean;
}): void {
  const validatedKeys = validateOperatorTrustedKeys(params.operatorTrustedKeys);
  const { proposal, approval } = params;
  const preimage = serializeRecoveryIntentApprovalPreimage(approval);
  const expectedDigest = sha256Hex(preimage);
  if (approval.approvalDigest !== expectedDigest) {
    throw new RecoveryIntentError("Recovery approval digest mismatch", "APPROVAL_DIGEST_MISMATCH");
  }
  if (approval.signatureAlgorithm !== "ed25519") {
    throw new RecoveryIntentError("Unsupported approval signature algorithm", "INVALID_RECOVERY_SIGNATURE");
  }
  assertHex128(approval.approverSignatureHex, "approverSignatureHex");

  if (computeRecoveryProposalDigest(proposal) !== proposal.proposalDigest) {
    throw new RecoveryIntentError("Recovery proposal digest mismatch", "PROPOSAL_DIGEST_MISMATCH");
  }
  if (
    approval.intentId !== proposal.intentId ||
    approval.clusterId !== proposal.clusterId ||
    approval.expectedEtcdClusterId !== proposal.expectedEtcdClusterId ||
    approval.proposalDigest !== proposal.proposalDigest
  ) {
    throw new RecoveryIntentError("Approval does not match proposal identity/digest", "APPROVAL_PROPOSAL_MISMATCH");
  }
  if (approval.approverOperatorId === proposal.proposerOperatorId) {
    throw new RecoveryIntentError("Self-approval prohibited: approverOperatorId matches proposer", "SELF_APPROVAL_PROHIBITED");
  }
  if (approval.approverKeyFingerprint.toLowerCase() === proposal.proposerKeyFingerprint.toLowerCase()) {
    throw new RecoveryIntentError("Self-approval prohibited: approverKeyFingerprint matches proposer", "SELF_APPROVAL_PROHIBITED");
  }
  if (approval.approvedAtSeconds < proposal.proposedAtSeconds) {
    throw new RecoveryIntentError("approvedAtSeconds cannot precede proposedAtSeconds", "INVALID_RECOVERY_INTENT");
  }

  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = params.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS;
  if (approval.approvedAtSeconds > nowSec + skew) {
    throw new RecoveryIntentError("Recovery approval issuedAt exceeds allowed clock skew", "APPROVAL_FUTURE_ISSUED");
  }
  if (!params.ignoreExpiry && (nowSec > proposal.expiresAtSeconds || nowSec > approval.expiresAtSeconds)) {
    throw new RecoveryIntentError("Recovery proposal or approval has expired", "PROPOSAL_EXPIRED");
  }

  const trusted = validatedKeys.find(
    (k) =>
      k.operatorId === approval.approverOperatorId &&
      k.keyFingerprint.toLowerCase() === approval.approverKeyFingerprint.toLowerCase(),
  );
  if (!trusted) {
    throw new RecoveryIntentError(
      `Untrusted approver operator '${approval.approverOperatorId}'`,
      "UNTRUSTED_RECOVERY_OPERATOR",
    );
  }
  if (!verifyEd25519HexSignature(preimage, approval.approverSignatureHex, trusted.publicKeyHex)) {
    throw new RecoveryIntentError("Invalid recovery approval Ed25519 signature", "INVALID_RECOVERY_SIGNATURE");
  }
}

export function serializeRecoveryIntentAbortPreimage(ab: UnsignedRecoveryIntentAbortV1): string {
  if (!ab || typeof ab !== "object") {
    throw new RecoveryIntentError("Abort payload must be an object", "INVALID_RECOVERY_INTENT");
  }
  if (ab.schemaVersion !== 1 || ab.purpose !== "RECOVERY_INTENT_ABORT_V1") {
    throw new RecoveryIntentError("Unsupported abort schemaVersion/purpose", "INVALID_RECOVERY_INTENT");
  }
  if (ab.fromStatus !== "PROPOSED" && ab.fromStatus !== "APPROVED") {
    throw new RecoveryIntentError("Abort fromStatus must be 'PROPOSED' or 'APPROVED'", "INVALID_RECOVERY_INTENT");
  }
  if (typeof ab.expectedVersion !== "string" || !/^[1-9][0-9]*$/.test(ab.expectedVersion)) {
    throw new RecoveryIntentError("Abort expectedVersion must be a positive integer string", "INVALID_RECOVERY_INTENT");
  }
  return [
    "W3U_RECOVERY_INTENT_ABORT_V1",
    encodeField("schemaVersion", "1"),
    encodeField("purpose", "RECOVERY_INTENT_ABORT_V1"),
    encodeField("intentId", assertNonEmptyNfc(ab.intentId, "intentId")),
    encodeField("clusterId", assertNonEmptyNfc(ab.clusterId, "clusterId")),
    encodeField("proposalDigest", assertHex64(ab.proposalDigest, "proposalDigest")),
    encodeField("fromStatus", ab.fromStatus),
    encodeField("expectedVersion", ab.expectedVersion),
    encodeField("abortOperatorId", assertNonEmptyNfc(ab.abortOperatorId, "abortOperatorId")),
    encodeField("abortKeyFingerprint", assertHex64(ab.abortKeyFingerprint, "abortKeyFingerprint")),
    encodeField("abortReason", assertNonEmptyNfc(ab.abortReason, "abortReason")),
    encodeField("abortedAtSeconds", String(assertSafeNonNegInt(ab.abortedAtSeconds, "abortedAtSeconds"))),
  ].join("");
}

export async function signRecoveryIntentAbort(
  unsigned: UnsignedRecoveryIntentAbortV1,
  signer: WitnessSigner,
): Promise<SignedRecoveryIntentAbortV1> {
  if (!signer.signManifest) {
    throw new RecoveryIntentError("Signer does not support signManifest()", "INVALID_RECOVERY_SIGNATURE");
  }
  const preimage = serializeRecoveryIntentAbortPreimage(unsigned);
  const sig = await signer.signManifest(preimage);
  return {
    ...unsigned,
    signatureAlgorithm: "ed25519",
    abortSignatureHex: sig.signatureHex,
  };
}

export function verifyRecoveryIntentAbort(params: {
  proposal: SignedRecoveryIntentProposalV1;
  abort: SignedRecoveryIntentAbortV1;
  operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>;
  currentStatus?: RecoveryIntentStatus;
  currentVersion?: bigint;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
}): void {
  const validatedKeys = validateOperatorTrustedKeys(params.operatorTrustedKeys);
  const { proposal, abort } = params;
  const preimage = serializeRecoveryIntentAbortPreimage(abort);
  assertHex128(abort.abortSignatureHex, "abortSignatureHex");
  if (
    abort.intentId !== proposal.intentId ||
    abort.clusterId !== proposal.clusterId ||
    abort.proposalDigest !== proposal.proposalDigest
  ) {
    throw new RecoveryIntentError("Abort signature does not match target intent", "ABORT_INTENT_MISMATCH");
  }
  if (params.currentStatus !== undefined) {
    if (params.currentStatus !== "PROPOSED" && params.currentStatus !== "APPROVED") {
      throw new RecoveryIntentError(
        `Cannot abort intent in status '${params.currentStatus}'`,
        "ABORT_NOT_PERMITTED",
      );
    }
    if (abort.fromStatus !== params.currentStatus) {
      throw new RecoveryIntentError(
        `Abort signature fromStatus '${abort.fromStatus}' does not match current status '${params.currentStatus}'`,
        "ABORT_STATE_MISMATCH",
      );
    }
  }
  if (params.currentVersion !== undefined && abort.expectedVersion !== params.currentVersion.toString()) {
    throw new RecoveryIntentError(
      `Abort signature expectedVersion '${abort.expectedVersion}' does not match current version '${params.currentVersion.toString()}'`,
      "ABORT_VERSION_MISMATCH",
    );
  }
  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = params.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS;
  if (abort.abortedAtSeconds > nowSec + skew) {
    throw new RecoveryIntentError("Abort timestamp exceeds allowed clock skew", "ABORT_FUTURE_ISSUED");
  }
  const trusted = validatedKeys.find(
    (k) =>
      k.operatorId === abort.abortOperatorId &&
      k.keyFingerprint.toLowerCase() === abort.abortKeyFingerprint.toLowerCase(),
  );
  if (!trusted) {
    throw new RecoveryIntentError(`Untrusted abort operator '${abort.abortOperatorId}'`, "UNTRUSTED_RECOVERY_OPERATOR");
  }
  if (!verifyEd25519HexSignature(preimage, abort.abortSignatureHex, trusted.publicKeyHex)) {
    throw new RecoveryIntentError("Invalid recovery abort Ed25519 signature", "INVALID_RECOVERY_SIGNATURE");
  }
}

// ============================================================================
// 2. Evidence Models & Validation
// ============================================================================

export interface EtcdSeededEvidenceV1 {
  readonly intentId: string;
  readonly clusterId: string;
  readonly etcdClusterId: string;
  readonly targetEpochId: string;
  readonly targetEpochHeight: number;
  readonly etcdTxnRevision: string;
  readonly anchorModRevision: string;
  readonly seededLogKey: string;
  readonly seededEntryHash: string;
  readonly recordedAtSeconds: number;
}

export interface PgProjectedEvidenceV1 {
  readonly intentId: string;
  readonly clusterId: string;
  readonly etcdClusterId: string;
  readonly targetEpochId: string;
  readonly targetEpochHeight: number;
  readonly etcdTxnRevision: string;
  readonly projectedAppLogIndex: string;
  readonly projectedChainHeadHash: string;
  readonly recordedAtSeconds: number;
}

export interface CheckpointAdvancedEvidenceV1 {
  readonly intentId: string;
  readonly clusterId: string;
  readonly targetEpochId: string;
  readonly targetEpochHeight: number;
  readonly priorCheckpointDigest: string;
  readonly newCheckpointDigest: string;
  readonly recordedAtSeconds: number;
}

export interface PersistedRecoveryIntentRecord {
  readonly proposal: SignedRecoveryIntentProposalV1;
  readonly approval: SignedRecoveryIntentApprovalV1 | null;
  readonly status: RecoveryIntentStatus;
  readonly version: bigint;
  readonly etcdSeededEvidence: EtcdSeededEvidenceV1 | null;
  readonly etcdSeededAtSeconds: number | null;
  readonly pgProjectedEvidence: PgProjectedEvidenceV1 | null;
  readonly pgProjectedAtSeconds: number | null;
  readonly checkpointAdvancedEvidence: CheckpointAdvancedEvidenceV1 | null;
  readonly checkpointAdvancedAtSeconds: number | null;
  readonly abort: SignedRecoveryIntentAbortV1 | null;
  readonly completedAtSeconds: number | null;
  readonly terminalAuditDigest: string | null;
}

function validateEtcdSeededEvidence(intent: PersistedRecoveryIntentRecord, ev: EtcdSeededEvidenceV1): void {
  if (!ev || typeof ev !== "object") {
    throw new RecoveryIntentError("Missing EtcdSeededEvidenceV1", "MISSING_TRANSITION_EVIDENCE");
  }
  if (
    ev.intentId !== intent.proposal.intentId ||
    ev.clusterId !== intent.proposal.clusterId ||
    ev.etcdClusterId !== intent.proposal.expectedEtcdClusterId ||
    ev.targetEpochId !== intent.proposal.targetEpochId ||
    ev.targetEpochHeight !== intent.proposal.targetEpochHeight
  ) {
    throw new RecoveryIntentError("EtcdSeededEvidenceV1 does not match recovery intent", "EVIDENCE_INTENT_MISMATCH");
  }
  assertPositiveUintString(ev.etcdTxnRevision, "etcdTxnRevision");
  assertPositiveUintString(ev.anchorModRevision, "anchorModRevision");
  assertNonEmptyNfc(ev.seededLogKey, "seededLogKey");
  assertHex64(ev.seededEntryHash, "seededEntryHash");
  assertSafeNonNegInt(ev.recordedAtSeconds, "recordedAtSeconds");
}

function validatePgProjectedEvidence(intent: PersistedRecoveryIntentRecord, ev: PgProjectedEvidenceV1): void {
  if (!ev || typeof ev !== "object" || !intent.etcdSeededEvidence) {
    throw new RecoveryIntentError("Missing PgProjectedEvidenceV1 or prior etcd evidence", "MISSING_TRANSITION_EVIDENCE");
  }
  if (
    ev.intentId !== intent.proposal.intentId ||
    ev.clusterId !== intent.proposal.clusterId ||
    ev.etcdClusterId !== intent.proposal.expectedEtcdClusterId ||
    ev.targetEpochId !== intent.proposal.targetEpochId ||
    ev.targetEpochHeight !== intent.proposal.targetEpochHeight ||
    ev.etcdTxnRevision !== intent.etcdSeededEvidence.etcdTxnRevision
  ) {
    throw new RecoveryIntentError("PgProjectedEvidenceV1 conflicts with intent or etcd evidence", "EVIDENCE_INTENT_MISMATCH");
  }
  assertPositiveUintString(ev.projectedAppLogIndex, "projectedAppLogIndex");
  assertHex64(ev.projectedChainHeadHash, "projectedChainHeadHash");
  assertSafeNonNegInt(ev.recordedAtSeconds, "recordedAtSeconds");
}

function validateCheckpointAdvancedEvidence(
  intent: PersistedRecoveryIntentRecord,
  ev: CheckpointAdvancedEvidenceV1,
): void {
  if (!ev || typeof ev !== "object" || !intent.pgProjectedEvidence) {
    throw new RecoveryIntentError(
      "Missing CheckpointAdvancedEvidenceV1 or prior PG projection evidence",
      "MISSING_TRANSITION_EVIDENCE",
    );
  }
  if (
    ev.intentId !== intent.proposal.intentId ||
    ev.clusterId !== intent.proposal.clusterId ||
    ev.targetEpochId !== intent.proposal.targetEpochId ||
    ev.targetEpochHeight !== intent.proposal.targetEpochHeight ||
    ev.priorCheckpointDigest !== intent.proposal.recoveryCheckpointDigest
  ) {
    throw new RecoveryIntentError(
      "CheckpointAdvancedEvidenceV1 conflicts with intent or recovery checkpoint",
      "EVIDENCE_INTENT_MISMATCH",
    );
  }
  assertHex64(ev.newCheckpointDigest, "newCheckpointDigest");
  assertSafeNonNegInt(ev.recordedAtSeconds, "recordedAtSeconds");
}

function isCanonicalEtcdSeededMatch(
  existing: EtcdSeededEvidenceV1,
  candidate: EtcdSeededEvidenceV1,
): boolean {
  return (
    existing.intentId === candidate.intentId &&
    existing.clusterId === candidate.clusterId &&
    existing.etcdClusterId === candidate.etcdClusterId &&
    existing.targetEpochId === candidate.targetEpochId &&
    existing.targetEpochHeight === candidate.targetEpochHeight &&
    existing.etcdTxnRevision === candidate.etcdTxnRevision &&
    existing.anchorModRevision === candidate.anchorModRevision &&
    existing.seededLogKey === candidate.seededLogKey &&
    existing.seededEntryHash.toLowerCase() === candidate.seededEntryHash.toLowerCase()
  );
}

function isCanonicalPgProjectedMatch(
  existing: PgProjectedEvidenceV1,
  candidate: PgProjectedEvidenceV1,
): boolean {
  return (
    existing.intentId === candidate.intentId &&
    existing.clusterId === candidate.clusterId &&
    existing.etcdClusterId === candidate.etcdClusterId &&
    existing.targetEpochId === candidate.targetEpochId &&
    existing.targetEpochHeight === candidate.targetEpochHeight &&
    existing.etcdTxnRevision === candidate.etcdTxnRevision &&
    existing.projectedAppLogIndex === candidate.projectedAppLogIndex &&
    existing.projectedChainHeadHash.toLowerCase() === candidate.projectedChainHeadHash.toLowerCase()
  );
}

function isCanonicalCheckpointAdvancedMatch(
  existing: CheckpointAdvancedEvidenceV1,
  candidate: CheckpointAdvancedEvidenceV1,
): boolean {
  return (
    existing.intentId === candidate.intentId &&
    existing.clusterId === candidate.clusterId &&
    existing.targetEpochId === candidate.targetEpochId &&
    existing.targetEpochHeight === candidate.targetEpochHeight &&
    existing.priorCheckpointDigest.toLowerCase() === candidate.priorCheckpointDigest.toLowerCase() &&
    existing.newCheckpointDigest.toLowerCase() === candidate.newCheckpointDigest.toLowerCase()
  );
}

// ============================================================================
// 3. Durable PostgreSQL Repository & State Machine
// ============================================================================

export class RecoveryIntentService {
  constructor(
    private readonly pool: pg.Pool,
    private readonly operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>,
  ) {
    validateOperatorTrustedKeys(operatorTrustedKeys);
  }

  private mapRow(row: Record<string, unknown>): PersistedRecoveryIntentRecord {
    const proposal: SignedRecoveryIntentProposalV1 = {
      schemaVersion: 1,
      purpose: "RECOVERY_INTENT_PROPOSAL_V1",
      intentId: String(row.intent_id),
      clusterId: String(row.cluster_id),
      expectedEtcdClusterId: String(row.expected_etcd_cluster_id),
      sourceEpochId: String(row.source_epoch_id),
      targetEpochId: String(row.target_epoch_id),
      sourceEpochHeight: Number(row.source_epoch_height),
      targetEpochHeight: Number(row.target_epoch_height),
      operationType: String(row.operation_type) as RecoveryOperationType,
      recoveryCheckpointDigest: String(row.recovery_checkpoint_digest),
      recoveryManifestDigest: row.recovery_manifest_digest ? String(row.recovery_manifest_digest) : null,
      proposedAppLogIndex: String(row.proposed_app_log_index),
      proposedChainHeadHash: String(row.proposed_chain_head_hash),
      proposerOperatorId: String(row.proposer_operator_id),
      proposerKeyFingerprint: String(row.proposer_key_fingerprint),
      proposedAtSeconds: Number(row.proposed_at_seconds),
      expiresAtSeconds: Number(row.expires_at_seconds),
      proposalDigest: String(row.proposal_digest),
      signatureAlgorithm: "ed25519",
      proposerSignatureHex: String(row.proposer_signature_hex),
    };
    const approval: SignedRecoveryIntentApprovalV1 | null = row.approver_operator_id
      ? {
          schemaVersion: 1,
          purpose: "RECOVERY_INTENT_APPROVAL_V1",
          intentId: proposal.intentId,
          clusterId: proposal.clusterId,
          expectedEtcdClusterId: proposal.expectedEtcdClusterId,
          proposalDigest: proposal.proposalDigest,
          approverOperatorId: String(row.approver_operator_id),
          approverKeyFingerprint: String(row.approver_key_fingerprint),
          approvedAtSeconds: Number(row.approved_at_seconds),
          expiresAtSeconds: proposal.expiresAtSeconds,
          approvalDigest: String(row.approval_digest),
          signatureAlgorithm: "ed25519",
          approverSignatureHex: String(row.approver_signature_hex),
        }
      : null;
    const abort: SignedRecoveryIntentAbortV1 | null = row.abort_operator_id
      ? {
          schemaVersion: 1,
          purpose: "RECOVERY_INTENT_ABORT_V1",
          intentId: proposal.intentId,
          clusterId: proposal.clusterId,
          proposalDigest: proposal.proposalDigest,
          fromStatus: row.approver_operator_id ? "APPROVED" : "PROPOSED",
          expectedVersion: (BigInt(row.version as string | number) - 1n).toString(),
          abortOperatorId: String(row.abort_operator_id),
          abortKeyFingerprint: String(row.abort_key_fingerprint),
          abortReason: String(row.abort_reason ?? ""),
          abortedAtSeconds: Number(row.aborted_at_seconds),
          signatureAlgorithm: "ed25519",
          abortSignatureHex: String(row.abort_signature_hex),
        }
      : null;

    return {
      proposal,
      approval,
      status: String(row.status) as RecoveryIntentStatus,
      version: BigInt(row.version as string | number),
      etcdSeededEvidence: (row.etcd_seeded_evidence as EtcdSeededEvidenceV1 | null) ?? null,
      etcdSeededAtSeconds: row.etcd_seeded_at_seconds !== null ? Number(row.etcd_seeded_at_seconds) : null,
      pgProjectedEvidence: (row.pg_projected_evidence as PgProjectedEvidenceV1 | null) ?? null,
      pgProjectedAtSeconds: row.pg_projected_at_seconds !== null ? Number(row.pg_projected_at_seconds) : null,
      checkpointAdvancedEvidence:
        (row.checkpoint_advanced_evidence as CheckpointAdvancedEvidenceV1 | null) ?? null,
      checkpointAdvancedAtSeconds:
        row.checkpoint_advanced_at_seconds !== null ? Number(row.checkpoint_advanced_at_seconds) : null,
      abort,
      completedAtSeconds: row.completed_at_seconds !== null ? Number(row.completed_at_seconds) : null,
      terminalAuditDigest: row.terminal_audit_digest ? String(row.terminal_audit_digest) : null,
    };
  }

  private async runSerializableTx<T>(
    fn: (client: pg.PoolClient) => Promise<T>,
    syncTarget?: { readonly intentId?: string; readonly clusterId?: string },
  ): Promise<T> {
    const client = await this.pool.connect();
    let syncLockKey: string | null = null;
    let lockHealthy = true;
    try {
      let targetClusterId = syncTarget?.clusterId;
      if (!targetClusterId && syncTarget?.intentId) {
        const cRes = await client.query<{ cluster_id: string }>(
          `SELECT cluster_id FROM witness_etcd_recovery_intents WHERE intent_id = $1`,
          [syncTarget.intentId],
        );
        if (cRes.rows[0]?.cluster_id) {
          targetClusterId = String(cRes.rows[0].cluster_id);
        }
      }
      if (targetClusterId) {
        syncLockKey = await acquireClusterRecoverySyncSessionLock(client, targetClusterId);
      }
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

  private async lockIntent(client: pg.PoolClient, intentId: string): Promise<PersistedRecoveryIntentRecord> {
    const res = await client.query(
      `SELECT * FROM witness_etcd_recovery_intents WHERE intent_id = $1 FOR UPDATE`,
      [intentId],
    );
    if (res.rowCount === 0) {
      throw new RecoveryIntentError(`Recovery intent '${intentId}' not found`, "INTENT_NOT_FOUND");
    }
    return this.mapRow(res.rows[0]);
  }

  public async getIntent(intentId: string): Promise<PersistedRecoveryIntentRecord | null> {
    const res = await this.pool.query(
      `SELECT * FROM witness_etcd_recovery_intents WHERE intent_id = $1`,
      [intentId],
    );
    return res.rowCount && res.rowCount > 0 ? this.mapRow(res.rows[0]) : null;
  }

  public async createProposal(
    proposal: SignedRecoveryIntentProposalV1,
    nowSeconds?: number,
  ): Promise<PersistedRecoveryIntentRecord> {
    verifyRecoveryIntentProposal({
      proposal,
      operatorTrustedKeys: this.operatorTrustedKeys,
      nowSeconds,
    });
    return await this.runSerializableTx(async (client) => {
      const existing = await client.query(
        `SELECT * FROM witness_etcd_recovery_intents WHERE intent_id = $1`,
        [proposal.intentId],
      );
      if (existing.rowCount && existing.rowCount > 0) {
        const mapped = this.mapRow(existing.rows[0]);
        if (mapped.proposal.proposalDigest === proposal.proposalDigest) {
          return mapped;
        }
        throw new RecoveryIntentError(
          `Conflicting recovery intent already exists for '${proposal.intentId}'`,
          "INTENT_CONFLICT",
        );
      }
      await client.query(
        `INSERT INTO witness_etcd_recovery_intents (
           intent_id, cluster_id, expected_etcd_cluster_id,
           source_epoch_id, target_epoch_id, source_epoch_height, target_epoch_height,
           operation_type, recovery_checkpoint_digest, recovery_manifest_digest,
           proposed_app_log_index, proposed_chain_head_hash, proposal_digest,
           proposer_operator_id, proposer_key_fingerprint, proposer_signature_hex,
           proposed_at_seconds, expires_at_seconds, status, version
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,'PROPOSED',1)`,
        [
          proposal.intentId,
          proposal.clusterId,
          proposal.expectedEtcdClusterId,
          proposal.sourceEpochId,
          proposal.targetEpochId,
          proposal.sourceEpochHeight,
          proposal.targetEpochHeight,
          proposal.operationType,
          proposal.recoveryCheckpointDigest,
          proposal.recoveryManifestDigest,
          proposal.proposedAppLogIndex,
          proposal.proposedChainHeadHash,
          proposal.proposalDigest,
          proposal.proposerOperatorId,
          proposal.proposerKeyFingerprint,
          proposal.proposerSignatureHex,
          proposal.proposedAtSeconds,
          proposal.expiresAtSeconds,
        ],
      );
      return await this.lockIntent(client, proposal.intentId);
    });
  }

  public async approveIntent(params: {
    intentId: string;
    expectedVersion: bigint;
    approval: SignedRecoveryIntentApprovalV1;
    nowSeconds?: number;
  }): Promise<PersistedRecoveryIntentRecord> {
    return await this.runSerializableTx(async (client) => {
      const current = await this.lockIntent(client, params.intentId);
      verifyRecoveryIntentProposal({
        proposal: current.proposal,
        operatorTrustedKeys: this.operatorTrustedKeys,
        nowSeconds: params.nowSeconds,
      });
      verifyRecoveryIntentApproval({
        proposal: current.proposal,
        approval: params.approval,
        operatorTrustedKeys: this.operatorTrustedKeys,
        nowSeconds: params.nowSeconds,
      });
      if (current.status === "APPROVED" && current.approval?.approvalDigest === params.approval.approvalDigest) {
        return current;
      }
      if (current.status !== "PROPOSED") {
        throw new RecoveryIntentError(
          `Cannot approve intent '${params.intentId}' in status '${current.status}'`,
          "INVALID_STATE_TRANSITION",
        );
      }
      if (current.version !== params.expectedVersion) {
        throw new RecoveryIntentError(
          `Stale version on approveIntent: expected ${params.expectedVersion.toString()}, got ${current.version.toString()}`,
          "STALE_VERSION_CONFLICT",
        );
      }
      const nextVersion = current.version + 1n;
      const upd = await client.query(
        `UPDATE witness_etcd_recovery_intents
         SET approver_operator_id = $1,
             approver_key_fingerprint = $2,
             approver_signature_hex = $3,
             approval_digest = $4,
             approved_at_seconds = $5,
             status = 'APPROVED',
             version = $6
         WHERE intent_id = $7 AND version = $8`,
        [
          params.approval.approverOperatorId,
          params.approval.approverKeyFingerprint,
          params.approval.approverSignatureHex,
          params.approval.approvalDigest,
          params.approval.approvedAtSeconds,
          nextVersion.toString(),
          params.intentId,
          current.version.toString(),
        ],
      );
      if (upd.rowCount !== 1) {
        throw new RecoveryIntentError("Concurrent modification during approveIntent", "STALE_VERSION_CONFLICT");
      }
      return await this.lockIntent(client, params.intentId);
    });
  }

  private async assertNoActiveRecoveryV2LockInTx(
    client: pg.PoolClient,
    clusterId: string,
    intentId: string,
  ): Promise<void> {
    await acquireClusterRecoverySyncLockInTx(client, clusterId);
    const lockTbl = await client.query(
      `SELECT to_regclass(format('%I.witness_recovery_execution_locks', current_schema())) AS tbl`,
    );
    if (!lockTbl.rows[0]?.tbl) {
      return;
    }
    const modeCol = await client.query(
      `SELECT 1 FROM information_schema.columns
       WHERE table_schema = current_schema()
         AND table_name = 'witness_recovery_execution_locks'
         AND column_name = 'lock_mode'
       LIMIT 1`,
    );
    if ((modeCol.rowCount ?? 0) === 0) {
      const legacyRow = await client.query(
        `SELECT owner_id, intent_id
         FROM witness_recovery_execution_locks
         WHERE cluster_id = $1
         FOR UPDATE`,
        [clusterId],
      );
      if (
        legacyRow.rows.length > 0 &&
        legacyRow.rows[0].owner_id !== null &&
        String(legacyRow.rows[0].intent_id ?? "") === intentId
      ) {
        throw new RecoveryIntentError(
          `Active recovery execution lock held for intent '${intentId}'; use fenced execution transition`,
          "FENCED_RECOVERY_TX_REQUIRED",
        );
      }
      return;
    }

    const rowRes = await client.query(
      `SELECT owner_id, intent_id, lock_mode, max_etcd_generation_seen
       FROM witness_recovery_execution_locks
       WHERE cluster_id = $1
       FOR UPDATE`,
      [clusterId],
    );
    if (rowRes.rows.length > 0) {
      const r = rowRes.rows[0];
      const maxGenSeen = BigInt(String(r.max_etcd_generation_seen ?? "0"));
      const lockMode = String(r.lock_mode ?? "LEGACY");
      const activeForIntent = r.owner_id !== null && String(r.intent_id ?? "") === intentId;
      if (lockMode === "RECOVERY_V2" || maxGenSeen > 0n || activeForIntent) {
        throw new RecoveryIntentError(
          `Cluster '${clusterId}' is bound to RECOVERY_V2 execution fencing; unfenced execution transitions are prohibited`,
          "FENCED_RECOVERY_TX_REQUIRED",
        );
      }
    }
  }

  private async recordEtcdSeededInTx(
    client: pg.PoolClient,
    params: {
      intentId: string;
      expectedVersion: bigint;
      evidence: EtcdSeededEvidenceV1;
      nowSeconds?: number;
    },
  ): Promise<PersistedRecoveryIntentRecord> {
    const current = await this.lockIntent(client, params.intentId);
    if (
      current.status === "ETCD_SEEDED" &&
      current.etcdSeededEvidence &&
      isCanonicalEtcdSeededMatch(current.etcdSeededEvidence, params.evidence)
    ) {
      if (
        current.version !== params.expectedVersion &&
        current.version !== params.expectedVersion + 1n
      ) {
        throw new RecoveryIntentError("Stale version on recordEtcdSeeded", "STALE_VERSION_CONFLICT");
      }
      validateEtcdSeededEvidence(current, params.evidence);
      return current;
    }
    if (current.status !== "APPROVED" || !current.approval) {
      throw new RecoveryIntentError(
        `Cannot record ETCD_SEEDED in status '${current.status}'`,
        "INVALID_STATE_TRANSITION",
      );
    }
    if (current.version !== params.expectedVersion) {
      throw new RecoveryIntentError("Stale version on recordEtcdSeeded", "STALE_VERSION_CONFLICT");
    }
    verifyRecoveryIntentProposal({
      proposal: current.proposal,
      operatorTrustedKeys: this.operatorTrustedKeys,
      nowSeconds: params.nowSeconds,
    });
    verifyRecoveryIntentApproval({
      proposal: current.proposal,
      approval: current.approval,
      operatorTrustedKeys: this.operatorTrustedKeys,
      nowSeconds: params.nowSeconds,
    });
    validateEtcdSeededEvidence(current, params.evidence);

    const nextVersion = current.version + 1n;
    await client.query(
      `UPDATE witness_etcd_recovery_intents
       SET etcd_seeded_evidence = $1::jsonb,
           etcd_seeded_at_seconds = $2,
           status = 'ETCD_SEEDED',
           version = $3
       WHERE intent_id = $4 AND version = $5`,
      [
        JSON.stringify(params.evidence),
        params.evidence.recordedAtSeconds,
        nextVersion.toString(),
        params.intentId,
        current.version.toString(),
      ],
    );
    return await this.lockIntent(client, params.intentId);
  }

  public async recordEtcdSeeded(params: {
    intentId: string;
    expectedVersion: bigint;
    evidence: EtcdSeededEvidenceV1;
    nowSeconds?: number;
  }): Promise<PersistedRecoveryIntentRecord> {
    return await this.runSerializableTx(
      async (client) => {
        const pre = await this.lockIntent(client, params.intentId);
        await this.assertNoActiveRecoveryV2LockInTx(client, pre.proposal.clusterId, params.intentId);
        return await this.recordEtcdSeededInTx(client, params);
      },
      { intentId: params.intentId },
    );
  }

  public async recordEtcdSeededFenced(params: {
    fencedClient: FencedRecoveryPgClient;
    intentId: string;
    expectedVersion: bigint;
    evidence: EtcdSeededEvidenceV1;
    nowSeconds?: number;
  }): Promise<PersistedRecoveryIntentRecord> {
    const ctx = assertFencedRecoveryPgClient(params.fencedClient, {
      intentId: params.intentId,
    });
    const current = await this.lockIntent(params.fencedClient.client, params.intentId);
    if (
      current.proposal.clusterId !== ctx.clusterId ||
      current.proposal.proposalDigest.toLowerCase() !== ctx.proposalDigest
    ) {
      throw new RecoveryIntentError(
        `Fenced lock binding does not match intent '${params.intentId}'`,
        "EVIDENCE_INTENT_MISMATCH",
      );
    }
    return await this.recordEtcdSeededInTx(params.fencedClient.client, params);
  }

  private async recordPgProjectedInTx(
    client: pg.PoolClient,
    params: {
      intentId: string;
      expectedVersion: bigint;
      evidence: PgProjectedEvidenceV1;
    },
  ): Promise<PersistedRecoveryIntentRecord> {
    const current = await this.lockIntent(client, params.intentId);
    if (
      current.status === "PG_PROJECTED" &&
      current.pgProjectedEvidence &&
      isCanonicalPgProjectedMatch(current.pgProjectedEvidence, params.evidence)
    ) {
      if (
        current.version !== params.expectedVersion &&
        current.version !== params.expectedVersion + 1n
      ) {
        throw new RecoveryIntentError("Stale version on recordPgProjected", "STALE_VERSION_CONFLICT");
      }
      validatePgProjectedEvidence(current, params.evidence);
      return current;
    }
    if (current.status !== "ETCD_SEEDED" || !current.approval) {
      throw new RecoveryIntentError(
        `Cannot record PG_PROJECTED in status '${current.status}'`,
        "INVALID_STATE_TRANSITION",
      );
    }
    if (current.version !== params.expectedVersion) {
      throw new RecoveryIntentError("Stale version on recordPgProjected", "STALE_VERSION_CONFLICT");
    }
    verifyRecoveryIntentProposal({
      proposal: current.proposal,
      operatorTrustedKeys: this.operatorTrustedKeys,
      ignoreExpiry: true,
    });
    verifyRecoveryIntentApproval({
      proposal: current.proposal,
      approval: current.approval,
      operatorTrustedKeys: this.operatorTrustedKeys,
      ignoreExpiry: true,
    });
    validatePgProjectedEvidence(current, params.evidence);

    const nextVersion = current.version + 1n;
    await client.query(
      `UPDATE witness_etcd_recovery_intents
       SET pg_projected_evidence = $1::jsonb,
           pg_projected_at_seconds = $2,
           status = 'PG_PROJECTED',
           version = $3
       WHERE intent_id = $4 AND version = $5`,
      [
        JSON.stringify(params.evidence),
        params.evidence.recordedAtSeconds,
        nextVersion.toString(),
        params.intentId,
        current.version.toString(),
      ],
    );
    return await this.lockIntent(client, params.intentId);
  }

  public async recordPgProjected(params: {
    intentId: string;
    expectedVersion: bigint;
    evidence: PgProjectedEvidenceV1;
  }): Promise<PersistedRecoveryIntentRecord> {
    return await this.runSerializableTx(
      async (client) => {
        const pre = await this.lockIntent(client, params.intentId);
        await this.assertNoActiveRecoveryV2LockInTx(client, pre.proposal.clusterId, params.intentId);
        return await this.recordPgProjectedInTx(client, params);
      },
      { intentId: params.intentId },
    );
  }

  public async recordPgProjectedFenced(params: {
    fencedClient: FencedRecoveryPgClient;
    intentId: string;
    expectedVersion: bigint;
    evidence: PgProjectedEvidenceV1;
  }): Promise<PersistedRecoveryIntentRecord> {
    const ctx = assertFencedRecoveryPgClient(params.fencedClient, {
      intentId: params.intentId,
    });
    const current = await this.lockIntent(params.fencedClient.client, params.intentId);
    if (
      current.proposal.clusterId !== ctx.clusterId ||
      current.proposal.proposalDigest.toLowerCase() !== ctx.proposalDigest
    ) {
      throw new RecoveryIntentError(
        `Fenced lock binding does not match intent '${params.intentId}'`,
        "EVIDENCE_INTENT_MISMATCH",
      );
    }
    return await this.recordPgProjectedInTx(params.fencedClient.client, params);
  }

  private async recordCheckpointAdvancedInTx(
    client: pg.PoolClient,
    params: {
      intentId: string;
      expectedVersion: bigint;
      evidence: CheckpointAdvancedEvidenceV1;
    },
  ): Promise<PersistedRecoveryIntentRecord> {
    const current = await this.lockIntent(client, params.intentId);
    if (
      current.status === "CHECKPOINT_ADVANCED" &&
      current.checkpointAdvancedEvidence &&
      isCanonicalCheckpointAdvancedMatch(current.checkpointAdvancedEvidence, params.evidence)
    ) {
      if (
        current.version !== params.expectedVersion &&
        current.version !== params.expectedVersion + 1n
      ) {
        throw new RecoveryIntentError("Stale version on recordCheckpointAdvanced", "STALE_VERSION_CONFLICT");
      }
      validateCheckpointAdvancedEvidence(current, params.evidence);
      return current;
    }
    if (current.status !== "PG_PROJECTED" || !current.approval) {
      throw new RecoveryIntentError(
        `Cannot record CHECKPOINT_ADVANCED in status '${current.status}'`,
        "INVALID_STATE_TRANSITION",
      );
    }
    if (current.version !== params.expectedVersion) {
      throw new RecoveryIntentError("Stale version on recordCheckpointAdvanced", "STALE_VERSION_CONFLICT");
    }
    verifyRecoveryIntentProposal({
      proposal: current.proposal,
      operatorTrustedKeys: this.operatorTrustedKeys,
      ignoreExpiry: true,
    });
    verifyRecoveryIntentApproval({
      proposal: current.proposal,
      approval: current.approval,
      operatorTrustedKeys: this.operatorTrustedKeys,
      ignoreExpiry: true,
    });
    validateCheckpointAdvancedEvidence(current, params.evidence);

    const nextVersion = current.version + 1n;
    await client.query(
      `UPDATE witness_etcd_recovery_intents
       SET checkpoint_advanced_evidence = $1::jsonb,
           checkpoint_advanced_at_seconds = $2,
           status = 'CHECKPOINT_ADVANCED',
           version = $3
       WHERE intent_id = $4 AND version = $5`,
      [
        JSON.stringify(params.evidence),
        params.evidence.recordedAtSeconds,
        nextVersion.toString(),
        params.intentId,
        current.version.toString(),
      ],
    );
    return await this.lockIntent(client, params.intentId);
  }

  public async recordCheckpointAdvanced(params: {
    intentId: string;
    expectedVersion: bigint;
    evidence: CheckpointAdvancedEvidenceV1;
  }): Promise<PersistedRecoveryIntentRecord> {
    return await this.runSerializableTx(
      async (client) => {
        const pre = await this.lockIntent(client, params.intentId);
        await this.assertNoActiveRecoveryV2LockInTx(client, pre.proposal.clusterId, params.intentId);
        return await this.recordCheckpointAdvancedInTx(client, params);
      },
      { intentId: params.intentId },
    );
  }

  public async recordCheckpointAdvancedFenced(params: {
    fencedClient: FencedRecoveryPgClient;
    intentId: string;
    expectedVersion: bigint;
    evidence: CheckpointAdvancedEvidenceV1;
  }): Promise<PersistedRecoveryIntentRecord> {
    const ctx = assertFencedRecoveryPgClient(params.fencedClient, {
      intentId: params.intentId,
    });
    const current = await this.lockIntent(params.fencedClient.client, params.intentId);
    if (
      current.proposal.clusterId !== ctx.clusterId ||
      current.proposal.proposalDigest.toLowerCase() !== ctx.proposalDigest
    ) {
      throw new RecoveryIntentError(
        `Fenced lock binding does not match intent '${params.intentId}'`,
        "EVIDENCE_INTENT_MISMATCH",
      );
    }
    return await this.recordCheckpointAdvancedInTx(params.fencedClient.client, params);
  }

  private async completeIntentInTx(
    client: pg.PoolClient,
    params: {
      intentId: string;
      expectedVersion: bigint;
      completedAtSeconds?: number;
    },
  ): Promise<PersistedRecoveryIntentRecord> {
    const current = await this.lockIntent(client, params.intentId);
    if (current.status === "COMPLETED") {
      if (
        current.version !== params.expectedVersion &&
        current.version !== params.expectedVersion + 1n
      ) {
        throw new RecoveryIntentError("Stale version on completeIntent", "STALE_VERSION_CONFLICT");
      }
      return current;
    }
    if (
      current.status !== "CHECKPOINT_ADVANCED" ||
      !current.approval ||
      !current.etcdSeededEvidence ||
      !current.pgProjectedEvidence ||
      !current.checkpointAdvancedEvidence
    ) {
      throw new RecoveryIntentError(
        `Cannot complete intent '${params.intentId}' in status '${current.status}'`,
        "INVALID_STATE_TRANSITION",
      );
    }
    if (current.version !== params.expectedVersion) {
      throw new RecoveryIntentError("Stale version on completeIntent", "STALE_VERSION_CONFLICT");
    }
    verifyRecoveryIntentProposal({
      proposal: current.proposal,
      operatorTrustedKeys: this.operatorTrustedKeys,
      ignoreExpiry: true,
    });
    verifyRecoveryIntentApproval({
      proposal: current.proposal,
      approval: current.approval,
      operatorTrustedKeys: this.operatorTrustedKeys,
      ignoreExpiry: true,
    });
    validateEtcdSeededEvidence(current, current.etcdSeededEvidence);
    validatePgProjectedEvidence(current, current.pgProjectedEvidence);
    validateCheckpointAdvancedEvidence(current, current.checkpointAdvancedEvidence);

    const completedAt = params.completedAtSeconds ?? Math.floor(Date.now() / 1000);
    const terminalAuditDigest = sha256Hex(
      JSON.stringify([
        "W3U_RECOVERY_TERMINAL_AUDIT_V1",
        current.proposal.intentId,
        current.proposal.proposalDigest,
        current.approval.approvalDigest,
        current.etcdSeededEvidence.etcdTxnRevision,
        current.pgProjectedEvidence.projectedChainHeadHash,
        current.checkpointAdvancedEvidence.newCheckpointDigest,
      ]),
    );

    const nextVersion = current.version + 1n;
    await client.query(
      `UPDATE witness_etcd_recovery_intents
       SET status = 'COMPLETED',
           completed_at_seconds = $1,
           terminal_audit_digest = $2,
           version = $3
       WHERE intent_id = $4 AND version = $5`,
      [
        completedAt,
        terminalAuditDigest,
        nextVersion.toString(),
        params.intentId,
        current.version.toString(),
      ],
    );
    return await this.lockIntent(client, params.intentId);
  }

  public async completeIntent(params: {
    intentId: string;
    expectedVersion: bigint;
    completedAtSeconds?: number;
  }): Promise<PersistedRecoveryIntentRecord> {
    return await this.runSerializableTx(
      async (client) => {
        const pre = await this.lockIntent(client, params.intentId);
        await this.assertNoActiveRecoveryV2LockInTx(client, pre.proposal.clusterId, params.intentId);
        return await this.completeIntentInTx(client, params);
      },
      { intentId: params.intentId },
    );
  }

  public async completeIntentFenced(params: {
    fencedClient: FencedRecoveryPgClient;
    intentId: string;
    expectedVersion: bigint;
    completedAtSeconds?: number;
  }): Promise<PersistedRecoveryIntentRecord> {
    const ctx = assertFencedRecoveryPgClient(params.fencedClient, {
      intentId: params.intentId,
    });
    const current = await this.lockIntent(params.fencedClient.client, params.intentId);
    if (
      current.proposal.clusterId !== ctx.clusterId ||
      current.proposal.proposalDigest.toLowerCase() !== ctx.proposalDigest
    ) {
      throw new RecoveryIntentError(
        `Fenced lock binding does not match intent '${params.intentId}'`,
        "EVIDENCE_INTENT_MISMATCH",
      );
    }
    return await this.completeIntentInTx(params.fencedClient.client, params);
  }

  public async abortIntent(params: {
    intentId: string;
    expectedVersion: bigint;
    abort: SignedRecoveryIntentAbortV1;
    nowSeconds?: number;
  }): Promise<PersistedRecoveryIntentRecord> {
    return await this.runSerializableTx(async (client) => {
      const current = await this.lockIntent(client, params.intentId);
      if (current.status === "ABORTED" && current.abort?.abortSignatureHex === params.abort.abortSignatureHex) {
        return current;
      }
      if (current.status !== "PROPOSED" && current.status !== "APPROVED") {
        throw new RecoveryIntentError(
          `Cannot abort intent '${params.intentId}' in status '${current.status}'`,
          "ABORT_NOT_PERMITTED",
        );
      }
      if (current.version !== params.expectedVersion) {
        throw new RecoveryIntentError("Stale version on abortIntent", "STALE_VERSION_CONFLICT");
      }
      verifyRecoveryIntentAbort({
        proposal: current.proposal,
        abort: params.abort,
        operatorTrustedKeys: this.operatorTrustedKeys,
        currentStatus: current.status,
        currentVersion: current.version,
        nowSeconds: params.nowSeconds,
      });

      const nextVersion = current.version + 1n;
      await client.query(
        `UPDATE witness_etcd_recovery_intents
         SET status = 'ABORTED',
             abort_operator_id = $1,
             abort_key_fingerprint = $2,
             abort_signature_hex = $3,
             abort_reason = $4,
             aborted_at_seconds = $5,
             version = $6
         WHERE intent_id = $7 AND version = $8`,
        [
          params.abort.abortOperatorId,
          params.abort.abortKeyFingerprint,
          params.abort.abortSignatureHex,
          params.abort.abortReason,
          params.abort.abortedAtSeconds,
          nextVersion.toString(),
          params.intentId,
          current.version.toString(),
        ],
      );
      return await this.lockIntent(client, params.intentId);
    });
  }
}

// ============================================================================
// 4. Read-Only Crash Recovery & Observation Reconciliation
// ============================================================================

export interface EtcdAnchorObservation {
  readonly reachable: boolean;
  readonly clusterId?: string;
  readonly etcdClusterId?: string;
  readonly epochId?: string;
  readonly epochHeight?: number;
  readonly modRevision?: string;
}

export interface PgRaftObservation {
  readonly epochId: string;
  readonly etcdClusterId: string | null;
  readonly lastAppliedIndex: string;
  readonly lastAppliedEtcdRevision: string;
}

export interface ExternalCheckpointObservation {
  readonly reachable: boolean;
  readonly checkpointDigest?: string | null;
  readonly minEpochId?: string;
  readonly minEpochHeight?: number;
}

export type ReconciliationOutcome = "NOT_STARTED" | "COMPLETED_VERIFIED" | "AMBIGUOUS" | "FAILED";

export interface RecoveryReconciliationResult {
  readonly outcome: ReconciliationOutcome;
  readonly intentStatus: RecoveryIntentStatus;
  readonly nextStep:
    | "AWAIT_APPROVAL"
    | "READY_FOR_ETCD_SEED"
    | "RECORD_ETCD_SEEDED"
    | "RECORD_PG_PROJECTED"
    | "RECORD_CHECKPOINT_ADVANCED"
    | "COMPLETE_INTENT"
    | "NONE"
    | "OPERATOR_INTERVENTION_REQUIRED";
  readonly reason: string;
}

function verifyEtcdObservationMatchesIntent(
  p: SignedRecoveryIntentProposalV1,
  etcdObservation: EtcdAnchorObservation | undefined,
  intentStatus: RecoveryIntentStatus,
): RecoveryReconciliationResult | null {
  if (!etcdObservation || !etcdObservation.reachable) {
    return {
      outcome: "AMBIGUOUS",
      intentStatus,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: `Cannot verify ${intentStatus} state while etcd observation is unavailable`,
    };
  }
  if (
    !etcdObservation.epochId ||
    etcdObservation.clusterId !== p.clusterId ||
    etcdObservation.etcdClusterId !== p.expectedEtcdClusterId ||
    etcdObservation.epochId !== p.targetEpochId ||
    etcdObservation.epochHeight !== p.targetEpochHeight
  ) {
    return {
      outcome: "FAILED",
      intentStatus,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: `Observed etcd anchor does not match recorded ${intentStatus} intent`,
    };
  }
  return null;
}

function verifyPgObservationMatchesIntent(
  p: SignedRecoveryIntentProposalV1,
  pgObservation: PgRaftObservation | null | undefined,
  intentStatus: RecoveryIntentStatus,
): RecoveryReconciliationResult | null {
  if (pgObservation === undefined) {
    return {
      outcome: "AMBIGUOUS",
      intentStatus,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: `Cannot verify ${intentStatus} state while PostgreSQL observation is unavailable`,
    };
  }
  if (
    !pgObservation ||
    pgObservation.epochId !== p.targetEpochId ||
    pgObservation.etcdClusterId !== p.expectedEtcdClusterId ||
    BigInt(pgObservation.lastAppliedIndex) < 1n
  ) {
    return {
      outcome: "FAILED",
      intentStatus,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: `Observed PostgreSQL raft state does not match recorded ${intentStatus} intent`,
    };
  }
  return null;
}

/**
 * Pure read-only crash reconciliation: never infers success from intent status alone
 * and never mutates etcd, PostgreSQL, or external checkpoints.
 */
export function reconcileRecoveryIntent(params: {
  intent: PersistedRecoveryIntentRecord;
  etcdObservation?: EtcdAnchorObservation;
  pgObservation?: PgRaftObservation | null;
  checkpointObservation?: ExternalCheckpointObservation;
}): RecoveryReconciliationResult {
  const { intent, etcdObservation, pgObservation, checkpointObservation } = params;
  const p = intent.proposal;

  if (intent.status === "ABORTED") {
    if (!intent.abort) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "ABORTED intent is missing durable abort evidence",
      };
    }
    if (
      intent.etcdSeededEvidence ||
      intent.pgProjectedEvidence ||
      intent.checkpointAdvancedEvidence ||
      intent.terminalAuditDigest
    ) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "ABORTED intent unexpectedly contains post-seeding phase evidence",
      };
    }
    if (etcdObservation?.reachable && etcdObservation.epochId === p.targetEpochId) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "ABORTED intent conflicts with live etcd target epoch anchor",
      };
    }
    if (pgObservation && pgObservation.epochId === p.targetEpochId) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "ABORTED intent conflicts with PostgreSQL target epoch projection",
      };
    }
    if (checkpointObservation?.reachable && checkpointObservation.minEpochId === p.targetEpochId) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "ABORTED intent conflicts with external checkpoint target epoch",
      };
    }
    return {
      outcome: "COMPLETED_VERIFIED",
      intentStatus: intent.status,
      nextStep: "NONE",
      reason: "Recovery intent was explicitly aborted prior to etcd seeding",
    };
  }

  if (intent.status === "PROPOSED") {
    return {
      outcome: "NOT_STARTED",
      intentStatus: intent.status,
      nextStep: "AWAIT_APPROVAL",
      reason: "Recovery intent is PROPOSED and awaiting second-operator cryptographic approval",
    };
  }

  if (intent.status === "APPROVED") {
    if (!etcdObservation || !etcdObservation.reachable) {
      return {
        outcome: "AMBIGUOUS",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "Cannot determine whether etcd seeding occurred while etcd observation is unavailable",
      };
    }
    if (!etcdObservation.epochId) {
      return {
        outcome: "NOT_STARTED",
        intentStatus: intent.status,
        nextStep: "READY_FOR_ETCD_SEED",
        reason: "Target etcd anchor is absent; seeding has not started",
      };
    }
    if (
      etcdObservation.clusterId === p.clusterId &&
      etcdObservation.etcdClusterId === p.expectedEtcdClusterId &&
      etcdObservation.epochId === p.targetEpochId &&
      etcdObservation.epochHeight === p.targetEpochHeight
    ) {
      return {
        outcome: "AMBIGUOUS",
        intentStatus: intent.status,
        nextStep: "RECORD_ETCD_SEEDED",
        reason: "Target etcd anchor already matches intent target epoch; verify & record ETCD_SEEDED evidence",
      };
    }
    return {
      outcome: "FAILED",
      intentStatus: intent.status,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: "Observed etcd anchor conflicts with approved recovery intent",
    };
  }

  if (intent.status === "ETCD_SEEDED") {
    if (!intent.etcdSeededEvidence) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "Intent in ETCD_SEEDED lacks durable etcdSeededEvidence",
      };
    }
    try {
      validateEtcdSeededEvidence(intent, intent.etcdSeededEvidence);
    } catch (err) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: err instanceof Error ? err.message : "Invalid etcdSeededEvidence",
      };
    }
    const etcdCheck = verifyEtcdObservationMatchesIntent(p, etcdObservation, intent.status);
    if (etcdCheck) return etcdCheck;

    if (pgObservation === undefined) {
      return {
        outcome: "AMBIGUOUS",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "PostgreSQL observation unavailable for ETCD_SEEDED reconciliation",
      };
    }
    if (
      pgObservation &&
      pgObservation.epochId === p.targetEpochId &&
      pgObservation.etcdClusterId === p.expectedEtcdClusterId &&
      BigInt(pgObservation.lastAppliedIndex) >= 1n
    ) {
      return {
        outcome: "AMBIGUOUS",
        intentStatus: intent.status,
        nextStep: "RECORD_PG_PROJECTED",
        reason: "PostgreSQL target epoch is already projected; record PG_PROJECTED evidence",
      };
    }
    if (pgObservation && pgObservation.epochId === p.targetEpochId) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "Observed PostgreSQL target epoch has mismatched etcdClusterId or lastAppliedIndex",
      };
    }
    return {
      outcome: "NOT_STARTED",
      intentStatus: intent.status,
      nextStep: "RECORD_PG_PROJECTED",
      reason: "etcd seeding verified; awaiting PostgreSQL target epoch projection",
    };
  }

  if (intent.status === "PG_PROJECTED") {
    if (!intent.etcdSeededEvidence || !intent.pgProjectedEvidence) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "Intent in PG_PROJECTED lacks durable etcdSeededEvidence or pgProjectedEvidence",
      };
    }
    try {
      validateEtcdSeededEvidence(intent, intent.etcdSeededEvidence);
      validatePgProjectedEvidence(intent, intent.pgProjectedEvidence);
    } catch (err) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: err instanceof Error ? err.message : "Invalid PG_PROJECTED phase evidence",
      };
    }
    const etcdCheck = verifyEtcdObservationMatchesIntent(p, etcdObservation, intent.status);
    if (etcdCheck) return etcdCheck;
    const pgCheck = verifyPgObservationMatchesIntent(p, pgObservation, intent.status);
    if (pgCheck) return pgCheck;

    if (!checkpointObservation || !checkpointObservation.reachable) {
      return {
        outcome: "AMBIGUOUS",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "External checkpoint observation unavailable after PG projection",
      };
    }
    if (
      checkpointObservation.minEpochId === p.targetEpochId &&
      checkpointObservation.minEpochHeight === p.targetEpochHeight
    ) {
      return {
        outcome: "AMBIGUOUS",
        intentStatus: intent.status,
        nextStep: "RECORD_CHECKPOINT_ADVANCED",
        reason: "External checkpoint already reflects target epoch; record CHECKPOINT_ADVANCED evidence",
      };
    }
    if (
      checkpointObservation.minEpochId === p.targetEpochId ||
      (checkpointObservation.minEpochHeight !== undefined &&
        BigInt(checkpointObservation.minEpochHeight) > BigInt(p.targetEpochHeight))
    ) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "External checkpoint observation conflicts with PG_PROJECTED recovery intent",
      };
    }
    return {
      outcome: "NOT_STARTED",
      intentStatus: intent.status,
      nextStep: "RECORD_CHECKPOINT_ADVANCED",
      reason: "PostgreSQL projection verified; awaiting external checkpoint advancement",
    };
  }

  if (intent.status === "CHECKPOINT_ADVANCED") {
    if (
      !intent.etcdSeededEvidence ||
      !intent.pgProjectedEvidence ||
      !intent.checkpointAdvancedEvidence
    ) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "Intent in CHECKPOINT_ADVANCED is missing required preceding evidence",
      };
    }
    try {
      validateEtcdSeededEvidence(intent, intent.etcdSeededEvidence);
      validatePgProjectedEvidence(intent, intent.pgProjectedEvidence);
      validateCheckpointAdvancedEvidence(intent, intent.checkpointAdvancedEvidence);
    } catch (err) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: err instanceof Error ? err.message : "Invalid CHECKPOINT_ADVANCED phase evidence",
      };
    }
    const etcdCheck = verifyEtcdObservationMatchesIntent(p, etcdObservation, intent.status);
    if (etcdCheck) return etcdCheck;
    const pgCheck = verifyPgObservationMatchesIntent(p, pgObservation, intent.status);
    if (pgCheck) return pgCheck;
    if (!checkpointObservation || !checkpointObservation.reachable) {
      return {
        outcome: "AMBIGUOUS",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "External checkpoint observation unavailable for CHECKPOINT_ADVANCED reconciliation",
      };
    }
    if (
      checkpointObservation.minEpochId !== p.targetEpochId ||
      checkpointObservation.minEpochHeight !== p.targetEpochHeight
    ) {
      return {
        outcome: "FAILED",
        intentStatus: intent.status,
        nextStep: "OPERATOR_INTERVENTION_REQUIRED",
        reason: "Observed external checkpoint does not match recorded CHECKPOINT_ADVANCED intent",
      };
    }
    return {
      outcome: "NOT_STARTED",
      intentStatus: intent.status,
      nextStep: "COMPLETE_INTENT",
      reason: "All phase evidence and live observations verified; ready for terminal COMPLETED transition",
    };
  }

  // COMPLETED
  if (
    !intent.approval ||
    !intent.etcdSeededEvidence ||
    !intent.pgProjectedEvidence ||
    !intent.checkpointAdvancedEvidence ||
    !intent.terminalAuditDigest
  ) {
    return {
      outcome: "FAILED",
      intentStatus: intent.status,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: "COMPLETED intent is missing required audit or phase evidence",
    };
  }
  try {
    validateEtcdSeededEvidence(intent, intent.etcdSeededEvidence);
    validatePgProjectedEvidence(intent, intent.pgProjectedEvidence);
    validateCheckpointAdvancedEvidence(intent, intent.checkpointAdvancedEvidence);
  } catch (err) {
    return {
      outcome: "FAILED",
      intentStatus: intent.status,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: err instanceof Error ? err.message : "Invalid COMPLETED phase evidence",
    };
  }
  const expectedAuditDigest = sha256Hex(
    JSON.stringify([
      "W3U_RECOVERY_TERMINAL_AUDIT_V1",
      p.intentId,
      p.proposalDigest,
      intent.approval.approvalDigest,
      intent.etcdSeededEvidence.etcdTxnRevision,
      intent.pgProjectedEvidence.projectedChainHeadHash,
      intent.checkpointAdvancedEvidence.newCheckpointDigest,
    ]),
  );
  if (intent.terminalAuditDigest !== expectedAuditDigest) {
    return {
      outcome: "FAILED",
      intentStatus: intent.status,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: "COMPLETED intent terminalAuditDigest does not match recomputed digest",
    };
  }
  const etcdCheck = verifyEtcdObservationMatchesIntent(p, etcdObservation, intent.status);
  if (etcdCheck) return etcdCheck;
  const pgCheck = verifyPgObservationMatchesIntent(p, pgObservation, intent.status);
  if (pgCheck) return pgCheck;
  if (!checkpointObservation || !checkpointObservation.reachable) {
    return {
      outcome: "AMBIGUOUS",
      intentStatus: intent.status,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: "External checkpoint observation unavailable for COMPLETED reconciliation",
    };
  }
  if (
    checkpointObservation.minEpochId !== p.targetEpochId ||
    checkpointObservation.minEpochHeight !== p.targetEpochHeight
  ) {
    return {
      outcome: "FAILED",
      intentStatus: intent.status,
      nextStep: "OPERATOR_INTERVENTION_REQUIRED",
      reason: "Observed external checkpoint does not match COMPLETED recovery intent",
    };
  }
  return {
    outcome: "COMPLETED_VERIFIED",
    intentStatus: intent.status,
    nextStep: "NONE",
    reason: "Recovery intent completed with all verified evidence, terminal audit digest, and live observations",
  };
}
