/**
 * Web3User Permission Lab — BLK-05 Phase 4C
 * Signed Snapshot Manifest V1, Epoch Trust Bundle, External Monotonicity Checkpoint,
 * and Checkpoint-to-Manifest Descendant Bridge.
 */

import { createHash, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import {
  ConsensusStateMachine,
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  verifyEd25519HexSignature,
  verifyEpochAdvanceRotationAuth,
  verifyEpochInitializeBootstrapAuth,
} from "./state-machine.js";
import type {
  BootstrapTrustedKeyEntry,
  CommittedConsensusEntry,
  EpochAdvancePayload,
  EpochInitializePayload,
} from "./state-machine-types.js";
import type { WitnessSigner } from "./signing.js";

const HEX64_REGEX = /^[0-9a-f]{64}$/;
const HEX128_REGEX = /^[0-9a-f]{128}$/;

function sha256Hex(buf: Buffer | string): string {
  return createHash("sha256").update(buf).digest("hex").toLowerCase();
}

function encodeField(name: string, value: string): string {
  const buf = Buffer.from(value, "utf8");
  return `${name}:${buf.byteLength}:${value}\n`;
}

function assertNonEmptyNfc(val: unknown, label: string): string {
  if (typeof val !== "string") {
    throw new SnapshotManifestError(`${label} must be a string`, "INVALID_MANIFEST_FIELD");
  }
  const norm = val.normalize("NFC");
  if (norm !== val || norm.trim().length === 0) {
    throw new SnapshotManifestError(`${label} must be non-empty NFC-normalized string`, "NONCANONICAL_MANIFEST");
  }
  return norm;
}

function assertSafeNonNegInt(val: unknown, label: string): number {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 0) {
    throw new SnapshotManifestError(`${label} must be a non-negative safe integer`, "INVALID_MANIFEST_FIELD");
  }
  return val;
}

function assertUintString(val: unknown, label: string, minValue = 0n): string {
  if (typeof val !== "string" || !/^(0|[1-9]\d*)$/.test(val)) {
    throw new SnapshotManifestError(`${label} must be a canonical decimal uint string`, "NONCANONICAL_MANIFEST");
  }
  const b = BigInt(val);
  if (b < minValue || b > 18446744073709551615n) {
    throw new SnapshotManifestError(`${label} out of uint64 bounds`, "INVALID_MANIFEST_FIELD");
  }
  return val;
}

export class SnapshotManifestError extends Error {
  public readonly code: string;
  constructor(message: string, code = "SNAPSHOT_MANIFEST_ERROR") {
    super(message);
    this.name = "SnapshotManifestError";
    this.code = code;
  }
}

// ============================================================================
// 1. Quarantined Ticket Recovery Record & Signed Snapshot Manifest V1
// ============================================================================

export interface QuarantinedTicketRecoveryRecord {
  readonly ticketId: string;
  readonly clusterId: string;
  readonly epochId: string;
  readonly windowId: string | null;
  readonly requestedAmount: string;
  readonly appLogIndex: string;
  readonly consensusEntryHash: string;
  readonly postApplicationChainHeadHash: string;
  readonly quarantineReason: string;
  readonly evidenceStatus: "NO_OUTBOX_EVIDENCE" | "ARCHIVED_RECEIPT_PENDING" | "COMMITTED_VIA_ARCHIVE" | "RELEASED_AFTER_AUDIT";
}

export interface UnsignedSnapshotManifestV1 {
  readonly manifestVersion: 1;
  readonly clusterId: string;
  readonly epochId: string;
  readonly epochHeight: number;
  readonly snapshotId: string;
  readonly snapshotIndex: string;
  readonly etcdRevision: string;
  readonly subIndex: number;
  readonly consensusEntryHash: string;
  readonly snapshotStateChainHeadHash: string;
  readonly snapshotObjectKey: string;
  readonly storageBackend: "posix_fs" | "s3";
  readonly snapshotEnvelopeVersion: 3;
  readonly canonicalizationVersion: 1 | 2;
  readonly snapshotSha256Hex: string;
  readonly snapshotByteSize: number;
  readonly epochTrustChainDigest: string;
  readonly previousManifestSha256Hex: string;
  readonly quarantinedTickets: ReadonlyArray<QuarantinedTicketRecoveryRecord>;
  readonly signerWitnessId: string;
  readonly signerKeyFingerprint: string;
  readonly signingGeneration: number;
  readonly createdAtSeconds: number;
}

export interface SignedSnapshotManifestV1 extends UnsignedSnapshotManifestV1 {
  readonly signatureAlgorithm: "ed25519";
  readonly signatureHex: string;
}

export function serializeUnsignedManifestPreimage(m: UnsignedSnapshotManifestV1): string {
  const normalizedQuarantine = m.quarantinedTickets.map((q) => ({
    ticketId: assertNonEmptyNfc(q.ticketId, "quarantinedTickets.ticketId"),
    clusterId: assertNonEmptyNfc(q.clusterId, "quarantinedTickets.clusterId"),
    epochId: assertNonEmptyNfc(q.epochId, "quarantinedTickets.epochId"),
    windowId: q.windowId === null ? null : assertNonEmptyNfc(q.windowId, "quarantinedTickets.windowId"),
    requestedAmount: assertUintString(q.requestedAmount, "quarantinedTickets.requestedAmount", 0n),
    appLogIndex: assertUintString(q.appLogIndex, "quarantinedTickets.appLogIndex", 1n),
    consensusEntryHash: q.consensusEntryHash,
    postApplicationChainHeadHash: q.postApplicationChainHeadHash,
    quarantineReason: assertNonEmptyNfc(q.quarantineReason, "quarantinedTickets.quarantineReason"),
    evidenceStatus: q.evidenceStatus,
  }));

  return [
    "web3user-snapshot-manifest-v1\n",
    encodeField("manifestVersion", String(m.manifestVersion)),
    encodeField("clusterId", assertNonEmptyNfc(m.clusterId, "clusterId")),
    encodeField("epochId", assertNonEmptyNfc(m.epochId, "epochId")),
    encodeField("epochHeight", String(assertSafeNonNegInt(m.epochHeight, "epochHeight"))),
    encodeField("snapshotId", assertNonEmptyNfc(m.snapshotId, "snapshotId")),
    encodeField("snapshotIndex", assertUintString(m.snapshotIndex, "snapshotIndex", 1n)),
    encodeField("etcdRevision", assertUintString(m.etcdRevision, "etcdRevision", 0n)),
    encodeField("subIndex", String(assertSafeNonNegInt(m.subIndex, "subIndex"))),
    encodeField("consensusEntryHash", m.consensusEntryHash),
    encodeField("snapshotStateChainHeadHash", m.snapshotStateChainHeadHash),
    encodeField("snapshotObjectKey", assertNonEmptyNfc(m.snapshotObjectKey, "snapshotObjectKey")),
    encodeField("storageBackend", m.storageBackend),
    encodeField("snapshotEnvelopeVersion", String(m.snapshotEnvelopeVersion)),
    encodeField("canonicalizationVersion", String(m.canonicalizationVersion)),
    encodeField("snapshotSha256Hex", m.snapshotSha256Hex),
    encodeField("snapshotByteSize", String(assertSafeNonNegInt(m.snapshotByteSize, "snapshotByteSize"))),
    encodeField("epochTrustChainDigest", m.epochTrustChainDigest),
    encodeField("previousManifestSha256Hex", m.previousManifestSha256Hex),
    encodeField("quarantinedTickets", JSON.stringify(normalizedQuarantine)),
    encodeField("signerWitnessId", assertNonEmptyNfc(m.signerWitnessId, "signerWitnessId")),
    encodeField("signerKeyFingerprint", m.signerKeyFingerprint),
    encodeField("signingGeneration", String(assertSafeNonNegInt(m.signingGeneration, "signingGeneration"))),
    encodeField("createdAtSeconds", String(assertSafeNonNegInt(m.createdAtSeconds, "createdAtSeconds"))),
  ].join("");
}

/**
 * Deterministic canonical JSON serialization with fixed property order and zero extra whitespace.
 */
export function serializeCanonicalManifestFile(m: SignedSnapshotManifestV1): Buffer {
  const ordered: SignedSnapshotManifestV1 = {
    manifestVersion: m.manifestVersion,
    clusterId: m.clusterId,
    epochId: m.epochId,
    epochHeight: m.epochHeight,
    snapshotId: m.snapshotId,
    snapshotIndex: m.snapshotIndex,
    etcdRevision: m.etcdRevision,
    subIndex: m.subIndex,
    consensusEntryHash: m.consensusEntryHash,
    snapshotStateChainHeadHash: m.snapshotStateChainHeadHash,
    snapshotObjectKey: m.snapshotObjectKey,
    storageBackend: m.storageBackend,
    snapshotEnvelopeVersion: m.snapshotEnvelopeVersion,
    canonicalizationVersion: m.canonicalizationVersion,
    snapshotSha256Hex: m.snapshotSha256Hex,
    snapshotByteSize: m.snapshotByteSize,
    epochTrustChainDigest: m.epochTrustChainDigest,
    previousManifestSha256Hex: m.previousManifestSha256Hex,
    quarantinedTickets: m.quarantinedTickets.map((q) => ({
      ticketId: q.ticketId,
      clusterId: q.clusterId,
      epochId: q.epochId,
      windowId: q.windowId,
      requestedAmount: q.requestedAmount,
      appLogIndex: q.appLogIndex,
      consensusEntryHash: q.consensusEntryHash,
      postApplicationChainHeadHash: q.postApplicationChainHeadHash,
      quarantineReason: q.quarantineReason,
      evidenceStatus: q.evidenceStatus,
    })),
    signerWitnessId: m.signerWitnessId,
    signerKeyFingerprint: m.signerKeyFingerprint,
    signingGeneration: m.signingGeneration,
    createdAtSeconds: m.createdAtSeconds,
    signatureAlgorithm: m.signatureAlgorithm,
    signatureHex: m.signatureHex,
  };
  return Buffer.from(JSON.stringify(ordered), "utf8");
}

export function computeManifestDigest(rawBytes: Buffer): string {
  return sha256Hex(rawBytes);
}

export function buildContentAddressedManifestKey(
  clusterId: string,
  epochId: string,
  snapshotIndex: bigint,
  manifestSha256Hex: string,
): string {
  if (!HEX64_REGEX.test(manifestSha256Hex)) {
    throw new SnapshotManifestError("manifestSha256Hex must be 64-char lowercase hex", "INVALID_MANIFEST_DIGEST");
  }
  const paddedIdx = snapshotIndex.toString(10).padStart(20, "0");
  return `manifests/${clusterId}/${epochId}/${paddedIdx}-${manifestSha256Hex}.manifest.json`;
}

export function parseAndValidateCanonicalManifestFile(
  rawBytes: Buffer,
  expectedDigest?: string,
): { manifest: SignedSnapshotManifestV1; manifestSha256Hex: string } {
  if (!Buffer.isBuffer(rawBytes) || rawBytes.byteLength === 0) {
    throw new SnapshotManifestError("Manifest file is empty", "EMPTY_MANIFEST");
  }
  const actualDigest = computeManifestDigest(rawBytes);
  if (expectedDigest !== undefined && actualDigest !== expectedDigest) {
    throw new SnapshotManifestError(
      `Manifest digest mismatch: expected '${expectedDigest}', got '${actualDigest}'`,
      "MANIFEST_DIGEST_MISMATCH",
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBytes.toString("utf8"));
  } catch {
    throw new SnapshotManifestError("Malformed manifest JSON", "MALFORMED_MANIFEST_JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new SnapshotManifestError("Manifest must be a JSON object", "NONCANONICAL_MANIFEST");
  }
  const m = parsed as Partial<SignedSnapshotManifestV1>;
  if (
    m.manifestVersion !== 1 ||
    m.snapshotEnvelopeVersion !== 3 ||
    (m.canonicalizationVersion !== 1 && m.canonicalizationVersion !== 2) ||
    (m.storageBackend !== "posix_fs" && m.storageBackend !== "s3") ||
    m.signatureAlgorithm !== "ed25519" ||
    !HEX64_REGEX.test(m.consensusEntryHash ?? "") ||
    !HEX64_REGEX.test(m.snapshotStateChainHeadHash ?? "") ||
    !HEX64_REGEX.test(m.snapshotSha256Hex ?? "") ||
    !HEX64_REGEX.test(m.epochTrustChainDigest ?? "") ||
    (m.previousManifestSha256Hex !== "" && !HEX64_REGEX.test(m.previousManifestSha256Hex ?? "")) ||
    !HEX64_REGEX.test(m.signerKeyFingerprint ?? "") ||
    !HEX128_REGEX.test(m.signatureHex ?? "") ||
    !Array.isArray(m.quarantinedTickets)
  ) {
    throw new SnapshotManifestError("Invalid manifest schema or hex fields", "INVALID_MANIFEST_SCHEMA");
  }

  // Validate canonical unsigned preimage field constraints
  serializeUnsignedManifestPreimage(m as UnsignedSnapshotManifestV1);

  // Enforce strict canonical JSON byte-for-byte equality (rejects extra keys, whitespace, or reordered properties)
  const recanonicalized = serializeCanonicalManifestFile(m as SignedSnapshotManifestV1);
  if (!recanonicalized.equals(rawBytes)) {
    throw new SnapshotManifestError(
      "Manifest bytes are noncanonical (property order, whitespace, or unknown fields differ)",
      "NONCANONICAL_MANIFEST",
    );
  }

  return { manifest: m as SignedSnapshotManifestV1, manifestSha256Hex: actualDigest };
}

export async function signSnapshotManifestV1(
  unsigned: UnsignedSnapshotManifestV1,
  signer: WitnessSigner,
): Promise<{ manifest: SignedSnapshotManifestV1; rawBytes: Buffer; manifestSha256Hex: string }> {
  const preimage = serializeUnsignedManifestPreimage(unsigned);
  let sigHex: string;
  if (typeof signer.signManifest === "function") {
    const res = await signer.signManifest(preimage);
    sigHex = res.signatureHex;
  } else {
    const res = await signer.signReceipt(preimage, Math.max(1, unsigned.signingGeneration));
    sigHex = res.signatureHex;
  }
  const signed: SignedSnapshotManifestV1 = {
    ...unsigned,
    signatureAlgorithm: "ed25519",
    signatureHex: sigHex.toLowerCase(),
  };
  const rawBytes = serializeCanonicalManifestFile(signed);
  return {
    manifest: signed,
    rawBytes,
    manifestSha256Hex: computeManifestDigest(rawBytes),
  };
}

// ============================================================================
// 2. Epoch Trust Bundle Verification (PG-Independent)
// ============================================================================

export interface AuthorizedEpochKey {
  readonly epochId: string;
  readonly epochHeight: number;
  readonly witnessId: string;
  readonly publicKeyHex: string;
  readonly keyFingerprint: string;
  readonly bootstrapTrustDigest: string;
  readonly activatedAtSeconds: number;
  readonly sourceLogIndex: bigint;
}

export interface EpochTrustBundle {
  readonly clusterId: string;
  readonly bootstrapTrustDigest: string;
  readonly epochInitializes: ReadonlyArray<{
    readonly appLogIndex: string;
    readonly payload: EpochInitializePayload;
  }>;
  readonly epochAdvances: ReadonlyArray<{
    readonly appLogIndex: string;
    readonly payload: EpochAdvancePayload;
  }>;
}

export function verifyEpochTrustBundle(params: {
  bundle: EpochTrustBundle;
  bootstrapTrustedKeys: ReadonlyArray<BootstrapTrustedKeyEntry>;
  revokedKeyFingerprints?: ReadonlySet<string>;
}): Map<string, AuthorizedEpochKey> {
  const { bundle, bootstrapTrustedKeys, revokedKeyFingerprints } = params;
  if (!bootstrapTrustedKeys || bootstrapTrustedKeys.length === 0) {
    throw new SnapshotManifestError("Bootstrap trusted keys are required", "MISSING_BOOTSTRAP_TRUST");
  }
  const localDigest = computeBootstrapTrustDigest(bundle.clusterId, bootstrapTrustedKeys);
  if (bundle.bootstrapTrustDigest.toLowerCase() !== localDigest.toLowerCase()) {
    throw new SnapshotManifestError(
      `EpochTrustBundle bootstrapTrustDigest mismatch: expected '${localDigest}', got '${bundle.bootstrapTrustDigest}'`,
      "TRUST_ROOT_DIGEST_MISMATCH",
    );
  }

  const authorized = new Map<string, AuthorizedEpochKey>();
  for (const init of bundle.epochInitializes) {
    verifyEpochInitializeBootstrapAuth(bundle.clusterId, init.payload, bootstrapTrustedKeys);
    const fp = init.payload.issuerKeyFingerprint!.trim().toLowerCase();
    if (revokedKeyFingerprints?.has(fp)) {
      throw new SnapshotManifestError(`Bootstrap epoch key '${fp}' is revoked`, "REVOKED_SIGNING_KEY");
    }
    authorized.set(init.payload.epochId, {
      epochId: init.payload.epochId,
      epochHeight: init.payload.epochHeight,
      witnessId: init.payload.issuerWitnessId!,
      publicKeyHex: init.payload.issuerPublicKey!.trim().toLowerCase(),
      keyFingerprint: fp,
      bootstrapTrustDigest: localDigest,
      activatedAtSeconds: init.payload.createdSeconds,
      sourceLogIndex: BigInt(init.appLogIndex),
    });
  }

  for (const adv of bundle.epochAdvances) {
    const prior = authorized.get(adv.payload.fromEpochId);
    if (!prior) {
      throw new SnapshotManifestError(
        `EPOCH_ADVANCE references unknown prior epoch '${adv.payload.fromEpochId}'`,
        "UNKNOWN_PRIOR_EPOCH",
      );
    }
    if (adv.payload.newHeight !== prior.epochHeight + 1) {
      throw new SnapshotManifestError(
        `EPOCH_ADVANCE height mismatch: expected ${prior.epochHeight + 1}, got ${adv.payload.newHeight}`,
        "EPOCH_HEIGHT_MISMATCH",
      );
    }
    const hasAnyRotationField =
      adv.payload.issuerPublicKey !== undefined ||
      adv.payload.issuerKeyFingerprint !== undefined ||
      adv.payload.issuerWitnessId !== undefined ||
      adv.payload.rotationSignatureHex !== undefined;
    if (hasAnyRotationField) {
      if (
        !adv.payload.issuerPublicKey ||
        !adv.payload.issuerKeyFingerprint ||
        !adv.payload.issuerWitnessId ||
        !adv.payload.rotationSignatureHex
      ) {
        throw new SnapshotManifestError(
          `Incomplete EPOCH_ADVANCE key rotation fields for transition '${adv.payload.fromEpochId}' -> '${adv.payload.toEpochId}'`,
          "INCOMPLETE_ROTATION_FIELDS",
        );
      }
      verifyEpochAdvanceRotationAuth(bundle.clusterId, adv.payload, prior.publicKeyHex);
      const fp = adv.payload.issuerKeyFingerprint.trim().toLowerCase();
      if (revokedKeyFingerprints?.has(fp)) {
        throw new SnapshotManifestError(`Rotated epoch key '${fp}' is revoked`, "REVOKED_SIGNING_KEY");
      }
      authorized.set(adv.payload.toEpochId, {
        epochId: adv.payload.toEpochId,
        epochHeight: adv.payload.newHeight,
        witnessId: adv.payload.issuerWitnessId,
        publicKeyHex: adv.payload.issuerPublicKey.trim().toLowerCase(),
        keyFingerprint: fp,
        bootstrapTrustDigest: localDigest,
        activatedAtSeconds: adv.payload.advancedAtSeconds ?? prior.activatedAtSeconds,
        sourceLogIndex: BigInt(adv.appLogIndex),
      });
    } else {
      authorized.set(adv.payload.toEpochId, {
        ...prior,
        epochId: adv.payload.toEpochId,
        epochHeight: adv.payload.newHeight,
        sourceLogIndex: BigInt(adv.appLogIndex),
      });
    }
  }

  return authorized;
}

export function verifySignedManifestAgainstTrust(params: {
  manifest: SignedSnapshotManifestV1;
  authorizedKeys: ReadonlyMap<string, AuthorizedEpochKey>;
  revokedKeyFingerprints?: ReadonlySet<string>;
}): void {
  const { manifest, authorizedKeys, revokedKeyFingerprints } = params;
  const authKey = authorizedKeys.get(manifest.epochId);
  if (!authKey) {
    throw new SnapshotManifestError(
      `No authorized signing key for epoch '${manifest.epochId}'`,
      "UNAUTHORIZED_MANIFEST_EPOCH",
    );
  }
  const fp = manifest.signerKeyFingerprint.toLowerCase();
  if (revokedKeyFingerprints?.has(fp)) {
    throw new SnapshotManifestError(`Manifest signing key '${fp}' is revoked`, "REVOKED_SIGNING_KEY");
  }
  if (fp !== authKey.keyFingerprint.toLowerCase() || manifest.signerWitnessId !== authKey.witnessId) {
    throw new SnapshotManifestError(
      `Manifest signer (${manifest.signerWitnessId}, ${fp}) does not match authorized epoch key (${authKey.witnessId}, ${authKey.keyFingerprint})`,
      "UNAUTHORIZED_MANIFEST_SIGNER",
    );
  }
  if (manifest.epochHeight !== authKey.epochHeight) {
    throw new SnapshotManifestError(
      `Manifest epochHeight (${manifest.epochHeight}) disagrees with epoch trust (${authKey.epochHeight})`,
      "EPOCH_HEIGHT_MISMATCH",
    );
  }
  const preimage = serializeUnsignedManifestPreimage(manifest);
  if (!verifyEd25519HexSignature(preimage, manifest.signatureHex, authKey.publicKeyHex)) {
    throw new SnapshotManifestError(
      `Invalid Ed25519 signature on manifest '${manifest.snapshotId}'`,
      "INVALID_MANIFEST_SIGNATURE",
    );
  }
}

// ============================================================================
// 3. External Monotonicity Checkpoint & Bridge Attestation
// ============================================================================

export interface ExternalMonotonicityCheckpointV1 {
  readonly checkpointVersion: 1;
  readonly clusterId: string;
  readonly minEpochId: string;
  readonly minEpochHeight: number;
  readonly minAppLogIndex: string;
  readonly minChainHeadHash: string;
  readonly minConsensusEntryHash: string;
  readonly manifestDigest: string;
  readonly signerWitnessId: string;
  readonly signerKeyFingerprint: string;
  readonly signingGeneration: number;
  readonly issuedAtSeconds: number;
  readonly signatureAlgorithm: "ed25519";
  readonly signatureHex: string;
}

/**
 * Execution-provenance-independent immutable checkpoint result identity.
 */
export interface CheckpointResultIdentityV1 {
  readonly clusterId: string;
  readonly minEpochId: string;
  readonly minEpochHeight: number;
  readonly minAppLogIndex: string;
  readonly minChainHeadHash: string;
  readonly manifestDigest: string;
}

export interface ApprovedCheckpointIntentBinding {
  readonly clusterId: string;
  readonly targetEpochId: string;
  readonly targetEpochHeight: number;
  readonly proposedAppLogIndex: string;
  readonly proposedChainHeadHash: string;
  readonly recoveryManifestDigest: string | null;
}

export function extractCheckpointResultIdentity(
  cp: ExternalMonotonicityCheckpointV1,
): CheckpointResultIdentityV1 {
  return {
    clusterId: assertNonEmptyNfc(cp.clusterId, "clusterId"),
    minEpochId: assertNonEmptyNfc(cp.minEpochId, "minEpochId"),
    minEpochHeight: assertSafeNonNegInt(cp.minEpochHeight, "minEpochHeight"),
    minAppLogIndex: assertUintString(cp.minAppLogIndex, "minAppLogIndex", 1n),
    minChainHeadHash: cp.minChainHeadHash,
    manifestDigest: cp.manifestDigest,
  };
}

export function serializeCheckpointResultIdentityV1(id: CheckpointResultIdentityV1): string {
  if (!HEX64_REGEX.test(id.minChainHeadHash)) {
    throw new SnapshotManifestError("minChainHeadHash must be 64-char lowercase hex", "INVALID_MANIFEST_FIELD");
  }
  if (!HEX64_REGEX.test(id.manifestDigest)) {
    throw new SnapshotManifestError("manifestDigest must be 64-char lowercase hex", "INVALID_MANIFEST_FIELD");
  }
  return [
    "web3user-checkpoint-result-identity-v1\n",
    encodeField("clusterId", assertNonEmptyNfc(id.clusterId, "clusterId")),
    encodeField("minEpochId", assertNonEmptyNfc(id.minEpochId, "minEpochId")),
    encodeField("minEpochHeight", String(assertSafeNonNegInt(id.minEpochHeight, "minEpochHeight"))),
    encodeField("minAppLogIndex", assertUintString(id.minAppLogIndex, "minAppLogIndex", 1n)),
    encodeField("minChainHeadHash", id.minChainHeadHash),
    encodeField("manifestDigest", id.manifestDigest),
  ].join("");
}

export function computeCheckpointResultDigest(
  cpOrIdentity: ExternalMonotonicityCheckpointV1 | CheckpointResultIdentityV1,
): string {
  const id: CheckpointResultIdentityV1 =
    "checkpointVersion" in cpOrIdentity ? extractCheckpointResultIdentity(cpOrIdentity) : cpOrIdentity;
  return sha256Hex(serializeCheckpointResultIdentityV1(id));
}

export function computeSignedCheckpointObjectDigest(cp: ExternalMonotonicityCheckpointV1): string {
  if (cp.signatureAlgorithm !== "ed25519" || !HEX128_REGEX.test(cp.signatureHex.toLowerCase())) {
    throw new SnapshotManifestError("Malformed checkpoint signature metadata", "INVALID_CHECKPOINT_SIGNATURE");
  }
  return sha256Hex([
    "web3user-signed-checkpoint-object-v1\n",
    encodeField("preimage", serializeUnsignedCheckpointPreimage(cp)),
    encodeField("signatureAlgorithm", cp.signatureAlgorithm),
    encodeField("signatureHex", cp.signatureHex.toLowerCase()),
  ].join(""));
}

export interface UnsignedCheckpointReattestationV1 {
  readonly schemaVersion: 1;
  readonly purpose: "CHECKPOINT_REATTESTATION_V1";
  readonly clusterId: string;
  readonly intentId: string;
  readonly proposalDigest: string;
  readonly originalCheckpointObjectDigest: string;
  readonly checkpointResultDigest: string;
  readonly originalSignerKeyFingerprint: string;
  readonly reAttesterWitnessId: string;
  readonly reAttesterKeyFingerprint: string;
  readonly issuedAtSeconds: number;
}

export interface SignedCheckpointReattestationV1 extends UnsignedCheckpointReattestationV1 {
  readonly signatureAlgorithm: "ed25519";
  readonly signatureHex: string;
}

export function serializeCheckpointReattestationPreimage(att: UnsignedCheckpointReattestationV1): string {
  if (!att || typeof att !== "object") {
    throw new SnapshotManifestError("Checkpoint re-attestation must be an object", "INVALID_CHECKPOINT_REATTESTATION");
  }
  if (att.schemaVersion !== 1 || att.purpose !== "CHECKPOINT_REATTESTATION_V1") {
    throw new SnapshotManifestError(
      "Unsupported checkpoint re-attestation schemaVersion or purpose",
      "INVALID_CHECKPOINT_REATTESTATION",
    );
  }
  for (const [label, val] of [
    ["proposalDigest", att.proposalDigest],
    ["originalCheckpointObjectDigest", att.originalCheckpointObjectDigest],
    ["checkpointResultDigest", att.checkpointResultDigest],
    ["originalSignerKeyFingerprint", att.originalSignerKeyFingerprint],
    ["reAttesterKeyFingerprint", att.reAttesterKeyFingerprint],
  ] as const) {
    if (typeof val !== "string" || !HEX64_REGEX.test(val.toLowerCase())) {
      throw new SnapshotManifestError(`${label} must be 64-char hex`, "INVALID_CHECKPOINT_REATTESTATION");
    }
  }
  return [
    "web3user-checkpoint-reattestation-v1\n",
    encodeField("schemaVersion", "1"),
    encodeField("purpose", "CHECKPOINT_REATTESTATION_V1"),
    encodeField("clusterId", assertNonEmptyNfc(att.clusterId, "clusterId")),
    encodeField("intentId", assertNonEmptyNfc(att.intentId, "intentId")),
    encodeField("proposalDigest", att.proposalDigest.toLowerCase()),
    encodeField("originalCheckpointObjectDigest", att.originalCheckpointObjectDigest.toLowerCase()),
    encodeField("checkpointResultDigest", att.checkpointResultDigest.toLowerCase()),
    encodeField("originalSignerKeyFingerprint", att.originalSignerKeyFingerprint.toLowerCase()),
    encodeField("reAttesterWitnessId", assertNonEmptyNfc(att.reAttesterWitnessId, "reAttesterWitnessId")),
    encodeField("reAttesterKeyFingerprint", att.reAttesterKeyFingerprint.toLowerCase()),
    encodeField("issuedAtSeconds", String(assertSafeNonNegInt(att.issuedAtSeconds, "issuedAtSeconds"))),
  ].join("");
}

export async function signCheckpointReattestationV1(
  unsigned: UnsignedCheckpointReattestationV1,
  signer: WitnessSigner,
): Promise<SignedCheckpointReattestationV1> {
  const preimage = serializeCheckpointReattestationPreimage(unsigned);
  const sigHex = typeof signer.signManifest === "function"
    ? (await signer.signManifest(preimage)).signatureHex
    : (await signer.signReceipt(preimage, 1)).signatureHex;
  return {
    ...unsigned,
    signatureAlgorithm: "ed25519",
    signatureHex: sigHex.toLowerCase(),
  };
}

export function verifyCheckpointReattestationV1(params: {
  reAttestation: SignedCheckpointReattestationV1;
  originalCheckpoint: ExternalMonotonicityCheckpointV1;
  trustedKeys: ReadonlyArray<OperatorTrustedKeyEntry> | ReadonlyMap<string, AuthorizedEpochKey>;
  revokedKeyFingerprints?: ReadonlySet<string>;
  expectedIntentId?: string;
  expectedProposalDigest?: string;
}): void {
  const { reAttestation, originalCheckpoint, revokedKeyFingerprints } = params;
  const preimage = serializeCheckpointReattestationPreimage(reAttestation);
  if (reAttestation.signatureAlgorithm !== "ed25519" || !HEX128_REGEX.test(reAttestation.signatureHex.toLowerCase())) {
    throw new SnapshotManifestError("Invalid checkpoint re-attestation signature format", "INVALID_CHECKPOINT_REATTESTATION");
  }
  const origDigest = computeSignedCheckpointObjectDigest(originalCheckpoint);
  const resultDigest = computeCheckpointResultDigest(originalCheckpoint);
  if (
    reAttestation.clusterId !== originalCheckpoint.clusterId ||
    reAttestation.originalCheckpointObjectDigest.toLowerCase() !== origDigest ||
    reAttestation.checkpointResultDigest.toLowerCase() !== resultDigest ||
    reAttestation.originalSignerKeyFingerprint.toLowerCase() !== originalCheckpoint.signerKeyFingerprint.toLowerCase()
  ) {
    throw new SnapshotManifestError(
      "Checkpoint re-attestation does not match original checkpoint provenance or result identity",
      "CHECKPOINT_REATTESTATION_MISMATCH",
    );
  }
  if (params.expectedIntentId !== undefined && reAttestation.intentId !== params.expectedIntentId) {
    throw new SnapshotManifestError("Checkpoint re-attestation intentId mismatch", "CHECKPOINT_REATTESTATION_MISMATCH");
  }
  if (
    params.expectedProposalDigest !== undefined &&
    reAttestation.proposalDigest.toLowerCase() !== params.expectedProposalDigest.toLowerCase()
  ) {
    throw new SnapshotManifestError("Checkpoint re-attestation proposalDigest mismatch", "CHECKPOINT_REATTESTATION_MISMATCH");
  }

  const fp = reAttestation.reAttesterKeyFingerprint.toLowerCase();
  if (revokedKeyFingerprints) {
    for (const r of revokedKeyFingerprints) {
      if (r.toLowerCase() === fp) {
        throw new SnapshotManifestError(`Checkpoint re-attestation key '${fp}' is revoked`, "REVOKED_SIGNING_KEY");
      }
    }
  }

  let publicKeyHex: string | undefined;
  if (Array.isArray(params.trustedKeys)) {
    const validated = validateOperatorTrustedKeys(params.trustedKeys);
    const match = validated.find(
      (k) => k.operatorId === reAttestation.reAttesterWitnessId && k.keyFingerprint.toLowerCase() === fp,
    );
    publicKeyHex = match?.publicKeyHex;
  } else {
    const epochKey = (params.trustedKeys as ReadonlyMap<string, AuthorizedEpochKey>).get(originalCheckpoint.minEpochId);
    if (
      epochKey &&
      epochKey.witnessId === reAttestation.reAttesterWitnessId &&
      epochKey.keyFingerprint.toLowerCase() === fp
    ) {
      publicKeyHex = epochKey.publicKeyHex;
    }
  }
  if (!publicKeyHex) {
    throw new SnapshotManifestError(
      `Untrusted checkpoint re-attester '${reAttestation.reAttesterWitnessId}'`,
      "CHECKPOINT_KEY_UNVERIFIABLE",
    );
  }
  if (!verifyEd25519HexSignature(preimage, reAttestation.signatureHex, publicKeyHex)) {
    throw new SnapshotManifestError("Invalid checkpoint re-attestation Ed25519 signature", "INVALID_CHECKPOINT_REATTESTATION");
  }
}

export function serializeUnsignedCheckpointPreimage(
  cp: Omit<ExternalMonotonicityCheckpointV1, "signatureAlgorithm" | "signatureHex">,
): string {
  return [
    "web3user-monotonicity-checkpoint-v1\n",
    encodeField("checkpointVersion", String(cp.checkpointVersion)),
    encodeField("clusterId", assertNonEmptyNfc(cp.clusterId, "clusterId")),
    encodeField("minEpochId", assertNonEmptyNfc(cp.minEpochId, "minEpochId")),
    encodeField("minEpochHeight", String(assertSafeNonNegInt(cp.minEpochHeight, "minEpochHeight"))),
    encodeField("minAppLogIndex", assertUintString(cp.minAppLogIndex, "minAppLogIndex", 1n)),
    encodeField("minChainHeadHash", cp.minChainHeadHash),
    encodeField("minConsensusEntryHash", cp.minConsensusEntryHash),
    encodeField("manifestDigest", cp.manifestDigest),
    encodeField("signerWitnessId", assertNonEmptyNfc(cp.signerWitnessId, "signerWitnessId")),
    encodeField("signerKeyFingerprint", cp.signerKeyFingerprint),
    encodeField("signingGeneration", String(assertSafeNonNegInt(cp.signingGeneration, "signingGeneration"))),
    encodeField("issuedAtSeconds", String(assertSafeNonNegInt(cp.issuedAtSeconds, "issuedAtSeconds"))),
  ].join("");
}

export async function signExternalCheckpointV1(
  unsigned: Omit<ExternalMonotonicityCheckpointV1, "signatureAlgorithm" | "signatureHex">,
  signer: WitnessSigner,
): Promise<ExternalMonotonicityCheckpointV1> {
  const preimage = serializeUnsignedCheckpointPreimage(unsigned);
  const sigHex = typeof signer.signManifest === "function"
    ? (await signer.signManifest(preimage)).signatureHex
    : (await signer.signReceipt(preimage, Math.max(1, unsigned.signingGeneration))).signatureHex;
  return {
    ...unsigned,
    signatureAlgorithm: "ed25519",
    signatureHex: sigHex.toLowerCase(),
  };
}

export function verifyExternalCheckpointSignature(params: {
  checkpoint: ExternalMonotonicityCheckpointV1;
  authorizedKeys: ReadonlyMap<string, AuthorizedEpochKey>;
  revokedKeyFingerprints?: ReadonlySet<string>;
}): void {
  const { checkpoint, authorizedKeys, revokedKeyFingerprints } = params;
  const authKey = authorizedKeys.get(checkpoint.minEpochId);
  if (!authKey) {
    throw new SnapshotManifestError(
      `Checkpoint epoch '${checkpoint.minEpochId}' has no authorized key`,
      "CHECKPOINT_KEY_UNVERIFIABLE",
    );
  }
  const fp = checkpoint.signerKeyFingerprint.toLowerCase();
  if (revokedKeyFingerprints?.has(fp)) {
    throw new SnapshotManifestError(`Checkpoint signing key '${fp}' is revoked`, "REVOKED_SIGNING_KEY");
  }
  if (fp !== authKey.keyFingerprint.toLowerCase()) {
    throw new SnapshotManifestError("Checkpoint signer fingerprint mismatch", "CHECKPOINT_KEY_UNVERIFIABLE");
  }
  const preimage = serializeUnsignedCheckpointPreimage(checkpoint);
  if (!verifyEd25519HexSignature(preimage, checkpoint.signatureHex, authKey.publicKeyHex)) {
    throw new SnapshotManifestError("Checkpoint Ed25519 signature invalid", "INVALID_CHECKPOINT_SIGNATURE");
  }
}

export interface OperatorTrustedKeyEntry {
  readonly operatorId: string;
  readonly publicKeyHex: string;
  readonly keyFingerprint: string;
}

export interface UnsignedInitialGenesisAuthorizationV1 {
  readonly authVersion: 1;
  readonly purpose: "INITIAL_GENESIS_V1";
  readonly authId: string;
  readonly clusterId: string;
  readonly epochId: string;
  readonly etcdClusterId: string;
  readonly bootstrapTrustDigest: string;
  readonly operatorId: string;
  readonly operatorKeyFingerprint: string;
  readonly issuedAtSeconds: number;
  readonly expiresAtSeconds: number;
}

export interface SignedInitialGenesisAuthorizationV1 extends UnsignedInitialGenesisAuthorizationV1 {
  readonly signatureAlgorithm: "ed25519";
  readonly signatureHex: string;
}

export interface ConsumedGenesisAuthorizationRecord {
  readonly authId: string;
  readonly clusterId: string;
  readonly epochId: string;
  readonly etcdClusterId: string;
  readonly bootstrapTrustDigest: string;
  readonly operatorId: string;
  readonly operatorKeyFingerprint: string;
  readonly consumedAtSeconds: number;
}

export function serializeUnsignedGenesisAuthPreimage(auth: UnsignedInitialGenesisAuthorizationV1): string {
  if (!auth || typeof auth !== "object") {
    throw new SnapshotManifestError("Initial genesis authorization must be an object", "INVALID_GENESIS_AUTH");
  }
  if (auth.authVersion !== 1 || auth.purpose !== "INITIAL_GENESIS_V1") {
    throw new SnapshotManifestError("Unsupported initial genesis authorization version/purpose", "INVALID_GENESIS_AUTH");
  }
  const authId = assertNonEmptyNfc(auth.authId, "authId");
  const clusterId = assertNonEmptyNfc(auth.clusterId, "clusterId");
  const epochId = assertNonEmptyNfc(auth.epochId, "epochId");
  const etcdClusterId = assertNonEmptyNfc(auth.etcdClusterId, "etcdClusterId");
  if (!/^[1-9]\d{0,19}$/.test(etcdClusterId) || BigInt(etcdClusterId) > 18446744073709551615n) {
    throw new SnapshotManifestError("Invalid uint64 etcdClusterId in genesis authorization", "INVALID_GENESIS_AUTH");
  }
  const bootstrapTrustDigest = assertNonEmptyNfc(auth.bootstrapTrustDigest, "bootstrapTrustDigest");
  if (!HEX64_REGEX.test(bootstrapTrustDigest)) {
    throw new SnapshotManifestError("bootstrapTrustDigest must be 64-char lowercase hex", "INVALID_GENESIS_AUTH");
  }
  const operatorId = assertNonEmptyNfc(auth.operatorId, "operatorId");
  const operatorKeyFingerprint = assertNonEmptyNfc(auth.operatorKeyFingerprint, "operatorKeyFingerprint");
  if (!HEX64_REGEX.test(operatorKeyFingerprint)) {
    throw new SnapshotManifestError("operatorKeyFingerprint must be 64-char lowercase hex", "INVALID_GENESIS_AUTH");
  }
  const issuedAtSeconds = assertSafeNonNegInt(auth.issuedAtSeconds, "issuedAtSeconds");
  const expiresAtSeconds = assertSafeNonNegInt(auth.expiresAtSeconds, "expiresAtSeconds");
  if (expiresAtSeconds <= issuedAtSeconds) {
    throw new SnapshotManifestError("Genesis authorization expiresAtSeconds must exceed issuedAtSeconds", "INVALID_GENESIS_AUTH");
  }
  return [
    "W3U_INITIAL_GENESIS_AUTH_V1",
    encodeField("authVersion", "1"),
    encodeField("purpose", "INITIAL_GENESIS_V1"),
    encodeField("authId", authId),
    encodeField("clusterId", clusterId),
    encodeField("epochId", epochId),
    encodeField("etcdClusterId", etcdClusterId),
    encodeField("bootstrapTrustDigest", bootstrapTrustDigest),
    encodeField("operatorId", operatorId),
    encodeField("operatorKeyFingerprint", operatorKeyFingerprint),
    encodeField("issuedAtSeconds", String(issuedAtSeconds)),
    encodeField("expiresAtSeconds", String(expiresAtSeconds)),
  ].join("");
}

export async function signInitialGenesisAuthorizationV1(
  unsigned: UnsignedInitialGenesisAuthorizationV1,
  signer: WitnessSigner,
): Promise<SignedInitialGenesisAuthorizationV1> {
  if (!signer.signManifest) {
    throw new SnapshotManifestError("Signer does not support signManifest()", "INVALID_GENESIS_AUTH");
  }
  const preimage = serializeUnsignedGenesisAuthPreimage(unsigned);
  const sig = await signer.signManifest(preimage);
  return {
    ...unsigned,
    signatureAlgorithm: "ed25519",
    signatureHex: sig.signatureHex,
  };
}

export function validateOperatorTrustedKeys(keys: unknown): ReadonlyArray<OperatorTrustedKeyEntry> {
  if (!Array.isArray(keys) || keys.length === 0) {
    throw new SnapshotManifestError(
      "operatorTrustedKeys must be a non-empty array",
      "INVALID_OPERATOR_TRUST_CONFIG",
    );
  }
  const seenIds = new Set<string>();
  const seenFingerprints = new Set<string>();
  const validated: OperatorTrustedKeyEntry[] = [];
  for (let i = 0; i < keys.length; i += 1) {
    const entry = keys[i] as Partial<OperatorTrustedKeyEntry> | null | undefined;
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new SnapshotManifestError(
        `operatorTrustedKeys[${i}] must be an object`,
        "INVALID_OPERATOR_TRUST_CONFIG",
      );
    }
    const operatorId = assertNonEmptyNfc(entry.operatorId, `operatorTrustedKeys[${i}].operatorId`);
    if (seenIds.has(operatorId)) {
      throw new SnapshotManifestError(
        `Duplicate operatorId '${operatorId}' in operatorTrustedKeys`,
        "DUPLICATE_OPERATOR_TRUST_ENTRY",
      );
    }
    seenIds.add(operatorId);

    if (typeof entry.publicKeyHex !== "string" || !HEX64_REGEX.test(entry.publicKeyHex.toLowerCase())) {
      throw new SnapshotManifestError(
        `operatorTrustedKeys[${i}].publicKeyHex must be a 64-character hex Ed25519 public key`,
        "INVALID_OPERATOR_TRUST_CONFIG",
      );
    }
    const publicKeyHex = entry.publicKeyHex.toLowerCase();
    if (typeof entry.keyFingerprint !== "string" || !HEX64_REGEX.test(entry.keyFingerprint.toLowerCase())) {
      throw new SnapshotManifestError(
        `operatorTrustedKeys[${i}].keyFingerprint must be a 64-character hex SHA-256 fingerprint`,
        "INVALID_OPERATOR_TRUST_CONFIG",
      );
    }
    const keyFingerprint = entry.keyFingerprint.toLowerCase();
    const expectedFp = sha256Hex(Buffer.from(publicKeyHex, "hex"));
    if (keyFingerprint !== expectedFp) {
      throw new SnapshotManifestError(
        `operatorTrustedKeys[${i}].keyFingerprint does not match publicKeyHex`,
        "OPERATOR_KEY_FINGERPRINT_MISMATCH",
      );
    }
    if (seenFingerprints.has(keyFingerprint)) {
      throw new SnapshotManifestError(
        `Duplicate keyFingerprint '${keyFingerprint}' in operatorTrustedKeys`,
        "DUPLICATE_OPERATOR_TRUST_ENTRY",
      );
    }
    seenFingerprints.add(keyFingerprint);
    validated.push({ operatorId, publicKeyHex, keyFingerprint });
  }
  return validated;
}

export function verifyInitialGenesisAuthorizationV1(params: {
  authorization: SignedInitialGenesisAuthorizationV1;
  operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry>;
  expectedClusterId: string;
  expectedEpochId: string;
  expectedEtcdClusterId: string;
  expectedBootstrapTrustDigest: string;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
}): void {
  const validatedKeys = validateOperatorTrustedKeys(params.operatorTrustedKeys);
  const { authorization } = params;
  const preimage = serializeUnsignedGenesisAuthPreimage(authorization);
  if (authorization.signatureAlgorithm !== "ed25519" || !HEX128_REGEX.test(authorization.signatureHex)) {
    throw new SnapshotManifestError("Malformed genesis authorization signature", "INVALID_GENESIS_AUTH_SIGNATURE");
  }
  if (authorization.clusterId !== params.expectedClusterId) {
    throw new SnapshotManifestError(
      `Genesis authorization clusterId mismatch: expected '${params.expectedClusterId}', got '${authorization.clusterId}'`,
      "GENESIS_AUTH_CLUSTER_MISMATCH",
    );
  }
  if (authorization.epochId !== params.expectedEpochId) {
    throw new SnapshotManifestError(
      `Genesis authorization epochId mismatch: expected '${params.expectedEpochId}', got '${authorization.epochId}'`,
      "GENESIS_AUTH_EPOCH_MISMATCH",
    );
  }
  if (authorization.etcdClusterId !== params.expectedEtcdClusterId) {
    throw new SnapshotManifestError(
      `Genesis authorization etcdClusterId mismatch: expected '${params.expectedEtcdClusterId}', got '${authorization.etcdClusterId}'`,
      "GENESIS_AUTH_ETCD_CLUSTER_MISMATCH",
    );
  }
  if (authorization.bootstrapTrustDigest !== params.expectedBootstrapTrustDigest) {
    throw new SnapshotManifestError(
      "Genesis authorization bootstrapTrustDigest mismatch",
      "GENESIS_AUTH_TRUST_DIGEST_MISMATCH",
    );
  }
  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const maxClockSkewSeconds = params.maxClockSkewSeconds ?? 300;
  if (!Number.isSafeInteger(maxClockSkewSeconds) || maxClockSkewSeconds < 0) {
    throw new SnapshotManifestError("Invalid maxClockSkewSeconds", "INVALID_GENESIS_AUTH");
  }
  if (authorization.issuedAtSeconds > nowSec + maxClockSkewSeconds) {
    throw new SnapshotManifestError(
      `Initial genesis authorization issuedAtSeconds (${authorization.issuedAtSeconds}) exceeds allowed clock skew`,
      "GENESIS_AUTH_FUTURE_ISSUED",
    );
  }
  if (nowSec > authorization.expiresAtSeconds) {
    throw new SnapshotManifestError("Initial genesis authorization has expired", "GENESIS_AUTH_EXPIRED");
  }
  const trusted = validatedKeys.find(
    (k) =>
      k.operatorId === authorization.operatorId &&
      k.keyFingerprint.toLowerCase() === authorization.operatorKeyFingerprint.toLowerCase(),
  );
  if (!trusted) {
    throw new SnapshotManifestError(
      `Untrusted operator '${authorization.operatorId}' (${authorization.operatorKeyFingerprint}) for initial genesis`,
      "UNTRUSTED_GENESIS_OPERATOR",
    );
  }
  if (!verifyEd25519HexSignature(preimage, authorization.signatureHex, trusted.publicKeyHex)) {
    throw new SnapshotManifestError("Initial genesis authorization Ed25519 signature invalid", "INVALID_GENESIS_AUTH_SIGNATURE");
  }
}

export interface CheckpointTransitionVerificationOptions {
  readonly authorizedKeys?: ReadonlyMap<string, AuthorizedEpochKey>;
  readonly revokedKeyFingerprints?: ReadonlySet<string>;
  readonly reAttestation?: SignedCheckpointReattestationV1;
  readonly reAttestationTrustedKeys?: ReadonlyArray<OperatorTrustedKeyEntry> | ReadonlyMap<string, AuthorizedEpochKey>;
  readonly approvedIntentBinding?: ApprovedCheckpointIntentBinding;
  readonly expectedIntentId?: string;
  readonly expectedProposalDigest?: string;
}

export interface StrictCheckpointTransitionVerificationOptions {
  readonly authorizedKeys: ReadonlyMap<string, AuthorizedEpochKey>;
  readonly revokedKeyFingerprints?: ReadonlySet<string>;
  readonly reAttestation?: SignedCheckpointReattestationV1;
  readonly reAttestationTrustedKeys?: ReadonlyArray<OperatorTrustedKeyEntry> | ReadonlyMap<string, AuthorizedEpochKey>;
  readonly approvedIntentBinding: ApprovedCheckpointIntentBinding;
  readonly expectedIntentId?: string;
  readonly expectedProposalDigest?: string;
}

export interface ExternalCheckpointProvider {
  readonly isDurable?: boolean;
  /** True only for providers with distributed multi-host conditional CAS (e.g. S3/DynamoDB), false for single-host POSIX. */
  readonly supportsMultiWriterCas?: boolean;
  getCheckpoint(clusterId: string): Promise<ExternalMonotonicityCheckpointV1 | null>;
  advanceCheckpoint(params: {
    nextCheckpoint: ExternalMonotonicityCheckpointV1;
    expectedPrior?: {
      readonly minEpochId: string;
      readonly minEpochHeight: number;
      readonly minAppLogIndex: string;
      readonly minChainHeadHash: string;
      readonly manifestDigest?: string;
    } | null;
    verification?: CheckpointTransitionVerificationOptions;
    strictMode?: boolean;
  }): Promise<{ advanced: boolean; checkpoint: ExternalMonotonicityCheckpointV1 }>;
  advanceCheckpointStrict?(params: {
    nextCheckpoint: ExternalMonotonicityCheckpointV1;
    expectedPrior?: {
      readonly minEpochId: string;
      readonly minEpochHeight: number;
      readonly minAppLogIndex: string;
      readonly minChainHeadHash: string;
      readonly manifestDigest?: string;
    } | null;
    verification: StrictCheckpointTransitionVerificationOptions;
  }): Promise<{ advanced: boolean; checkpoint: ExternalMonotonicityCheckpointV1 }>;
  isGenesisAuthorizationConsumed?(clusterId: string, authId?: string): Promise<boolean>;
  consumeGenesisAuthorization?(record: ConsumedGenesisAuthorizationRecord): Promise<void>;
}

function assertCheckpointMatchesApprovedIntent(
  checkpoint: ExternalMonotonicityCheckpointV1,
  binding: ApprovedCheckpointIntentBinding,
): void {
  if (
    checkpoint.clusterId !== binding.clusterId ||
    checkpoint.minEpochId !== binding.targetEpochId ||
    checkpoint.minEpochHeight !== binding.targetEpochHeight ||
    checkpoint.minAppLogIndex !== binding.proposedAppLogIndex ||
    checkpoint.minChainHeadHash !== binding.proposedChainHeadHash ||
    (binding.recoveryManifestDigest !== null && checkpoint.manifestDigest !== binding.recoveryManifestDigest)
  ) {
    throw new SnapshotManifestError(
      `Checkpoint (${checkpoint.clusterId}, ${checkpoint.minEpochId}, ${checkpoint.minAppLogIndex}) does not match approved intent boundary`,
      "CHECKPOINT_INTENT_MISMATCH",
    );
  }
}

/**
 * Pure checkpoint verification helper for NOOP_SAME / adoption (Gate A foundation).
 * Verifies approved-intent bindings, signature, and revocation status. If the
 * original signer is revoked, requires a valid `CheckpointReattestationV1` and
 * otherwise fails closed with `CHECKPOINT_SIGNER_REVOKED_REATTESTATION_REQUIRED`
 * without altering the original checkpoint.
 */
export function verifyCheckpointForAdoption(
  checkpoint: ExternalMonotonicityCheckpointV1,
  verification: CheckpointTransitionVerificationOptions,
): void {
  serializeUnsignedCheckpointPreimage(checkpoint);
  if (verification.approvedIntentBinding) {
    assertCheckpointMatchesApprovedIntent(checkpoint, verification.approvedIntentBinding);
  }
  if (!verification.authorizedKeys) {
    throw new SnapshotManifestError(
      "Checkpoint adoption verification requires authorizedKeys",
      "CHECKPOINT_KEY_UNVERIFIABLE",
    );
  }
  try {
    verifyExternalCheckpointSignature({
      checkpoint,
      authorizedKeys: verification.authorizedKeys,
      revokedKeyFingerprints: verification.revokedKeyFingerprints,
    });
  } catch (err) {
    if (err instanceof SnapshotManifestError && err.code === "REVOKED_SIGNING_KEY") {
      if (verification.reAttestation && verification.reAttestationTrustedKeys) {
        verifyCheckpointReattestationV1({
          reAttestation: verification.reAttestation,
          originalCheckpoint: checkpoint,
          trustedKeys: verification.reAttestationTrustedKeys,
          revokedKeyFingerprints: verification.revokedKeyFingerprints,
          expectedIntentId: verification.expectedIntentId,
          expectedProposalDigest: verification.expectedProposalDigest,
        });
        return;
      }
      throw new SnapshotManifestError(
        `Checkpoint signer '${checkpoint.signerKeyFingerprint}' is revoked; manual re-attestation required while preserving original checkpoint`,
        "CHECKPOINT_SIGNER_REVOKED_REATTESTATION_REQUIRED",
      );
    }
    throw err;
  }
}

function validateCheckpointTransition(
  current: ExternalMonotonicityCheckpointV1 | null,
  next: ExternalMonotonicityCheckpointV1,
  expectedPrior?: {
    readonly minEpochId: string;
    readonly minEpochHeight: number;
    readonly minAppLogIndex: string;
    readonly minChainHeadHash: string;
    readonly manifestDigest?: string;
  } | null,
  verification?: CheckpointTransitionVerificationOptions,
): "NOOP_SAME" | "ADVANCE" {
  if (verification?.approvedIntentBinding) {
    assertCheckpointMatchesApprovedIntent(next, verification.approvedIntentBinding);
  }
  if (current) {
    if (current.clusterId !== next.clusterId) {
      throw new SnapshotManifestError(
        `Checkpoint clusterId mismatch: existing '${current.clusterId}' != next '${next.clusterId}'`,
        "CHECKPOINT_CAS_CONFLICT",
      );
    }
    if (
      current.minEpochId === next.minEpochId &&
      current.minEpochHeight === next.minEpochHeight &&
      current.minAppLogIndex === next.minAppLogIndex &&
      current.minChainHeadHash === next.minChainHeadHash &&
      current.manifestDigest === next.manifestDigest
    ) {
      if (verification?.authorizedKeys || verification?.approvedIntentBinding) {
        verifyCheckpointForAdoption(current, verification);
      }
      return "NOOP_SAME";
    }
    if (!expectedPrior) {
      throw new SnapshotManifestError(
        `Stale conditional checkpoint write: checkpoint already exists at (${current.minEpochId}, ${current.minAppLogIndex})`,
        "CHECKPOINT_CAS_CONFLICT",
      );
    }
    if (
      current.minEpochId !== expectedPrior.minEpochId ||
      current.minEpochHeight !== expectedPrior.minEpochHeight ||
      current.minAppLogIndex !== expectedPrior.minAppLogIndex ||
      current.minChainHeadHash !== expectedPrior.minChainHeadHash ||
      (expectedPrior.manifestDigest !== undefined && current.manifestDigest !== expectedPrior.manifestDigest)
    ) {
      throw new SnapshotManifestError(
        `Stale checkpoint expectedPrior (${expectedPrior.minEpochId}, ${expectedPrior.minAppLogIndex}) != current (${current.minEpochId}, ${current.minAppLogIndex})`,
        "CHECKPOINT_CAS_CONFLICT",
      );
    }
    const curIdx = BigInt(current.minAppLogIndex);
    const nextIdx = BigInt(next.minAppLogIndex);
    if (next.minEpochHeight < current.minEpochHeight) {
      throw new SnapshotManifestError("Checkpoint epoch rollback rejected", "CHECKPOINT_ROLLBACK_REJECTED");
    }
    if (next.minEpochHeight === current.minEpochHeight) {
      if (nextIdx < curIdx) {
        throw new SnapshotManifestError("Checkpoint index rollback rejected", "CHECKPOINT_ROLLBACK_REJECTED");
      }
      if (nextIdx === curIdx && next.minChainHeadHash !== current.minChainHeadHash) {
        throw new SnapshotManifestError(
          "Same-position conflicting checkpoint hash rejected",
          "CHECKPOINT_CONFLICTING_HASH",
        );
      }
    }
  } else if (expectedPrior) {
    throw new SnapshotManifestError(
      "Checkpoint expectedPrior provided but no prior checkpoint exists",
      "CHECKPOINT_CAS_CONFLICT",
    );
  }
  return "ADVANCE";
}

/**
 * Deterministic provider-neutral conditional CAS implementation for testing and local verification.
 * NOT durable across process restarts (`isDurable = false`).
 */
export class InMemoryExternalCheckpointProvider implements ExternalCheckpointProvider {
  public readonly isDurable = false;
  public readonly supportsMultiWriterCas = false;
  private readonly checkpoints = new Map<string, ExternalMonotonicityCheckpointV1>();

  public async getCheckpoint(clusterId: string): Promise<ExternalMonotonicityCheckpointV1 | null> {
    return this.checkpoints.get(clusterId) ?? null;
  }

  public async advanceCheckpoint(params: {
    nextCheckpoint: ExternalMonotonicityCheckpointV1;
    expectedPrior?: {
      readonly minEpochId: string;
      readonly minEpochHeight: number;
      readonly minAppLogIndex: string;
      readonly minChainHeadHash: string;
    } | null;
  }): Promise<{ advanced: boolean; checkpoint: ExternalMonotonicityCheckpointV1 }> {
    const next = params.nextCheckpoint;
    const current = this.checkpoints.get(next.clusterId) ?? null;
    if (validateCheckpointTransition(current, next, params.expectedPrior) === "NOOP_SAME") {
      return { advanced: false, checkpoint: current! };
    }
    this.checkpoints.set(next.clusterId, next);
    return { advanced: true, checkpoint: next };
  }
}

/**
 * Durable single-host POSIX filesystem ExternalCheckpointProvider with cross-process O_CREAT|O_EXCL lock,
 * atomic temp-file + fsync + rename, and best-effort parent directory fsync.
 * Note: Lockfiles are single-host only (`supportsMultiWriterCas = false` for multi-host topologies).
 */
export class PosixExternalCheckpointProvider implements ExternalCheckpointProvider {
  public readonly isDurable = true;
  public readonly supportsMultiWriterCas = false;
  private readonly rootDir: string;
  private readonly lockTimeoutMs: number;
  private readonly staleLockMs: number;

  constructor(rootDir: string, options?: { lockTimeoutMs?: number; staleLockMs?: number }) {
    if (!rootDir || rootDir.trim().length === 0) {
      throw new SnapshotManifestError("PosixExternalCheckpointProvider requires non-empty rootDir", "INVALID_CHECKPOINT_CONFIG");
    }
    this.rootDir = path.resolve(rootDir);
    this.lockTimeoutMs = options?.lockTimeoutMs ?? 2000;
    this.staleLockMs = options?.staleLockMs ?? 30_000;
  }

  private getCheckpointPath(clusterId: string): string {
    const clean = assertNonEmptyNfc(clusterId, "clusterId");
    if (!/^[a-zA-Z0-9._-]+$/.test(clean) || clean.includes("..")) {
      throw new SnapshotManifestError(`Unsafe clusterId for checkpoint path: '${clusterId}'`, "INVALID_MANIFEST_FIELD");
    }
    return path.join(this.rootDir, "checkpoints", `${clean}.checkpoint.json`);
  }

  private async withCrossProcessLock<T>(filePath: string, fn: () => Promise<T> | T): Promise<T> {
    const lockPath = `${filePath}.lock`;
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const deadline = Date.now() + this.lockTimeoutMs;
    const token = randomUUID();
    let acquired = false;

    while (!acquired) {
      try {
        const lfd = fs.openSync(lockPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
        try {
          fs.writeSync(lfd, JSON.stringify({ pid: process.pid, token, createdAtMs: Date.now() }));
          fs.fsyncSync(lfd);
        } finally {
          fs.closeSync(lfd);
        }
        acquired = true;
      } catch (err: unknown) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code !== "EEXIST") {
          throw err;
        }
        // Check for stale lock from crashed process
        try {
          const st = fs.statSync(lockPath);
          if (Date.now() - st.mtimeMs > this.staleLockMs) {
            fs.unlinkSync(lockPath);
            continue;
          }
        } catch {
          // Lock disappeared; retry immediately
          continue;
        }
        if (Date.now() >= deadline) {
          throw new SnapshotManifestError(
            `POSIX checkpoint lock contention timeout at '${lockPath}'`,
            "CHECKPOINT_CAS_CONFLICT",
          );
        }
        await new Promise((r) => setTimeout(r, 10));
      }
    }

    try {
      return await fn();
    } finally {
      try {
        const raw = fs.readFileSync(lockPath, "utf8");
        const parsed = JSON.parse(raw) as { token?: string };
        if (parsed.token === token) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        // Best-effort cleanup
      }
    }
  }

  public async getCheckpoint(clusterId: string): Promise<ExternalMonotonicityCheckpointV1 | null> {
    const filePath = this.getCheckpointPath(clusterId);
    if (!fs.existsSync(filePath)) {
      return null;
    }
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as ExternalMonotonicityCheckpointV1;
    serializeUnsignedCheckpointPreimage(parsed);
    return parsed;
  }

  public async advanceCheckpoint(params: {
    nextCheckpoint: ExternalMonotonicityCheckpointV1;
    expectedPrior?: {
      readonly minEpochId: string;
      readonly minEpochHeight: number;
      readonly minAppLogIndex: string;
      readonly minChainHeadHash: string;
    } | null;
  }): Promise<{ advanced: boolean; checkpoint: ExternalMonotonicityCheckpointV1 }> {
    const next = params.nextCheckpoint;
    serializeUnsignedCheckpointPreimage(next);
    const filePath = this.getCheckpointPath(next.clusterId);

    return await this.withCrossProcessLock(filePath, async () => {
      const current = await this.getCheckpoint(next.clusterId);
      if (validateCheckpointTransition(current, next, params.expectedPrior) === "NOOP_SAME") {
        return { advanced: false, checkpoint: current! };
      }
      const dir = path.dirname(filePath);
      fs.mkdirSync(dir, { recursive: true });
      const tmpPath = `${filePath}.${randomUUID()}.tmp`;
      const payload = Buffer.from(JSON.stringify(next), "utf8");
      const fd = fs.openSync(tmpPath, "w", 0o600);
      try {
        fs.writeSync(fd, payload);
        fs.fsyncSync(fd);
      } catch (err) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // ignore
        }
        throw err;
      }
      fs.closeSync(fd);
      fs.renameSync(tmpPath, filePath);
      // Best-effort parent directory fsync on POSIX (Windows throws EPERM/EISDIR on directory fsync)
      try {
        const dirFd = fs.openSync(dir, "r");
        try {
          fs.fsyncSync(dirFd);
        } finally {
          fs.closeSync(dirFd);
        }
      } catch {
        // Not supported on Windows NTFS
      }
      return { advanced: true, checkpoint: next };
    });
  }

  private getGenesisConsumedPath(clusterId: string): string {
    const clean = assertNonEmptyNfc(clusterId, "clusterId");
    if (!/^[a-zA-Z0-9._-]+$/.test(clean) || clean.includes("..")) {
      throw new SnapshotManifestError(`Unsafe clusterId for genesis marker: '${clusterId}'`, "INVALID_MANIFEST_FIELD");
    }
    return path.join(this.rootDir, `${clean}.genesis.consumed.json`);
  }

  private getGenesisAuthIdPath(clusterId: string, authId: string): string {
    const cleanCluster = assertNonEmptyNfc(clusterId, "clusterId");
    const cleanAuth = assertNonEmptyNfc(authId, "authId");
    if (!/^[a-zA-Z0-9._-]+$/.test(cleanAuth) || cleanAuth.includes("..")) {
      throw new SnapshotManifestError(`Unsafe authId for genesis marker: '${authId}'`, "INVALID_GENESIS_AUTH");
    }
    return path.join(this.rootDir, `${cleanCluster}.genesis.${cleanAuth}.consumed.json`);
  }

  public async isGenesisAuthorizationConsumed(clusterId: string, authId?: string): Promise<boolean> {
    if (fs.existsSync(this.getGenesisConsumedPath(clusterId))) return true;
    if (authId && fs.existsSync(this.getGenesisAuthIdPath(clusterId, authId))) return true;
    return false;
  }

  public async consumeGenesisAuthorization(record: ConsumedGenesisAuthorizationRecord): Promise<void> {
    const filePath = this.getCheckpointPath(record.clusterId);
    const genesisPath = this.getGenesisConsumedPath(record.clusterId);
    const authPath = this.getGenesisAuthIdPath(record.clusterId, record.authId);
    await this.withCrossProcessLock(filePath, async () => {
      if (fs.existsSync(filePath)) {
        throw new SnapshotManifestError(
          `Cannot consume initial genesis authorization: checkpoint already exists for '${record.clusterId}'`,
          "GENESIS_BLOCKED_BY_CHECKPOINT",
        );
      }
      if (fs.existsSync(genesisPath) || fs.existsSync(authPath)) {
        throw new SnapshotManifestError(
          `Initial genesis authorization already consumed for cluster '${record.clusterId}'`,
          "GENESIS_AUTH_ALREADY_CONSUMED",
        );
      }
      fs.mkdirSync(path.dirname(genesisPath), { recursive: true });
      const payload = Buffer.from(JSON.stringify(record), "utf8");
      for (const target of [authPath, genesisPath]) {
        const fd = fs.openSync(target, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
        try {
          fs.writeFileSync(fd, payload);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
      }
      try {
        const dirFd = fs.openSync(path.dirname(genesisPath), "r");
        try {
          fs.fsyncSync(dirFd);
        } finally {
          fs.closeSync(dirFd);
        }
      } catch {
        // Best-effort dir fsync on platforms such as Windows NTFS
      }
    });
  }
}

export interface S3ConditionalCheckpointAdapter {
  getObjectWithETag(key: string): Promise<{ body: Buffer; eTag: string } | null>;
  putObjectConditional(params: {
    key: string;
    body: Buffer;
    ifMatch?: string;
    ifNoneMatch?: "*";
  }): Promise<{ statusCode: number; eTag?: string }>;
}

function validateStrictCheckpointInputs(
  next: ExternalMonotonicityCheckpointV1,
  verification: CheckpointTransitionVerificationOptions | undefined,
): StrictCheckpointTransitionVerificationOptions {
  if (!verification || !verification.authorizedKeys || verification.authorizedKeys.size === 0) {
    throw new SnapshotManifestError(
      "Strict checkpoint mode requires non-empty verification.authorizedKeys",
      "CHECKPOINT_VERIFICATION_REQUIRED",
    );
  }
  if (!verification.approvedIntentBinding) {
    throw new SnapshotManifestError(
      "Strict checkpoint mode requires verification.approvedIntentBinding",
      "CHECKPOINT_VERIFICATION_REQUIRED",
    );
  }
  assertCheckpointMatchesApprovedIntent(next, verification.approvedIntentBinding);
  try {
    verifyExternalCheckpointSignature({
      checkpoint: next,
      authorizedKeys: verification.authorizedKeys,
      revokedKeyFingerprints: verification.revokedKeyFingerprints,
    });
  } catch (err) {
    if (
      err instanceof SnapshotManifestError &&
      err.code === "REVOKED_SIGNING_KEY" &&
      verification.reAttestation &&
      verification.reAttestationTrustedKeys
    ) {
      // Allow proceeding ONLY to check whether S3 already holds an identical checkpoint
      // covered by a valid CheckpointReattestationV1 (NOOP_SAME adoption). Any ADVANCE
      // write with a revoked nextCheckpoint is still blocked before putObjectConditional().
      return verification as StrictCheckpointTransitionVerificationOptions;
    }
    throw err;
  }
  return verification as StrictCheckpointTransitionVerificationOptions;
}

function sameCheckpointIdentity(
  a: ExternalMonotonicityCheckpointV1,
  b: ExternalMonotonicityCheckpointV1,
): boolean {
  return (
    a.clusterId === b.clusterId &&
    a.minEpochId === b.minEpochId &&
    a.minEpochHeight === b.minEpochHeight &&
    a.minAppLogIndex === b.minAppLogIndex &&
    a.minChainHeadHash === b.minChainHeadHash &&
    a.manifestDigest === b.manifestDigest
  );
}

/**
 * Durable S3 ExternalCheckpointProvider using S3 conditional writes (If-None-Match: * / If-Match: ETag).
 */
export class S3ExternalCheckpointProvider implements ExternalCheckpointProvider {
  public readonly isDurable = true;
  public readonly supportsMultiWriterCas = true;

  constructor(
    private readonly adapter: S3ConditionalCheckpointAdapter,
    private readonly keyPrefix = "checkpoints/",
  ) {}

  private getKey(clusterId: string): string {
    const clean = assertNonEmptyNfc(clusterId, "clusterId");
    if (!/^[a-zA-Z0-9._-]+$/.test(clean) || clean.includes("..")) {
      throw new SnapshotManifestError(`Unsafe clusterId for S3 checkpoint key: '${clusterId}'`, "INVALID_MANIFEST_FIELD");
    }
    const prefix = this.keyPrefix.replace(/^\/+/, "").replace(/\/?$/, "/");
    return `${prefix}${clean}.checkpoint.json`;
  }

  private parseStoredS3State(raw: Buffer): {
    genesis: ConsumedGenesisAuthorizationRecord | null;
    checkpoint: ExternalMonotonicityCheckpointV1 | null;
  } {
    const parsed = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new SnapshotManifestError("Malformed S3 checkpoint state object", "INVALID_CHECKPOINT_STATE");
    }
    if (parsed.stateVersion === 1 && (parsed.kind === "GENESIS_CONSUMED" || parsed.kind === "CHECKPOINT")) {
      const genesis =
        parsed.genesis && typeof parsed.genesis === "object"
          ? (parsed.genesis as ConsumedGenesisAuthorizationRecord)
          : null;
      const checkpoint =
        parsed.checkpoint && typeof parsed.checkpoint === "object"
          ? (parsed.checkpoint as ExternalMonotonicityCheckpointV1)
          : null;
      if (checkpoint) {
        serializeUnsignedCheckpointPreimage(checkpoint);
      }
      if (parsed.kind === "CHECKPOINT" && !checkpoint) {
        throw new SnapshotManifestError("S3 CHECKPOINT state missing checkpoint payload", "INVALID_CHECKPOINT_STATE");
      }
      if (parsed.kind === "GENESIS_CONSUMED" && !genesis) {
        throw new SnapshotManifestError("S3 GENESIS_CONSUMED state missing genesis payload", "INVALID_CHECKPOINT_STATE");
      }
      return { genesis, checkpoint };
    }
    // Backward-compatible legacy raw ExternalMonotonicityCheckpointV1
    const cp = parsed as unknown as ExternalMonotonicityCheckpointV1;
    serializeUnsignedCheckpointPreimage(cp);
    return { genesis: null, checkpoint: cp };
  }

  public async getCheckpoint(clusterId: string): Promise<ExternalMonotonicityCheckpointV1 | null> {
    const obj = await this.adapter.getObjectWithETag(this.getKey(clusterId));
    if (!obj) return null;
    return this.parseStoredS3State(obj.body).checkpoint;
  }

  /**
   * Strict 4D-3C conditional checkpoint entrypoint: requires `authorizedKeys` and
   * `approvedIntentBinding`, verifies `nextCheckpoint`'s signature and non-revocation
   * before any S3 operation, and enforces equivalent checks across `NOOP_SAME` and
   * ambiguous timeout reread reconciliation.
   */
  public async advanceCheckpointStrict(params: {
    nextCheckpoint: ExternalMonotonicityCheckpointV1;
    expectedPrior?: {
      readonly minEpochId: string;
      readonly minEpochHeight: number;
      readonly minAppLogIndex: string;
      readonly minChainHeadHash: string;
      readonly manifestDigest?: string;
    } | null;
    verification: StrictCheckpointTransitionVerificationOptions;
  }): Promise<{ advanced: boolean; checkpoint: ExternalMonotonicityCheckpointV1 }> {
    return await this.advanceCheckpoint({
      ...params,
      strictMode: true,
    });
  }

  public async advanceCheckpoint(params: {
    nextCheckpoint: ExternalMonotonicityCheckpointV1;
    expectedPrior?: {
      readonly minEpochId: string;
      readonly minEpochHeight: number;
      readonly minAppLogIndex: string;
      readonly minChainHeadHash: string;
      readonly manifestDigest?: string;
    } | null;
    verification?: CheckpointTransitionVerificationOptions;
    strictMode?: boolean;
  }): Promise<{ advanced: boolean; checkpoint: ExternalMonotonicityCheckpointV1 }> {
    const next = params.nextCheckpoint;
    serializeUnsignedCheckpointPreimage(next);
    if (params.strictMode) {
      validateStrictCheckpointInputs(next, params.verification);
    } else if (params.verification?.authorizedKeys) {
      if (params.verification.approvedIntentBinding) {
        assertCheckpointMatchesApprovedIntent(next, params.verification.approvedIntentBinding);
      }
      try {
        verifyExternalCheckpointSignature({
          checkpoint: next,
          authorizedKeys: params.verification.authorizedKeys,
          revokedKeyFingerprints: params.verification.revokedKeyFingerprints,
        });
      } catch (err) {
        if (
          !(
            err instanceof SnapshotManifestError &&
            err.code === "REVOKED_SIGNING_KEY" &&
            params.verification.reAttestation &&
            params.verification.reAttestationTrustedKeys
          )
        ) {
          throw err;
        }
      }
    }

    const key = this.getKey(next.clusterId);
    const existing = await this.adapter.getObjectWithETag(key);
    const existingState = existing ? this.parseStoredS3State(existing.body) : { genesis: null, checkpoint: null };
    const current = existingState.checkpoint;
    if (validateCheckpointTransition(current, next, params.expectedPrior, params.verification) === "NOOP_SAME") {
      return { advanced: false, checkpoint: current! };
    }
    // Never publish a new checkpoint signed by a revoked key even if reAttestation was supplied for adoption
    if (params.verification?.authorizedKeys) {
      verifyExternalCheckpointSignature({
        checkpoint: next,
        authorizedKeys: params.verification.authorizedKeys,
        revokedKeyFingerprints: params.verification.revokedKeyFingerprints,
      });
    }
    if (existing && (typeof existing.eTag !== "string" || existing.eTag.trim().length === 0)) {
      throw new SnapshotManifestError(
        `Missing or malformed S3 ETag on existing checkpoint '${key}'`,
        "INVALID_CHECKPOINT_ETAG",
      );
    }
    const nextEnvelope = {
      stateVersion: 1 as const,
      kind: "CHECKPOINT" as const,
      clusterId: next.clusterId,
      genesis: existingState.genesis,
      checkpoint: next,
    };
    let res: { statusCode: number; eTag?: string };
    try {
      res = await this.adapter.putObjectConditional({
        key,
        body: Buffer.from(JSON.stringify(nextEnvelope), "utf8"),
        ...(existing ? { ifMatch: existing.eTag.trim() } : { ifNoneMatch: "*" as const }),
      });
    } catch (err) {
      // Reread authoritative state on timeout / ambiguous outcome
      let reread: { body: Buffer; eTag: string } | null;
      try {
        reread = await this.adapter.getObjectWithETag(key);
      } catch (rereadErr) {
        throw new SnapshotManifestError(
          `Ambiguous S3 conditional checkpoint write and reread failed: ${
            rereadErr instanceof Error ? rereadErr.message : String(rereadErr)
          }`,
          "CHECKPOINT_WRITE_AMBIGUOUS",
        );
      }

      if (!reread) {
        throw new SnapshotManifestError(
          `Conditional S3 checkpoint write did not commit (object remains absent): ${
            err instanceof Error ? err.message : String(err)
          }`,
          "CHECKPOINT_WRITE_NOT_COMMITTED",
        );
      }

      const rereadCp = this.parseStoredS3State(reread.body).checkpoint;
      if (!rereadCp) {
        throw new SnapshotManifestError(
          "Conditional S3 checkpoint write did not commit (prior non-checkpoint state remains)",
          "CHECKPOINT_WRITE_NOT_COMMITTED",
        );
      }

      if (sameCheckpointIdentity(rereadCp, next)) {
        if (params.strictMode || params.verification?.authorizedKeys || params.verification?.approvedIntentBinding) {
          verifyCheckpointForAdoption(rereadCp, params.verification ?? {});
        }
        return { advanced: true, checkpoint: rereadCp };
      }

      if (current && sameCheckpointIdentity(rereadCp, current) && (!existing || reread.eTag.trim() === existing.eTag.trim())) {
        throw new SnapshotManifestError(
          `Conditional S3 checkpoint write did not commit (prior checkpoint at (${current.minEpochId}, ${current.minAppLogIndex}) remains)`,
          "CHECKPOINT_WRITE_NOT_COMMITTED",
        );
      }

      throw new SnapshotManifestError(
        `Ambiguous S3 conditional checkpoint write resolved to conflicting state (${rereadCp.minEpochId}, ${rereadCp.minAppLogIndex})`,
        "CHECKPOINT_CAS_CONFLICT",
      );
    }
    if (res.statusCode === 412) {
      throw new SnapshotManifestError("S3 conditional checkpoint write failed (412 PreconditionFailed)", "CHECKPOINT_CAS_CONFLICT");
    }
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new SnapshotManifestError(`S3 conditional checkpoint write failed with HTTP ${res.statusCode}`, "CHECKPOINT_WRITE_FAILED");
    }
    return { advanced: true, checkpoint: next };
  }

  public async isGenesisAuthorizationConsumed(clusterId: string, authId?: string): Promise<boolean> {
    const existing = await this.adapter.getObjectWithETag(this.getKey(clusterId));
    if (!existing) return false;
    const state = this.parseStoredS3State(existing.body);
    if (state.checkpoint !== null) return true;
    if (!state.genesis) return false;
    return authId === undefined ? true : state.genesis.authId === authId;
  }

  public async consumeGenesisAuthorization(record: ConsumedGenesisAuthorizationRecord): Promise<void> {
    const key = this.getKey(record.clusterId);
    const body = Buffer.from(
      JSON.stringify({
        stateVersion: 1 as const,
        kind: "GENESIS_CONSUMED" as const,
        clusterId: record.clusterId,
        genesis: record,
        checkpoint: null,
      }),
      "utf8",
    );
    let res: { statusCode: number; eTag?: string };
    try {
      res = await this.adapter.putObjectConditional({
        key,
        body,
        ifNoneMatch: "*",
      });
    } catch (err) {
      // Reread authoritative single-object state on timeout / ambiguous outcome
      const reread = await this.adapter.getObjectWithETag(key).catch(() => null);
      if (reread) {
        const state = this.parseStoredS3State(reread.body);
        if (state.checkpoint) {
          throw new SnapshotManifestError(
            `Cannot consume initial genesis authorization: checkpoint already exists for '${record.clusterId}'`,
            "GENESIS_BLOCKED_BY_CHECKPOINT",
          );
        }
        if (
          state.genesis &&
          state.genesis.authId === record.authId &&
          state.genesis.etcdClusterId === record.etcdClusterId &&
          state.genesis.bootstrapTrustDigest === record.bootstrapTrustDigest
        ) {
          return;
        }
        throw new SnapshotManifestError(
          `Initial genesis authorization already consumed for cluster '${record.clusterId}'`,
          "GENESIS_AUTH_ALREADY_CONSUMED",
        );
      }
      throw new SnapshotManifestError(
        `Ambiguous S3 genesis authorization write failed: ${err instanceof Error ? err.message : String(err)}`,
        "GENESIS_AUTH_WRITE_FAILED",
      );
    }
    if (res.statusCode === 412) {
      const reread = await this.adapter.getObjectWithETag(key).catch(() => null);
      if (reread) {
        const state = this.parseStoredS3State(reread.body);
        if (state.checkpoint) {
          throw new SnapshotManifestError(
            `Cannot consume initial genesis authorization: checkpoint already exists for '${record.clusterId}'`,
            "GENESIS_BLOCKED_BY_CHECKPOINT",
          );
        }
      }
      throw new SnapshotManifestError(
        `Initial genesis authorization already consumed for cluster '${record.clusterId}'`,
        "GENESIS_AUTH_ALREADY_CONSUMED",
      );
    }
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new SnapshotManifestError(
        `S3 conditional genesis authorization write failed with HTTP ${res.statusCode}`,
        "GENESIS_AUTH_WRITE_FAILED",
      );
    }
  }
}

export interface CheckpointBridgeAttestationV1 {
  readonly attestationVersion: 1;
  readonly clusterId: string;
  readonly epochId: string;
  readonly epochHeight: number;
  readonly toEpochId?: string;
  readonly toEpochHeight?: number;
  readonly fromIndex: string;
  readonly fromChainHeadHash: string;
  readonly toIndex: string;
  readonly toChainHeadHash: string;
  readonly toManifestDigest: string;
  readonly signerWitnessId: string;
  readonly signerKeyFingerprint: string;
  readonly signingGeneration: number;
  readonly signatureAlgorithm: "ed25519";
  readonly signatureHex: string;
}

export function serializeUnsignedBridgeAttestation(
  att: Omit<CheckpointBridgeAttestationV1, "signatureAlgorithm" | "signatureHex">,
): string {
  const fields = [
    "web3user-checkpoint-bridge-v1\n",
    encodeField("attestationVersion", String(att.attestationVersion)),
    encodeField("clusterId", assertNonEmptyNfc(att.clusterId, "clusterId")),
    encodeField("epochId", assertNonEmptyNfc(att.epochId, "epochId")),
    encodeField("epochHeight", String(assertSafeNonNegInt(att.epochHeight, "epochHeight"))),
  ];
  if (att.toEpochId !== undefined || att.toEpochHeight !== undefined) {
    fields.push(encodeField("toEpochId", assertNonEmptyNfc(att.toEpochId ?? att.epochId, "toEpochId")));
    fields.push(
      encodeField("toEpochHeight", String(assertSafeNonNegInt(att.toEpochHeight ?? att.epochHeight, "toEpochHeight"))),
    );
  }
  fields.push(
    encodeField("fromIndex", assertUintString(att.fromIndex, "fromIndex", 1n)),
    encodeField("fromChainHeadHash", att.fromChainHeadHash),
    encodeField("toIndex", assertUintString(att.toIndex, "toIndex", 1n)),
    encodeField("toChainHeadHash", att.toChainHeadHash),
    encodeField("toManifestDigest", att.toManifestDigest),
    encodeField("signerWitnessId", assertNonEmptyNfc(att.signerWitnessId, "signerWitnessId")),
    encodeField("signerKeyFingerprint", att.signerKeyFingerprint),
    encodeField("signingGeneration", String(assertSafeNonNegInt(att.signingGeneration, "signingGeneration"))),
  );
  return fields.join("");
}

/**
 * Verifies authenticated descent from external checkpoint K to target manifest S (or recovered state N).
 * Rejects `previousManifestSha256Hex` chains alone unless anchored by `checkpoint.manifestDigest` or an attestation.
 */
export function verifyCheckpointDescendantBridge(params: {
  checkpoint: ExternalMonotonicityCheckpointV1;
  targetManifest?: { readonly manifest: SignedSnapshotManifestV1; readonly manifestSha256Hex: string };
  retainedLogEntries: ReadonlyArray<CommittedConsensusEntry>;
  manifestsByDigest: ReadonlyMap<string, { readonly manifest: SignedSnapshotManifestV1; readonly manifestSha256Hex: string }>;
  bridgeAttestation?: CheckpointBridgeAttestationV1;
  epochTrustBundle?: EpochTrustBundle;
  authorizedKeys: ReadonlyMap<string, AuthorizedEpochKey>;
  revokedKeyFingerprints?: ReadonlySet<string>;
  recoveredEpochId: string;
  recoveredEpochHeight: number;
  recoveredAppLogIndex: bigint;
  recoveredChainHeadHash: string;
}): void {
  const {
    checkpoint,
    targetManifest,
    retainedLogEntries,
    manifestsByDigest,
    bridgeAttestation,
    epochTrustBundle,
    authorizedKeys,
    revokedKeyFingerprints,
  } = params;

  verifyExternalCheckpointSignature({ checkpoint, authorizedKeys, revokedKeyFingerprints });

  const cpIdx = BigInt(checkpoint.minAppLogIndex);
  if (params.recoveredEpochHeight < checkpoint.minEpochHeight) {
    throw new SnapshotManifestError("Recovered epochHeight is behind external checkpoint", "CHECKPOINT_ROLLBACK_REJECTED");
  }
  if (params.recoveredEpochHeight === checkpoint.minEpochHeight && params.recoveredAppLogIndex < cpIdx) {
    throw new SnapshotManifestError("Recovered appLogIndex is behind external checkpoint", "CHECKPOINT_ROLLBACK_REJECTED");
  }
  if (
    params.recoveredEpochId === checkpoint.minEpochId &&
    params.recoveredAppLogIndex === cpIdx &&
    params.recoveredChainHeadHash !== checkpoint.minChainHeadHash
  ) {
    throw new SnapshotManifestError(
      "Same-index chainHeadHash conflicts with external checkpoint",
      "CHECKPOINT_HASH_MISMATCH",
    );
  }
  if (params.recoveredEpochId === checkpoint.minEpochId && params.recoveredAppLogIndex === cpIdx) {
    return;
  }

  // Bridge 1: Contiguous retained etcd /log/ entries from K+1..N (same epoch)
  if (params.recoveredEpochId === checkpoint.minEpochId) {
    const byIdx = new Map<bigint, CommittedConsensusEntry>();
    for (const e of retainedLogEntries) {
      if (e.epochId === checkpoint.minEpochId) {
        byIdx.set(e.appLogIndex, e);
      }
    }
    let contiguousFromK = true;
    const bridgeTargetIdx = targetManifest && targetManifest.manifest.epochId === checkpoint.minEpochId
      ? BigInt(targetManifest.manifest.snapshotIndex)
      : params.recoveredAppLogIndex;

    if (bridgeTargetIdx > cpIdx) {
      for (let i = cpIdx + 1n; i <= bridgeTargetIdx; i += 1n) {
        if (!byIdx.has(i)) {
          contiguousFromK = false;
          break;
        }
      }
      if (contiguousFromK) {
        return;
      }
    }
  }

  // Bridge 2: Checkpoint-coordinated manifestDigest at K -> previousManifestSha256Hex chain to S (same or cross-epoch)
  if (checkpoint.manifestDigest && HEX64_REGEX.test(checkpoint.manifestDigest) && targetManifest) {
    let cur: { readonly manifest: SignedSnapshotManifestV1; readonly manifestSha256Hex: string } | undefined = targetManifest;
    const visited = new Set<string>();
    while (cur && !visited.has(cur.manifestSha256Hex)) {
      visited.add(cur.manifestSha256Hex);
      if (cur.manifestSha256Hex === checkpoint.manifestDigest) {
        if (
          cur.manifest.epochId === checkpoint.minEpochId &&
          cur.manifest.snapshotIndex === checkpoint.minAppLogIndex &&
          cur.manifest.snapshotStateChainHeadHash === checkpoint.minChainHeadHash
        ) {
          return;
        }
        throw new SnapshotManifestError(
          "Checkpoint manifestDigest matched manifest with mismatched index or chainHeadHash",
          "CHECKPOINT_HASH_MISMATCH",
        );
      }
      if (!cur.manifest.previousManifestSha256Hex) {
        break;
      }
      cur = manifestsByDigest.get(cur.manifest.previousManifestSha256Hex);
    }
  }

  // Bridge 3: Signed CheckpointBridgeAttestationV1 from K -> S (supports same-epoch and cross-epoch toEpochId/toEpochHeight)
  if (bridgeAttestation && targetManifest) {
    const authKey = authorizedKeys.get(bridgeAttestation.epochId);
    const destAuthKey = authorizedKeys.get(params.recoveredEpochId);
    const attToEpochId = bridgeAttestation.toEpochId ?? bridgeAttestation.epochId;
    const attToEpochHeight = bridgeAttestation.toEpochHeight ?? bridgeAttestation.epochHeight;
    if (
      authKey &&
      destAuthKey &&
      !revokedKeyFingerprints?.has(bridgeAttestation.signerKeyFingerprint.toLowerCase()) &&
      bridgeAttestation.signerKeyFingerprint.toLowerCase() === authKey.keyFingerprint.toLowerCase() &&
      bridgeAttestation.clusterId === checkpoint.clusterId &&
      bridgeAttestation.epochId === checkpoint.minEpochId &&
      bridgeAttestation.epochHeight === checkpoint.minEpochHeight &&
      attToEpochId === params.recoveredEpochId &&
      attToEpochHeight === params.recoveredEpochHeight &&
      targetManifest.manifest.epochId === params.recoveredEpochId &&
      targetManifest.manifest.epochHeight === params.recoveredEpochHeight &&
      bridgeAttestation.fromIndex === checkpoint.minAppLogIndex &&
      bridgeAttestation.fromChainHeadHash === checkpoint.minChainHeadHash &&
      bridgeAttestation.toIndex === targetManifest.manifest.snapshotIndex &&
      bridgeAttestation.toChainHeadHash === targetManifest.manifest.snapshotStateChainHeadHash &&
      bridgeAttestation.toManifestDigest === targetManifest.manifestSha256Hex &&
      verifyEd25519HexSignature(
        serializeUnsignedBridgeAttestation(bridgeAttestation),
        bridgeAttestation.signatureHex,
        authKey.publicKeyHex,
      )
    ) {
      return;
    }
  }

  // Bridge 4: Cross-epoch descent via authenticated EpochTrustBundle EPOCH_ADVANCE chain
  if (
    epochTrustBundle &&
    params.recoveredEpochHeight > checkpoint.minEpochHeight &&
    params.recoveredEpochId !== checkpoint.minEpochId
  ) {
    let curEpoch = checkpoint.minEpochId;
    let curHeight = checkpoint.minEpochHeight;
    const advancesByFrom = new Map<string, (typeof epochTrustBundle.epochAdvances)[number]>();
    for (const adv of epochTrustBundle.epochAdvances) {
      if (advancesByFrom.has(adv.payload.fromEpochId)) {
        throw new SnapshotManifestError(
          `Duplicate EPOCH_ADVANCE transition from epoch '${adv.payload.fromEpochId}' in EpochTrustBundle`,
          "DUPLICATE_EPOCH_ADVANCE",
        );
      }
      advancesByFrom.set(adv.payload.fromEpochId, adv);
    }
    const seen = new Set<string>();
    while (curEpoch !== params.recoveredEpochId && !seen.has(curEpoch)) {
      seen.add(curEpoch);
      const adv = advancesByFrom.get(curEpoch);
      if (!adv || adv.payload.newHeight !== curHeight + 1) {
        break;
      }
      const fromKey = authorizedKeys.get(curEpoch);
      const toKey = authorizedKeys.get(adv.payload.toEpochId);
      if (!fromKey || !toKey) {
        break;
      }
      if (revokedKeyFingerprints?.has(toKey.keyFingerprint.toLowerCase())) {
        break;
      }
      if (curEpoch === checkpoint.minEpochId && adv.payload.priorChainHeadHash !== checkpoint.minChainHeadHash) {
        if (!HEX64_REGEX.test(adv.payload.priorChainHeadHash)) {
          break;
        }
        // Require contiguous retained log entries from checkpoint.minAppLogIndex + 1 through adv.appLogIndex - 1
        const advIdx = BigInt(adv.appLogIndex);
        if (advIdx <= cpIdx + 1n) {
          break;
        }
        const byIdx = new Map<bigint, CommittedConsensusEntry>();
        for (const e of retainedLogEntries) {
          if (e.epochId === checkpoint.minEpochId) {
            byIdx.set(e.appLogIndex, e);
          }
        }
        let contiguousPreAdvance = true;
        for (let idx = cpIdx + 1n; idx < advIdx; idx += 1n) {
          if (!byIdx.has(idx)) {
            contiguousPreAdvance = false;
            break;
          }
        }
        if (!contiguousPreAdvance) {
          break;
        }
      }
      curEpoch = adv.payload.toEpochId;
      curHeight = adv.payload.newHeight;
    }
    if (
      curEpoch === params.recoveredEpochId &&
      curHeight === params.recoveredEpochHeight &&
      targetManifest &&
      targetManifest.manifest.epochId === params.recoveredEpochId &&
      targetManifest.manifest.epochHeight === params.recoveredEpochHeight &&
      targetManifest.manifest.snapshotStateChainHeadHash === params.recoveredChainHeadHash
    ) {
      return;
    }
  }

  throw new SnapshotManifestError(
    `No authenticated descendant bridge from checkpoint (${checkpoint.minEpochId}, ${checkpoint.minAppLogIndex}) to recovered (${params.recoveredEpochId}, ${params.recoveredAppLogIndex.toString()})`,
    "CHECKPOINT_BRIDGE_UNAVAILABLE",
  );
}

/**
 * Verifies that two valid manifests at the same (clusterId, epochId, snapshotIndex)
 * represent demonstrably equivalent authenticated state identity; fails closed with
 * CONFLICTING_SNAPSHOT_MANIFESTS on any material state/identity divergence.
 */
export function assertEquivalentOrThrowManifestConflict(
  a: SignedSnapshotManifestV1,
  b: SignedSnapshotManifestV1,
): void {
  const equivalent =
    a.manifestVersion === b.manifestVersion &&
    a.clusterId === b.clusterId &&
    a.epochId === b.epochId &&
    a.epochHeight === b.epochHeight &&
    a.snapshotIndex === b.snapshotIndex &&
    a.etcdRevision === b.etcdRevision &&
    a.subIndex === b.subIndex &&
    a.consensusEntryHash === b.consensusEntryHash &&
    a.snapshotStateChainHeadHash === b.snapshotStateChainHeadHash &&
    a.snapshotId === b.snapshotId &&
    a.snapshotObjectKey === b.snapshotObjectKey &&
    a.storageBackend === b.storageBackend &&
    a.snapshotEnvelopeVersion === b.snapshotEnvelopeVersion &&
    a.canonicalizationVersion === b.canonicalizationVersion &&
    a.snapshotSha256Hex === b.snapshotSha256Hex &&
    a.snapshotByteSize === b.snapshotByteSize &&
    a.epochTrustChainDigest === b.epochTrustChainDigest &&
    a.previousManifestSha256Hex === b.previousManifestSha256Hex &&
    JSON.stringify(a.quarantinedTickets) === JSON.stringify(b.quarantinedTickets);
  if (!equivalent) {
    throw new SnapshotManifestError(
      `Conflicting valid manifests detected at (${a.clusterId}, ${a.epochId}, ${a.snapshotIndex})`,
      "CONFLICTING_SNAPSHOT_MANIFESTS",
    );
  }
}
