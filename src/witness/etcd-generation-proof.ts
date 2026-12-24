/**
 * Web3User Permission Lab — BLK-05 Phase 4D-3C (Gate A)
 * Opaque Authoritative etcd Generation Proof Contract.
 *
 * Security invariants:
 * - Compile-time-only unique-symbol brand (`ETCD_GEN_PROOF_BRAND`).
 * - Runtime authenticity verified exclusively via a module-private `WeakMap`
 *   keyed by object identity + `Object.isFrozen(proof)` (never trusting
 *   structural properties or caller-supplied timestamps).
 * - Gate A exports NO proof-minting factory (public or test-only). Production
 *   issuance (`EtcdRecoveryOwnership.verifyCurrentOwnership()`) belongs to Gate B.
 * - Proof authenticity and local lease freshness NEVER prove current etcd
 *   ownership at side-effect execution time; Gate B/C etcd transactions must
 *   still compare `Mod(genKey)` and `Mod(leaseKey)`.
 */

declare const ETCD_GEN_PROOF_BRAND: unique symbol;

export interface VerifiedEtcdGenerationRecord {
  readonly clusterId: string;
  readonly intentId: string;
  readonly proposalDigest: string;
  readonly ownerId: string;
  readonly lockId: string;
  readonly etcdGeneration: bigint;
  readonly genModRevision: bigint;
  readonly leaseModRevision: bigint;
  readonly leaseExpiresAtSeconds: number;
  readonly monotonicDeadlineNs: bigint;
}

export interface AuthoritativeEtcdGenerationProof {
  readonly [ETCD_GEN_PROOF_BRAND]: true;
  readonly clusterId: string;
  readonly intentId: string;
  readonly proposalDigest: string;
  readonly ownerId: string;
  readonly lockId: string;
  readonly etcdGeneration: bigint;
}

export interface ExpectedEtcdGenerationBinding {
  readonly clusterId: string;
  readonly intentId: string;
  readonly proposalDigest: string;
  readonly ownerId: string;
  readonly lockId: string;
  readonly etcdGeneration: bigint;
}

export class EtcdGenerationProofError extends Error {
  public readonly code: string;
  constructor(message: string, code: string) {
    super(message);
    this.name = "EtcdGenerationProofError";
    this.code = code;
  }
}

/**
 * Module-private registry keyed by issued proof object identity.
 * NEVER exported; Gate A contains zero minting paths into this registry.
 */
const ISSUED_ETCD_GENERATION_PROOFS = new WeakMap<object, VerifiedEtcdGenerationRecord>();

/**
 * Computes a conservative monotonic deadline in nanoseconds from the remaining
 * lease lifetime at verification time, deducting verification latency and any
 * sub-second floor margin so the proof never outlives the actual lease.
 */
export function computeConservativeMonotonicDeadlineNs(params: {
  readonly leaseExpiresAtSeconds: number;
  readonly verifiedAtWallMs: number;
  readonly verificationLatencyMs: number;
  readonly nowMonotonicNs: bigint;
}): bigint {
  if (!Number.isSafeInteger(params.leaseExpiresAtSeconds) || params.leaseExpiresAtSeconds < 0) {
    throw new EtcdGenerationProofError("leaseExpiresAtSeconds must be a non-negative safe integer", "INVALID_PROOF_PARAMS");
  }
  if (!Number.isFinite(params.verifiedAtWallMs) || params.verifiedAtWallMs < 0) {
    throw new EtcdGenerationProofError("verifiedAtWallMs must be a non-negative finite number", "INVALID_PROOF_PARAMS");
  }
  if (!Number.isFinite(params.verificationLatencyMs) || params.verificationLatencyMs < 0) {
    throw new EtcdGenerationProofError("verificationLatencyMs must be a non-negative finite number", "INVALID_PROOF_PARAMS");
  }

  const leaseExpiryWallMs = params.leaseExpiresAtSeconds * 1000;
  const remainingMs = Math.floor(leaseExpiryWallMs - params.verifiedAtWallMs - params.verificationLatencyMs);
  if (remainingMs <= 0) {
    return params.nowMonotonicNs;
  }
  return params.nowMonotonicNs + BigInt(remainingMs) * 1_000_000n;
}

/**
 * Validates an opaque `AuthoritativeEtcdGenerationProof` against its private
 * `WeakMap` record, expected execution binding, and internal trusted wall +
 * monotonic clocks. Accepts NO caller-supplied timestamp.
 *
 * NOTE: A passing validation confirms prior issuance, binding, and local
 * lease freshness ONLY; protected etcd mutations must still compare
 * `Mod(genKey)` and `Mod(leaseKey)` inside the etcd transaction.
 */
export function assertAuthoritativeEtcdGenerationProof(
  proof: AuthoritativeEtcdGenerationProof,
  expected: ExpectedEtcdGenerationBinding,
): VerifiedEtcdGenerationRecord {
  if (!proof || typeof proof !== "object" || !Object.isFrozen(proof)) {
    throw new EtcdGenerationProofError(
      "Invalid, mutable, or forged etcd generation proof",
      "FORGED_ETCD_GENERATION_PROOF",
    );
  }

  const record = ISSUED_ETCD_GENERATION_PROOFS.get(proof);
  if (!record) {
    throw new EtcdGenerationProofError(
      "Unregistered or deserialized etcd generation proof",
      "FORGED_ETCD_GENERATION_PROOF",
    );
  }

  if (
    record.clusterId !== expected.clusterId ||
    record.intentId !== expected.intentId ||
    record.proposalDigest !== expected.proposalDigest ||
    record.ownerId !== expected.ownerId ||
    record.lockId !== expected.lockId ||
    record.etcdGeneration !== expected.etcdGeneration
  ) {
    throw new EtcdGenerationProofError(
      "etcd generation proof binding does not match target cluster/intent/owner/lock/generation",
      "ETCD_PROOF_BINDING_MISMATCH",
    );
  }

  const nowWallSeconds = Math.floor(Date.now() / 1000);
  const nowMonotonicNs = process.hrtime.bigint();
  if (nowWallSeconds >= record.leaseExpiresAtSeconds || nowMonotonicNs >= record.monotonicDeadlineNs) {
    throw new EtcdGenerationProofError(
      "etcd generation proof lease freshness window has elapsed",
      "ETCD_PROOF_EXPIRED",
    );
  }

  return record;
}
