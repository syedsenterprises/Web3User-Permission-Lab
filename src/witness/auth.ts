/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: Authentication & RBAC Authorization
 *
 * Implements mTLS peer certificate extraction, strict 30-second certificate revocation
 * freshness bounds, RBAC method authorization matrix, and ticket ownership enforcement.
 */

import { X509Certificate } from "node:crypto";

export enum WitnessRole {
  ENGINE_POD = "role:engine-pod",
  RECOVERY_WORKER = "role:recovery-worker",
  ADMIN_AUDITOR = "role:admin-auditor",
  UNAUTHORIZED_CLIENT = "role:unauthorized-client",
}

export interface AuthenticatedPeer {
  identity: string; // SPIFFE ID or CN
  role: WitnessRole;
  serialNumber: string;
  sanUris: string[];
  rawCertPem?: string;
}

export class RevocationRollbackError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RevocationRollbackError";
  }
}

export interface RevocationRegistryOptions {
  maxFreshnessSeconds?: number;
  monoClock?: () => bigint;
}

export interface RevocationFreshnessStatus {
  synced: boolean;
  fresh: boolean;
  appliedRevision: string;
  lastSyncAgeMs: number | null;
  maxFreshnessSeconds: number;
  revokedCount: number;
}

/**
 * Normalizes X.509 certificate serial numbers consistently across hex formats
 * (with/without 0x prefix, colons, uppercase, or leading zero padding).
 */
export function normalizeCertificateSerial(serialHex: string): string {
  const stripped = serialHex.trim().toLowerCase().replace(/^0x/, "").replace(/:/g, "");
  if (stripped.length === 0) {
    return "";
  }
  const normalized = stripped.replace(/^0+/, "");
  return normalized.length === 0 ? "0" : normalized;
}

export class RevocationRegistry {
  private static instance: RevocationRegistry;
  private revokedSerials = new Set<string>();
  private synced = false;
  private lastSyncMonoNs: bigint | null = null;
  private appliedRevision: bigint = -1n;
  private readonly maxFreshnessSeconds: number;
  private readonly monoClock: () => bigint;

  constructor(options: RevocationRegistryOptions = {}) {
    const maxFreshness = options.maxFreshnessSeconds ?? 30;
    if (!Number.isFinite(maxFreshness) || maxFreshness <= 0) {
      throw new Error(`Invalid maxFreshnessSeconds (${maxFreshness}); must be a positive finite number`);
    }
    this.maxFreshnessSeconds = maxFreshness;
    this.monoClock = options.monoClock ?? (() => process.hrtime.bigint());
  }

  static getInstance(): RevocationRegistry {
    if (!RevocationRegistry.instance) {
      RevocationRegistry.instance = new RevocationRegistry();
    }
    return RevocationRegistry.instance;
  }

  /**
   * Resets the registry to cold-start unsynchronized state (fail-closed).
   */
  reset(): void {
    this.revokedSerials.clear();
    this.synced = false;
    this.lastSyncMonoNs = null;
    this.appliedRevision = -1n;
  }

  /**
   * Explicit test-only helper to initialize a synchronized state without a database.
   * Production code must use applyAuthoritativeSnapshot / applyAuthoritativeDelta.
   */
  initializeForTest(options: { revokedSerials?: string[]; revision?: bigint; ageMs?: number } = {}): void {
    this.revokedSerials.clear();
    if (options.revokedSerials) {
      for (const s of options.revokedSerials) {
        const norm = normalizeCertificateSerial(s);
        if (norm) this.revokedSerials.add(norm);
      }
    }
    this.appliedRevision = options.revision ?? 0n;
    this.synced = true;
    const ageMs = options.ageMs ?? 0;
    this.lastSyncMonoNs = this.monoClock() - BigInt(Math.max(0, Math.round(ageMs))) * 1_000_000n;
  }

  /**
   * Explicit test-only helper to simulate synchronization age using monotonic clock offset.
   */
  setLastSyncAgeMsForTest(ageMs: number): void {
    this.synced = true;
    this.lastSyncMonoNs = this.monoClock() - BigInt(Math.round(ageMs)) * 1_000_000n;
  }

  /**
   * Atomically applies a full authoritative snapshot from PostgreSQL.
   * Rejects revision rollbacks to prevent stale snapshots from un-revoking certificates.
   */
  applyAuthoritativeSnapshot(
    serials: Iterable<string>,
    revision: bigint,
    monoNowNs?: bigint,
  ): void {
    if (revision < 0n) {
      throw new RevocationRollbackError(`Invalid negative revocation revision: ${revision}`);
    }
    if (this.synced && revision < this.appliedRevision) {
      throw new RevocationRollbackError(
        `Rejected stale revocation snapshot: revision ${revision} < applied ${this.appliedRevision}`,
      );
    }

    const nextSet = new Set<string>();
    for (const s of serials) {
      const norm = normalizeCertificateSerial(s);
      if (norm) {
        nextSet.add(norm);
      }
    }

    this.revokedSerials = nextSet;
    this.appliedRevision = revision;
    this.synced = true;
    this.lastSyncMonoNs = monoNowNs ?? this.monoClock();
  }

  /**
   * Applies an authoritative incremental delta from PostgreSQL.
   * Requires prior initial synchronization and strictly non-decreasing revisions.
   */
  applyAuthoritativeDelta(
    addedSerials: Iterable<string>,
    newRevision: bigint,
    monoNowNs?: bigint,
  ): void {
    if (!this.synced || this.appliedRevision < 0n) {
      throw new RevocationRollbackError(
        "Cannot apply incremental revocation delta before initial authoritative snapshot",
      );
    }
    if (newRevision < this.appliedRevision) {
      throw new RevocationRollbackError(
        `Rejected revocation revision rollback: ${newRevision} < applied ${this.appliedRevision}`,
      );
    }

    const normalizedAdditions: string[] = [];
    for (const s of addedSerials) {
      const norm = normalizeCertificateSerial(s);
      if (norm) {
        normalizedAdditions.push(norm);
      }
    }

    if (newRevision === this.appliedRevision && normalizedAdditions.length > 0) {
      throw new RevocationRollbackError(
        `Inconsistent delta: non-empty additions at unchanged revision ${newRevision}`,
      );
    }

    for (const norm of normalizedAdditions) {
      this.revokedSerials.add(norm);
    }

    this.appliedRevision = newRevision;
    this.lastSyncMonoNs = monoNowNs ?? this.monoClock();
  }

  /**
   * Adds a serial locally to the revocation blocklist.
   * SECURITY: Does NOT mark the registry as synced and does NOT refresh bus freshness.
   */
  revokeSerial(serialHex: string): void {
    const norm = normalizeCertificateSerial(serialHex);
    if (norm) {
      this.revokedSerials.add(norm);
    }
  }

  isRevoked(serialHex: string): boolean {
    const clean = normalizeCertificateSerial(serialHex);
    if (!clean) return false;
    return this.revokedSerials.has(clean);
  }

  isFresh(): boolean {
    if (!this.synced || this.lastSyncMonoNs === null) {
      return false;
    }
    const elapsedNs = this.monoClock() - this.lastSyncMonoNs;
    if (elapsedNs < 0n) {
      return false;
    }
    return elapsedNs <= BigInt(this.maxFreshnessSeconds) * 1_000_000_000n;
  }

  getFreshnessStatus(): RevocationFreshnessStatus {
    let lastSyncAgeMs: number | null = null;
    if (this.synced && this.lastSyncMonoNs !== null) {
      const elapsedNs = this.monoClock() - this.lastSyncMonoNs;
      lastSyncAgeMs = elapsedNs >= 0n ? Number(elapsedNs / 1_000_000n) : null;
    }
    return {
      synced: this.synced,
      fresh: this.isFresh(),
      appliedRevision: this.appliedRevision >= 0n ? this.appliedRevision.toString() : "unsynced",
      lastSyncAgeMs,
      maxFreshnessSeconds: this.maxFreshnessSeconds,
      revokedCount: this.revokedSerials.size,
    };
  }

  assertFreshness(): void {
    if (!this.synced || this.lastSyncMonoNs === null) {
      const err = new Error(
        "UNAVAILABLE: Certificate revocation bus has not completed initial authoritative synchronization; failing closed",
      );
      (err as any).code = 14; // gRPC UNAVAILABLE
      (err as any).retryAfterMs = 1000;
      throw err;
    }

    const elapsedNs = this.monoClock() - this.lastSyncMonoNs;
    const ageSeconds = Number(elapsedNs) / 1_000_000_000;
    if (elapsedNs < 0n || elapsedNs > BigInt(this.maxFreshnessSeconds) * 1_000_000_000n) {
      const err = new Error(
        `UNAVAILABLE: Certificate revocation bus freshness bound exceeded (${ageSeconds.toFixed(1)}s > ${this.maxFreshnessSeconds}s); failing closed`,
      );
      (err as any).code = 14; // gRPC UNAVAILABLE
      (err as any).retryAfterMs = 1000;
      throw err;
    }
  }

  verifyPeerCertificate(cert: X509Certificate): void {
    this.assertFreshness();
    const serial = cert.serialNumber;
    if (this.isRevoked(serial)) {
      const err = new Error(
        `UNAUTHENTICATED: Certificate serial ${normalizeCertificateSerial(serial)} is revoked`,
      );
      (err as any).code = 16; // gRPC UNAUTHENTICATED
      throw err;
    }
  }
}

export class PeerAuthorizer {
  static extractPeer(
    certRaw: Buffer | string | X509Certificate,
    caCert?: Buffer | string | X509Certificate,
    registry: RevocationRegistry = RevocationRegistry.getInstance(),
  ): AuthenticatedPeer {
    let cert: X509Certificate;
    try {
      cert = certRaw instanceof X509Certificate ? certRaw : new X509Certificate(certRaw);
    } catch (err: any) {
      const authErr = new Error(`UNAUTHENTICATED: Invalid X.509 peer certificate format: ${err.message}`);
      (authErr as any).code = 16; // gRPC UNAUTHENTICATED
      throw authErr;
    }

    // 1. Verify certificate chain against configured Root CA if provided
    if (caCert) {
      let ca: X509Certificate;
      try {
        ca = caCert instanceof X509Certificate ? caCert : new X509Certificate(caCert);
      } catch (err: any) {
        const caErr = new Error(`INTERNAL: Invalid Root CA certificate format: ${err.message}`);
        (caErr as any).code = 13; // gRPC INTERNAL
        throw caErr;
      }

      if (!cert.verify(ca.publicKey)) {
        const authErr = new Error("UNAUTHENTICATED: Certificate signature cannot be verified against trusted Witness CA");
        (authErr as any).code = 16; // gRPC UNAUTHENTICATED
        throw authErr;
      }
    }

    // 2. Verify temporal validity window (validFrom / validTo)
    const now = Date.now();
    const validFrom = new Date(cert.validFrom).getTime();
    const validTo = new Date(cert.validTo).getTime();
    if (now < validFrom) {
      const authErr = new Error(`UNAUTHENTICATED: Certificate is not yet valid (validFrom: ${cert.validFrom})`);
      (authErr as any).code = 16;
      throw authErr;
    }
    if (now > validTo) {
      const authErr = new Error(`UNAUTHENTICATED: Certificate has expired (validTo: ${cert.validTo})`);
      (authErr as any).code = 16;
      throw authErr;
    }

    // 3. Verify certificate revocation status and 30-second freshness bound
    registry.verifyPeerCertificate(cert);

    const serialNumber = normalizeCertificateSerial(cert.serialNumber);
    const sanUris: string[] = [];

    // Parse subjectAltName for URI:spiffe://... or DNS:...
    const san = cert.subjectAltName || "";
    for (const part of san.split(",")) {
      const trimmed = part.trim();
      if (trimmed.startsWith("URI:")) {
        sanUris.push(trimmed.slice(4));
      }
    }

    let identity = sanUris[0];
    if (!identity) {
      // Fallback to CN
      const subject = cert.subject;
      const cnMatch = subject.match(/CN=([^,\n]+)/);
      identity = cnMatch ? cnMatch[1] : subject;
    }

    // Role mapping based on SPIFFE ID or CN
    let role = WitnessRole.UNAUTHORIZED_CLIENT;
    if (identity.includes("/ns/engine/") || identity.includes("engine-pod")) {
      role = WitnessRole.ENGINE_POD;
    } else if (identity.includes("/ns/recovery/") || identity.includes("recovery-worker")) {
      role = WitnessRole.RECOVERY_WORKER;
    } else if (identity.includes("/ns/admin/") || identity.includes("admin-auditor")) {
      role = WitnessRole.ADMIN_AUDITOR;
    }

    return {
      identity,
      role,
      serialNumber,
      sanUris,
    };
  }

  static assertRolePermission(peer: AuthenticatedPeer, method: string): void {
    const m = method.replace(/^\//, "").split("/").pop() || method;

    switch (m) {
      case "GetSyncStatus":
        if (
          peer.role === WitnessRole.ENGINE_POD ||
          peer.role === WitnessRole.RECOVERY_WORKER ||
          peer.role === WitnessRole.ADMIN_AUDITOR
        ) {
          return;
        }
        break;

      case "ReserveTicket":
      case "CommitTicket":
      case "ReleaseTicket":
        if (peer.role === WitnessRole.ENGINE_POD) {
          return;
        }
        break;

      case "ReconcileTicket":
        if (
          peer.role === WitnessRole.ENGINE_POD ||
          peer.role === WitnessRole.RECOVERY_WORKER ||
          peer.role === WitnessRole.ADMIN_AUDITOR
        ) {
          return;
        }
        break;

      case "ListUnfinalizedTickets":
        if (
          peer.role === WitnessRole.RECOVERY_WORKER ||
          peer.role === WitnessRole.ADMIN_AUDITOR
        ) {
          return;
        }
        break;
    }

    const err = new Error(
      `PERMISSION_DENIED: Role ${peer.role} (${peer.identity}) is not authorized to invoke ${m}`,
    );
    (err as any).code = 7; // gRPC PERMISSION_DENIED
    throw err;
  }

  static assertTicketOwnership(peer: AuthenticatedPeer, ticketOwnerIdentity: string): void {
    // Recovery workers or admins may reconcile/audit any ticket
    if (
      peer.role === WitnessRole.RECOVERY_WORKER ||
      peer.role === WitnessRole.ADMIN_AUDITOR
    ) {
      return;
    }

    if (peer.identity !== ticketOwnerIdentity) {
      const err = new Error(
        `PERMISSION_DENIED: Caller identity ${peer.identity} does not own ticket (reserved by ${ticketOwnerIdentity})`,
      );
      (err as any).code = 7; // gRPC PERMISSION_DENIED
      throw err;
    }
  }
}
