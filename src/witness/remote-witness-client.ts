/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: Remote Durable Witness Client
 *
 * Implements the MonotonicWitnessAdapter contract backed by gRPC mTLS 1.3 transport.
 * Enforces zero speculative retry on CommitTicket timeouts, automatic reconciliation
 * on ambiguous commit outcomes, and fail-closed security error translation.
 */

import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";
import type {
  MonotonicWitnessAdapter,
  WitnessReservationRequest,
  WitnessReservationResult,
  WitnessCommitRequest,
  WitnessCommitResult,
  WitnessReleaseRequest,
  WitnessReleaseResult,
  WitnessReconcileRequest,
  WitnessReconcileResult,
  WitnessSyncStatus,
  UnfinalizedWitnessTicket,
  SignedWitnessReceipt,
} from "../monotonic-witness.js";
import { normalizeBudgetWindowType } from "./signing.js";

const GRPC_CODE_NAMES: Record<number, string> = {
  [grpc.status.OK]: "GRPC_OK",
  [grpc.status.CANCELLED]: "GRPC_CANCELLED",
  [grpc.status.UNKNOWN]: "GRPC_UNKNOWN",
  [grpc.status.INVALID_ARGUMENT]: "GRPC_INVALID_ARGUMENT",
  [grpc.status.DEADLINE_EXCEEDED]: "GRPC_DEADLINE_EXCEEDED",
  [grpc.status.NOT_FOUND]: "GRPC_NOT_FOUND",
  [grpc.status.ALREADY_EXISTS]: "GRPC_ALREADY_EXISTS",
  [grpc.status.PERMISSION_DENIED]: "GRPC_PERMISSION_DENIED",
  [grpc.status.RESOURCE_EXHAUSTED]: "GRPC_RESOURCE_EXHAUSTED",
  [grpc.status.FAILED_PRECONDITION]: "GRPC_FAILED_PRECONDITION",
  [grpc.status.ABORTED]: "GRPC_ABORTED",
  [grpc.status.OUT_OF_RANGE]: "GRPC_OUT_OF_RANGE",
  [grpc.status.UNIMPLEMENTED]: "GRPC_UNIMPLEMENTED",
  [grpc.status.INTERNAL]: "GRPC_INTERNAL",
  [grpc.status.UNAVAILABLE]: "GRPC_UNAVAILABLE",
  [grpc.status.DATA_LOSS]: "GRPC_DATA_LOSS",
  [grpc.status.UNAUTHENTICATED]: "GRPC_UNAUTHENTICATED",
};

export class WitnessGrpcError extends Error {
  readonly code: string;
  constructor(
    message: string,
    readonly grpcCode: number,
    readonly originalError?: unknown,
    codeOverride?: string,
  ) {
    super(message);
    this.name = "WitnessGrpcError";
    this.code = codeOverride ?? GRPC_CODE_NAMES[grpcCode] ?? `GRPC_STATUS_${grpcCode}`;
  }
}

export const WITNESS_ERROR_REASON_ACTIVE_LEASE = "PREDECESSOR_ACTIVE_LEASE" as const;
export const WITNESS_ERROR_REASON_ADMISSION_LIMIT = "ADMISSION_LIMIT_EXCEEDED" as const;
const RETRYABLE_ADMISSION_DETAILS = new Set([
  "ADMISSION_QUEUE_FULL",
  "ADMISSION_QUEUE_TIMEOUT",
  "ADMISSION_LIMIT_EXCEEDED",
]);

export class WitnessGrpcResourceExhaustedError extends WitnessGrpcError {
  retryAfterMs?: number;
  witnessErrorReason?: string;
  witnessErrorDetail?: string;
  retryable?: boolean;
  constructor(message: string, originalError?: unknown) {
    super(message, grpc.status.RESOURCE_EXHAUSTED, originalError, "GRPC_RESOURCE_EXHAUSTED");
    this.name = "WitnessGrpcResourceExhaustedError";
  }
}

export class WitnessGrpcUnavailableError extends WitnessGrpcError {
  retryAfterMs?: number;
  witnessErrorReason?: string;
  constructor(message: string, originalError?: unknown) {
    super(message, grpc.status.UNAVAILABLE, originalError, "GRPC_UNAVAILABLE");
    this.name = "WitnessGrpcUnavailableError";
  }
}

export class WitnessGrpcDeadlineExceededError extends WitnessGrpcError {
  constructor(message: string, originalError?: unknown) {
    super(message, grpc.status.DEADLINE_EXCEEDED, originalError, "GRPC_DEADLINE_EXCEEDED");
    this.name = "WitnessGrpcDeadlineExceededError";
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface RemoteWitnessClientOptions {
  endpoint: string;
  caCert?: Buffer;
  clientCert?: Buffer;
  clientKey?: Buffer;
  clientCertPem?: string; // Optional raw PEM string attached via metadata
  serverNameOverride?: string;
  timeoutMs?: number;
  publicKeyPem?: string;
  /** Bounded jittered retries on transient ReserveTicket UNAVAILABLE (default 0). */
  maxUnavailableRetries?: number;
  /**
   * 5I.38: Opt-in bounded retries on ReserveTicket for explicit retryable
   * RESOURCE_EXHAUSTED (ADMISSION_LIMIT_EXCEEDED). Default 0 (disabled), capped at 2.
   */
  maxAdmissionRetries?: number;
  admissionRetryMaxDelayMs?: number;
  retryBaseDelayMs?: number;
  retryMaxDelayMs?: number;
}

export class RemoteDurableWitnessClient implements MonotonicWitnessAdapter {
  readonly name = "RemoteDurableWitnessClient";
  readonly isTestOnlyMock = false;
  readonly publicKeyPem?: string;

  private client: any;
  private clientCertPem?: string;
  private defaultTimeoutMs: number;
  private maxUnavailableRetries: number;
  private maxAdmissionRetries: number;
  private admissionRetryMaxDelayMs: number;
  private retryBaseDelayMs: number;
  private retryMaxDelayMs: number;
  private grpcUnavailableCount = 0;
  private grpcDeadlineExceededCount = 0;
  private admissionRetryAttempts = 0;
  private admissionRetryExhausted = 0;
  private rpcAttempts = 0;

  constructor(options: RemoteWitnessClientOptions) {
    this.publicKeyPem = options.publicKeyPem;
    this.defaultTimeoutMs = options.timeoutMs || 5000;
    this.clientCertPem = options.clientCertPem || options.clientCert?.toString("utf8");
    this.maxUnavailableRetries = Math.max(0, options.maxUnavailableRetries ?? 0);
    const rawAdmRetries = options.maxAdmissionRetries ?? 0;
    this.maxAdmissionRetries =
      typeof rawAdmRetries === "number" && Number.isFinite(rawAdmRetries)
        ? Math.min(2, Math.max(0, Math.floor(rawAdmRetries)))
        : 0;
    const rawAdmMaxDelay = options.admissionRetryMaxDelayMs ?? 250;
    this.admissionRetryMaxDelayMs =
      typeof rawAdmMaxDelay === "number" && Number.isFinite(rawAdmMaxDelay) && rawAdmMaxDelay > 0
        ? Math.floor(rawAdmMaxDelay)
        : 250;
    this.retryBaseDelayMs = Math.max(5, options.retryBaseDelayMs ?? 15);
    this.retryMaxDelayMs = Math.max(this.retryBaseDelayMs, options.retryMaxDelayMs ?? 100);

    const protoPath = path.join(__dirname, "proto", "witness.proto");
    const packageDefinition = protoLoader.loadSync(protoPath, {
      keepCase: true,
      longs: String,
      enums: String,
      defaults: true,
      oneofs: true,
    });

    const protoDescriptor = grpc.loadPackageDefinition(packageDefinition) as any;
    const WitnessServiceClient = protoDescriptor.web3user.witness.v1.WitnessService;

    const channelOptions: Record<string, any> = {
      "grpc.ssl_target_name_override": options.serverNameOverride || "localhost",
      "grpc.default_authority": options.serverNameOverride || "localhost",
    };

    let credentials = grpc.credentials.createInsecure();
    if (options.caCert && options.clientCert && options.clientKey) {
      credentials = grpc.credentials.createSsl(
        options.caCert,
        options.clientKey,
        options.clientCert,
      );
    }

    this.client = new WitnessServiceClient(options.endpoint, credentials, channelOptions);
  }

  close(): void {
    if (this.client) {
      this.client.close();
    }
  }

  private createMetadata(): grpc.Metadata {
    const meta = new grpc.Metadata();
    if (this.clientCertPem) {
      meta.set("x-client-cert-bin", Buffer.from(this.clientCertPem, "utf8"));
    }
    return meta;
  }

  getRpcAttempts(): number {
    return this.rpcAttempts;
  }

  getMetricsSnapshot(): {
    grpcUnavailableCount: number;
    grpcDeadlineExceededCount: number;
    admissionRetryAttempts: number;
    admissionRetryExhausted: number;
  } {
    return {
      grpcUnavailableCount: this.grpcUnavailableCount,
      grpcDeadlineExceededCount: this.grpcDeadlineExceededCount,
      admissionRetryAttempts: this.admissionRetryAttempts,
      admissionRetryExhausted: this.admissionRetryExhausted,
    };
  }

  private mapGrpcError(err: any): Error {
    const message = err.message || "Witness gRPC error";
    const grpcCode = typeof err.code === "number" ? err.code : grpc.status.UNKNOWN;
    switch (grpcCode) {
      case grpc.status.UNAVAILABLE: {
        this.grpcUnavailableCount++;
        const unavailErr = new WitnessGrpcUnavailableError(message, err);
        const retryMeta = err?.metadata?.get?.("retry-after-ms");
        if (Array.isArray(retryMeta) && retryMeta.length > 0) {
          const parsed = Number(retryMeta[0]);
          if (Number.isFinite(parsed) && parsed > 0) {
            unavailErr.retryAfterMs = parsed;
          }
        }
        const reasonMeta = err?.metadata?.get?.("x-witness-error-reason");
        if (Array.isArray(reasonMeta) && reasonMeta.length === 1 && typeof reasonMeta[0] === "string") {
          const rawReason = reasonMeta[0].trim();
          if (rawReason === WITNESS_ERROR_REASON_ACTIVE_LEASE) {
            unavailErr.witnessErrorReason = WITNESS_ERROR_REASON_ACTIVE_LEASE;
          }
        }
        return unavailErr;
      }
      case grpc.status.RESOURCE_EXHAUSTED: {
        const resErr = new WitnessGrpcResourceExhaustedError(message, err);
        const retryMeta = err?.metadata?.get?.("retry-after-ms");
        if (Array.isArray(retryMeta) && retryMeta.length === 1) {
          const parsed = Number(retryMeta[0]);
          if (Number.isFinite(parsed) && parsed > 0) {
            resErr.retryAfterMs = parsed;
          }
        }
        const reasonMeta = err?.metadata?.get?.("x-witness-error-reason");
        if (Array.isArray(reasonMeta) && reasonMeta.length === 1 && typeof reasonMeta[0] === "string") {
          resErr.witnessErrorReason = reasonMeta[0].trim();
        }
        const detailMeta = err?.metadata?.get?.("x-witness-error-detail");
        if (Array.isArray(detailMeta) && detailMeta.length === 1 && typeof detailMeta[0] === "string") {
          resErr.witnessErrorDetail = detailMeta[0].trim();
        }
        const retryableMeta = err?.metadata?.get?.("x-witness-retryable");
        if (Array.isArray(retryableMeta) && retryableMeta.length === 1 && typeof retryableMeta[0] === "string") {
          const rawRetryable = retryableMeta[0].trim();
          if (rawRetryable === "true") {
            resErr.retryable = true;
          } else if (rawRetryable === "false") {
            resErr.retryable = false;
          }
        }
        return resErr;
      }
      case grpc.status.DEADLINE_EXCEEDED: {
        this.grpcDeadlineExceededCount++;
        return new WitnessGrpcDeadlineExceededError(message, err);
      }
      case grpc.status.PERMISSION_DENIED:
      case grpc.status.UNAUTHENTICATED: {
        return new WitnessGrpcError(
          `WitnessSecurityError: ${message}`,
          grpcCode,
          err,
        );
      }
      default:
        return new WitnessGrpcError(message, grpcCode, err);
    }
  }

  // ==========================================================================
  // 1. getSyncStatus
  // ==========================================================================
  async getSyncStatus(lastSeenEpoch?: string, lastSeenSeq?: string): Promise<WitnessSyncStatus> {
    const req = {
      last_seen_epoch_id: lastSeenEpoch || "",
      last_seen_sequence_number: lastSeenSeq || "",
    };

    return new Promise<WitnessSyncStatus>((resolve, reject) => {
      const deadline = new Date(Date.now() + this.defaultTimeoutMs);
      this.rpcAttempts++;
      this.client.GetSyncStatus(
        req,
        this.createMetadata(),
        { deadline },
        (err: any, resp: any) => {
          if (err) return reject(this.mapGrpcError(err));
          resolve({
            healthy: resp.healthy,
            epochId: resp.epoch_id,
            sequenceNumber: resp.sequence_number,
            divergenceDetected: resp.divergence_detected,
            reason: resp.reason,
          });
        },
      );
    });
  }

  // ==========================================================================
  // 2. reserveTicket
  // ==========================================================================
  async reserveTicket(
    request: WitnessReservationRequest & { signal?: AbortSignal; deadlineMs?: number },
  ): Promise<WitnessReservationResult> {
    const req = {
      authorization_id: request.authorizationId,
      binding_digest: request.bindingDigest,
      policy_id: request.policyId,
      policy_revision: request.policyRevision,
      budget_windows: request.budgetWindows?.map((w) => ({
        window_type: w.windowType === "DAILY" ? 2 : 1,
        window_start_seconds: w.windowStart,
        requested_amount: w.requestedAmount,
        max_cumulative_amount: w.maxCumulativeAmount,
      })),
      idempotency_key: request.idempotencyKey || `reserve-${request.authorizationId}`,
      lease_ttl_seconds: 300,
    };

    const clientDeadlineMs = Date.now() + this.defaultTimeoutMs;
    const overallDeadlineMs =
      typeof request.deadlineMs === "number" && Number.isFinite(request.deadlineMs)
        ? Math.min(clientDeadlineMs, request.deadlineMs)
        : clientDeadlineMs;

    let unavailableAttempts = 0;
    let admissionRetries = 0;

    for (;;) {
      if (request.signal?.aborted) {
        throw new WitnessGrpcError(
          "CANCELLED: ReserveTicket caller aborted",
          grpc.status.CANCELLED,
          undefined,
          "GRPC_CANCELLED",
        );
      }
      if (overallDeadlineMs - Date.now() <= 0) {
        this.grpcDeadlineExceededCount++;
        throw new WitnessGrpcDeadlineExceededError("ReserveTicket overall caller deadline exceeded");
      }

      try {
        return await new Promise<WitnessReservationResult>((resolve, reject) => {
          const deadline = new Date(overallDeadlineMs);
          this.rpcAttempts++;
          this.client.ReserveTicket(
            req,
            this.createMetadata(),
            { deadline },
            (err: any, resp: any) => {
              if (err) return reject(this.mapGrpcError(err));

              const decision = resp.decision === "DECISION_ALLOW" ? "ALLOW" : "DENY";
              resolve({
                decision,
                ticketId: resp.ticket_id,
                state: resp.state === "TICKET_STATE_RESERVED" ? "RESERVED" : (resp.state as any),
                reasons: resp.reasons || [],
                leaseExpiresAtSeconds: resp.lease_expires_at_seconds ? Number(resp.lease_expires_at_seconds) : undefined,
              });
            },
          );
        });
      } catch (err: any) {
        const isEligibleAdmission =
          err instanceof WitnessGrpcResourceExhaustedError &&
          err.grpcCode === grpc.status.RESOURCE_EXHAUSTED &&
          err.witnessErrorReason === WITNESS_ERROR_REASON_ADMISSION_LIMIT &&
          typeof err.witnessErrorDetail === "string" &&
          RETRYABLE_ADMISSION_DETAILS.has(err.witnessErrorDetail) &&
          err.retryable === true &&
          typeof err.retryAfterMs === "number" &&
          Number.isFinite(err.retryAfterMs) &&
          err.retryAfterMs > 0;

        if (isEligibleAdmission && admissionRetries < this.maxAdmissionRetries && !request.signal?.aborted) {
          const minDelayMs = Math.ceil(err.retryAfterMs!);
          const maxDelayMs = Math.max(minDelayMs, this.admissionRetryMaxDelayMs);
          const expMinMs = Math.min(maxDelayMs, minDelayMs * Math.pow(2, admissionRetries));
          const maxJitterSpan = Math.min(50, Math.max(10, Math.floor(minDelayMs * 0.5)));
          const jitterMs = Math.floor(Math.random() * (maxJitterSpan + 1));
          const delay = Math.min(maxDelayMs, expMinMs + jitterMs);
          const remainingAfterErr = overallDeadlineMs - Date.now();
          if (remainingAfterErr > delay) {
            admissionRetries++;
            this.admissionRetryAttempts++;
            await new Promise<void>((resolve) => {
              let timer: ReturnType<typeof setTimeout>;
              const onAbort = () => {
                clearTimeout(timer);
                resolve();
              };
              timer = setTimeout(() => {
                request.signal?.removeEventListener("abort", onAbort);
                resolve();
              }, delay);
              request.signal?.addEventListener("abort", onAbort, { once: true });
            });
            continue;
          }
        } else if (
          isEligibleAdmission &&
          this.maxAdmissionRetries > 0 &&
          admissionRetries >= this.maxAdmissionRetries &&
          !request.signal?.aborted
        ) {
          this.admissionRetryExhausted++;
        }

        if (
          (err instanceof WitnessGrpcUnavailableError || err instanceof WitnessGrpcDeadlineExceededError) &&
          unavailableAttempts < this.maxUnavailableRetries &&
          !request.signal?.aborted
        ) {
          const retryAfterMs = (err as any).retryAfterMs;
          const cap = Math.min(this.retryMaxDelayMs, typeof retryAfterMs === "number" ? retryAfterMs : this.retryMaxDelayMs);
          const delay = Math.min(
            cap,
            this.retryBaseDelayMs * Math.pow(2, unavailableAttempts) + Math.floor(Math.random() * this.retryBaseDelayMs),
          );
          if (overallDeadlineMs - Date.now() > delay) {
            unavailableAttempts++;
            await new Promise((r) => setTimeout(r, delay));
            continue;
          }
        }
        throw err;
      }
    }
  }

  // ==========================================================================
  // 3. commitTicket (SEC-M11-01 Zero Speculative Retries; bounded retry ONLY
  //    for explicit server-confirmed PREDECESSOR_ACTIVE_LEASE metadata)
  // ==========================================================================
  async commitTicket(request: WitnessCommitRequest): Promise<WitnessCommitResult> {
    const req = {
      ticket_id: request.ticketId,
      authorization_id: request.authorizationId,
      binding_digest: request.bindingDigest,
      local_committed_at_seconds: request.localCommittedAtSeconds,
      idempotency_key: request.idempotencyKey || `commit-${request.ticketId}`,
    };

    const overallDeadlineMs = Date.now() + this.defaultTimeoutMs;
    const maxActiveLeaseRetries = Math.min(2, this.maxUnavailableRetries);
    const activeLeaseUpperBoundMs = 250;

    for (let attempt = 0; ; attempt++) {
      const remainingBeforeAttempt = overallDeadlineMs - Date.now();
      if (remainingBeforeAttempt <= 0) {
        throw new WitnessGrpcDeadlineExceededError("CommitTicket overall caller deadline exceeded");
      }

      try {
        return await new Promise<WitnessCommitResult>((resolve, reject) => {
          const deadline = new Date(overallDeadlineMs);
          this.rpcAttempts++;
          this.client.CommitTicket(
            req,
            this.createMetadata(),
            { deadline },
            (err: any, resp: any) => {
              if (err) {
                return reject(err);
              }

              const decision = resp.decision === "DECISION_ALLOW" ? "ALLOW" : "DENY";
              let receipt: SignedWitnessReceipt | undefined;
              if (resp.receipt) {
                receipt = {
                  version: 1 as const,
                  witnessId: resp.receipt.witness_id || resp.receipt.witnessId,
                  epochId: resp.receipt.epoch_id || resp.receipt.epochId,
                  sequenceNumber: String(resp.receipt.sequence_number || resp.receipt.sequenceNumber),
                  ticketId: resp.receipt.ticket_id || resp.receipt.ticketId,
                  authorizationId: resp.receipt.authorization_id || resp.receipt.authorizationId,
                  bindingDigest: resp.receipt.binding_digest || resp.receipt.bindingDigest,
                  policyId: resp.receipt.policy_id || resp.receipt.policyId || "default-policy",
                  policyRevision: Number(resp.receipt.policy_revision || resp.receipt.policyRevision || 1),
                  debitedAmount: String(resp.receipt.debited_amount ?? resp.receipt.debitedAmount ?? "0"),
                  budgetWindows: (resp.receipt.budget_windows || resp.receipt.budgetWindows || []).map((bw: any) => ({
                    windowType: normalizeBudgetWindowType(bw.window_type ?? bw.windowType),
                    windowStart: Number(bw.window_start_seconds ?? bw.windowStart ?? 0),
                    cumulativeSpentAfter: String(bw.cumulative_spent_after ?? bw.cumulativeSpentAfter ?? "0"),
                  })),
                  committedAtSeconds: Number(resp.receipt.committed_at_seconds ?? resp.receipt.committedAtSeconds ?? 0),
                  signature: resp.receipt.signature,
                };
              }

              resolve({
                decision,
                receipt: receipt as SignedWitnessReceipt,
                reasons: resp.reasons || [],
                alreadyCommitted: resp.already_committed,
              });
            },
          );
        });
      } catch (err: any) {
        const mapped = this.mapGrpcError(err);
        const isExplicitActiveLease =
          mapped instanceof WitnessGrpcUnavailableError &&
          mapped.witnessErrorReason === WITNESS_ERROR_REASON_ACTIVE_LEASE;

        if (isExplicitActiveLease && attempt < maxActiveLeaseRetries) {
          const base = this.retryBaseDelayMs * Math.pow(2, attempt);
          const jitter = Math.floor(Math.random() * this.retryBaseDelayMs);
          const serverHint =
            typeof mapped.retryAfterMs === "number"
              ? Math.min(activeLeaseUpperBoundMs, mapped.retryAfterMs)
              : activeLeaseUpperBoundMs;
          const delay = Math.min(activeLeaseUpperBoundMs, Math.max(base, serverHint) + jitter);
          const remainingAfterErr = overallDeadlineMs - Date.now();
          if (remainingAfterErr > delay) {
            await new Promise((r) => setTimeout(r, delay));
            continue;
          }
        }

        // SEC-M11-01: For all other UNAVAILABLE / DEADLINE_EXCEEDED (or exhausted retries),
        // do NOT speculate; execute reconcileTicket to discover if commit succeeded.
        if (
          err?.code === grpc.status.DEADLINE_EXCEEDED ||
          err?.code === grpc.status.UNAVAILABLE
        ) {
          try {
            const rec = await this.reconcileTicket({
              ticketId: request.ticketId,
              authorizationId: request.authorizationId,
            });
            if (rec.state === "COMMITTED" && rec.receipt) {
              return {
                decision: "ALLOW",
                receipt: rec.receipt,
                reasons: ["RECOVERED_VIA_AMBIGUOUS_COMMIT_RECONCILIATION"],
                alreadyCommitted: true,
              };
            }
          } catch {
            return {
              decision: "DENY",
              receipt: undefined as any,
              reasons: ["AMBIGUOUS_COMMIT_TIMEOUT_QUARANTINED"],
              alreadyCommitted: false,
            };
          }
        }

        throw mapped;
      }
    }
  }

  // ==========================================================================
  // 4. releaseTicket (bounded transient retry on UNAVAILABLE)
  // ==========================================================================
  async releaseTicket(request: WitnessReleaseRequest): Promise<WitnessReleaseResult> {
    const req = {
      ticket_id: request.ticketId,
      authorization_id: request.authorizationId,
      binding_digest: request.bindingDigest,
      reason: request.reason || "",
      idempotency_key: (request as any).idempotencyKey || `release-${request.ticketId}`,
    };

    const maxTransientRetries = Math.min(1, this.maxUnavailableRetries);
    for (let attempt = 0; ; attempt++) {
      try {
        return await new Promise<WitnessReleaseResult>((resolve, reject) => {
          const deadline = new Date(Date.now() + this.defaultTimeoutMs);
          this.rpcAttempts++;
          this.client.ReleaseTicket(
            req,
            this.createMetadata(),
            { deadline },
            (err: any, resp: any) => {
              if (err) return reject(this.mapGrpcError(err));
              const prev = resp.previous_state?.replace(/^TICKET_STATE_/, "") || "UNKNOWN";
              resolve({
                success: resp.success,
                previousState: prev as any,
                reasons: resp.reasons || [],
              });
            },
          );
        });
      } catch (err: any) {
        if (
          (err instanceof WitnessGrpcUnavailableError || err instanceof WitnessGrpcDeadlineExceededError) &&
          attempt < maxTransientRetries
        ) {
          await new Promise((r) => setTimeout(r, 25));
          continue;
        }
        throw err;
      }
    }
  }

  /**
   * P5: Safely cleans up an abandoned reservation only after reconciling server state.
   * Never releases a COMMITTED ticket or an ambiguous/in-flight COMMITTING_SIGNING_PENDING ticket.
   */
  async cleanupAbandonedReservation(request: {
    ticketId: string;
    authorizationId: string;
    bindingDigest: string;
    reason?: string;
  }): Promise<{
    action:
      | "RELEASED"
      | "ALREADY_COMMITTED"
      | "ALREADY_TERMINAL"
      | "SKIPPED_AMBIGUOUS_IN_FLIGHT"
      | "SKIPPED_AMBIGUOUS_RECONCILE_FAILED"
      | "RELEASE_FAILED";
    reconciledState: string;
    receipt?: SignedWitnessReceipt;
    error?: string;
  }> {
    let rec: WitnessReconcileResult;
    try {
      rec = await this.reconcileTicket({
        ticketId: request.ticketId,
        authorizationId: request.authorizationId,
      });
    } catch (reconcileErr: any) {
      return {
        action: "SKIPPED_AMBIGUOUS_RECONCILE_FAILED",
        reconciledState: "UNKNOWN",
        error: reconcileErr?.message || String(reconcileErr),
      };
    }

    const stateStr = String(rec.state);
    if (stateStr === "COMMITTED") {
      return {
        action: "ALREADY_COMMITTED",
        reconciledState: stateStr,
        receipt: rec.receipt,
      };
    }

    if (stateStr === "COMMITTING_SIGNING_PENDING" || stateStr === "QUARANTINED_UNCONFIRMED") {
      return {
        action: "SKIPPED_AMBIGUOUS_IN_FLIGHT",
        reconciledState: stateStr,
      };
    }

    if (stateStr === "RELEASED" || stateStr === "QUARANTINED_BLOCKED") {
      return {
        action: "ALREADY_TERMINAL",
        reconciledState: stateStr,
      };
    }

    if (stateStr !== "RESERVED") {
      return {
        action: "SKIPPED_AMBIGUOUS_IN_FLIGHT",
        reconciledState: stateStr,
      };
    }

    try {
      await this.releaseTicket({
        ticketId: request.ticketId,
        authorizationId: request.authorizationId,
        bindingDigest: request.bindingDigest,
        reason: request.reason || "abandoned_reservation_cleanup",
      });
      return { action: "RELEASED", reconciledState: rec.state };
    } catch (releaseErr: any) {
      return {
        action: "RELEASE_FAILED",
        reconciledState: rec.state,
        error: releaseErr?.message || String(releaseErr),
      };
    }
  }

  // ==========================================================================
  // 5. reconcileTicket
  // ==========================================================================
  async reconcileTicket(request: WitnessReconcileRequest): Promise<WitnessReconcileResult> {
    const req = {
      ticket_id: request.ticketId || "",
      authorization_id: request.authorizationId || "",
    };

    return new Promise<WitnessReconcileResult>((resolve, reject) => {
      const deadline = new Date(Date.now() + this.defaultTimeoutMs);
      this.rpcAttempts++;
      this.client.ReconcileTicket(
        req,
        this.createMetadata(),
        { deadline },
        (err: any, resp: any) => {
          if (err) return reject(this.mapGrpcError(err));

          const state = resp.state?.replace(/^TICKET_STATE_/, "") || "UNKNOWN";
          let receipt: SignedWitnessReceipt | undefined;
          if (resp.receipt) {
            receipt = {
              version: 1 as const,
              witnessId: resp.receipt.witness_id || resp.receipt.witnessId,
              epochId: resp.receipt.epoch_id || resp.receipt.epochId,
              sequenceNumber: String(resp.receipt.sequence_number || resp.receipt.sequenceNumber),
              ticketId: resp.receipt.ticket_id || resp.receipt.ticketId,
              authorizationId: resp.receipt.authorization_id || resp.receipt.authorizationId,
              bindingDigest: resp.receipt.binding_digest || resp.receipt.bindingDigest,
              policyId: resp.receipt.policy_id || resp.receipt.policyId || "default-policy",
              policyRevision: Number(resp.receipt.policy_revision || resp.receipt.policyRevision || 1),
              debitedAmount: String(resp.receipt.debited_amount ?? resp.receipt.debitedAmount ?? "0"),
              budgetWindows: (resp.receipt.budget_windows || resp.receipt.budgetWindows || []).map((bw: any) => ({
                windowType: normalizeBudgetWindowType(bw.window_type ?? bw.windowType),
                windowStart: Number(bw.window_start_seconds ?? bw.windowStart ?? 0),
                cumulativeSpentAfter: String(bw.cumulative_spent_after ?? bw.cumulativeSpentAfter ?? "0"),
              })),
              committedAtSeconds: Number(resp.receipt.committed_at_seconds ?? resp.receipt.committedAtSeconds ?? 0),
              signature: resp.receipt.signature,
            };
          }

          resolve({
            ticketId: resp.ticket_id,
            state: state as any,
            receipt,
            reasons: resp.reasons || [],
          });
        },
      );
    });
  }

  // ==========================================================================
  // 6. listUnfinalizedTickets
  // ==========================================================================
  async listUnfinalizedTickets(): Promise<UnfinalizedWitnessTicket[]> {
    const req = {
      limit: 500,
      cursor_created_at_seconds: 0,
      cursor_ticket_id: "",
    };

    return new Promise<UnfinalizedWitnessTicket[]>((resolve, reject) => {
      const deadline = new Date(Date.now() + this.defaultTimeoutMs);
      this.rpcAttempts++;
      this.client.ListUnfinalizedTickets(
        req,
        this.createMetadata(),
        { deadline },
        (err: any, resp: any) => {
          if (err) return reject(this.mapGrpcError(err));

          const mapped: UnfinalizedWitnessTicket[] = (resp.tickets || []).map((t: any) => ({
            ticketId: t.ticket_id,
            authorizationId: t.authorization_id,
            epochId: t.epoch_id,
            bindingDigest: t.binding_digest,
            state: t.state?.replace(/^TICKET_STATE_/, "") as any,
            reservedAt: Number(t.reserved_at_seconds),
            expiresAt: Number(t.expires_at_seconds),
          }));

          resolve(mapped);
        },
      );
    });
  }
}
