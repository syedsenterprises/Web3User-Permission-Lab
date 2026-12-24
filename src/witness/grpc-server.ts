/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: gRPC Server & Transport Setup
 *
 * Configures pure JavaScript @grpc/grpc-js server with mTLS 1.3, executes startup dependency
 * assertions strictly before listener binding, runs startup outbox sweep, and binds the 6 RPC handlers.
 */

import * as path from "node:path";
import * as fs from "node:fs";
import * as http from "node:http";
import { fileURLToPath } from "node:url";
import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";
import { DependencyPinValidator } from "./dependency-validator.js";
import { GrpcWitnessServiceImpl } from "./grpc-service.js";
import type { AdmissionDrainResult } from "./admission-control.js";
import { PeerAuthorizer, RevocationRegistry, type AuthenticatedPeer } from "./auth.js";
import {
  RevocationFreshnessWorker,
  type RevocationWorkerStatus,
} from "./revocation-worker.js";
import type { EtcdClientAdapter } from "./etcd-client-adapter.js";
import { X509Certificate } from "node:crypto";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface GrpcServerOptions {
  serviceImpl: GrpcWitnessServiceImpl;
  caCert?: Buffer;
  serverCert?: Buffer;
  serverKey?: Buffer;
  port?: number;
  host?: string;
  skipDependencyCheck?: boolean;
  revocationRegistry?: RevocationRegistry;
  revocationWorker?: RevocationFreshnessWorker;
  etcdAdapter?: EtcdClientAdapter;
  disableLeaseSweeper?: boolean;
  /** 5I.43C: Bounded graceful drain period in ms (default 2000). */
  drainGraceMs?: number;
  /** 5I.49B: Optional opt-in HTTP health/readiness probe port (/healthz, /readyz, /metrics). Disabled when undefined. */
  healthPort?: number;
  healthHost?: string;
  onHealthListening?: (port: number) => void;
  /** 5I.54: Bounded timeout in ms for /readyz database health check (default 1500). */
  healthCheckTimeoutMs?: number;
  /** BLK-05: Optional consensus cross-store recovery check executed before readiness and listener bind. */
  consensusRecoveryCheck?: () => Promise<{ ready: boolean; status: string; reason?: string }>;
  /** BLK-05 Phase 3B-2E: Explicit consensus mode ('pg-only' default or 'etcd-consensus'). */
  consensusMode?: "pg-only" | "etcd-consensus";
  /** BLK-05 Phase 3B-2E: Bounded etcd health check for /readyz when etcd-consensus is active. */
  etcdHealthCheck?: () => Promise<boolean>;
}

export interface ServerReadinessStatus {
  alive: boolean;
  ready: boolean;
  startupReconciliationComplete: boolean;
  shuttingDown: boolean;
  admissionAccepting: boolean;
  revocation: RevocationWorkerStatus | null;
}

export interface ServerHealthStatus extends ServerReadinessStatus {
  databaseAvailable: boolean;
  etcdAvailable?: boolean;
  reservationStateReconciled: boolean;
  historicalReceiptsAvailable: boolean;
  auditHistoryComplete: boolean;
}

export type DependencyCloseState = "not_applicable" | "pending" | "closed" | "failed";

export interface ServerShutdownReport {
  admissionStopped: boolean;
  drainResult: AdmissionDrainResult | null;
  grpcServerStopped: boolean;
  forcedTransportShutdown: boolean;
  dependenciesClosed: boolean;
  deferredCleanupPending: boolean;
  cleanupPartiallyFailed: boolean;
  deferredDependencies: string[];
  dependencyStates: {
    leaseSweeper: DependencyCloseState;
    revocationWorker: DependencyCloseState;
    signer: DependencyCloseState;
  };
  cleanupErrors: Record<string, string>;
  unfinishedScopesReconciliationRequired: boolean;
}

export interface StartedGrpcWitnessServer {
  server: grpc.Server;
  port: number;
  host: string;
  healthPort?: number;
  stop: () => Promise<void>;
  getReadiness: () => ServerReadinessStatus;
  checkHealth: () => Promise<ServerHealthStatus>;
  getShutdownReport: () => ServerShutdownReport | null;
}

export async function startGrpcWitnessServer(
  options: GrpcServerOptions,
): Promise<StartedGrpcWitnessServer> {
  // Step 0: Strict Startup Dependency & Prototypes Assertion
  if (!options.skipDependencyCheck) {
    DependencyPinValidator.assertPinnedDependencies();
  }

  // Step 0.5: Initialize Signer strictly before outbox reconciliation sweep and listener binding
  let signerInitialized = false;
  if (typeof options.serviceImpl.initializeSigner === "function") {
    await options.serviceImpl.initializeSigner();
    signerInitialized = true;
  }

  let server: grpc.Server | null = null;
  let worker: RevocationFreshnessWorker | null = null;
  let workerStarted = false;
  let registry: RevocationRegistry;

  if (options.revocationWorker) {
    worker = options.revocationWorker;
    registry = worker.getRegistry();
  } else if (typeof options.serviceImpl.getPool === "function" && options.serviceImpl.getPool()) {
    registry = options.revocationRegistry ?? new RevocationRegistry();
    worker = new RevocationFreshnessWorker({
      pool: options.serviceImpl.getPool(),
      registry,
      etcdAdapter: options.etcdAdapter,
    });
  } else {
    registry = options.revocationRegistry ?? RevocationRegistry.getInstance();
  }

  let httpServer: http.Server | null = null;
  let boundHealthPort: number | undefined = undefined;
  let serverStopped = false;
  let startupReconciliationComplete = false;

  const getReadiness = (): ServerReadinessStatus => {
    const revStatus = worker ? worker.getStatus() : null;
    const alive = !serverStopped;
    const admissionAccepting = !serverStopped;
    const ready =
      !serverStopped &&
      startupReconciliationComplete &&
      registry.isFresh() &&
      (revStatus ? revStatus.ready : true);
    return {
      alive,
      ready,
      startupReconciliationComplete,
      shuttingDown: serverStopped,
      admissionAccepting,
      revocation: revStatus,
    };
  };

  const dbCheckTimeoutMs = Math.max(1, Math.floor(options.healthCheckTimeoutMs ?? 1500));

  const checkHealth = async (): Promise<ServerHealthStatus> => {
    const base = getReadiness();
    if (serverStopped) {
      return {
        ...base,
        ready: false,
        databaseAvailable: false,
        ...(typeof options.etcdHealthCheck === "function" ? { etcdAvailable: false } : {}),
        reservationStateReconciled: false,
        historicalReceiptsAvailable: false,
        auditHistoryComplete: false,
      };
    }
    const pool = typeof options.serviceImpl.getPool === "function" ? options.serviceImpl.getPool() : null;
    let databaseAvailable = true;
    if (pool && typeof pool.query === "function") {
      let timer: NodeJS.Timeout | null = null;
      try {
        // Bound DB probe so /readyz returns 503 promptly instead of blocking on pool/TCP timeouts.
        const queryPromise = Promise.resolve(pool.query("SELECT 1")).then(
          () => true,
          () => false,
        );
        const timeoutPromise = new Promise<boolean>((resolve) => {
          timer = setTimeout(() => resolve(false), dbCheckTimeoutMs);
          timer.unref?.();
        });
        databaseAvailable = await Promise.race([queryPromise, timeoutPromise]);
      } catch {
        databaseAvailable = false;
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
    let etcdAvailable = true;
    if (typeof options.etcdHealthCheck === "function") {
      let etcdTimer: NodeJS.Timeout | null = null;
      try {
        const etcdPromise = Promise.resolve(options.etcdHealthCheck()).then(
          (ok) => Boolean(ok),
          () => false,
        );
        const timeoutPromise = new Promise<boolean>((resolve) => {
          etcdTimer = setTimeout(() => resolve(false), dbCheckTimeoutMs);
          etcdTimer.unref?.();
        });
        etcdAvailable = await Promise.race([etcdPromise, timeoutPromise]);
      } catch {
        etcdAvailable = false;
      } finally {
        if (etcdTimer) clearTimeout(etcdTimer);
      }
    }
    let reservationStateReconciled = true;
    let historicalReceiptsAvailable = true;
    let auditHistoryComplete = true;
    if (databaseAvailable && pool && typeof pool.query === "function") {
      let recTimer: NodeJS.Timeout | null = null;
      try {
        const recQuery = Promise.resolve(
          pool.query(
            `SELECT
               COALESCE(SUM(CASE WHEN recovery_fenced = TRUE AND operator_reconciled = FALSE THEN 1 ELSE 0 END), 0)::int AS fenced_unreconciled,
               COALESCE(SUM(CASE WHEN quarantine_detail_status = 'PARTIAL_UNKNOWN_PRE_SNAPSHOT' THEN 1 ELSE 0 END), 0)::int AS partial_quarantine
             FROM witness_accumulators`,
          ),
        ).then(
          (res) => res?.rows?.[0] ?? null,
          () => null,
        );
        const recTimeout = new Promise<null>((resolve) => {
          recTimer = setTimeout(() => resolve(null), dbCheckTimeoutMs);
          recTimer.unref?.();
        });
        const row = await Promise.race([recQuery, recTimeout]);
        if (row && typeof row === "object") {
          const fencedCount = Number((row as Record<string, unknown>).fenced_unreconciled ?? 0);
          const partialCount = Number((row as Record<string, unknown>).partial_quarantine ?? 0);
          if (Number.isFinite(fencedCount) && fencedCount > 0) {
            reservationStateReconciled = false;
          }
          if (Number.isFinite(partialCount) && partialCount > 0) {
            historicalReceiptsAvailable = false;
            auditHistoryComplete = false;
          }
        }
      } catch {
        // Ignore on mock pools or pre-Migration-009 schemas.
      } finally {
        if (recTimer) clearTimeout(recTimer);
      }
    }
    return {
      ...base,
      ready: base.ready && databaseAvailable && etcdAvailable,
      databaseAvailable,
      ...(typeof options.etcdHealthCheck === "function" ? { etcdAvailable } : {}),
      reservationStateReconciled,
      historicalReceiptsAvailable,
      auditHistoryComplete,
    };
  };

  const renderPrometheusMetrics = (): string => {
    const r = getReadiness();
    const activeScopes =
      typeof options.serviceImpl.getActiveAdmissionScopeCount === "function"
        ? options.serviceImpl.getActiveAdmissionScopeCount()
        : 0;
    const snap =
      typeof options.serviceImpl.getMetricsSnapshot === "function"
        ? options.serviceImpl.getMetricsSnapshot()
        : null;

    const lines: string[] = [
      "# HELP web3user_witness_alive Witness process liveness state (1=alive, 0=stopped).",
      "# TYPE web3user_witness_alive gauge",
      `web3user_witness_alive ${r.alive ? 1 : 0}`,
      "# HELP web3user_witness_ready Witness readiness state excluding async DB probe (1=ready, 0=not ready).",
      "# TYPE web3user_witness_ready gauge",
      `web3user_witness_ready ${r.ready ? 1 : 0}`,
      "# HELP web3user_witness_shutting_down Witness graceful shutdown state (1=shutting down, 0=running).",
      "# TYPE web3user_witness_shutting_down gauge",
      `web3user_witness_shutting_down ${r.shuttingDown ? 1 : 0}`,
      "# HELP web3user_witness_startup_reconciliation_complete Startup outbox reconciliation status (1=complete, 0=pending).",
      "# TYPE web3user_witness_startup_reconciliation_complete gauge",
      `web3user_witness_startup_reconciliation_complete ${r.startupReconciliationComplete ? 1 : 0}`,
      "# HELP web3user_witness_admission_accepting Whether admission accepts new RPCs (1=yes, 0=no).",
      "# TYPE web3user_witness_admission_accepting gauge",
      `web3user_witness_admission_accepting ${r.admissionAccepting ? 1 : 0}`,
      "# HELP web3user_witness_active_admission_scopes Current active in-flight admission scopes.",
      "# TYPE web3user_witness_active_admission_scopes gauge",
      `web3user_witness_active_admission_scopes ${activeScopes}`,
    ];

    if (snap) {
      lines.push(
        "# HELP web3user_witness_reserves_succeeded_total Total succeeded ReserveTicket operations.",
        "# TYPE web3user_witness_reserves_succeeded_total counter",
        `web3user_witness_reserves_succeeded_total ${snap.reservesSucceeded}`,
        "# HELP web3user_witness_commits_succeeded_total Total succeeded CommitTicket operations.",
        "# TYPE web3user_witness_commits_succeeded_total counter",
        `web3user_witness_commits_succeeded_total ${snap.commitsSucceeded}`,
        "# HELP web3user_witness_grpc_unavailable_total Total gRPC UNAVAILABLE responses emitted.",
        "# TYPE web3user_witness_grpc_unavailable_total counter",
        `web3user_witness_grpc_unavailable_total ${snap.grpcUnavailableCount}`,
        "# HELP web3user_witness_grpc_deadline_exceeded_total Total gRPC DEADLINE_EXCEEDED responses emitted.",
        "# TYPE web3user_witness_grpc_deadline_exceeded_total counter",
        `web3user_witness_grpc_deadline_exceeded_total ${snap.grpcDeadlineExceededCount}`,
        "# HELP web3user_witness_phase2_failures_total Total Phase 2 signing failures.",
        "# TYPE web3user_witness_phase2_failures_total counter",
        `web3user_witness_phase2_failures_total ${snap.phase2Failures}`,
        "# HELP web3user_witness_quarantined_total Total quarantined ambiguous commits.",
        "# TYPE web3user_witness_quarantined_total counter",
        `web3user_witness_quarantined_total ${snap.quarantinedCount}`,
        "# HELP web3user_witness_pg_pool_connections PostgreSQL pool connection counts by state.",
        "# TYPE web3user_witness_pg_pool_connections gauge",
        `web3user_witness_pg_pool_connections{state="total"} ${snap.pgPool.totalCount}`,
        `web3user_witness_pg_pool_connections{state="idle"} ${snap.pgPool.idleCount}`,
        `web3user_witness_pg_pool_connections{state="waiting"} ${snap.pgPool.waitingCount}`,
      );
      if (snap.admission) {
        lines.push(
          "# HELP web3user_witness_admission_commit_queue_depth Current CommitTicket admission queue depth.",
          "# TYPE web3user_witness_admission_commit_queue_depth gauge",
          `web3user_witness_admission_commit_queue_depth ${snap.admission.commitQueueDepth ?? 0}`,
          "# HELP web3user_witness_admission_commit_queue_timed_out_total Total CommitTicket queue timeouts.",
          "# TYPE web3user_witness_admission_commit_queue_timed_out_total counter",
          `web3user_witness_admission_commit_queue_timed_out_total ${snap.admission.commitQueueTimedOut ?? 0}`,
        );
      }
    }

    lines.push(
      "# HELP process_resident_memory_bytes Resident set size in bytes.",
      "# TYPE process_resident_memory_bytes gauge",
      `process_resident_memory_bytes ${process.memoryUsage().rss}`,
      "# HELP process_uptime_seconds Process uptime in seconds.",
      "# TYPE process_uptime_seconds gauge",
      `process_uptime_seconds ${Math.floor(process.uptime())}`,
    );

    return lines.join("\n") + "\n";
  };

  try {
    if (options.healthPort !== undefined) {
      const hHost = options.healthHost || options.host || "127.0.0.1";
      httpServer = http.createServer(async (req, res) => {
        const urlPath = (req.url || "/").split("?")[0];
        if (req.method !== "GET") {
          res.writeHead(405, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "METHOD_NOT_ALLOWED" }));
          return;
        }
        if (urlPath === "/healthz") {
          const r = getReadiness();
          res.writeHead(r.alive ? 200 : 503, { "content-type": "application/json" });
          res.end(JSON.stringify({ alive: r.alive, status: r.alive ? "ok" : "stopped" }));
          return;
        }
        if (urlPath === "/readyz") {
          try {
            const h = await checkHealth();
            res.writeHead(h.ready ? 200 : 503, { "content-type": "application/json" });
            res.end(
              JSON.stringify({
                alive: h.alive,
                ready: h.ready,
                startupReconciliationComplete: h.startupReconciliationComplete,
                shuttingDown: h.shuttingDown,
                admissionAccepting: h.admissionAccepting,
                databaseAvailable: h.databaseAvailable,
                ...(h.etcdAvailable !== undefined ? { etcdAvailable: h.etcdAvailable } : {}),
                revocationReady: h.revocation ? h.revocation.ready : true,
                reservationStateReconciled: h.reservationStateReconciled,
                historicalReceiptsAvailable: h.historicalReceiptsAvailable,
                auditHistoryComplete: h.auditHistoryComplete,
              }),
            );
          } catch {
            res.writeHead(503, { "content-type": "application/json" });
            res.end(JSON.stringify({ alive: !serverStopped, ready: false }));
          }
          return;
        }
        if (urlPath === "/metrics") {
          res.writeHead(200, { "content-type": "text/plain; version=0.0.4; charset=utf-8" });
          res.end(renderPrometheusMetrics());
          return;
        }
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "NOT_FOUND" }));
      });
      await new Promise<void>((resolveHttp, rejectHttp) => {
        httpServer!.once("error", rejectHttp);
        httpServer!.listen(options.healthPort!, hHost, () => {
          httpServer!.removeListener("error", rejectHttp);
          const addr = httpServer!.address();
          boundHealthPort = typeof addr === "object" && addr ? addr.port : options.healthPort;
          options.onHealthListening?.(boundHealthPort!);
          resolveHttp();
        });
      });
    }

    // Step 1: Execute Startup Outbox Reconciliation Sweep & Consensus Cross-Store Recovery
    if (options.consensusMode === "etcd-consensus") {
      if (typeof options.consensusRecoveryCheck !== "function") {
        throw new Error(
          "consensusRecoveryCheck is required when consensusMode is 'etcd-consensus'",
        );
      }
      // In etcd-consensus mode, cross-store recovery MUST run BEFORE startup outbox reconciliation
      // so committed etcd proposals are projected to PostgreSQL before expired leases are inspected.
      const recovery = await options.consensusRecoveryCheck();
      if (!recovery.ready) {
        throw new Error(
          `Consensus cross-store recovery failed (${recovery.status}): ${recovery.reason ?? "unresolved"}`,
        );
      }
      await options.serviceImpl.startupOutboxReconciliationSweep();
    } else {
      await options.serviceImpl.startupOutboxReconciliationSweep();
      if (typeof options.consensusRecoveryCheck === "function") {
        const recovery = await options.consensusRecoveryCheck();
        if (!recovery.ready) {
          throw new Error(
            `Consensus cross-store recovery failed (${recovery.status}): ${recovery.reason ?? "unresolved"}`,
          );
        }
      }
    }
    startupReconciliationComplete = true;
    if (!options.disableLeaseSweeper && typeof options.serviceImpl.startLeaseSweeper === "function") {
      options.serviceImpl.startLeaseSweeper();
    }

    // Step 1.5: Complete initial authoritative certificate revocation sync BEFORE binding listener
    if (worker) {
      await worker.start();
      workerStarted = true;
    }

    // Step 2: Load Protocol Buffers Definition
    const protoPath = path.join(__dirname, "proto", "witness.proto");
    const packageDefinition = protoLoader.loadSync(protoPath, {
      keepCase: true,
      longs: String,
      enums: String,
      defaults: true,
      oneofs: true,
    });

    const protoDescriptor = grpc.loadPackageDefinition(packageDefinition) as any;
    const witnessProto = protoDescriptor.web3user.witness.v1.WitnessService;

    // Step 3: Instantiate gRPC Server
    server = new grpc.Server();

    // Helper to extract authenticated peer strictly from actual TLS session socket
    function extractCallPeer(call: any): AuthenticatedPeer {
      const socket = call.call?.stream?.session?.socket;
      let peerCert: X509Certificate | null = null;
      if (socket && typeof socket.getPeerX509Certificate === "function") {
        try {
          peerCert = socket.getPeerX509Certificate();
        } catch {
          peerCert = null;
        }
      }

      if (!peerCert) {
        const err = new Error(
          "UNAUTHENTICATED: Mutual TLS required; peer certificate not present on TLS transport",
        );
        (err as any).code = grpc.status.UNAUTHENTICATED;
        throw err;
      }

      return PeerAuthorizer.extractPeer(peerCert, options.caCert, registry);
    }

    // Adapter wrapping async service methods to standard gRPC callback signature
    function wrapRpc(
      fn: (call: any, peer: AuthenticatedPeer) => Promise<any>,
    ): (call: any, callback: grpc.sendUnaryData<any>) => void {
      return (call: any, callback: grpc.sendUnaryData<any>) => {
        try {
          const peer = extractCallPeer(call);
          fn(call, peer)
            .then((result) => callback(null, result))
            .catch((err) => {
              const grpcErr: grpc.ServiceError = {
                name: err.name || "ServiceError",
                message: err.message,
                code: err.code || grpc.status.INTERNAL,
                details: err.message,
                metadata: new grpc.Metadata(),
              };
              if ((err as any).retryAfterMs && (err as any).retryable !== false) {
                grpcErr.metadata.set("retry-after-ms", String((err as any).retryAfterMs));
              }
              if ((err as any).predecessorReason === "activeLease" && (err as any).activeLeaseRetryable === true) {
                grpcErr.metadata.set("x-witness-error-reason", "PREDECESSOR_ACTIVE_LEASE");
              }
              if ((err as any).admissionReason === "ADMISSION_LIMIT_EXCEEDED") {
                grpcErr.metadata.set("x-witness-error-reason", "ADMISSION_LIMIT_EXCEEDED");
                if (typeof (err as any).detailReason === "string") {
                  grpcErr.metadata.set("x-witness-error-detail", (err as any).detailReason);
                }
                if (typeof (err as any).retryable === "boolean") {
                  grpcErr.metadata.set("x-witness-retryable", (err as any).retryable ? "true" : "false");
                }
              }
              callback(grpcErr, null);
            });
        } catch (authErr: any) {
          const grpcErr: grpc.ServiceError = {
            name: authErr.name || "AuthError",
            message: authErr.message,
            code: authErr.code || grpc.status.UNAUTHENTICATED,
            details: authErr.message,
            metadata: new grpc.Metadata(),
          };
          if ((authErr as any).retryAfterMs) {
            grpcErr.metadata.set("retry-after-ms", String((authErr as any).retryAfterMs));
          }
          callback(grpcErr, null);
        }
      };
    }

    // Bind service implementation
    server.addService(witnessProto.service, {
      GetSyncStatus: wrapRpc((call, peer) => options.serviceImpl.getSyncStatus(call, peer)),
      ReserveTicket: wrapRpc((call, peer) => options.serviceImpl.reserveTicket(call, peer)),
      CommitTicket: wrapRpc((call, peer) => options.serviceImpl.commitTicket(call, peer)),
      ReleaseTicket: wrapRpc((call, peer) => options.serviceImpl.releaseTicket(call, peer)),
      ReconcileTicket: wrapRpc((call, peer) => options.serviceImpl.reconcileTicket(call, peer)),
      ListUnfinalizedTickets: wrapRpc((call, peer) => options.serviceImpl.listUnfinalizedTickets(call, peer)),
    });

    // Step 4: Configure Credentials (mTLS vs Insecure)
    let credentials = grpc.ServerCredentials.createInsecure();
    if (options.caCert && options.serverCert && options.serverKey) {
      credentials = grpc.ServerCredentials.createSsl(
        options.caCert,
        [
          {
            cert_chain: options.serverCert,
            private_key: options.serverKey,
          },
        ],
        true, // require client cert validation
      );
    }

    // Step 5: Bind Listener to Port
    const host = options.host || "127.0.0.1";
    const requestedPort = options.port !== undefined ? options.port : 0;

    return await new Promise<StartedGrpcWitnessServer>((resolve, reject) => {
      server!.bindAsync(`${host}:${requestedPort}`, credentials, (err, boundPort) => {
        if (err) {
          try {
            server!.forceShutdown();
          } catch {}
          return reject(err);
        }

        let activeStopPromise: Promise<void> | null = null;
        let completedStopPromise: Promise<void> | null = null;
        let dependenciesClosed = false;
        let depsClosePromise: Promise<void> | null = null;
        let lastShutdownReport: ServerShutdownReport | null = null;

        const depStates: ServerShutdownReport["dependencyStates"] = {
          leaseSweeper:
            typeof options.serviceImpl.stopLeaseSweeper === "function" ? "pending" : "not_applicable",
          revocationWorker: worker ? "pending" : "not_applicable",
          signer:
            typeof options.serviceImpl.closeSigner === "function" ? "pending" : "not_applicable",
        };
        const depErrors: Record<string, string> = {};

        const getUnclosedDeps = (): string[] => {
          const out: string[] = [];
          if (depStates.leaseSweeper === "pending" || depStates.leaseSweeper === "failed") {
            out.push("leaseSweeper");
          }
          if (depStates.revocationWorker === "pending" || depStates.revocationWorker === "failed") {
            out.push("revocationWorker");
          }
          if (depStates.signer === "pending" || depStates.signer === "failed") {
            out.push("signer");
          }
          return out;
        };

        const syncReportCleanupFields = (): void => {
          const unclosed = getUnclosedDeps();
          const anyFailed =
            depStates.leaseSweeper === "failed" ||
            depStates.revocationWorker === "failed" ||
            depStates.signer === "failed";
          const allClosed = unclosed.length === 0;
          dependenciesClosed = allClosed;
          if (lastShutdownReport) {
            lastShutdownReport.dependenciesClosed = allClosed;
            lastShutdownReport.deferredCleanupPending = !allClosed;
            lastShutdownReport.cleanupPartiallyFailed = anyFailed;
            lastShutdownReport.deferredDependencies = unclosed;
            lastShutdownReport.dependencyStates = { ...depStates };
            lastShutdownReport.cleanupErrors = { ...depErrors };
          }
        };

        const closeDependenciesOnce = (): Promise<void> => {
          if (dependenciesClosed) return Promise.resolve();
          if (depsClosePromise) return depsClosePromise;
          depsClosePromise = (async () => {
            if (depStates.leaseSweeper === "pending" || depStates.leaseSweeper === "failed") {
              try {
                await options.serviceImpl.stopLeaseSweeper!();
                depStates.leaseSweeper = "closed";
                delete depErrors.leaseSweeper;
              } catch (err) {
                depStates.leaseSweeper = "failed";
                depErrors.leaseSweeper = String((err as any)?.message ?? err);
              }
            }
            if (worker && (depStates.revocationWorker === "pending" || depStates.revocationWorker === "failed")) {
              try {
                await worker.stop();
                depStates.revocationWorker = "closed";
                delete depErrors.revocationWorker;
              } catch (err) {
                depStates.revocationWorker = "failed";
                depErrors.revocationWorker = String((err as any)?.message ?? err);
              }
            }
            if (httpServer) {
              const hs = httpServer;
              httpServer = null;
              await new Promise<void>((resHttp) => hs.close(() => resHttp()));
            }
            if (depStates.signer === "pending" || depStates.signer === "failed") {
              try {
                await options.serviceImpl.closeSigner!();
                depStates.signer = "closed";
                delete depErrors.signer;
              } catch (err) {
                depStates.signer = "failed";
                depErrors.signer = String((err as any)?.message ?? err);
              }
            }

            syncReportCleanupFields();
            const failedKeys = Object.keys(depErrors);
            if (failedKeys.length > 0) {
              throw new Error(
                `DEPENDENCY_CLEANUP_FAILED (${failedKeys.join(", ")}): ${failedKeys
                  .map((k) => `${k}=${depErrors[k]}`)
                  .join("; ")}`,
              );
            }
          })().finally(() => {
            depsClosePromise = null;
          });
          return depsClosePromise;
        };

        const stop = (): Promise<void> => {
          if (activeStopPromise) {
            return activeStopPromise;
          }
          if (lastShutdownReport && dependenciesClosed) {
            return completedStopPromise ?? Promise.resolve();
          }
          if (lastShutdownReport && !dependenciesClosed) {
            const remaining =
              typeof options.serviceImpl.getActiveAdmissionScopeCount === "function"
                ? options.serviceImpl.getActiveAdmissionScopeCount()
                : 0;
            if (remaining === 0) {
              const p = closeDependenciesOnce().finally(() => {
                if (dependenciesClosed && !completedStopPromise) {
                  completedStopPromise = p;
                }
                activeStopPromise = null;
              });
              activeStopPromise = p;
              return activeStopPromise;
            }
            if (lastShutdownReport.drainResult) {
              lastShutdownReport.drainResult = {
                ...lastShutdownReport.drainResult,
                remainingScopes: remaining,
              };
            }
            return Promise.resolve();
          }

          serverStopped = true;
          const drainGraceMs =
            typeof options.drainGraceMs === "number" && Number.isFinite(options.drainGraceMs) && options.drainGraceMs >= 0
              ? Math.floor(options.drainGraceMs)
              : 2000;

          const p = (async () => {
            let drainRes: AdmissionDrainResult | null = null;
            if (typeof options.serviceImpl.drainAdmission === "function") {
              drainRes = await options.serviceImpl.drainAdmission(drainGraceMs);
            } else if (typeof options.serviceImpl.shutdownAdmission === "function") {
              options.serviceImpl.shutdownAdmission();
              drainRes = { state: "DRAINED", drained: true, remainingScopes: 0, elapsedMs: 0 };
            }

            const forced = drainRes?.state === "FORCED" || (drainRes?.remainingScopes ?? 0) > 0;

            if (forced) {
              // Force gRPC transport down without falsely closing dependencies needed by unfinished scopes
              try {
                server!.forceShutdown();
              } catch {}
              const unclosed = getUnclosedDeps();
              lastShutdownReport = {
                admissionStopped: true,
                drainResult: drainRes,
                grpcServerStopped: true,
                forcedTransportShutdown: true,
                dependenciesClosed: unclosed.length === 0,
                deferredCleanupPending: unclosed.length > 0,
                cleanupPartiallyFailed: false,
                deferredDependencies: unclosed,
                dependencyStates: { ...depStates },
                cleanupErrors: { ...depErrors },
                unfinishedScopesReconciliationRequired: true,
              };
              if (typeof options.serviceImpl.whenAdmissionScopesReleased === "function") {
                void options.serviceImpl
                  .whenAdmissionScopesReleased()
                  .then(() => closeDependenciesOnce())
                  .catch(() => {
                    // Failure is recorded in dependencyStates / cleanupErrors on ServerShutdownReport
                    // and recoverable on subsequent stop() calls.
                  });
              }
              return;
            }

            await new Promise<void>((res) => {
              const fallback = setTimeout(() => {
                try {
                  server!.forceShutdown();
                } catch {}
                res();
              }, drainGraceMs);
              if (typeof fallback.unref === "function") fallback.unref();
              server!.tryShutdown(() => {
                clearTimeout(fallback);
                res();
              });
            });
            lastShutdownReport = {
              admissionStopped: true,
              drainResult: drainRes,
              grpcServerStopped: true,
              forcedTransportShutdown: false,
              dependenciesClosed: false,
              deferredCleanupPending: true,
              cleanupPartiallyFailed: false,
              deferredDependencies: getUnclosedDeps(),
              dependencyStates: { ...depStates },
              cleanupErrors: { ...depErrors },
              unfinishedScopesReconciliationRequired: false,
            };
            await closeDependenciesOnce();
          })().finally(() => {
            if (dependenciesClosed && !completedStopPromise) {
              completedStopPromise = p;
            }
            activeStopPromise = null;
          });
          activeStopPromise = p;

          return activeStopPromise;
        };

        const started: StartedGrpcWitnessServer = {
          server: server!,
          port: boundPort,
          host,
          healthPort: boundHealthPort,
          stop,
          getReadiness,
          checkHealth,
          getShutdownReport: () =>
            lastShutdownReport
              ? {
                  ...lastShutdownReport,
                  deferredDependencies: [...lastShutdownReport.deferredDependencies],
                  dependencyStates: { ...lastShutdownReport.dependencyStates },
                  cleanupErrors: { ...lastShutdownReport.cleanupErrors },
                }
              : null,
        };

        resolve(started);
      });
    });
  } catch (startupErr) {
    if (httpServer) {
      try {
        await new Promise<void>((resHttp) => httpServer!.close(() => resHttp()));
      } catch {}
    }
    if (worker && workerStarted) {
      try {
        await worker.stop();
      } catch {}
    }
    if (server) {
      try {
        server.forceShutdown();
      } catch {}
    }
    if (signerInitialized && typeof options.serviceImpl.closeSigner === "function") {
      try {
        await options.serviceImpl.closeSigner();
      } catch (cleanupErr) {
        // Guarantee preservation of original startup failure error
      }
    }
    throw startupErr;
  }
}
