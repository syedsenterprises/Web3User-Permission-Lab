/**
 * Web3User BLK-03 Stage 5I.49
 * Workstream B4 (Readiness / Health Probes) & Workstream C2 (Client rpcAttempts Telemetry) Tests.
 */

import { randomUUID } from "node:crypto";
import * as http from "node:http";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { RevocationRegistry } from "../../src/witness/auth.js";
import { aggregateB4ClientTelemetry, type B4PerClientTelemetry } from "../../scripts/benchmark/run-p4-benchmarks.js";

function httpGetJson(port: number, urlPath: string): Promise<{ status: number; body: any }> {
  return new Promise((resolve, reject) => {
    const req = http.get(`http://127.0.0.1:${port}${urlPath}`, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(data) }));
    });
    req.on("error", reject);
  });
}

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string) {
  const schemaName = `p49_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);
  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 10,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p49-bootstrap" });
  await store.initializeSchema();
  return {
    pool,
    cleanup: async () => {
      await pool.end().catch(() => {});
      await adminPool.query(`DROP SCHEMA IF EXISTS ${schemaName} CASCADE`).catch(() => {});
      await adminPool.end().catch(() => {});
    },
  };
}

describe("BLK-03 Stage 5I.49: Readiness Probes & rpcAttempts Telemetry", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("5i49");
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await iso?.cleanup();
  });

  it("verifies startup reconciliation readiness, repeated probes, DB unavailability/recovery via checkHealth(), and shutdown readiness", async () => {
    const signer = new LocalEd25519WitnessSigner("p49-readiness-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: false,
    });

    const server = await startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });

    try {
      // Repeated synchronous readiness probes after reconciliation completion
      for (let i = 0; i < 3; i++) {
        const r = server.getReadiness();
        expect(r.alive).toBe(true);
        expect(r.ready).toBe(true);
        expect(r.startupReconciliationComplete).toBe(true);
        expect(r.shuttingDown).toBe(false);
        expect(r.admissionAccepting).toBe(true);
      }

      // Healthy async DB check
      const h1 = await server.checkHealth();
      expect(h1.alive).toBe(true);
      expect(h1.ready).toBe(true);
      expect(h1.databaseAvailable).toBe(true);

      // Transient DB failure: ready=false, databaseAvailable=false, alive stays true (no crash loop)
      const origQuery = iso.pool.query.bind(iso.pool);
      let failDb = true;
      vi.spyOn(iso.pool, "query").mockImplementation(((...args: any[]) => {
        if (failDb && typeof args[0] === "string" && args[0].includes("SELECT 1")) {
          return Promise.reject(new Error("DB_TEMPORARILY_UNAVAILABLE"));
        }
        return (origQuery as any)(...args);
      }) as any);

      const hFail = await server.checkHealth();
      expect(hFail.alive).toBe(true);
      expect(hFail.databaseAvailable).toBe(false);
      expect(hFail.ready).toBe(false);

      // Recovery after DB failure
      failDb = false;
      const hRec = await server.checkHealth();
      expect(hRec.alive).toBe(true);
      expect(hRec.databaseAvailable).toBe(true);
      expect(hRec.ready).toBe(true);

      // Shutdown transitions readiness to shuttingDown=true, ready=false
      await server.stop();
      const rStop = server.getReadiness();
      expect(rStop.shuttingDown).toBe(true);
      expect(rStop.admissionAccepting).toBe(false);
      expect(rStop.ready).toBe(false);
    } finally {
      await server.stop().catch(() => {});
    }
  });

  it("tracks outbound rpcAttempts accurately on RemoteDurableWitnessClient distinct from grpcUnavailableCount", async () => {
    const signer = new LocalEd25519WitnessSigner("p49-rpc-attempts-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: false,
    });

    const server = await startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });

    const client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxAdmissionRetries: 0,
      timeoutMs: 4000,
    });

    try {
      expect(client.getRpcAttempts()).toBe(0);
      const authId = `auth-49-${randomUUID()}`;
      const digest = "sha256:" + "a".repeat(64);
      const res = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "pol-49",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: `idem-49-${randomUUID()}`,
      });
      expect(client.getRpcAttempts()).toBe(1);

      await client.commitTicket({
        ticketId: res.ticketId!,
        authorizationId: authId,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      });
      expect(client.getRpcAttempts()).toBe(2);
      expect(client.getMetricsSnapshot().grpcUnavailableCount).toBe(0);

      // Verify B4 aggregation sums numeric rpcAttempts and falls back to "unavailable" when mixed
      const makeRec = (id: string, rpcAttempts: number | "unavailable"): B4PerClientTelemetry => ({
        clientId: id,
        initialized: true,
        initError: null,
        configuredMaxAdmissionRetries: 0,
        admissionRetryAttempts: 0,
        admissionRetryExhausted: 0,
        grpcUnavailableCount: 0,
        grpcDeadlineExceededCount: 0,
        logicalRequestsAttempted: 1,
        logicalSuccesses: 1,
        logicalFailures: 0,
        rpcAttempts,
        partitionProbeOutcome: { participated: false, attempted: 0, succeeded: 0, failed: 0, errorCodes: {} },
        connectionAndStreamErrors: {},
        teardownSucceeded: true,
        teardownError: null,
        telemetryPresent: true,
      });
      expect(aggregateB4ClientTelemetry([makeRec("c0", 3), makeRec("c1", 5)], 2).rpcAttempts).toBe(8);
      expect(aggregateB4ClientTelemetry([makeRec("c0", 3), makeRec("c1", "unavailable")], 2).rpcAttempts).toBe("unavailable");
    } finally {
      client.close();
      await server.stop().catch(() => {});
    }
  });

  it("exposes opt-in /healthz and /readyz HTTP endpoints covering pre-reconciliation, DB failure/recovery, revocation stale, repeated probes, and shutdown", async () => {
    const signer = new LocalEd25519WitnessSigner("p49b-http-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: false,
    });
    const registry = new RevocationRegistry();

    let enteredRecon!: () => void;
    const enteredReconP = new Promise<void>((r) => {
      enteredRecon = r;
    });
    let releaseRecon!: () => void;
    const gateReconP = new Promise<void>((r) => {
      releaseRecon = r;
    });
    const origSweep = serviceImpl.startupOutboxReconciliationSweep.bind(serviceImpl);
    vi.spyOn(serviceImpl, "startupOutboxReconciliationSweep").mockImplementation(async () => {
      enteredRecon();
      await gateReconP;
      return origSweep();
    });

    let healthPort = 0;
    let listeningResolve!: () => void;
    const listeningP = new Promise<void>((r) => {
      listeningResolve = r;
    });

    const serverP = startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
      revocationRegistry: registry,
      healthPort: 0,
      onHealthListening: (p) => {
        healthPort = p;
        listeningResolve();
      },
    });

    await listeningP;
    await enteredReconP;

    // 1. Before startup reconciliation completes: /healthz=200 (alive), /readyz=503
    const hPre = await httpGetJson(healthPort, "/healthz");
    expect(hPre.status).toBe(200);
    expect(hPre.body.alive).toBe(true);

    const rPre = await httpGetJson(healthPort, "/readyz");
    expect(rPre.status).toBe(503);
    expect(rPre.body.ready).toBe(false);
    expect(rPre.body.startupReconciliationComplete).toBe(false);

    releaseRecon();
    const server = await serverP;

    try {
      // 2. After reconciliation + repeated probes: /readyz=200
      for (let i = 0; i < 3; i++) {
        const rOk = await httpGetJson(server.healthPort!, "/readyz");
        expect(rOk.status).toBe(200);
        expect(rOk.body.ready).toBe(true);
        expect(rOk.body.startupReconciliationComplete).toBe(true);
        expect(rOk.body.databaseAvailable).toBe(true);
      }

      // 3. DB unavailable: /healthz stays 200 (alive), /readyz returns 503 with no leaked error string
      const origQuery = iso.pool.query.bind(iso.pool);
      let failDb = true;
      vi.spyOn(iso.pool, "query").mockImplementation(((...args: any[]) => {
        if (failDb && typeof args[0] === "string" && args[0].includes("SELECT 1")) {
          return Promise.reject(new Error("SENSITIVE_DB_PASSWORD_SHOULD_NOT_LEAK"));
        }
        return (origQuery as any)(...args);
      }) as any);

      const hDbFail = await httpGetJson(server.healthPort!, "/healthz");
      expect(hDbFail.status).toBe(200);
      const rDbFail = await httpGetJson(server.healthPort!, "/readyz");
      expect(rDbFail.status).toBe(503);
      expect(rDbFail.body.ready).toBe(false);
      expect(rDbFail.body.databaseAvailable).toBe(false);
      expect(JSON.stringify(rDbFail.body)).not.toContain("SENSITIVE_DB_PASSWORD");

      // 4. DB recovery
      failDb = false;
      const rDbRec = await httpGetJson(server.healthPort!, "/readyz");
      expect(rDbRec.status).toBe(200);

      // 5. Revocation stale -> /readyz returns 503
      vi.spyOn(registry, "isFresh").mockReturnValueOnce(false);
      const rStale = await httpGetJson(server.healthPort!, "/readyz");
      expect(rStale.status).toBe(503);
      expect(rStale.body.ready).toBe(false);

      // 6. Unknown route returns 404
      const r404 = await httpGetJson(server.healthPort!, "/unknown");
      expect(r404.status).toBe(404);

      // 7. Shutdown closes HTTP server cleanly
      await server.stop();
      await expect(httpGetJson(server.healthPort!, "/readyz")).rejects.toThrow();
    } finally {
      releaseRecon();
      await server.stop().catch(() => {});
    }
  });
});
