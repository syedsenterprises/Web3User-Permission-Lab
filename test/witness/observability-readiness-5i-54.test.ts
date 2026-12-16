/**
 * Web3User BLK-03 Stage 5I.54
 * Bounded Readiness DB Health Check & Prometheus /metrics Endpoint Tests.
 */

import { randomUUID } from "node:crypto";
import * as http from "node:http";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

function httpGetRaw(
  port: number,
  urlPath: string,
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get(`http://127.0.0.1:${port}${urlPath}`, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () =>
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: data,
        }),
      );
    });
    req.on("error", reject);
  });
}

async function createIsolatedSchemaPool(tag: string) {
  const schemaName = `p54_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);
  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 10,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p54-bootstrap" });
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

describe("BLK-03 Stage 5I.54: Bounded Readiness & Prometheus /metrics", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("5i54");
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await iso?.cleanup();
  });

  it("bounds /readyz DB health checks on hanging queries, keeps /healthz 200, and recovers cleanly", async () => {
    const signer = new LocalEd25519WitnessSigner("p54-readiness-timeout-signer");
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
      healthPort: 0,
      healthHost: "127.0.0.1",
      healthCheckTimeoutMs: 120,
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });

    try {
      const hp = server.healthPort!;

      // Healthy DB readiness
      const rHealthy = await httpGetRaw(hp, "/readyz");
      expect(rHealthy.status).toBe(200);
      expect(JSON.parse(rHealthy.body).databaseAvailable).toBe(true);

      // Hanging DB query simulates stopped/unreachable Postgres TCP wait
      const origQuery = iso.pool.query.bind(iso.pool);
      let hangDb = true;
      vi.spyOn(iso.pool, "query").mockImplementation(((...args: any[]) => {
        if (hangDb && typeof args[0] === "string" && args[0].includes("SELECT 1")) {
          return new Promise(() => {});
        }
        return (origQuery as any)(...args);
      }) as any);

      const t0 = Date.now();
      const rTimeout = await httpGetRaw(hp, "/readyz");
      const elapsedMs = Date.now() - t0;

      expect(rTimeout.status).toBe(503);
      expect(elapsedMs).toBeLessThan(1000);
      const parsedTimeout = JSON.parse(rTimeout.body);
      expect(parsedTimeout.ready).toBe(false);
      expect(parsedTimeout.databaseAvailable).toBe(false);
      expect(parsedTimeout.alive).toBe(true);

      // Liveness remains 200 during DB outage/hang
      const hOutage = await httpGetRaw(hp, "/healthz");
      expect(hOutage.status).toBe(200);
      expect(JSON.parse(hOutage.body).alive).toBe(true);

      // DB recovers -> /readyz returns 200
      hangDb = false;
      const rRec = await httpGetRaw(hp, "/readyz");
      expect(rRec.status).toBe(200);
      expect(JSON.parse(rRec.body).ready).toBe(true);
      expect(JSON.parse(rRec.body).databaseAvailable).toBe(true);
    } finally {
      await server.stop().catch(() => {});
    }
  });

  it("exposes Prometheus /metrics with valid content type, bounded labels, and closes on shutdown", async () => {
    const signer = new LocalEd25519WitnessSigner("p54-metrics-signer");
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
      healthPort: 0,
      healthHost: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });

    const hp = server.healthPort!;
    try {
      const mRes = await httpGetRaw(hp, "/metrics");
      expect(mRes.status).toBe(200);
      expect(mRes.headers["content-type"]).toBe("text/plain; version=0.0.4; charset=utf-8");

      const body = mRes.body;
      expect(body).toContain("# TYPE web3user_witness_alive gauge");
      expect(body).toContain("web3user_witness_alive 1");
      expect(body).toContain("web3user_witness_ready 1");
      expect(body).toContain("web3user_witness_shutting_down 0");
      expect(body).toContain("web3user_witness_reserves_succeeded_total 0");
      expect(body).toContain("web3user_witness_commits_succeeded_total 0");
      expect(body).toContain('web3user_witness_pg_pool_connections{state="total"}');
      expect(body).toContain("process_resident_memory_bytes");
      expect(body).toContain("process_uptime_seconds");

      // Exclude high-cardinality or sensitive identifiers
      expect(body).not.toMatch(/partition=|policyId=|ticketId=|password|secret/i);

      await server.stop();
      await expect(httpGetRaw(hp, "/metrics")).rejects.toThrow();
    } finally {
      await server.stop().catch(() => {});
    }
  });
});
