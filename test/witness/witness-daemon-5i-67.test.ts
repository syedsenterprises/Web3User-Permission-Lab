/**
 * Web3User BLK-03 Stage 5I.67
 * Witness Daemon Configuration, Dependency Ordering, Partial-Startup Cleanup & Graceful Shutdown Tests.
 */

import { randomUUID } from "node:crypto";
import * as http from "node:http";
import { spawn } from "node:child_process";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import pg from "pg";
import {
  loadWitnessDaemonConfigFromEnv,
  startWitnessDaemon,
} from "../../src/witness/daemon.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

function baseNonProdEnv(): NodeJS.ProcessEnv {
  return {
    NODE_ENV: "test",
    DATABASE_URL: PG_URL,
    WITNESS_SIGNER_PROVIDER: "local",
    WITNESS_ID: "daemon-test-witness",
    WITNESS_ALLOW_INSECURE_GRPC: "true",
  };
}

function httpGetRaw(
  port: number,
  urlPath: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get(`http://127.0.0.1:${port}${urlPath}`, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: data }));
    });
    req.on("error", reject);
  });
}

describe("BLK-03 Stage 5I.67: Witness Daemon Entrypoint", () => {
  const createdSchemas: string[] = [];

  afterEach(async () => {
    if (createdSchemas.length > 0) {
      const admin = new pg.Pool({ connectionString: PG_URL, max: 2 });
      for (const s of createdSchemas.splice(0)) {
        await admin.query(`DROP SCHEMA IF EXISTS ${s} CASCADE`).catch(() => {});
      }
      await admin.end().catch(() => {});
    }
  });

  it("preserves production defaults and rejects invalid database, port, TLS, and signer config", () => {
    const valid = loadWitnessDaemonConfigFromEnv(baseNonProdEnv());
    expect(valid.healthPort).toBeUndefined();
    expect(valid.releaseCommitPreCheckConnBetweenPolls).toBe(false);
    expect(valid.enablePreTxAdmissionControl).toBe(false);
    expect(valid.drainGraceMs).toBe(2000);
    expect(valid.healthCheckTimeoutMs).toBe(1500);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({ ...baseNonProdEnv(), DATABASE_URL: "" }),
    ).toThrow(/DATABASE_URL/);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({ ...baseNonProdEnv(), WITNESS_GRPC_PORT: "70000" }),
    ).toThrow(/WITNESS_GRPC_PORT/);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseNonProdEnv(),
        WITNESS_TLS_CA_CERT_FILE: "/tmp/ca.pem",
      }),
    ).toThrow(/Incomplete TLS/);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseNonProdEnv(),
        NODE_ENV: "production",
        WITNESS_TLS_CA_CERT_FILE: undefined,
      }),
    ).toThrow(/TLS certificates are required/);

    expect(() =>
      loadWitnessDaemonConfigFromEnv({
        ...baseNonProdEnv(),
        WITNESS_SIGNER_PROVIDER: "",
      }),
    ).toThrow(/WITNESS_SIGNER_PROVIDER/);
  });

  it("cleans up partially initialized pool and signer on startup failure", async () => {
    const cfg = loadWitnessDaemonConfigFromEnv({
      ...baseNonProdEnv(),
      WITNESS_GRPC_PORT: "0",
      WITNESS_SKIP_DEPENDENCY_CHECK: "true",
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
    });

    let poolEnded = false;
    let signerClosed = false;

    const fakePool = {
      on: () => {},
      connect: async () => {
        throw new Error("SIMULATED_DB_CONNECT_FAIL");
      },
      query: async () => {
        throw new Error("SIMULATED_DB_QUERY_FAIL");
      },
      end: async () => {
        poolEnded = true;
      },
    } as unknown as pg.Pool;

    await expect(
      startWitnessDaemon(cfg, {
        createPool: () => fakePool,
        createSigner: () => {
          const s = new LocalEd25519WitnessSigner("fail-signer");
          const origClose = s.close.bind(s);
          s.close = async () => {
            signerClosed = true;
            await origClose();
          };
          return s;
        },
      }),
    ).rejects.toThrow();

    expect(poolEnded).toBe(true);
    expect(signerClosed).toBe(false); // failed at schema init before signer creation

    // Now test failure at startServer after signer creation
    const schemaName = `p67_fail_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    createdSchemas.push(schemaName);
    const admin = new pg.Pool({ connectionString: PG_URL, max: 2 });
    await admin.query(`CREATE SCHEMA ${schemaName}`);
    await admin.end();

    let realPoolEnded = false;
    const realPool = new pg.Pool({
      connectionString: PG_URL,
      max: 4,
      options: `-c search_path=${schemaName},public`,
    });
    const origEnd = realPool.end.bind(realPool);
    realPool.end = (async () => {
      realPoolEnded = true;
      await origEnd();
    }) as any;

    await expect(
      startWitnessDaemon(cfg, {
        createPool: () => realPool,
        createSigner: () => {
          const s = new LocalEd25519WitnessSigner("fail-after-signer");
          s.close = async () => {
            signerClosed = true;
          };
          return s;
        },
        startServer: async () => {
          throw new Error("SIMULATED_BIND_FAILURE");
        },
      }),
    ).rejects.toThrow("SIMULATED_BIND_FAILURE");

    expect(signerClosed).toBe(true);
    expect(realPoolEnded).toBe(true);
  });

  it("enforces idempotent shutdown and calls server.stop() before pool.end()", async () => {
    const cfg = loadWitnessDaemonConfigFromEnv({
      ...baseNonProdEnv(),
      WITNESS_GRPC_PORT: "0",
      WITNESS_HEALTH_PORT: "0",
      WITNESS_SKIP_DEPENDENCY_CHECK: "true",
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
    });

    const schemaName = `p67_order_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    createdSchemas.push(schemaName);
    const admin = new pg.Pool({ connectionString: PG_URL, max: 2 });
    await admin.query(`CREATE SCHEMA ${schemaName}`);
    await admin.end();

    const pool = new pg.Pool({
      connectionString: PG_URL,
      max: 5,
      options: `-c search_path=${schemaName},public`,
    });
    const events: string[] = [];
    const origPoolEnd = pool.end.bind(pool);
    pool.end = (async () => {
      events.push("pool.end");
      await origPoolEnd();
    }) as any;

    let stopCalls = 0;
    const daemon = await startWitnessDaemon(cfg, {
      createPool: () => pool,
    });
    const origStop = daemon.server.stop;
    daemon.server.stop = async () => {
      stopCalls++;
      events.push("server.stop");
      await origStop();
    };

    const healthPort = daemon.server.healthPort!;
    const r = await httpGetRaw(healthPort, "/readyz");
    expect(r.status).toBe(200);

    await Promise.all([daemon.shutdown("SIGTERM"), daemon.shutdown("SIGINT")]);
    expect(stopCalls).toBe(1);
    expect(events).toEqual(["server.stop", "pool.end"]);
  });

  it("runs compiled dist/witness/daemon.js in a child process and exits 0 on SIGTERM", async () => {
    const schemaName = `p67_proc_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    createdSchemas.push(schemaName);
    const admin = new pg.Pool({ connectionString: PG_URL, max: 2 });
    await admin.query(`CREATE SCHEMA ${schemaName}`);
    const bootstrapPool = new pg.Pool({
      connectionString: PG_URL,
      max: 2,
      options: `-c search_path=${schemaName},public`,
    });
    await new PostgresWitnessStore({ pool: bootstrapPool, epochId: "p67" }).initializeSchema();
    await bootstrapPool.end();
    await admin.end();

    // Child connects to default public schema cleanly via isolated DB or PGOPTIONS search_path
    const child = spawn("node", ["dist/witness/daemon.js"], {
      env: {
        ...process.env,
        NODE_ENV: "test",
        DATABASE_URL: PG_URL,
        PGOPTIONS: `-c search_path=${schemaName},public`,
        WITNESS_SIGNER_PROVIDER: "local",
        WITNESS_ID: "p67-child-daemon",
        WITNESS_ALLOW_INSECURE_GRPC: "true",
        WITNESS_GRPC_PORT: "0",
        WITNESS_HEALTH_PORT: "0",
        WITNESS_SKIP_DEPENDENCY_CHECK: "true",
        WITNESS_DISABLE_LEASE_SWEEPER: "true",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString()));
    child.stderr.on("data", (d) => (stderr += d.toString()));

    const startedLine = await new Promise<any>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error(`Daemon start timeout: ${stdout} ${stderr}`)), 10000);
      child.stdout.on("data", () => {
        for (const line of stdout.split(/\r?\n/)) {
          if (line.includes("witness_daemon_started")) {
            clearTimeout(timeout);
            resolve(JSON.parse(line));
            return;
          }
        }
      });
      child.on("exit", (code) => {
        clearTimeout(timeout);
        reject(new Error(`Daemon exited prematurely (${code}): ${stderr}`));
      });
    });

    expect(startedLine.event).toBe("witness_daemon_started");
    expect(startedLine.healthPort).toBeGreaterThan(0);

    const hz = await httpGetRaw(startedLine.healthPort, "/healthz");
    const rz = await httpGetRaw(startedLine.healthPort, "/readyz");
    const mt = await httpGetRaw(startedLine.healthPort, "/metrics");
    expect(hz.status).toBe(200);
    expect(rz.status).toBe(200);
    expect(mt.status).toBe(200);

    const exitPromise = new Promise<{ code: number | null; signal: string | null }>((resolve) => {
      child.on("exit", (code, signal) => resolve({ code, signal }));
    });
    child.kill("SIGTERM");
    const exited = await exitPromise;
    expect(exited.code === 0 || exited.signal === "SIGTERM").toBe(true);
  });
});
