/**
 * Web3User Permission Lab - BLK-02: Certificate Revocation Freshness Worker Test Suite
 *
 * Covers:
 * 1. Unit tests: cold-start fail-closed, monotonic freshness (immune to Date.now()),
 *    freshness boundary, local revokeSerial() isolation, idempotency, anti-rollback,
 *    and serial normalization.
 * 2. PostgreSQL integration tests: Migration 005, append-only triggers, serialized
 *    revision allocation, snapshot + delta sync, multi-instance isolation, restart
 *    recovery, retention/expiration, and gRPC server readiness/mTLS enforcement.
 * 3. Concurrency tests: overlapping syncOnce() serialization, concurrent writers
 *    without revision gaps.
 * 4. Fault-injection tests: initial DB outage, transient jitter recovery, >30s
 *    fail-closed + recovery, delta continuity gap fallback, etcd outage fallback &
 *    watch acceleration, and safe shutdown during active sync.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { X509Certificate } from "node:crypto";
import pg from "pg";
import {
  PeerAuthorizer,
  RevocationRegistry,
  RevocationRollbackError,
  normalizeCertificateSerial,
} from "../../src/witness/auth.js";
import {
  RevocationContinuityError,
  RevocationFreshnessWorker,
  revokeCertificateInPostgres,
} from "../../src/witness/revocation-worker.js";
import { generateTestCertificates, type CertBundle } from "../../src/witness/mtls-certs.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

describe("BLK-02: RevocationRegistry & RevocationFreshnessWorker", () => {
  let certs: CertBundle;

  beforeAll(() => {
    certs = generateTestCertificates();
  });

  afterAll(() => {
    if (certs?.bundleDir) {
      try {
        fs.rmSync(certs.bundleDir, { recursive: true, force: true });
      } catch {}
    }
  });

  // ==========================================================================
  // 1. Unit Tests
  // ==========================================================================
  describe("Unit: RevocationRegistry & Normalization", () => {
    it("normalizes certificate serials consistently across formats", () => {
      expect(normalizeCertificateSerial("0x0099AABBCCDDEEFF01")).toBe("99aabbccddeeff01");
      expect(normalizeCertificateSerial("99:AA:BB:CC:DD:EE:FF:01")).toBe("99aabbccddeeff01");
      expect(normalizeCertificateSerial("  00001a2B  ")).toBe("1a2b");
      expect(normalizeCertificateSerial("0000")).toBe("0");
      expect(normalizeCertificateSerial("")).toBe("");
    });

    it("fails closed immediately on cold start before any authoritative sync", () => {
      const registry = new RevocationRegistry();
      const validCert = new X509Certificate(certs.engineClientCert);

      expect(registry.isFresh()).toBe(false);
      expect(registry.getFreshnessStatus().synced).toBe(false);
      expect(() => registry.verifyPeerCertificate(validCert)).toThrow(
        /UNAVAILABLE: Certificate revocation bus has not completed initial authoritative synchronization/,
      );

      try {
        registry.verifyPeerCertificate(validCert);
      } catch (err: any) {
        expect(err.code).toBe(14); // gRPC UNAVAILABLE
        expect(err.retryAfterMs).toBe(1000);
      }
    });

    it("establishes freshness only via authoritative sync and resists Date.now() manipulation", () => {
      let monoNs = 1_000_000_000_000n;
      const registry = new RevocationRegistry({
        maxFreshnessSeconds: 30,
        monoClock: () => monoNs,
      });
      const validCert = new X509Certificate(certs.engineClientCert);

      registry.applyAuthoritativeSnapshot([], 0n);
      expect(registry.isFresh()).toBe(true);
      expect(() => registry.verifyPeerCertificate(validCert)).not.toThrow();

      // Advance monotonic clock by 30.000s (boundary: still fresh)
      monoNs += 30_000_000_000n;
      expect(registry.isFresh()).toBe(true);
      expect(() => registry.verifyPeerCertificate(validCert)).not.toThrow();

      // Manipulate Date.now() backward by 1 hour — must NOT defeat monotonic freshness
      const origDateNow = Date.now;
      Date.now = () => origDateNow() - 3_600_000;
      try {
        // Advance monotonic clock by 1ms past 30s -> must fail closed
        monoNs += 1_000_000n;
        expect(registry.isFresh()).toBe(false);
        expect(() => registry.verifyPeerCertificate(validCert)).toThrow(
          /UNAVAILABLE: Certificate revocation bus freshness bound exceeded/,
        );
      } finally {
        Date.now = origDateNow;
      }
    });

    it("does not allow local revokeSerial() to mark unsynced registry fresh or reset freshness age", () => {
      let monoNs = 500_000_000_000n;
      const registry = new RevocationRegistry({
        maxFreshnessSeconds: 30,
        monoClock: () => monoNs,
      });
      const validCert = new X509Certificate(certs.engineClientCert);

      // Unsynced + revokeSerial -> still fails closed as unsynced
      registry.revokeSerial(certs.revokedSerial);
      expect(registry.isRevoked(certs.revokedSerial)).toBe(true);
      expect(registry.isFresh()).toBe(false);
      expect(() => registry.verifyPeerCertificate(validCert)).toThrow(/has not completed initial/);

      // Synced at t=0, advance 25s, call revokeSerial, advance 6s (total 31s) -> must fail closed
      registry.applyAuthoritativeSnapshot([certs.revokedSerial], 1n);
      monoNs += 25_000_000_000n;
      registry.revokeSerial("deadbeef");
      monoNs += 6_000_000_000n;
      expect(registry.isFresh()).toBe(false);
      expect(() => registry.verifyPeerCertificate(validCert)).toThrow(/freshness bound exceeded/);
    });

    it("rejects out-of-order and rollback revisions without mutating watermark or revocations", () => {
      const registry = new RevocationRegistry();
      registry.applyAuthoritativeSnapshot([certs.revokedSerial], 5n);

      // Snapshot rollback rejected
      expect(() => registry.applyAuthoritativeSnapshot([], 4n)).toThrow(RevocationRollbackError);
      expect(registry.getFreshnessStatus().appliedRevision).toBe("5");
      expect(registry.isRevoked(certs.revokedSerial)).toBe(true);

      // Delta rollback rejected
      expect(() => registry.applyAuthoritativeDelta(["abcd"], 4n)).toThrow(RevocationRollbackError);
      expect(registry.isRevoked("abcd")).toBe(false);

      // Inconsistent delta at same revision with non-empty additions rejected
      expect(() => registry.applyAuthoritativeDelta(["abcd"], 5n)).toThrow(RevocationRollbackError);
      expect(registry.isRevoked("abcd")).toBe(false);

      // Idempotent delta at same revision with empty additions succeeds
      expect(() => registry.applyAuthoritativeDelta([], 5n)).not.toThrow();
      expect(registry.getFreshnessStatus().appliedRevision).toBe("5");
    });
  });

  // ==========================================================================
  // 2. Migration 005 & PostgreSQL Integration Tests
  // ==========================================================================
  describe("PostgreSQL Integration & Multi-Instance Isolation", () => {
    let store: PostgresWitnessStore;
    let pool: pg.Pool;
    const testEpochId = `blk02-epoch-${Date.now()}`;

    beforeAll(async () => {
      store = new PostgresWitnessStore({ epochId: testEpochId });
      pool = (store as any).pool;
      await store.initializeSchema();
      await store.registerEpoch(testEpochId, 1_000_000 + Math.floor(Math.random() * 1_000_000));
    }, 30000);

    afterAll(async () => {
      if (pool) {
        await pool.end();
      }
    });

    it("validates Migration 005 and Rollback 005 files and append-only DB triggers", async () => {
      const migrationsDir = path.resolve(__dirname, "../../src/witness/migrations");
      const upSql = fs.readFileSync(path.join(migrationsDir, "005_blk02_revocation_registry.sql"), "utf8");
      const downSql = fs.readFileSync(
        path.join(migrationsDir, "005_blk02_revocation_registry.rollback.sql"),
        "utf8",
      );

      expect(upSql).toMatch(/^BEGIN TRANSACTION;/m);
      expect(upSql).toMatch(/COMMIT;\s*$/m);
      expect(downSql).toMatch(/^BEGIN TRANSACTION;/m);
      expect(downSql).toMatch(/COMMIT;\s*$/m);
      expect(downSql).toContain("blk02.allow_destructive_rollback");

      const serial = `aa11bb22${Date.now().toString(16)}`;
      const res = await revokeCertificateInPostgres(pool, {
        serialHex: serial,
        reason: "INTEGRATION_TEST_TRIGGER",
        revokedBy: "blk02-test",
        expiresAtSeconds: Math.floor(Date.now() / 1000) - 3600, // already expired
      });
      expect(res.alreadyRevoked).toBe(false);

      // Idempotent duplicate revocation does not waste revision
      const dup = await revokeCertificateInPostgres(pool, {
        serialHex: `0x${serial.toUpperCase()}`,
        reason: "DUPLICATE",
        revokedBy: "blk02-test",
      });
      expect(dup.alreadyRevoked).toBe(true);
      expect(dup.revocationRevision).toBe(res.revocationRevision);

      // Append-only triggers block UPDATE, DELETE, and TRUNCATE
      await expect(
        pool.query(`UPDATE witness_revoked_certificates SET reason = 'tamper' WHERE serial_hex = $1`, [
          serial,
        ]),
      ).rejects.toThrow(/append-only/);
      await expect(
        pool.query(`DELETE FROM witness_revoked_certificates WHERE serial_hex = $1`, [serial]),
      ).rejects.toThrow(/append-only/);
      await expect(pool.query(`TRUNCATE witness_revoked_certificates`)).rejects.toThrow(/TRUNCATE/);
    });

    it("isolates freshness across two independent Witness instances and survives restart", async () => {
      let monoA = 1_000_000_000_000n;
      let monoB = 1_000_000_000_000n;

      const regA = new RevocationRegistry({ maxFreshnessSeconds: 30, monoClock: () => monoA });
      const regB = new RevocationRegistry({ maxFreshnessSeconds: 30, monoClock: () => monoB });

      const workerA = new RevocationFreshnessWorker({ pool, registry: regA, monoClock: () => monoA });
      const workerB = new RevocationFreshnessWorker({ pool, registry: regB, monoClock: () => monoB });

      // Sync A only -> B must remain unsynced and fail closed
      await workerA.syncOnce();
      expect(regA.isFresh()).toBe(true);
      expect(regB.isFresh()).toBe(false);
      expect(() => regB.verifyPeerCertificate(new X509Certificate(certs.engineClientCert))).toThrow(
        /has not completed initial/,
      );

      // Sync B -> now both are fresh independently
      await workerB.syncOnce();
      expect(regB.isFresh()).toBe(true);

      // Revoke a new serial in PG -> both A and B pick it up via incremental delta
      const newSerial = `cc33dd44${Date.now().toString(16)}`;
      await revokeCertificateInPostgres(pool, {
        serialHex: newSerial,
        reason: "MULTI_INSTANCE_PROPAGATION",
        revokedBy: "blk02-test",
      });

      const deltaA = await workerA.syncOnce();
      const deltaB = await workerB.syncOnce();
      expect(deltaA.mode).toBe("delta");
      expect(deltaB.mode).toBe("delta");
      expect(regA.isRevoked(newSerial)).toBe(true);
      expect(regB.isRevoked(newSerial)).toBe(true);

      // Expire A's freshness (>30s) while B remains fresh
      monoA += 31_000_000_000n;
      expect(regA.isFresh()).toBe(false);
      expect(regB.isFresh()).toBe(true);

      // Simulate restart of instance A -> fresh instance starts unsynced, then loads snapshot
      await workerA.stop();
      const regA2 = new RevocationRegistry({ maxFreshnessSeconds: 30 });
      expect(regA2.isFresh()).toBe(false);
      const workerA2 = new RevocationFreshnessWorker({ pool, registry: regA2 });
      await workerA2.start();
      try {
        expect(regA2.isFresh()).toBe(true);
        expect(regA2.isRevoked(newSerial)).toBe(true);
      } finally {
        await workerA2.stop();
        await workerB.stop();
      }
    });

    it("enforces gRPC server readiness and fails closed when initial sync fails", async () => {
      const signer = new LocalEd25519WitnessSigner("blk02-grpc-test");
      const serviceImpl = new GrpcWitnessServiceImpl({ pool, signer });

      // Simulate unreachable PostgreSQL during startup
      const brokenPool = {
        connect: async () => {
          throw new Error("ECONNREFUSED: PostgreSQL down");
        },
      } as unknown as pg.Pool;

      const failingWorker = new RevocationFreshnessWorker({ pool: brokenPool });
      await expect(
        startGrpcWitnessServer({
          serviceImpl,
          caCert: certs.caCert,
          serverCert: certs.serverCert,
          serverKey: certs.serverKey,
          port: 0,
          host: "127.0.0.1",
          skipDependencyCheck: true,
          revocationWorker: failingWorker,
        }),
      ).rejects.toThrow(/ECONNREFUSED/);

      // Healthy startup: readiness is true and does not expose serials
      const signer2 = new LocalEd25519WitnessSigner("blk02-grpc-test-healthy");
      const serviceImpl2 = new GrpcWitnessServiceImpl({ pool, signer: signer2 });
      const healthyWorker = new RevocationFreshnessWorker({ pool, pollIntervalMs: 500 });
      const server = await startGrpcWitnessServer({
        serviceImpl: serviceImpl2,
        caCert: certs.caCert,
        serverCert: certs.serverCert,
        serverKey: certs.serverKey,
        port: 0,
        host: "127.0.0.1",
        skipDependencyCheck: true,
        revocationWorker: healthyWorker,
      });

      try {
        const readiness = server.getReadiness();
        expect(readiness.alive).toBe(true);
        expect(readiness.ready).toBe(true);
        expect(JSON.stringify(readiness)).not.toContain(certs.revokedSerial);

        const client = new RemoteDurableWitnessClient({
          endpoint: `127.0.0.1:${server.port}`,
          caCert: certs.caCert,
          clientCert: certs.engineClientCert,
          clientKey: certs.engineClientKey,
        });
        try {
          const status = await client.getSyncStatus();
          expect(status.healthy).toBe(true);
        } finally {
          client.close();
        }
      } finally {
        await server.stop();
      }
    });
  });

  // ==========================================================================
  // 3. Concurrency Tests
  // ==========================================================================
  describe("Concurrency: Serialized Sync & Gap-Free Writer Protocol", () => {
    let store: PostgresWitnessStore;
    let pool: pg.Pool;

    beforeAll(async () => {
      store = new PostgresWitnessStore({ epochId: `blk02-conc-${Date.now()}` });
      pool = (store as any).pool;
      await store.initializeSchema();
    }, 30000);

    afterAll(async () => {
      if (pool) {
        await pool.end();
      }
    });

    it("serializes overlapping syncOnce() calls without concurrent pool queries", async () => {
      let activeQueries = 0;
      let maxConcurrentQueries = 0;

      const instrumentedPool = {
        connect: async () => {
          const client = await pool.connect();
          if (!(client as any).__blk02Instrumented) {
            (client as any).__blk02Instrumented = true;
            const origQuery = client.query.bind(client);
            (client as any).query = async (...args: any[]) => {
              activeQueries++;
              maxConcurrentQueries = Math.max(maxConcurrentQueries, activeQueries);
              try {
                return await (origQuery as any)(...args);
              } finally {
                activeQueries--;
              }
            };
          }
          return client;
        },
      } as unknown as pg.Pool;

      const worker = new RevocationFreshnessWorker({ pool: instrumentedPool });
      const results = await Promise.all([worker.syncOnce(), worker.syncOnce(), worker.syncOnce()]);
      expect(results).toHaveLength(3);
      expect(maxConcurrentQueries).toBe(1);
    });

    it("allocates strictly contiguous revisions across 10 concurrent revocation writers", async () => {
      const worker = new RevocationFreshnessWorker({ pool });
      const initial = await worker.syncOnce();
      const baseRev = BigInt(initial.appliedRevision);

      const batchPrefix = `c0c0${Date.now().toString(16)}`;
      const serials = Array.from({ length: 10 }, (_, i) => `${batchPrefix}0${i}`);

      const writeResults = await Promise.all(
        serials.map((serialHex) =>
          revokeCertificateInPostgres(pool, {
            serialHex,
            reason: "CONCURRENCY_TEST",
            revokedBy: "blk02-conc-worker",
          }),
        ),
      );

      const revisions = writeResults.map((r) => BigInt(r.revocationRevision)).sort((a, b) => (a < b ? -1 : 1));
      for (let i = 0; i < 10; i++) {
        expect(revisions[i]).toBe(baseRev + BigInt(i + 1));
      }

      const delta = await worker.syncOnce();
      expect(delta.mode).toBe("delta");
      expect(delta.addedCount).toBe(10);
      expect(delta.appliedRevision).toBe((baseRev + 10n).toString());

      for (const s of serials) {
        expect(worker.getRegistry().isRevoked(s)).toBe(true);
      }
    });
  });

  // ==========================================================================
  // 4. Fault-Injection Tests
  // ==========================================================================
  describe("Fault Injection: Outages, Continuity Gaps & etcd Fallback", () => {
    let store: PostgresWitnessStore;
    let pool: pg.Pool;

    beforeAll(async () => {
      store = new PostgresWitnessStore({ epochId: `blk02-fault-${Date.now()}` });
      pool = (store as any).pool;
      await store.initializeSchema();
    }, 30000);

    afterAll(async () => {
      if (pool) {
        await pool.end();
      }
    });

    it("survives transient DB jitter within 30s without tripping fail-closed gate", async () => {
      let failRemaining = 0;
      const flakyPool = {
        connect: async () => {
          if (failRemaining > 0) {
            failRemaining--;
            throw new Error("TRANSIENT_PG_TIMEOUT");
          }
          return await pool.connect();
        },
      } as unknown as pg.Pool;

      const worker = new RevocationFreshnessWorker({
        pool: flakyPool,
        pollIntervalMs: 50,
        baseRetryDelayMs: 30,
        maxRetryDelayMs: 60,
      });

      await worker.start();
      expect(worker.getStatus().ready).toBe(true);

      // Inject 2 consecutive transient failures
      failRemaining = 2;
      await new Promise((r) => setTimeout(r, 300));

      const status = worker.getStatus();
      expect(status.ready).toBe(true);
      expect(status.consecutiveFailures).toBe(0);
      await worker.stop();
    });

    it("fails closed after >30s sustained DB outage and recovers only on authoritative sync", async () => {
      let monoNs = 1_000_000_000_000n;
      let dbDown = false;

      const outagePool = {
        connect: async () => {
          if (dbDown) {
            throw new Error("PG_OUTAGE");
          }
          return await pool.connect();
        },
      } as unknown as pg.Pool;

      const worker = new RevocationFreshnessWorker({
        pool: outagePool,
        monoClock: () => monoNs,
        pollIntervalMs: 60_000, // manual syncOnce() control
      });

      await worker.start();
      expect(worker.getStatus().ready).toBe(true);

      // Simulate >30s outage
      dbDown = true;
      monoNs += 31_000_000_000n;
      await expect(worker.syncOnce()).rejects.toThrow(/PG_OUTAGE/);
      expect(worker.getStatus().ready).toBe(false);
      expect(() =>
        worker.getRegistry().verifyPeerCertificate(new X509Certificate(certs.engineClientCert)),
      ).toThrow(/UNAVAILABLE/);

      // Recover DB and verify readiness returns only after syncOnce()
      dbDown = false;
      expect(worker.getStatus().ready).toBe(false);
      await worker.syncOnce();
      expect(worker.getStatus().ready).toBe(true);
      await worker.stop();
    });

    it("detects delta continuity gaps without advancing watermark and recovers via snapshot", async () => {
      let injectGap = false;
      const gapPool = {
        connect: async () => {
          const client = await pool.connect();
          const origQuery = client.query.bind(client);
          (client as any).query = async (sql: string, params?: any[]) => {
            if (injectGap && typeof sql === "string" && sql.includes("WHERE revocation_revision >")) {
              // Return a gapped revision (skip +1, jump to +2)
              return {
                rows: [{ serial_hex: "badgap01", revocation_revision: "999999999" }],
              };
            }
            return await origQuery(sql, params);
          };
          return client;
        },
      } as unknown as pg.Pool;

      const worker = new RevocationFreshnessWorker({ pool: gapPool });
      const initRes = await worker.syncOnce();

      await revokeCertificateInPostgres(pool, {
        serialHex: `a1a1${Date.now().toString(16)}`,
        reason: "GAP_RECOVERY_TEST",
        revokedBy: "blk02-fault-test",
      });

      injectGap = true;
      await expect(worker.syncOnce()).rejects.toThrow(RevocationContinuityError);
      // Watermark must NOT have advanced
      expect(worker.getRegistry().getFreshnessStatus().appliedRevision).toBe(initRes.appliedRevision);

      // Next sync recovers automatically via full snapshot
      injectGap = false;
      const recovered = await worker.syncOnce();
      expect(recovered.mode).toBe("snapshot");
      expect(BigInt(recovered.appliedRevision)).toBeGreaterThan(BigInt(initRes.appliedRevision));
    });

    it("falls back to PostgreSQL polling when etcd watch fails and accelerates when watch fires", async () => {
      // Case A: etcd watch throws -> worker still starts and polls PG
      const brokenEtcd = {
        watch: async () => {
          throw new Error("ETCD_UNAVAILABLE");
        },
      } as any;

      const workerFallback = new RevocationFreshnessWorker({
        pool,
        etcdAdapter: brokenEtcd,
        pollIntervalMs: 100,
      });
      await workerFallback.start();
      expect(workerFallback.getStatus().ready).toBe(true);
      expect(workerFallback.getStatus().etcdWatchActive).toBe(false);
      await workerFallback.stop();

      // Case B: etcd watch fires -> triggers sub-second syncOnce()
      let watchCallback: (() => void) | null = null;
      let watcherClosed = false;
      const mockEtcd = {
        watch: async (_target: any, _opts: any, onEvent: any) => {
          watchCallback = () => onEvent({ type: "put" });
          return {
            close: async () => {
              watcherClosed = true;
            },
            isWatching: () => !watcherClosed,
          };
        },
      } as any;

      const workerAccel = new RevocationFreshnessWorker({
        pool,
        etcdAdapter: mockEtcd,
        pollIntervalMs: 60_000, // Long poll interval to prove etcd watch triggers sync
      });
      await workerAccel.start();
      expect(workerAccel.getStatus().etcdWatchActive).toBe(true);

      const accelSerial = `acce${Date.now().toString(16)}`;
      await revokeCertificateInPostgres(pool, {
        serialHex: accelSerial,
        reason: "ETCD_ACCEL_TEST",
        revokedBy: "blk02-fault-test",
      });

      const triggerStart = Date.now();
      watchCallback!();

      // Wait up to 1000ms for watch-triggered sync to apply
      while (!workerAccel.getRegistry().isRevoked(accelSerial) && Date.now() - triggerStart < 1000) {
        await new Promise((r) => setTimeout(r, 15));
      }
      const propagationMs = Date.now() - triggerStart;
      expect(workerAccel.getRegistry().isRevoked(accelSerial)).toBe(true);
      expect(propagationMs).toBeLessThan(1000);

      await workerAccel.stop();
      expect(watcherClosed).toBe(true);
    });

    it("handles stop() safely while a synchronization is in-flight", async () => {
      let releaseQuery: (() => void) | null = null;
      const setRelease = (fn: () => void) => {
        releaseQuery = fn;
      };
      const slowPool = {
        connect: async () => {
          const client = await pool.connect();
          const origQuery = client.query.bind(client);
          (client as any).query = async (sql: string, params?: any[]) => {
            if (typeof sql === "string" && sql.includes("FROM witness_revoked_certificates")) {
              (client as any).query = origQuery;
              await new Promise<void>((resolve) => {
                setRelease(resolve);
              });
            }
            return await origQuery(sql, params);
          };
          return client;
        },
      } as unknown as pg.Pool;

      const worker = new RevocationFreshnessWorker({ pool: slowPool });
      const syncPromise = worker.syncOnce();

      // Wait until query is blocked
      while (!releaseQuery) {
        await new Promise((r) => setTimeout(r, 10));
      }

      const stopPromise = worker.stop();
      (releaseQuery as () => void)();

      await expect(syncPromise).resolves.toBeDefined();
      await expect(stopPromise).resolves.toBeUndefined();
      expect(worker.getStatus().alive).toBe(false);
    });

    it("executes Migration 005 lifecycle, canonical serial constraint, guarded rollback, and re-apply in an isolated disposable DB", async () => {
      const migrationsDir = path.resolve(__dirname, "../../src/witness/migrations");
      const upSql = fs.readFileSync(path.join(migrationsDir, "005_blk02_revocation_registry.sql"), "utf8");
      const downSql = fs.readFileSync(
        path.join(migrationsDir, "005_blk02_revocation_registry.rollback.sql"),
        "utf8",
      );

      const dispDbName = `web3user_blk02_mig_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
      const baseConn = {
        host: process.env.PGHOST || "127.0.0.1",
        port: Number(process.env.PGPORT || 5432),
        user: process.env.PGUSER || "postgres",
        password: process.env.PGPASSWORD || "postgres",
      };

      const adminPool = new pg.Pool({ ...baseConn, database: "postgres" });
      await adminPool.query(`CREATE DATABASE "${dispDbName}"`);

      const dispPool = new pg.Pool({ ...baseConn, database: dispDbName });
      try {
        // 1. Apply Migration 005
        await dispPool.query(upSql);

        // 2. Verify tables, indexes, constraints, and triggers
        const tables = await dispPool.query(
          `SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename IN ('witness_revocation_state', 'witness_revoked_certificates') ORDER BY tablename`,
        );
        expect(tables.rows.map((r: any) => r.tablename)).toEqual([
          "witness_revocation_state",
          "witness_revoked_certificates",
        ]);

        const indexes = await dispPool.query(
          `SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'witness_revoked_certificates'`,
        );
        expect(indexes.rows.map((r: any) => r.indexname)).toContain("idx_revoked_certs_revision");

        // 2b. Verify canonical lowercase-hex serial constraint on valid & invalid direct SQL inserts
        await revokeCertificateInPostgres(dispPool, {
          serialHex: "0",
          reason: "CANONICAL_ZERO",
          revokedBy: "blk02-constraint-test",
        });
        const invalidSerials = ["00", "01ab", "0x99ab", "99:aa", "99AA", " 99aa ", "", "xyz123"];
        for (const badSerial of invalidSerials) {
          await expect(
            dispPool.query(
              `INSERT INTO witness_revoked_certificates
                 (serial_hex, revocation_revision, reason, revoked_by, revoked_at_seconds)
               VALUES ($1, 99999999, 'DIRECT_BAD', 'test', 1)`,
              [badSerial],
            ),
          ).rejects.toThrow(/chk_revoked_certs_serial/);
        }

        // 3. Insert test revocation
        const testSerial = `d150${Date.now().toString(16)}`;
        await revokeCertificateInPostgres(dispPool, {
          serialHex: testSerial,
          reason: "ROLLBACK_GUARD_TEST",
          revokedBy: "blk02-mig-test",
        });

        // 4. Rollback MUST refuse destructive removal without explicit authorization
        await expect(dispPool.query(downSql)).rejects.toThrow(/Rollback 005 aborted/);

        // 5. Authorized rollback in isolated disposable DB
        const client = await dispPool.connect();
        try {
          await client.query(`SET blk02.allow_destructive_rollback = 'true'`);
          await client.query(downSql);
        } finally {
          client.release();
        }

        const afterDrop = await dispPool.query(
          `SELECT to_regclass('public.witness_revocation_state') AS s, to_regclass('public.witness_revoked_certificates') AS c`,
        );
        expect(afterDrop.rows[0].s).toBeNull();
        expect(afterDrop.rows[0].c).toBeNull();

        // 6. Re-apply Migration 005 and verify worker behavior
        await dispPool.query(upSql);
        const dispWorker = new RevocationFreshnessWorker({ pool: dispPool });
        await dispWorker.start();
        const rev2 = await revokeCertificateInPostgres(dispPool, {
          serialHex: `e260${Date.now().toString(16)}`,
          reason: "POST_REAPPLY",
          revokedBy: "blk02-mig-test",
        });
        const delta = await dispWorker.syncOnce();
        expect(delta.appliedRevision).toBe(rev2.revocationRevision);
        expect(dispWorker.getRegistry().isRevoked(rev2.serialHex)).toBe(true);
        await dispWorker.stop();
      } finally {
        await dispPool.end();
        await adminPool.query(`DROP DATABASE IF EXISTS "${dispDbName}"`);
        await adminPool.end();
      }
    }, 30000);

    it("recovers etcd watch after errors, compaction, rapid bursts, and missed revocations", async () => {
      let watchCreations = 0;
      let activeWatchers = 0;
      let currentOnError: ((err: Error) => void) | null = null;
      let currentOnEvent: (() => void) | null = null;
      let currentWatching = true;
      let failNextWatch = false;

      const mockEtcd = {
        watch: async (_target: any, _opts: any, onEvent: any, onError: any) => {
          if (failNextWatch) {
            failNextWatch = false;
            throw new Error("ETCD_TEMP_UNAVAILABLE");
          }
          watchCreations++;
          activeWatchers++;
          currentWatching = true;
          currentOnEvent = () => onEvent({ type: "put" });
          currentOnError = onError;
          let closed = false;
          return {
            close: async () => {
              if (!closed) {
                closed = true;
                currentWatching = false;
                activeWatchers--;
              }
            },
            isWatching: () => currentWatching && !closed,
          };
        },
      } as any;

      const telemetry: string[] = [];
      const worker = new RevocationFreshnessWorker({
        pool,
        etcdAdapter: mockEtcd,
        pollIntervalMs: 60_000,
        baseRetryDelayMs: 25,
        maxRetryDelayMs: 50,
        onTelemetry: (e) => telemetry.push(e.type),
      });

      await worker.start();
      expect(watchCreations).toBe(1);
      expect(activeWatchers).toBe(1);
      expect(worker.getStatus().etcdWatchActive).toBe(true);

      // 1. Watch error followed by successful reattachment + catching missed revocation
      const missedSerial = `ec01${Date.now().toString(16)}`;
      await revokeCertificateInPostgres(pool, {
        serialHex: missedSerial,
        reason: "MISSED_DURING_ETCD_DISCONNECT",
        revokedBy: "blk02-recovery-test",
      });
      currentOnError!(new Error("STREAM_RESET"));
      expect(worker.getStatus().etcdWatchActive).toBe(false);

      while (!worker.getStatus().etcdWatchActive || !worker.getRegistry().isRevoked(missedSerial)) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(watchCreations).toBe(2);
      expect(activeWatchers).toBe(1);

      // 2. Compaction error followed by safe recovery (with temporary watch creation failure)
      failNextWatch = true;
      currentOnError!(new Error("EtcdCompactedError: required revision has been compacted"));
      while (!worker.getStatus().etcdWatchActive) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(watchCreations).toBe(3);
      expect(activeWatchers).toBe(1);

      // 3. Multiple rapid errors do NOT create duplicate active watches
      const errFn = currentOnError!;
      errFn(new Error("BURST_1"));
      errFn(new Error("BURST_2"));
      errFn(new Error("BURST_3"));
      while (!worker.getStatus().etcdWatchActive) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(activeWatchers).toBe(1);
      expect(telemetry).toContain("etcd_watch_error");

      // 4. Watch event still works after recovery
      const postSerial = `ec02${Date.now().toString(16)}`;
      await revokeCertificateInPostgres(pool, {
        serialHex: postSerial,
        reason: "POST_RECOVERY_EVENT",
        revokedBy: "blk02-recovery-test",
      });
      currentOnEvent!();
      while (!worker.getRegistry().isRevoked(postSerial)) {
        await new Promise((r) => setTimeout(r, 15));
      }

      // 5. Shutdown during a pending reconnect creates no new watches or timers
      const creationsBeforeStop = watchCreations;
      currentOnError!(new Error("TRIGGER_PENDING_RECONNECT"));
      await worker.stop();
      await new Promise((r) => setTimeout(r, 80));
      expect(watchCreations).toBe(creationsBeforeStop);
      expect(activeWatchers).toBe(0);
    });

    it("continues PostgreSQL polling when etcd stays down and never advances freshness on etcd alone", async () => {
      let etcdDown = true;
      const flakyEtcd = {
        watch: async () => {
          if (etcdDown) {
            throw new Error("ETCD_DOWN");
          }
          return { close: async () => undefined, isWatching: () => true };
        },
      } as any;

      const worker = new RevocationFreshnessWorker({
        pool,
        etcdAdapter: flakyEtcd,
        pollIntervalMs: 60,
        baseRetryDelayMs: 40,
        maxRetryDelayMs: 80,
      });

      await worker.start();
      expect(worker.getStatus().ready).toBe(true);
      expect(worker.getStatus().etcdWatchActive).toBe(false);

      // Revoke in PG while etcd is completely unavailable -> PG polling must still pick it up
      const pgOnlySerial = `f011${Date.now().toString(16)}`;
      await revokeCertificateInPostgres(pool, {
        serialHex: pgOnlySerial,
        reason: "PG_FALLBACK_WHILE_ETCD_DOWN",
        revokedBy: "blk02-recovery-test",
      });

      const deadline = Date.now() + 1500;
      while (!worker.getRegistry().isRevoked(pgOnlySerial) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 20));
      }
      expect(worker.getRegistry().isRevoked(pgOnlySerial)).toBe(true);
      await worker.stop();
    });
  });
});
