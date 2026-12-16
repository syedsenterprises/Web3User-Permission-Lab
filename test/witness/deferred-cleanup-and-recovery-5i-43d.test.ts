/**
 * Web3User BLK-03 Stage 5I.43D
 * Deferred Cleanup Failure, Partial Cleanup, Repeated Shutdown & Restart Recovery Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { RevocationRegistry } from "../../src/witness/auth.js";
import { RevocationFreshnessWorker } from "../../src/witness/revocation-worker.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(
  tag: string,
): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p43d_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p43d-bootstrap" });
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

describe("BLK-03 Stage 5I.43D: Deferred Cleanup Failure, Partial Cleanup & Restart Recovery", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("s5i43d");
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await iso?.cleanup();
  });

  it("A & B. handles deferred worker.stop() failure without unhandled rejection, still closes signer, prevents double-close of succeeded deps, and recovers on retry", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);

    const signer = new LocalEd25519WitnessSigner("p43d-signer-ab");
    let signerCloseCalls = 0;
    const origClose = (signer as any).close?.bind(signer);
    (signer as any).close = async () => {
      signerCloseCalls++;
      if (origClose) await origClose();
    };

    const registry = new RevocationRegistry();
    const worker = new RevocationFreshnessWorker({ pool: iso.pool, registry });
    const origWorkerStop = worker.stop.bind(worker);
    let workerStopCalls = 0;
    let failWorkerStop = true;
    worker.stop = async () => {
      workerStopCalls++;
      if (failWorkerStop) {
        throw new Error("TRANSIENT_WORKER_STOP_ERROR");
      }
      await origWorkerStop();
    };

    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
    });

    let leaseSweeperStopCalls = 0;
    const origStopSweeper = serviceImpl.stopLeaseSweeper.bind(serviceImpl);
    vi.spyOn(serviceImpl, "stopLeaseSweeper").mockImplementation(async () => {
      leaseSweeperStopCalls++;
      return origStopSweeper();
    });

    let enteredHold!: () => void;
    const enteredHoldP = new Promise<void>((r) => {
      enteredHold = r;
    });
    let releaseHold!: () => void;
    const gateHoldP = new Promise<void>((r) => {
      releaseHold = r;
    });
    const origEnsure = (serviceImpl as any).ensureInitialPolicyEpoch.bind(serviceImpl);
    (serviceImpl as any).ensureInitialPolicyEpoch = async (policyId: string) => {
      await origEnsure(policyId);
      enteredHold();
      await gateHoldP;
    };

    const server = await startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      revocationWorker: worker,
      drainGraceMs: 40,
    });

    const client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxAdmissionRetries: 0,
      timeoutMs: 5000,
    });

    const rpcP = client
      .reserveTicket({
        authorizationId: `auth-43d-ab-${randomUUID()}`,
        bindingDigest: "sha256:" + "a".repeat(64),
        policyId: "pol-43d-ab",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: `idem-43d-ab-${randomUUID()}`,
      })
      .catch((err) => ({ caught: err }));

    try {
      await enteredHoldP;
      await server.stop();

      // Release held scope so background deferred cleanup runs and hits worker.stop() failure
      releaseHold();
      await rpcP;
      await serviceImpl.whenAdmissionScopesReleased();
      // Give the deferred promise chain a microtask tick to run closeDependenciesOnce()
      await new Promise((r) => setTimeout(r, 30));

      const partialReport = server.getShutdownReport()!;
      expect(partialReport.dependenciesClosed).toBe(false);
      expect(partialReport.deferredCleanupPending).toBe(true);
      expect(partialReport.cleanupPartiallyFailed).toBe(true);
      expect(partialReport.dependencyStates).toEqual({
        leaseSweeper: "closed",
        revocationWorker: "failed",
        signer: "closed",
      });
      expect(partialReport.deferredDependencies).toEqual(["revocationWorker"]);
      expect(partialReport.cleanupErrors.revocationWorker).toContain("TRANSIENT_WORKER_STOP_ERROR");

      // leaseSweeper and signer succeeded on first pass; worker failed
      expect(leaseSweeperStopCalls).toBe(1);
      expect(workerStopCalls).toBe(1);
      expect(signerCloseCalls).toBe(1);
      expect(unhandled.length).toBe(0);

      // Subsequent stop() while worker still fails rejects with DEPENDENCY_CLEANUP_FAILED and does NOT re-close sweeper/signer
      await expect(server.stop()).rejects.toThrow("DEPENDENCY_CLEANUP_FAILED");
      expect(leaseSweeperStopCalls).toBe(1);
      expect(signerCloseCalls).toBe(1);
      expect(workerStopCalls).toBe(2);

      // Allow worker.stop() to succeed and retry server.stop() -> full recovery!
      failWorkerStop = false;
      await server.stop();

      const recoveredReport = server.getShutdownReport()!;
      expect(recoveredReport.dependenciesClosed).toBe(true);
      expect(recoveredReport.deferredCleanupPending).toBe(false);
      expect(recoveredReport.cleanupPartiallyFailed).toBe(false);
      expect(recoveredReport.deferredDependencies).toEqual([]);
      expect(recoveredReport.dependencyStates).toEqual({
        leaseSweeper: "closed",
        revocationWorker: "closed",
        signer: "closed",
      });
      expect(recoveredReport.cleanupErrors).toEqual({});
      expect(leaseSweeperStopCalls).toBe(1);
      expect(signerCloseCalls).toBe(1);
      expect(workerStopCalls).toBe(3);
      expect(unhandled.length).toBe(0);
    } finally {
      failWorkerStop = false;
      releaseHold();
      client.close();
      await server.stop().catch(() => {});
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("C. handles concurrent stop() during DRAINING/FORCED and permanent cleanup failure without duplicate close or unhandled rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);

    const signer = new LocalEd25519WitnessSigner("p43d-signer-c");
    let signerCloseCalls = 0;
    const origClose = (signer as any).close?.bind(signer);
    (signer as any).close = async () => {
      signerCloseCalls++;
      if (signerCloseCalls >= 1) {
        throw new Error("PERMANENT_SIGNER_CLOSE_ERROR");
      }
      if (origClose) await origClose();
    };

    const registry = new RevocationRegistry();
    const worker = new RevocationFreshnessWorker({ pool: iso.pool, registry });
    const origWorkerStop = worker.stop.bind(worker);
    let workerStopCalls = 0;
    worker.stop = async () => {
      workerStopCalls++;
      await origWorkerStop();
    };

    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
    });

    let leaseSweeperStopCalls = 0;
    const origStopSweeper = serviceImpl.stopLeaseSweeper.bind(serviceImpl);
    vi.spyOn(serviceImpl, "stopLeaseSweeper").mockImplementation(async () => {
      leaseSweeperStopCalls++;
      return origStopSweeper();
    });

    const server = await startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      revocationWorker: worker,
      drainGraceMs: 60,
    });

    try {
      // Concurrent stop() during clean drain where signer.close() permanently fails
      const results = await Promise.allSettled([server.stop(), server.stop()]);
      expect(results[0].status).toBe("rejected");
      expect(results[1].status).toBe("rejected");

      const report = server.getShutdownReport()!;
      expect(report.dependenciesClosed).toBe(false);
      expect(report.cleanupPartiallyFailed).toBe(true);
      expect(report.dependencyStates).toEqual({
        leaseSweeper: "closed",
        revocationWorker: "closed",
        signer: "failed",
      });
      expect(report.deferredDependencies).toEqual(["signer"]);

      // Repeated stop() retries only signer, never re-closing leaseSweeper or worker
      await expect(server.stop()).rejects.toThrow("PERMANENT_SIGNER_CLOSE_ERROR");
      expect(leaseSweeperStopCalls).toBe(1);
      expect(workerStopCalls).toBe(1);
      expect(signerCloseCalls).toBe(2);
      expect(unhandled.length).toBe(0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("D. simulates process termination and restart against same PG database: gates listener until startup reconciliation finishes, fences expired outbox, preserves idempotency", async () => {
    const signer1 = new LocalEd25519WitnessSigner("p43d-signer-inst1");
    const service1 = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer: signer1,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
    });

    const server1 = await startGrpcWitnessServer({
      serviceImpl: service1,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });

    const client1 = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server1.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxAdmissionRetries: 0,
      timeoutMs: 5000,
    });

    const digest = "sha256:" + "d".repeat(64);
    const authId = `auth-43d-restart-${randomUUID()}`;
    const idemKey = `idem-43d-restart-${randomUUID()}`;

    // Persist a RESERVED ticket before simulated crash
    const res1 = await client1.reserveTicket({
      authorizationId: authId,
      bindingDigest: digest,
      policyId: "pol-43d-restart",
      policyRevision: 1,
      budgetWindows: [],
      idempotencyKey: idemKey,
    });
    expect(res1.decision).toBe("ALLOW");
    expect(res1.ticketId).toBeTruthy();

    // Persist a second ticket and pause CommitTicket inside signer1.signReceipt after Phase 1 writes COMMITTING_SIGNING_PENDING + SIGNING outbox
    const crashedAuthId = `auth-crashed-${randomUUID()}`;
    const crashedIdemKey = `idem-crashed-${randomUUID()}`;
    const resCrashed = await client1.reserveTicket({
      authorizationId: crashedAuthId,
      bindingDigest: digest,
      policyId: "pol-43d-restart",
      policyRevision: 1,
      budgetWindows: [],
      idempotencyKey: crashedIdemKey,
    });
    expect(resCrashed.decision).toBe("ALLOW");

    let enteredSign!: () => void;
    const enteredSignP = new Promise<void>((r) => {
      enteredSign = r;
    });
    let releaseSign!: () => void;
    const gateSignP = new Promise<void>((r) => {
      releaseSign = r;
    });
    const origSignReceipt = signer1.signReceipt.bind(signer1);
    vi.spyOn(signer1, "signReceipt").mockImplementation(async (preimage, gen) => {
      enteredSign();
      await gateSignP;
      return origSignReceipt(preimage, gen);
    });

    const commitInFlight = client1
      .commitTicket({
        ticketId: resCrashed.ticketId!,
        authorizationId: crashedAuthId,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      })
      .catch((err) => ({ caught: err }));

    await enteredSignP;
    const nowSec = Math.floor(Date.now() / 1000);

    // Abruptly close client1 & server1 (simulating process 1 termination while CommitTicket is in SIGNING)
    client1.close();
    releaseSign();
    await commitInFlight;
    await server1.stop();

    // Ensure durable DB reflects an interrupted, expired SIGNING outbox lease at process-2 boot
    await iso.pool.query(
      `UPDATE witness_signing_outbox SET status = 'SIGNING', lease_expires_at_seconds = $1 WHERE ticket_id = $2`,
      [nowSec - 10, resCrashed.ticketId],
    );
    await iso.pool.query(
      `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING' WHERE ticket_id = $1`,
      [resCrashed.ticketId],
    );

    // Start Process/Instance 2 against same durable PG pool and gate startupOutboxReconciliationSweep
    const signer2 = new LocalEd25519WitnessSigner("p43d-signer-inst2");
    const service2 = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer: signer2,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
    });

    let enteredRecon!: () => void;
    const enteredReconP = new Promise<void>((r) => {
      enteredRecon = r;
    });
    let releaseRecon!: () => void;
    const gateReconP = new Promise<void>((r) => {
      releaseRecon = r;
    });
    let reconResult: { reconciledCount: number; fencedCount: number } | null = null;
    const origSweep = service2.startupOutboxReconciliationSweep.bind(service2);
    vi.spyOn(service2, "startupOutboxReconciliationSweep").mockImplementation(async () => {
      enteredRecon();
      await gateReconP;
      reconResult = await origSweep();
      return reconResult;
    });

    const server2Promise = startGrpcWitnessServer({
      serviceImpl: service2,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });

    await enteredReconP;
    // Startup must NOT resolve / bind listener until startupOutboxReconciliationSweep completes
    const raceWinner = await Promise.race([
      server2Promise.then(() => "BOUND"),
      new Promise<string>((r) => setTimeout(() => r("STILL_GATED"), 40)),
    ]);
    expect(raceWinner).toBe("STILL_GATED");

    releaseRecon();
    const server2 = await server2Promise;
    expect(reconResult).not.toBeNull();
    expect(reconResult!.fencedCount).toBeGreaterThanOrEqual(1);

    const client2 = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server2.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxAdmissionRetries: 0,
      timeoutMs: 5000,
    });

    try {
      // Duplicate ReserveTicket after restart preserves idempotency (CACHED_IDEMPOTENT_REPLAY)
      const replay = await client2.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "pol-43d-restart",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: idemKey,
      });
      expect(replay.decision).toBe("ALLOW");
      expect(replay.ticketId).toBe(res1.ticketId);
      expect(replay.reasons).toContain("CACHED_IDEMPOTENT_REPLAY");

      // ReconcileTicket discovers both the RESERVED ticket and the fenced/failed ticket accurately
      const recRes = await client2.reconcileTicket({ ticketId: res1.ticketId! });
      expect(recRes.state).toContain("RESERVED");
      const recCrashed = await client2.reconcileTicket({ ticketId: resCrashed.ticketId! });
      expect(recCrashed.state).toBeTruthy();
    } finally {
      client2.close();
      await server2.stop().catch(() => {});
    }
  });
});
