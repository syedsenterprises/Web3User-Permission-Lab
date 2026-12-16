/**
 * Web3User BLK-03 Stage 5I.43C
 * Forced Shutdown Lifecycle Safety & Deferred Dependency Cleanup Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import {
  RemoteDurableWitnessClient,
  WitnessGrpcResourceExhaustedError,
} from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { RevocationRegistry, WitnessRole } from "../../src/witness/auth.js";
import { RevocationFreshnessWorker } from "../../src/witness/revocation-worker.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(
  tag: string,
): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p43c_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p43c-bootstrap" });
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

function createTrackedWorker(pool: pg.Pool, events?: string[]) {
  let stopCount = 0;
  const registry = new RevocationRegistry();
  const worker = new RevocationFreshnessWorker({ pool, registry });
  const origStart = worker.start.bind(worker);
  const origStop = worker.stop.bind(worker);
  worker.start = async () => {
    events?.push("worker.start");
    await origStart();
  };
  worker.stop = async () => {
    stopCount++;
    events?.push("worker.stop");
    await origStop();
  };
  return {
    get stopCount() {
      return stopCount;
    },
    worker,
  };
}

describe("BLK-03 Stage 5I.43C: Forced Shutdown Lifecycle Safety", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("s5i43c");
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await iso?.cleanup();
  });

  it("A. defers signer, leaseSweeper, and revocationWorker shutdown on FORCED drain until unfinished ReserveTicket scope completes, then closes each once", async () => {
    const signer = new LocalEd25519WitnessSigner("p43c-forced-signer");
    let signerClosed = false;
    let signerCloseCalls = 0;
    const origClose = (signer as any).close?.bind(signer);
    (signer as any).close = async () => {
      signerClosed = true;
      signerCloseCalls++;
      if (origClose) await origClose();
    };

    const trackedWorker = createTrackedWorker(iso.pool);
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
      admissionControlConfig: {
        maxOrdinaryPermits: 4,
        maxReservePermits: 2,
        maxQueueDepth: 4,
        maxQueueWaitMs: 75,
      },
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
      revocationWorker: trackedWorker.worker,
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

    const digest = "sha256:" + "a".repeat(64);
    const idempotencyKey = `idem-43c-a-${randomUUID()}`;
    const rpcP = client
      .reserveTicket({
        authorizationId: `auth-43c-a-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "pol-43c-a",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey,
      })
      .catch((err) => ({ caught: err }));

    try {
      await enteredHoldP;

      // Drain grace expires while ReserveTicket scope is still active
      await server.stop();

      const reportDuringHold = server.getShutdownReport();
      expect(reportDuringHold).not.toBeNull();
      expect(reportDuringHold!.admissionStopped).toBe(true);
      expect(reportDuringHold!.drainResult?.drained).toBe(false);
      expect(reportDuringHold!.drainResult?.state).toBe("FORCED");
      expect(reportDuringHold!.drainResult?.remainingScopes).toBe(1);
      expect(reportDuringHold!.forcedTransportShutdown).toBe(true);
      expect(reportDuringHold!.dependenciesClosed).toBe(false);
      expect(reportDuringHold!.deferredDependencies).toEqual(
        expect.arrayContaining(["leaseSweeper", "revocationWorker", "signer"]),
      );
      expect(reportDuringHold!.unfinishedScopesReconciliationRequired).toBe(true);

      // Unfinished scope must NOT be falsely released and dependencies must still be alive
      expect(serviceImpl.getActiveAdmissionScopeCount()).toBe(1);
      expect(signerClosed).toBe(false);
      expect(signerCloseCalls).toBe(0);
      expect(leaseSweeperStopCalls).toBe(0);
      expect(trackedWorker.stopCount).toBe(0);

      // Release the held operation; server-side Permit #2 & PG transaction complete cleanly
      releaseHold();
      await rpcP;
      await serviceImpl.whenAdmissionScopesReleased();
      await server.stop();

      expect(serviceImpl.getActiveAdmissionScopeCount()).toBe(0);
      expect(signerCloseCalls).toBe(1);
      expect(leaseSweeperStopCalls).toBe(1);
      expect(trackedWorker.stopCount).toBe(1);

      const finalReport = server.getShutdownReport();
      expect(finalReport!.dependenciesClosed).toBe(true);
      expect(finalReport!.deferredDependencies).toEqual([]);
    } finally {
      releaseHold();
      client.close();
      await server.stop().catch(() => {});
    }
  });

  it("B. executes clean DRAINED dependency shutdown in exact order and closes each dependency once", async () => {
    const events: string[] = [];
    const signer = new LocalEd25519WitnessSigner("p43c-clean-signer");
    let signerCloseCalls = 0;
    const origClose = (signer as any).close?.bind(signer);
    (signer as any).close = async () => {
      signerCloseCalls++;
      events.push("signer.close");
      if (origClose) await origClose();
    };

    const trackedWorker = createTrackedWorker(iso.pool, events);
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
    });

    const origDrain = serviceImpl.drainAdmission.bind(serviceImpl);
    vi.spyOn(serviceImpl, "drainAdmission").mockImplementation(async (ms?: number) => {
      events.push("drainAdmission.start");
      const res = await origDrain(ms);
      events.push(`drainAdmission.end:${res.state}`);
      return res;
    });

    let leaseSweeperStopCalls = 0;
    const origStopSweeper = serviceImpl.stopLeaseSweeper.bind(serviceImpl);
    vi.spyOn(serviceImpl, "stopLeaseSweeper").mockImplementation(async () => {
      leaseSweeperStopCalls++;
      events.push("leaseSweeper.stop");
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
      revocationWorker: trackedWorker.worker,
      drainGraceMs: 200,
    });

    await server.stop();

    const report = server.getShutdownReport();
    expect(report).not.toBeNull();
    expect(report!.drainResult?.drained).toBe(true);
    expect(report!.drainResult?.state).toBe("DRAINED");
    expect(report!.drainResult?.remainingScopes).toBe(0);
    expect(report!.forcedTransportShutdown).toBe(false);
    expect(report!.dependenciesClosed).toBe(true);
    expect(report!.deferredDependencies).toEqual([]);
    expect(report!.unfinishedScopesReconciliationRequired).toBe(false);

    expect(signerCloseCalls).toBe(1);
    expect(leaseSweeperStopCalls).toBe(1);
    expect(trackedWorker.stopCount).toBe(1);

    const drainIdx = events.indexOf("drainAdmission.end:DRAINED");
    const sweeperIdx = events.indexOf("leaseSweeper.stop");
    const workerIdx = events.indexOf("worker.stop");
    const signerIdx = events.indexOf("signer.close");
    expect(drainIdx).toBeGreaterThanOrEqual(0);
    expect(sweeperIdx).toBeGreaterThan(drainIdx);
    expect(workerIdx).toBeGreaterThan(sweeperIdx);
    expect(signerIdx).toBeGreaterThan(workerIdx);
  });

  it("C. handles concurrent/repeated stop() calls safely without premature or duplicate dependency close and rejects new requests", async () => {
    const signer = new LocalEd25519WitnessSigner("p43c-repeat-signer");
    let signerCloseCalls = 0;
    const origClose = (signer as any).close?.bind(signer);
    (signer as any).close = async () => {
      signerCloseCalls++;
      if (origClose) await origClose();
    };

    const trackedWorker = createTrackedWorker(iso.pool);
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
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
      revocationWorker: trackedWorker.worker,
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

    const inFlightRpc = client
      .reserveTicket({
        authorizationId: `auth-43c-c-${randomUUID()}`,
        bindingDigest: "sha256:" + "b".repeat(64),
        policyId: "pol-43c-c",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: `idem-43c-c-${randomUUID()}`,
      })
      .catch((err) => ({ caught: err }));

    try {
      await enteredHoldP;

      // Concurrent stop() calls while operation is still active
      await Promise.all([server.stop(), server.stop()]);

      // New admission check after shutdown must reject immediately with non-retryable ADMISSION_SHUTDOWN
      let newErr: any = null;
      try {
        await serviceImpl.reserveTicket(
          {
            request: {
              authorization_id: `auth-43c-c-new-${randomUUID()}`,
              binding_digest: "sha256:" + "c".repeat(64),
              policy_id: "pol-43c-c",
              policy_revision: 1,
              budget_windows: [],
              idempotency_key: `idem-43c-c-new-${randomUUID()}`,
            },
          } as any,
          { role: WitnessRole.ENGINE_POD, identity: "spiffe://web3user/engine/test", serialNumber: "1", sanUris: [] },
        );
      } catch (e) {
        newErr = e;
      }
      expect(newErr).not.toBeNull();
      expect(newErr).toMatchObject({
        detailReason: "ADMISSION_SHUTDOWN",
        retryable: false,
      });
      expect(String(newErr.message)).toContain("shutting down");

      // Repeated stop() while scope still active must NOT prematurely close dependencies
      await server.stop();
      expect(signerCloseCalls).toBe(0);
      expect(leaseSweeperStopCalls).toBe(0);
      expect(trackedWorker.stopCount).toBe(0);
      expect(server.getShutdownReport()?.dependenciesClosed).toBe(false);

      // Finish held operation and invoke stop() concurrently again
      releaseHold();
      await inFlightRpc;
      await serviceImpl.whenAdmissionScopesReleased();
      await Promise.all([server.stop(), server.stop()]);

      expect(signerCloseCalls).toBe(1);
      expect(leaseSweeperStopCalls).toBe(1);
      expect(trackedWorker.stopCount).toBe(1);
      expect(server.getShutdownReport()?.dependenciesClosed).toBe(true);
    } finally {
      releaseHold();
      client.close();
      await server.stop().catch(() => {});
    }
  });

  it("D. marks unfinishedScopesReconciliationRequired=true for ambiguous remote outcomes and keeps CommitTicket at zero retries", async () => {
    const signer = new LocalEd25519WitnessSigner("p43c-ambiguous-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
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
      disableLeaseSweeper: true,
      drainGraceMs: 35,
    });

    const client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxAdmissionRetries: 2,
      timeoutMs: 5000,
    });

    const digest = "sha256:" + "d".repeat(64);
    const idempotencyKey = `idem-43c-d-${randomUUID()}`;
    const rpcErrP = client
      .reserveTicket({
        authorizationId: `auth-43c-d-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "pol-43c-d",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey,
      })
      .catch((err) => err);

    try {
      await enteredHoldP;
      await server.stop();

      const report = server.getShutdownReport();
      expect(report!.drainResult?.drained).toBe(false);
      expect(report!.drainResult?.state).toBe("FORCED");
      expect(report!.unfinishedScopesReconciliationRequired).toBe(true);

      // Client experiences cancelled/unavailable transport outcome while server completes tx
      const rpcErr = await rpcErrP;
      expect(rpcErr).toBeInstanceOf(Error);
      expect(rpcErr).not.toBeInstanceOf(WitnessGrpcResourceExhaustedError);

      releaseHold();
      await serviceImpl.whenAdmissionScopesReleased();
      await server.stop();

      // CommitTicket retry count must remain zero (no automatic retries)
      const commitRes = await client.commitTicket({
        ticketId: "00000000-0000-0000-0000-000000000001",
        authorizationId: `auth-commit-43c-${randomUUID()}`,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      });
      expect(commitRes.decision).toBe("DENY");
      expect(commitRes.reasons).toContain("AMBIGUOUS_COMMIT_TIMEOUT_QUARANTINED");
      expect(client.getMetricsSnapshot().admissionRetryAttempts).toBe(0);
    } finally {
      releaseHold();
      client.close();
      await server.stop().catch(() => {});
    }
  });
});
