/**
 * Web3User BLK-03 Stage 5I.43B
 * Operation-Scoped ReserveTicket Admission & Graceful Shutdown Drain Tests.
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
import { HybridAdmissionController } from "../../src/witness/admission-control.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p43b_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p43b-bootstrap" });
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

afterEach(() => {
  vi.useRealTimers();
});

describe("BLK-03 Stage 5I.43B: Operation-Scoped Admission & Drain State Machine", () => {
  it("creates unforgeable scopes, allows multi-stage continuation, rejects fabricated/cross-op/released scopes, and keeps double-release safe", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 4,
      maxReservePermits: 2,
      maxQueueDepth: 4,
      maxQueueWaitMs: 75,
    });
    const otherCtrl = new HybridAdmissionController(true);

    const s1 = ctrl.beginOrdinaryOperationScope("ReserveTicket");
    const s2 = ctrl.beginOrdinaryOperationScope("ReserveTicket");
    expect(ctrl.getActiveScopeCount()).toBe(2);

    // Stage 1 permit
    const rel1 = await ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: s1 });
    rel1();

    // Stage 2 continuation on valid scope succeeds even during DRAINING
    const drainP = ctrl.drainAndShutdown(2000);
    expect(ctrl.getShutdownState()).toBe("DRAINING");

    const rel2 = await ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: s1 });
    rel2();

    // Un-admitted scope (s2) cannot acquire during DRAINING
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: s2 })).rejects.toMatchObject({
      detailReason: "ADMISSION_SHUTDOWN",
      retryable: false,
    });

    // Cross-operation reuse rejected
    await expect(ctrl.acquireOrdinaryPermit("CommitTicket", { scope: s1 })).rejects.toMatchObject({
      detailReason: "ADMISSION_LIMIT_EXCEEDED",
      retryable: false,
    });

    // Fabricated & cross-controller scopes rejected
    const fakeScope = { id: 999, operation: "ReserveTicket", release: () => {} } as any;
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: fakeScope })).rejects.toMatchObject({
      detailReason: "ADMISSION_LIMIT_EXCEEDED",
      retryable: false,
    });
    const foreignScope = otherCtrl.beginOrdinaryOperationScope("ReserveTicket");
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: foreignScope })).rejects.toMatchObject({
      detailReason: "ADMISSION_LIMIT_EXCEEDED",
      retryable: false,
    });
    foreignScope.release();

    // Idempotent double-release & drain completion
    s1.release();
    s1.release();
    s2.release();
    const drainRes = await drainP;
    expect(drainRes.state).toBe("DRAINED");
    expect(drainRes.drained).toBe(true);
    expect(drainRes.remainingScopes).toBe(0);
    expect(ctrl.getActiveScopeCount()).toBe(0);
    expect(ctrl.getMetricsSnapshot().currentInFlight).toBe(0);
  });

  it("enforces cancellation and caller deadline expiration cleanly on scopes", async () => {
    const ctrl = new HybridAdmissionController(true);
    const ac = new AbortController();
    const s = ctrl.beginOrdinaryOperationScope("ReserveTicket", {
      signal: ac.signal,
      deadlineMs: Date.now() + 500,
    });
    const rel = await ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: s });
    rel();

    ac.abort();
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: s })).rejects.toMatchObject({
      detailReason: "ADMISSION_CANCELLED",
      retryable: false,
    });
    s.release();

    const sExp = ctrl.beginOrdinaryOperationScope("ReserveTicket", { deadlineMs: Date.now() + 1 });
    await expect(
      ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: sExp, deadlineMs: Date.now() - 1 }),
    ).rejects.toMatchObject({
      detailReason: "ADMISSION_DEADLINE_EXCEEDED",
      retryable: false,
    });
    sExp.release();
    expect(ctrl.getActiveScopeCount()).toBe(0);
  });

  it("reports FORCED honestly when drainGraceMs expires with unfinished scopes and keeps concurrent drainAndShutdown idempotent", async () => {
    vi.useFakeTimers();
    const ctrl = new HybridAdmissionController(true);
    const s = ctrl.beginOrdinaryOperationScope("ReserveTicket");
    const rel = await ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: s });

    const p1 = ctrl.drainAndShutdown(2000);
    const p2 = ctrl.drainAndShutdown(2000);
    expect(ctrl.getShutdownState()).toBe("DRAINING");

    await vi.advanceTimersByTimeAsync(2000);
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1.state).toBe("FORCED");
    expect(r1.drained).toBe(false);
    expect(r1.remainingScopes).toBe(1);
    expect(r2).toEqual(r1);

    // Subsequent internal acquisition is blocked once FORCED
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket", { scope: s })).rejects.toMatchObject({
      detailReason: "ADMISSION_SHUTDOWN",
      retryable: false,
    });

    rel();
    s.release();
    expect(ctrl.getActiveScopeCount()).toBe(0);
    expect(ctrl.getMetricsSnapshot().currentInFlight).toBe(0);
  });
});

describe("BLK-03 Stage 5I.43B: Real PG + gRPC Two-Permit Shutdown Race & Ordered Drain", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("s5i43b");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  it("allows an already-started ReserveTicket between ensureInitialPolicyEpoch and executeWithRetry to finish during server.stop() while rejecting new RPCs", async () => {
    const signer = new LocalEd25519WitnessSigner("p43b-signer");
    let signerClosedAtStop = false;
    const origClose = (signer as any).close?.bind(signer);
    (signer as any).close = async () => {
      signerClosedAtStop = true;
      if (origClose) await origClose();
    };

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
      maxAdmissionRetries: 2,
      timeoutMs: 5000,
    });

    const digest = "sha256:" + "e".repeat(64);
    const origConnect = iso.pool.connect.bind(iso.pool);

    // Pause right after Permit #1 (ensureInitialPolicyEpoch) finishes, before Permit #2 (executeWithRetry)
    let enteredBetweenPermits!: () => void;
    const enteredPromise = new Promise<void>((r) => {
      enteredBetweenPermits = r;
    });
    let releaseBetweenPermits!: () => void;
    const gateBetweenPermits = new Promise<void>((r) => {
      releaseBetweenPermits = r;
    });

    let connectCalls = 0;
    const spy = vi.spyOn(iso.pool, "connect").mockImplementation(async () => {
      connectCalls++;
      const c = await origConnect();
      if (connectCalls === 1) {
        // Wrap release() of ensureInitialPolicyEpoch's client to pause right before Permit #2
        const origRel = c.release.bind(c);
        c.release = ((err?: any) => {
          origRel(err);
        }) as any;
      }
      if (connectCalls === 2) {
        // Wait here only if we pause BEFORE connect #2? Instead pause inside ReserveTicket's ensureInitialPolicyEpoch!
      }
      return c;
    });
    spy.mockRestore();

    // Clean deterministic hook on ensureInitialPolicyEpoch via serviceImpl
    const origEnsure = (serviceImpl as any).ensureInitialPolicyEpoch.bind(serviceImpl);
    (serviceImpl as any).ensureInitialPolicyEpoch = async (policyId: string) => {
      await origEnsure(policyId);
      enteredBetweenPermits();
      await gateBetweenPermits;
    };

    try {
      const pStarted = client.reserveTicket({
        authorizationId: `auth-race-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "pol-race-43b",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: `idem-race-${randomUUID()}`,
      });
      await enteredPromise;

      // Trigger server.stop() WHILE pStarted is between Permit #1 and Permit #2!
      const stopPromise = server.stop();

      // Wait a tick for drainAdmission(2000) to enter DRAINING
      await new Promise((r) => setTimeout(r, 20));
      expect(signerClosedAtStop).toBe(false);

      // A NEW ReserveTicket arriving during DRAINING must be rejected with non-retryable ADMISSION_SHUTDOWN
      let newErr: any = null;
      try {
        await client.reserveTicket({
          authorizationId: `auth-new-${randomUUID()}`,
          bindingDigest: digest,
          policyId: "pol-race-43b",
          policyRevision: 1,
          budgetWindows: [],
          idempotencyKey: `idem-new-${randomUUID()}`,
        });
      } catch (e) {
        newErr = e;
      }
      expect(newErr).toBeInstanceOf(WitnessGrpcResourceExhaustedError);
      expect(newErr.witnessErrorReason).toBe("ADMISSION_LIMIT_EXCEEDED");
      expect(newErr.witnessErrorDetail).toBe("ADMISSION_SHUTDOWN");
      expect(newErr.retryable).toBe(false);
      expect(newErr.retryAfterMs).toBeUndefined();

      // Allow the already-started RPC to acquire Permit #2 and complete cleanly!
      releaseBetweenPermits();
      const resStarted = await pStarted;
      expect(resStarted.decision).toBe("ALLOW");

      await stopPromise;
      expect(signerClosedAtStop).toBe(true);
      expect(serviceImpl.getMetricsSnapshot().admission.currentInFlight).toBe(0);
    } finally {
      releaseBetweenPermits();
      client.close();
      await server.stop().catch(() => {});
    }
  });
});
