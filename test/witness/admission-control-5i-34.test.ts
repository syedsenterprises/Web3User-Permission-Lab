/**
 * Web3User BLK-03 Stage 5I.34
 * E3: Hybrid Local Pre-Pool Admission Control (Option D) — Unit & Integration Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner, type WitnessSigner } from "../../src/witness/signing.js";
import {
  HybridAdmissionController,
  AdmissionLimitExceededError,
} from "../../src/witness/admission-control.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p34_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p34-bootstrap" });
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

describe("BLK-03 Stage 5I.34 (E3): HybridAdmissionController Unit Tests", () => {
  it("disables gating when enabled=false and keeps double-release idempotent", async () => {
    const ctrl = new HybridAdmissionController(false);
    const rel1 = await ctrl.acquireOrdinaryPermit("ReserveTicket");
    const rel2 = await ctrl.acquireOrdinaryPermit("CommitTicket");
    const rel3 = await ctrl.acquireRecoveryPermit("ReleaseTicket");
    rel1();
    rel1(); // double release is a no-op
    rel2();
    rel3();
    const snap = ctrl.getMetricsSnapshot();
    expect(snap.enabled).toBe(false);
    expect(snap.rejectedByOperation.ReserveTicket ?? 0).toBe(0);
    expect(snap.rejectedByOperation.CommitTicket ?? 0).toBe(0);
    expect(snap.currentInFlight).toBe(0);
    expect(snap.recoveryConcurrency.current).toBe(0);
  });

  it("validates configuration bounds strictly", () => {
    expect(() => new HybridAdmissionController(true, { maxOrdinaryPermits: 0 })).toThrow();
    expect(
      () => new HybridAdmissionController(true, { maxOrdinaryPermits: 4, maxReservePermits: 5 }),
    ).toThrow();
    expect(() => new HybridAdmissionController(true, { maxQueueDepth: -1 })).toThrow();
    expect(() => new HybridAdmissionController(true, { maxQueueWaitMs: -1 })).toThrow();
    expect(() => new HybridAdmissionController(true, { maxRecoveryConcurrency: 0 })).toThrow();
  });

  it("reserves CommitTicket headroom so ReserveTicket cannot starve CommitTicket", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 2,
      maxReservePermits: 1,
      maxQueueDepth: 0,
      maxQueueWaitMs: 35,
      maxRecoveryConcurrency: 2,
    });

    const relReserve = await ctrl.acquireOrdinaryPermit("ReserveTicket");
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket")).rejects.toMatchObject({
      code: 8,
      admissionReason: "ADMISSION_LIMIT_EXCEEDED",
      detailReason: "ADMISSION_QUEUE_FULL",
    });

    // CommitTicket can still acquire the 2nd ordinary permit!
    const relCommit = await ctrl.acquireOrdinaryPermit("CommitTicket");
    const snap = ctrl.getMetricsSnapshot();
    expect(snap.currentInFlight).toBe(2);
    expect(snap.currentReserveInFlight).toBe(1);

    relReserve();
    relReserve(); // double-release must not underflow
    relCommit();
    expect(ctrl.getMetricsSnapshot().currentInFlight).toBe(0);
  });

  it("prioritizes queued CommitTicket waiters ahead of ReserveTicket waiters", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxQueueDepth: 4,
      maxQueueWaitMs: 500,
      maxRecoveryConcurrency: 2,
    });

    const relFirst = await ctrl.acquireOrdinaryPermit("CommitTicket");
    const order: string[] = [];

    const pReserve = ctrl.acquireOrdinaryPermit("ReserveTicket").then((rel) => {
      order.push("ReserveTicket");
      rel();
    });
    const pCommit = ctrl.acquireOrdinaryPermit("CommitTicket").then((rel) => {
      order.push("CommitTicket");
      rel();
    });

    expect(ctrl.getMetricsSnapshot().currentQueueDepth).toBe(2);
    relFirst();
    await Promise.all([pReserve, pCommit]);
    expect(order).toEqual(["CommitTicket", "ReserveTicket"]);
  });

  it("rejects on queue timeout with RESOURCE_EXHAUSTED and bounded retryAfterMs", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxQueueDepth: 2,
      maxQueueWaitMs: 30,
      maxRecoveryConcurrency: 2,
    });

    const rel = await ctrl.acquireOrdinaryPermit("CommitTicket");
    try {
      await ctrl.acquireOrdinaryPermit("CommitTicket");
      expect.unreachable("Should have timed out in queue");
    } catch (err: any) {
      expect(err).toBeInstanceOf(AdmissionLimitExceededError);
      expect(err.code).toBe(8);
      expect(err.admissionReason).toBe("ADMISSION_LIMIT_EXCEEDED");
      expect(err.detailReason).toBe("ADMISSION_QUEUE_TIMEOUT");
      expect(err.retryAfterMs).toBeGreaterThanOrEqual(25);
      expect(err.retryAfterMs).toBeLessThanOrEqual(100);
    } finally {
      rel();
    }
    const snap = ctrl.getMetricsSnapshot();
    expect(snap.queueTimeoutsByOperation.CommitTicket).toBe(1);
    expect(snap.currentQueueDepth).toBe(0);
  });

  it("handles pre-aborted, in-queue aborted, deadlineMs<=0, and shutdown cleanly", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxQueueDepth: 4,
      maxQueueWaitMs: 500,
      maxRecoveryConcurrency: 2,
    });

    const preAborted = new AbortController();
    preAborted.abort();
    await expect(
      ctrl.acquireOrdinaryPermit("ReserveTicket", { signal: preAborted.signal }),
    ).rejects.toMatchObject({ code: 8, detailReason: "ADMISSION_CANCELLED" });

    await expect(
      ctrl.acquireOrdinaryPermit("ReserveTicket", { deadlineMs: 0 }),
    ).rejects.toMatchObject({ code: 8, detailReason: "ADMISSION_DEADLINE_EXCEEDED", retryable: false });

    const rel = await ctrl.acquireOrdinaryPermit("CommitTicket");
    const ac = new AbortController();
    const queuedCancelled = ctrl.acquireOrdinaryPermit("ReserveTicket", { signal: ac.signal });
    ac.abort();
    await expect(queuedCancelled).rejects.toMatchObject({
      code: 8,
      detailReason: "ADMISSION_CANCELLED",
    });
    expect(ctrl.getMetricsSnapshot().currentQueueDepth).toBe(0);

    const queuedShutdown = ctrl.acquireOrdinaryPermit("CommitTicket");
    ctrl.shutdown();
    await expect(queuedShutdown).rejects.toMatchObject({
      code: 8,
      detailReason: "ADMISSION_SHUTDOWN",
    });
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket")).rejects.toMatchObject({
      code: 8,
      detailReason: "ADMISSION_SHUTDOWN",
    });
    rel();
  });

  it("isolates recovery semaphore and bounds maxRecoveryConcurrency without rejecting", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxQueueDepth: 0,
      maxQueueWaitMs: 35,
      maxRecoveryConcurrency: 2,
    });

    const relOrd = await ctrl.acquireOrdinaryPermit("CommitTicket");

    let active = 0;
    let peak = 0;
    const tasks = Array.from({ length: 5 }, () =>
      ctrl.acquireRecoveryPermit("ExecuteTerminalFencing").then(async (relRec) => {
        active++;
        peak = Math.max(peak, active);
        await new Promise((r) => setTimeout(r, 20));
        active--;
        relRec();
      }),
    );
    await Promise.all(tasks);
    expect(peak).toBe(2);
    expect(ctrl.getMetricsSnapshot().recoveryConcurrency.admitted).toBe(5);
    expect(ctrl.getMetricsSnapshot().recoveryConcurrency.current).toBe(0);
    relOrd();
  });
});

describe("BLK-03 Stage 5I.34 (E3): Real PG + gRPC Admission Control Integration Tests", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("e3");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function startService(opts: {
    signer?: WitnessSigner;
    enablePreTxAdmissionControl?: boolean;
    admissionControlConfig?: {
      maxOrdinaryPermits?: number;
      maxReservePermits?: number;
      maxQueueDepth?: number;
      maxCommitQueueDepth?: number;
      maxQueueWaitMs?: number;
      maxRecoveryConcurrency?: number;
    };
  } = {}) {
    const signer = opts.signer ?? new LocalEd25519WitnessSigner("p34-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enableFencingSingleFlight: true,
      enableUnifiedFencingLockOrder: true,
      deferActiveLeaseSuccessorFencing: true,
      enablePreTxAdmissionControl: opts.enablePreTxAdmissionControl ?? true,
      admissionControlConfig: opts.admissionControlConfig,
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
      timeoutMs: 10000,
      maxUnavailableRetries: 0,
    });

    return {
      serviceImpl,
      server,
      client,
      close: async () => {
        serviceImpl.shutdownAdmission();
        client.close();
        await server.stop();
      },
    };
  }

  it("rejects ReserveTicket and CommitTicket before pool.connect() and preserves RESERVED state + sequence", async () => {
    const h = await startService({
      enablePreTxAdmissionControl: true,
      admissionControlConfig: {
        maxOrdinaryPermits: 1,
        maxReservePermits: 1,
        maxQueueDepth: 0,
        maxCommitQueueDepth: 0,
        maxQueueWaitMs: 25,
        maxRecoveryConcurrency: 2,
      },
    });
    const digest = "sha256:" + "a".repeat(64);
    const winStart = 1766016000;

    try {
      const authId = `auth-e3-${randomUUID()}`;
      const r1 = await h.client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "p34-policy",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `idem-r1-${randomUUID()}`,
        leaseTtlSeconds: 120,
      });
      expect(r1.decision).toBe("ALLOW");

      const origConnect = iso.pool.connect.bind(iso.pool);
      let releaseSlowConnect!: () => void;
      const slowConnectPromise = new Promise<void>((r) => {
        releaseSlowConnect = r;
      });
      let enteredSlowConnect!: () => void;
      const enteredSlowPromise = new Promise<void>((r) => {
        enteredSlowConnect = r;
      });

      let connectCalls = 0;
      const connectSpy = vi.spyOn(iso.pool, "connect").mockImplementation(async () => {
        connectCalls++;
        if (connectCalls === 1) {
          enteredSlowConnect();
          await slowConnectPromise;
        }
        return origConnect();
      });

      const holderPromise = h.client.reserveTicket({
        authorizationId: `auth-holder-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "p34-policy",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `idem-holder-${randomUUID()}`,
        leaseTtlSeconds: 120,
      });
      await enteredSlowPromise;
      const callsAfterHolder = connectCalls;

      await expect(
        h.client.reserveTicket({
          authorizationId: `auth-rej-${randomUUID()}`,
          bindingDigest: digest,
          policyId: "p34-policy",
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
          idempotencyKey: `idem-rej-${randomUUID()}`,
          leaseTtlSeconds: 120,
        }),
      ).rejects.toMatchObject({ grpcCode: 8 });

      let commitErr: any = null;
      try {
        await h.client.commitTicket({
          ticketId: r1.ticketId!,
          authorizationId: authId,
          bindingDigest: digest,
          localCommittedAtSeconds: 1766016100,
          idempotencyKey: `idem-c-rej-${randomUUID()}`,
        });
      } catch (e) {
        commitErr = e;
      }
      expect(commitErr).not.toBeNull();
      expect(commitErr.grpcCode).toBe(8);
      const md = commitErr.originalError?.metadata;
      expect(md?.get("x-witness-error-reason")?.[0]).toBe("ADMISSION_LIMIT_EXCEEDED");
      const retryAfter = Number(md?.get("retry-after-ms")?.[0]);
      expect(retryAfter).toBeGreaterThanOrEqual(25);
      expect(retryAfter).toBeLessThanOrEqual(100);

      // Verify pool.connect() was NOT called for the two rejected requests
      expect(connectCalls).toBe(callsAfterHolder);

      // Verify r1 stayed RESERVED with NULL sequence_number, no outbox row
      connectSpy.mockRestore();
      const ticketRow = await iso.pool.query(
        `SELECT state, sequence_number FROM witness_tickets WHERE ticket_id = $1`,
        [r1.ticketId],
      );
      expect(ticketRow.rows[0].state).toBe("RESERVED");
      expect(ticketRow.rows[0].sequence_number).toBeNull();

      const outboxCnt = await iso.pool.query(
        `SELECT COUNT(*)::int AS cnt FROM witness_signing_outbox WHERE ticket_id = $1`,
        [r1.ticketId],
      );
      expect(outboxCnt.rows[0].cnt).toBe(0);

      releaseSlowConnect();
      await holderPromise;

      const cOk = await h.client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: authId,
        bindingDigest: digest,
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: `idem-c-ok-${randomUUID()}`,
      });
      expect(cOk.decision).toBe("ALLOW");
      expect(cOk.receipt?.sequenceNumber).toBe("1");

      const snap = h.serviceImpl.getMetricsSnapshot();
      expect(snap.admission.enabled).toBe(true);
      expect(snap.admission.rejectedByOperation.ReserveTicket).toBe(1);
      expect(snap.admission.rejectedByOperation.CommitTicket).toBe(1);
      expect(snap.admission.rejectionReasons.ADMISSION_QUEUE_FULL).toBe(2);
    } finally {
      await h.close();
    }
  });

  it("allows recovery RPCs (ReleaseTicket, ReconcileTicket, GetSyncStatus, Sweeper) during ordinary saturation", async () => {
    const h = await startService({
      enablePreTxAdmissionControl: true,
      admissionControlConfig: {
        maxOrdinaryPermits: 1,
        maxReservePermits: 1,
        maxQueueDepth: 0,
        maxQueueWaitMs: 25,
        maxRecoveryConcurrency: 4,
      },
    });
    const digest = "sha256:" + "d".repeat(64);
    const winStart = 1766016000;

    try {
      const authRel = `auth-rel-${randomUUID()}`;
      const rRelease = await h.client.reserveTicket({
        authorizationId: authRel,
        bindingDigest: digest,
        policyId: "p34-rec",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `idem-rel-${randomUUID()}`,
        leaseTtlSeconds: 120,
      });

      const origConnect = iso.pool.connect.bind(iso.pool);
      let releaseHolder!: () => void;
      const holderGate = new Promise<void>((r) => {
        releaseHolder = r;
      });
      let enteredHolder!: () => void;
      const enteredPromise = new Promise<void>((r) => {
        enteredHolder = r;
      });

      let gatedFirst = false;
      const spy = vi.spyOn(iso.pool, "connect").mockImplementation(async () => {
        if (!gatedFirst) {
          gatedFirst = true;
          enteredHolder();
          await holderGate;
        }
        return origConnect();
      });

      const satPromise = h.client.reserveTicket({
        authorizationId: `auth-sat-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "p34-rec",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `idem-sat-${randomUUID()}`,
        leaseTtlSeconds: 120,
      });
      await enteredPromise;

      await expect(
        h.client.reserveTicket({
          authorizationId: `auth-sat2-${randomUUID()}`,
          bindingDigest: digest,
          policyId: "p34-rec",
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
          idempotencyKey: `idem-sat2-${randomUUID()}`,
          leaseTtlSeconds: 120,
        }),
      ).rejects.toMatchObject({ grpcCode: 8 });

      const sync = await h.client.getSyncStatus();
      expect(sync.healthy).toBe(true);

      const rec = await h.client.reconcileTicket({ ticketId: rRelease.ticketId! });
      expect(rec.state).toBe("RESERVED");

      const rel = await h.client.releaseTicket({
        ticketId: rRelease.ticketId!,
        authorizationId: authRel,
        bindingDigest: digest,
        reason: "voluntary-under-saturation",
      });
      expect(rel.success).toBe(true);

      const swp = await h.serviceImpl.sweepExpiredOutboxLeases(10);
      expect(swp.scannedCount).toBe(0);

      spy.mockRestore();
      releaseHolder();
      await satPromise;

      const snap = h.serviceImpl.getMetricsSnapshot();
      expect(snap.admission.recoveryConcurrency.admitted).toBeGreaterThanOrEqual(4);
    } finally {
      await h.close();
    }
  });

  it("preserves legacy behavior when enablePreTxAdmissionControl=false", async () => {
    const h = await startService({ enablePreTxAdmissionControl: false });
    const digest = "sha256:" + "1".repeat(64);
    const winStart = 1766016000;
    try {
      const authId = `auth-off-${randomUUID()}`;
      const r = await h.client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "p34-off",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `idem-off-${randomUUID()}`,
        leaseTtlSeconds: 120,
      });
      const c = await h.client.commitTicket({
        ticketId: r.ticketId!,
        authorizationId: authId,
        bindingDigest: digest,
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: `idem-c-off-${randomUUID()}`,
      });
      expect(c.decision).toBe("ALLOW");
      expect(h.serviceImpl.getMetricsSnapshot().admission.enabled).toBe(false);
    } finally {
      await h.close();
    }
  });
});
