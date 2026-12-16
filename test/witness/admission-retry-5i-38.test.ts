/**
 * Web3User BLK-03 Stage 5I.38
 * Controlled Admission Retry Implementation — Focused Unit, Timing, Idempotency,
 * Shutdown & Regression Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import * as grpc from "@grpc/grpc-js";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import {
  RemoteDurableWitnessClient,
  WitnessGrpcError,
  WitnessGrpcResourceExhaustedError,
  WITNESS_ERROR_REASON_ADMISSION_LIMIT,
} from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import {
  HybridAdmissionController,
  AdmissionLimitExceededError,
} from "../../src/witness/admission-control.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p38_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p38-bootstrap" });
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

function makeGrpcResourceExhausted(
  msg: string,
  metaEntries: Record<string, string>,
): grpc.ServiceError {
  const md = new grpc.Metadata();
  for (const [k, v] of Object.entries(metaEntries)) {
    md.set(k, v);
  }
  const err: any = new Error(msg);
  err.code = grpc.status.RESOURCE_EXHAUSTED;
  err.metadata = md;
  return err;
}

describe("BLK-03 Stage 5I.38: Structured Rejection Contract & Defaults", () => {
  it("keeps maxQueueWaitMs=75 default when enabled and emits retryable/non-retryable error fields cleanly", async () => {
    const ctrlDefault = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
    });
    expect(ctrlDefault.maxQueueWaitMs).toBe(75);

    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxQueueDepth: 1,
      maxQueueWaitMs: 0,
    });

    const rel = await ctrl.acquireOrdinaryPermit("ReserveTicket");
    // 1. ADMISSION_LIMIT_EXCEEDED (maxQueueWaitMs=0, maxQueueDepth=1) -> retryable=true, retryAfterMs=75
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket")).rejects.toMatchObject({
      code: 8,
      admissionReason: "ADMISSION_LIMIT_EXCEEDED",
      detailReason: "ADMISSION_LIMIT_EXCEEDED",
      retryable: true,
      retryAfterMs: 75,
    });

    // 2. ADMISSION_CANCELLED -> retryable=false, retryAfterMs=undefined
    const ac = new AbortController();
    ac.abort();
    await expect(
      ctrl.acquireOrdinaryPermit("ReserveTicket", { signal: ac.signal }),
    ).rejects.toMatchObject({
      code: 8,
      admissionReason: "ADMISSION_LIMIT_EXCEEDED",
      detailReason: "ADMISSION_CANCELLED",
      retryable: false,
      retryAfterMs: undefined,
    });

    // 3. ADMISSION_DEADLINE_EXCEEDED -> retryable=false, retryAfterMs=undefined
    await expect(
      ctrl.acquireOrdinaryPermit("ReserveTicket", { deadlineMs: Date.now() - 1 }),
    ).rejects.toMatchObject({
      code: 8,
      admissionReason: "ADMISSION_LIMIT_EXCEEDED",
      detailReason: "ADMISSION_DEADLINE_EXCEEDED",
      retryable: false,
      retryAfterMs: undefined,
    });

    // 4. ADMISSION_SHUTDOWN -> retryable=false, retryAfterMs=undefined
    ctrl.shutdown();
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket")).rejects.toMatchObject({
      code: 8,
      admissionReason: "ADMISSION_LIMIT_EXCEEDED",
      detailReason: "ADMISSION_SHUTDOWN",
      retryable: false,
      retryAfterMs: undefined,
    });
    rel();
  });

  it("distinguishes ADMISSION_QUEUE_FULL and ADMISSION_QUEUE_TIMEOUT with retryable=true", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxQueueDepth: 1,
      maxQueueWaitMs: 30,
    });
    const rel = await ctrl.acquireOrdinaryPermit("ReserveTicket");

    const pQueued = ctrl.acquireOrdinaryPermit("ReserveTicket");
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket")).rejects.toMatchObject({
      detailReason: "ADMISSION_QUEUE_FULL",
      retryable: true,
      retryAfterMs: 30,
    });
    await expect(pQueued).rejects.toMatchObject({
      detailReason: "ADMISSION_QUEUE_TIMEOUT",
      retryable: true,
      retryAfterMs: 30,
    });
    rel();
  });

  it("exposes AdmissionLimitExceededError defaults safely", () => {
    const e1 = new AdmissionLimitExceededError("full", "ADMISSION_QUEUE_FULL", 40);
    expect(e1.retryable).toBe(true);
    expect(e1.retryAfterMs).toBe(40);
    const e2 = new AdmissionLimitExceededError("shut", "ADMISSION_SHUTDOWN", 50);
    expect(e2.retryable).toBe(false);
    expect(e2.retryAfterMs).toBeUndefined();
  });
});

describe("BLK-03 Stage 5I.38: RemoteDurableWitnessClient ReserveTicket Retry Policy", () => {
  function createMockedClient(opts: {
    maxAdmissionRetries?: number;
    timeoutMs?: number;
    maxUnavailableRetries?: number;
  } = {}) {
    const client = new RemoteDurableWitnessClient({
      endpoint: "127.0.0.1:1",
      timeoutMs: opts.timeoutMs ?? 5000,
      maxAdmissionRetries: opts.maxAdmissionRetries,
      maxUnavailableRetries: opts.maxUnavailableRetries ?? 0,
    });
    const calls: Array<{ req: any; deadlineMs: number; startedAt: number }> = [];
    let mockImpl!: (req: any, meta: any, callOpts: any, cb: any) => void;
    (client as any).client = {
      ReserveTicket: (req: any, meta: any, callOpts: any, cb: any) => {
        calls.push({
          req: JSON.parse(JSON.stringify(req)),
          deadlineMs: (callOpts.deadline as Date).getTime(),
          startedAt: Date.now(),
        });
        mockImpl(req, meta, callOpts, cb);
      },
      CommitTicket: (req: any, meta: any, callOpts: any, cb: any) => {
        mockImpl(req, meta, callOpts, cb);
      },
    };
    return {
      client,
      calls,
      setHandler: (fn: (req: any, meta: any, callOpts: any, cb: any) => void) => {
        mockImpl = fn;
      },
    };
  }

  const baseReq = {
    authorizationId: "auth-5i38-1",
    bindingDigest: "sha256:" + "a".repeat(64),
    policyId: "pol-1",
    policyRevision: 1,
    idempotencyKey: "idem-5i38-1",
  };

  it("defaults maxAdmissionRetries to 0 (no retry without opt-in)", async () => {
    const { client, calls, setHandler } = createMockedClient();
    setHandler((_req, _m, _o, cb) => {
      cb(
        makeGrpcResourceExhausted("full", {
          "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
          "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
          "x-witness-retryable": "true",
          "retry-after-ms": "25",
        }),
      );
    });
    await expect(client.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(calls.length).toBe(1);
  });

  it("retries up to 2 times (3 total attempts), reuses exact req/idempotencyKey, honors server min delay, and preserves single overall deadline", async () => {
    const { client, calls, setHandler } = createMockedClient({
      maxAdmissionRetries: 5, // capped internally at 2
      timeoutMs: 3000,
    });
    let n = 0;
    setHandler((_req, _m, _o, cb) => {
      n++;
      if (n <= 2) {
        cb(
          makeGrpcResourceExhausted("timeout", {
            "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
            "x-witness-error-detail": "ADMISSION_QUEUE_TIMEOUT",
            "x-witness-retryable": "true",
            "retry-after-ms": "30",
          }),
        );
        return;
      }
      cb(null, {
        decision: "DECISION_ALLOW",
        ticket_id: "t-ok",
        state: "TICKET_STATE_RESERVED",
        reasons: ["RESERVATION_GRANTED"],
        lease_expires_at_seconds: 1766017000,
      });
    });

    const res = await client.reserveTicket(baseReq);
    expect(res.decision).toBe("ALLOW");
    expect(res.ticketId).toBe("t-ok");
    expect(calls.length).toBe(3);

    // Exact request & idempotency key reuse, identical overall deadline across all 3 attempts
    expect(calls[0].req).toEqual(calls[1].req);
    expect(calls[1].req).toEqual(calls[2].req);
    expect(calls[0].deadlineMs).toBe(calls[1].deadlineMs);
    expect(calls[1].deadlineMs).toBe(calls[2].deadlineMs);

    // Server-directed minimum delay respected (>= 30ms before retry 1, >= 60ms before retry 2)
    expect(calls[1].startedAt - calls[0].startedAt).toBeGreaterThanOrEqual(25);
    expect(calls[2].startedAt - calls[1].startedAt).toBeGreaterThanOrEqual(55);

    // Verify hard cap at 2 retries (3 total attempts) when all attempts reject
    const { client: c2, calls: calls2, setHandler: set2 } = createMockedClient({ maxAdmissionRetries: 2 });
    set2((_req, _m, _o, cb) => {
      cb(
        makeGrpcResourceExhausted("full", {
          "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
          "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
          "x-witness-retryable": "true",
          "retry-after-ms": "25",
        }),
      );
    });
    await expect(c2.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(calls2.length).toBe(3);
  });

  it("fails closed without retry on non-retryable, missing, malformed, contradictory, or partition-depth metadata", async () => {
    const nonRetryableCases: Array<Record<string, string>> = [
      // ADMISSION_SHUTDOWN
      {
        "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
        "x-witness-error-detail": "ADMISSION_SHUTDOWN",
        "x-witness-retryable": "false",
      },
      // ADMISSION_CANCELLED
      {
        "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
        "x-witness-error-detail": "ADMISSION_CANCELLED",
        "x-witness-retryable": "false",
      },
      // ADMISSION_DEADLINE_EXCEEDED
      {
        "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
        "x-witness-error-detail": "ADMISSION_DEADLINE_EXCEEDED",
        "x-witness-retryable": "false",
      },
      // Generic / PARTITION_RESERVED_DEPTH_EXCEEDED
      {},
      // Missing x-witness-retryable
      {
        "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
        "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
        "retry-after-ms": "30",
      },
      // Malformed x-witness-retryable
      {
        "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
        "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
        "x-witness-retryable": "yes",
        "retry-after-ms": "30",
      },
      // Contradictory metadata (retryable=false on QUEUE_FULL)
      {
        "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
        "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
        "x-witness-retryable": "false",
        "retry-after-ms": "30",
      },
      // Missing/malformed retry-after-ms
      {
        "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
        "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
        "x-witness-retryable": "true",
        "retry-after-ms": "NaN",
      },
    ];

    for (const meta of nonRetryableCases) {
      const { client, calls, setHandler } = createMockedClient({ maxAdmissionRetries: 2 });
      setHandler((_req, _m, _o, cb) => {
        cb(makeGrpcResourceExhausted("rejected", meta));
      });
      await expect(client.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcError);
      expect(calls.length).toBe(1);
    }
  });

  it("stops immediately on caller cancellation, expired deadline, or insufficient remaining deadline", async () => {
    const { client, calls, setHandler } = createMockedClient({ maxAdmissionRetries: 2, timeoutMs: 80 });
    setHandler((_req, _m, _o, cb) => {
      cb(
        makeGrpcResourceExhausted("full", {
          "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
          "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
          "x-witness-retryable": "true",
          "retry-after-ms": "90", // 90ms > 80ms remaining overall deadline
        }),
      );
    });
    await expect(client.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(calls.length).toBe(1);

    // Caller-supplied deadline already expired
    await expect(
      client.reserveTicket({ ...baseReq, deadlineMs: Date.now() - 5 }),
    ).rejects.toMatchObject({ grpcCode: grpc.status.DEADLINE_EXCEEDED });

    // Caller AbortSignal aborted
    const ac = new AbortController();
    ac.abort();
    await expect(client.reserveTicket({ ...baseReq, signal: ac.signal })).rejects.toMatchObject({
      grpcCode: grpc.status.CANCELLED,
    });
  });

  it("never retries CommitTicket on RESOURCE_EXHAUSTED even with maxAdmissionRetries=2", async () => {
    const { client, setHandler } = createMockedClient({ maxAdmissionRetries: 2 });
    let commitCalls = 0;
    setHandler((_req, _m, _o, cb) => {
      commitCalls++;
      cb(
        makeGrpcResourceExhausted("full", {
          "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
          "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
          "x-witness-retryable": "true",
          "retry-after-ms": "25",
        }),
      );
    });
    await expect(
      client.commitTicket({
        ticketId: "t-1",
        authorizationId: "auth-1",
        bindingDigest: "sha256:" + "b".repeat(64),
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: "idem-c-1",
      }),
    ).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(commitCalls).toBe(1);
  });
});

describe("BLK-03 Stage 5I.38: Real PG + gRPC Idempotency, Shutdown & Regression", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("r5i38");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  it("recovers transient ReserveTicket queue-full via opt-in retry without duplicate rows, and preserves idempotent replay", async () => {
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer: new LocalEd25519WitnessSigner("p38-signer"),
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
      admissionControlConfig: {
        maxOrdinaryPermits: 1,
        maxReservePermits: 1,
        maxQueueDepth: 0,
        maxQueueWaitMs: 30,
        maxRecoveryConcurrency: 2,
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
      // 10 retries: under CI load the holder can outlast 2 short retry windows
      maxAdmissionRetries: 10,
      timeoutMs: 5000,
    });

    const digest = "sha256:" + "c".repeat(64);
    const origConnect = iso.pool.connect.bind(iso.pool);
    let releaseHolder!: () => void;
    const holderGate = new Promise<void>((r) => {
      releaseHolder = r;
    });
    let enteredHolder!: () => void;
    const enteredPromise = new Promise<void>((r) => {
      enteredHolder = r;
    });
    let gated = false;
    const spy = vi.spyOn(iso.pool, "connect").mockImplementation(async () => {
      if (!gated) {
        gated = true;
        enteredHolder();
        await holderGate;
      }
      return origConnect();
    });

    try {
      const pHolder = client.reserveTicket({
        authorizationId: `auth-hold-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "pol-p38",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: `idem-hold-${randomUUID()}`,
      });
      await enteredPromise;

      const authRetry = `auth-ret-${randomUUID()}`;
      const idemRetry = `idem-ret-${randomUUID()}`;
      const pRetry = client.reserveTicket({
        authorizationId: authRetry,
        bindingDigest: digest,
        policyId: "pol-p38",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1766016000, requestedAmount: "25", maxCumulativeAmount: "100" }],
        idempotencyKey: idemRetry,
      });

      // Wait long enough for pRetry attempt 1 to reject with ADMISSION_LIMIT_EXCEEDED, then free slot
      await new Promise((r) => setTimeout(r, 20));
      spy.mockRestore();
      releaseHolder();

      const [, resRetry] = await Promise.all([pHolder, pRetry]);
      expect(resRetry.decision).toBe("ALLOW");

      // Sequential replay returns exact same ticket_id with zero additional held_amount
      const replay = await client.reserveTicket({
        authorizationId: authRetry,
        bindingDigest: digest,
        policyId: "pol-p38",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1766016000, requestedAmount: "25", maxCumulativeAmount: "100" }],
        idempotencyKey: idemRetry,
      });
      expect(replay.ticketId).toBe(resRetry.ticketId);
      expect(replay.reasons).toContain("CACHED_IDEMPOTENT_REPLAY");

      const acc = await iso.pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_start = 1766016000`);
      expect(acc.rows.length).toBe(1);
      expect(acc.rows[0].held_amount).toBe("25");
    } finally {
      spy.mockRestore();
      client.close();
      await server.stop();
    }
  });

  it("server.stop() rejects queued/new ReserveTicket with non-retryable ADMISSION_SHUTDOWN while draining in-flight work", async () => {
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer: new LocalEd25519WitnessSigner("p38-shut"),
      enablePolicyPartitioning: true,
      enablePreTxAdmissionControl: true,
      admissionControlConfig: {
        maxOrdinaryPermits: 1,
        maxReservePermits: 1,
        maxQueueDepth: 4,
        maxQueueWaitMs: 500,
        maxRecoveryConcurrency: 2,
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

    const digest = "sha256:" + "d".repeat(64);
    const origConnect = iso.pool.connect.bind(iso.pool);
    let releaseInFlight!: () => void;
    const inFlightGate = new Promise<void>((r) => {
      releaseInFlight = r;
    });
    let enteredInFlight!: () => void;
    const enteredPromise = new Promise<void>((r) => {
      enteredInFlight = r;
    });
    let connectCount = 0;
    const spy = vi.spyOn(iso.pool, "connect").mockImplementation(async () => {
      connectCount++;
      // Call 1 = ensureInitialPolicyEpoch, Call 2 = executeWithRetry("ReserveTicket")
      if (connectCount === 2) {
        enteredInFlight();
        await inFlightGate;
      }
      return origConnect();
    });

    try {
      const pInFlight = client.reserveTicket({
        authorizationId: `auth-inf-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "pol-shut",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: `idem-inf-${randomUUID()}`,
      });
      await enteredPromise;

      const pQueued = client.reserveTicket({
        authorizationId: `auth-q-${randomUUID()}`,
        bindingDigest: digest,
        policyId: "pol-shut",
        policyRevision: 1,
        budgetWindows: [],
        idempotencyKey: `idem-q-${randomUUID()}`,
      });
      await new Promise((r) => setTimeout(r, 15));

      const stopPromise = server.stop();

      let queuedErr: any = null;
      try {
        await pQueued;
      } catch (e) {
        queuedErr = e;
      }
      expect(queuedErr).toBeInstanceOf(WitnessGrpcResourceExhaustedError);
      expect(queuedErr.witnessErrorReason).toBe("ADMISSION_LIMIT_EXCEEDED");
      expect(queuedErr.witnessErrorDetail).toBe("ADMISSION_SHUTDOWN");
      expect(queuedErr.retryable).toBe(false);
      expect(queuedErr.retryAfterMs).toBeUndefined();

      // Release in-flight work -> completes cleanly during graceful drain!
      spy.mockRestore();
      releaseInFlight();
      const inFlightRes = await pInFlight;
      expect(inFlightRes.decision).toBe("ALLOW");
      await stopPromise;
    } finally {
      spy.mockRestore();
      client.close();
      await server.stop().catch(() => {});
    }
  });
});
