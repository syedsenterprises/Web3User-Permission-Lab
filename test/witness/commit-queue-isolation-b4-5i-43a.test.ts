/**
 * Web3User BLK-03 Stage 5I.43A
 * CommitTicket Queue Isolation & B4 Shared Client Factory / 50-Client Telemetry Tests.
 */

import { describe, it, expect, vi, afterEach } from "vitest";
import { HybridAdmissionController } from "../../src/witness/admission-control.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import {
  createBenchmarkWitnessClient,
  aggregateB4ClientTelemetry,
  type B4PerClientTelemetry,
} from "../../scripts/benchmark/run-p4-benchmarks.js";

afterEach(() => {
  vi.useRealTimers();
});

describe("BLK-03 Stage 5I.43A (A): Independent CommitTicket Admission Queue", () => {
  it("keeps CommitTicket and ReserveTicket queues completely independent (neither consumes the other's depth)", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 2,
      maxReservePermits: 1,
      maxQueueDepth: 2,
      maxQueueWaitMs: 75,
      maxCommitQueueDepth: 2,
      maxCommitQueueWaitMs: 400,
    });

    // Saturate 1 ReserveTicket permit and 1 CommitTicket permit (inFlight = 2/2)
    const relRes = await ctrl.acquireOrdinaryPermit("ReserveTicket");
    const relCom = await ctrl.acquireOrdinaryPermit("CommitTicket");

    // Fill reserveQueue to capacity 2
    const rQ1 = ctrl.acquireOrdinaryPermit("ReserveTicket");
    const rQ2 = ctrl.acquireOrdinaryPermit("ReserveTicket");
    expect(ctrl.getMetricsSnapshot().reserveQueueDepth).toBe(2);
    expect(ctrl.getMetricsSnapshot().commitQueueDepth).toBe(0);

    // 3rd ReserveTicket fails ADMISSION_QUEUE_FULL
    await expect(ctrl.acquireOrdinaryPermit("ReserveTicket")).rejects.toMatchObject({
      detailReason: "ADMISSION_QUEUE_FULL",
    });

    // CommitTicket still queues cleanly into its own independent queue!
    const cQ1 = ctrl.acquireOrdinaryPermit("CommitTicket");
    const cQ2 = ctrl.acquireOrdinaryPermit("CommitTicket");
    expect(ctrl.getMetricsSnapshot().commitQueueDepth).toBe(2);
    expect(ctrl.getMetricsSnapshot().commitQueueMaxDepth).toBe(2);

    // 3rd CommitTicket fails ADMISSION_QUEUE_FULL at depth 2
    await expect(ctrl.acquireOrdinaryPermit("CommitTicket")).rejects.toMatchObject({
      detailReason: "ADMISSION_QUEUE_FULL",
    });
    expect(ctrl.getMetricsSnapshot().commitQueueRejected).toBe(1);

    // Release permits cleanly: CommitTicket waiters drain first, then ReserveTicket waiters
    relCom();
    const gCom1 = await cQ1;
    gCom1();
    const gCom2 = await cQ2;
    gCom2();
    relRes();
    const gRes1 = await rQ1;
    gRes1();
    const gRes2 = await rQ2;
    gRes2();

    const snap = ctrl.getMetricsSnapshot();
    expect(snap.currentInFlight).toBe(0);
    expect(snap.commitQueueDepth).toBe(0);
    expect(snap.reserveQueueDepth).toBe(0);
  });

  it("enforces default maxCommitQueueDepth=32, maxCommitQueueWaitMs=400, maxQueueWaitMs=75, and global execution cap", async () => {
    vi.useFakeTimers();
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 24,
      maxReservePermits: 16,
    });
    expect(ctrl.maxCommitQueueDepth).toBe(32);
    expect(ctrl.maxCommitQueueWaitMs).toBe(400);
    expect(ctrl.maxQueueDepth).toBe(32);
    expect(ctrl.maxQueueWaitMs).toBe(75);

    // Hold all 24 ordinary permits (16 Reserve + 8 Commit) -> global execution capacity enforced
    const held: Array<() => void> = [];
    for (let i = 0; i < 16; i++) held.push(await ctrl.acquireOrdinaryPermit("ReserveTicket"));
    for (let i = 0; i < 8; i++) held.push(await ctrl.acquireOrdinaryPermit("CommitTicket"));
    expect(ctrl.getMetricsSnapshot().currentInFlight).toBe(24);
    expect(ctrl.getMetricsSnapshot().peakInFlight).toBe(24);

    // ReserveTicket times out at 75ms, while CommitTicket is STILL waiting cleanly until 400ms
    const pResTimeout = ctrl.acquireOrdinaryPermit("ReserveTicket");
    const pComWait = ctrl.acquireOrdinaryPermit("CommitTicket");
    let comSettled = false;
    pComWait.then(
      (r) => {
        comSettled = true;
        r();
      },
      () => {
        comSettled = true;
      },
    );

    const resExpect = expect(pResTimeout).rejects.toMatchObject({ detailReason: "ADMISSION_QUEUE_TIMEOUT" });
    await vi.advanceTimersByTimeAsync(75);
    await resExpect;
    expect(comSettled).toBe(false);
    expect(ctrl.getMetricsSnapshot().commitQueueDepth).toBe(1);

    // At 399ms CommitTicket is still queued; at 400ms it times out deterministically
    await vi.advanceTimersByTimeAsync(324);
    expect(comSettled).toBe(false);
    const comExpect = expect(pComWait).rejects.toMatchObject({ detailReason: "ADMISSION_QUEUE_TIMEOUT" });
    await vi.advanceTimersByTimeAsync(1);
    await comExpect;

    const snap = ctrl.getMetricsSnapshot();
    expect(snap.commitQueueDepth).toBe(0);
    expect(snap.commitQueueTimedOut).toBe(1);
    expect(snap.commitQueueRejected).toBe(1);
    expect(snap.commitQueueWaitMs.count).toBe(9);
    expect(snap.commitQueueWaitMs.maxMs).toBeGreaterThanOrEqual(400);

    for (const rel of held) rel();
    expect(ctrl.getMetricsSnapshot().currentInFlight).toBe(0);
  });

  it("enforces shorter caller deadline over 400ms CommitTicket wait without misclassifying as admission timeout", async () => {
    vi.useFakeTimers();
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxCommitQueueDepth: 32,
      maxCommitQueueWaitMs: 400,
    });
    const rel = await ctrl.acquireOrdinaryPermit("CommitTicket");
    const pCom = ctrl.acquireOrdinaryPermit("CommitTicket", { deadlineMs: Date.now() + 120 });

    const exp = expect(pCom).rejects.toMatchObject({
      detailReason: "ADMISSION_DEADLINE_EXCEEDED",
      retryable: false,
      retryAfterMs: undefined,
    });
    await vi.advanceTimersByTimeAsync(120);
    await exp;

    const snap = ctrl.getMetricsSnapshot();
    expect(snap.commitQueueTimedOut).toBe(0);
    expect(snap.rejectionReasons.ADMISSION_DEADLINE_EXCEEDED).toBe(1);
    rel();
  });

  it("handles cancellation, success, and failure without leaking permits (double-release safe)", async () => {
    const ctrl = new HybridAdmissionController(true, {
      maxOrdinaryPermits: 1,
      maxReservePermits: 1,
      maxCommitQueueDepth: 4,
      maxCommitQueueWaitMs: 400,
    });

    const rel1 = await ctrl.acquireOrdinaryPermit("CommitTicket");
    const ac = new AbortController();
    const pCancelled = ctrl.acquireOrdinaryPermit("CommitTicket", { signal: ac.signal });
    ac.abort();
    await expect(pCancelled).rejects.toMatchObject({
      detailReason: "ADMISSION_CANCELLED",
      retryable: false,
    });
    expect(ctrl.getMetricsSnapshot().commitQueueDepth).toBe(0);

    // Double-release on success or simulated failure never underflows inFlight
    rel1();
    rel1();
    expect(ctrl.getMetricsSnapshot().currentInFlight).toBe(0);
  });
});

describe("BLK-03 Stage 5I.43A (B): B4 Shared Client Factory & 50-Client Telemetry", () => {
  const certs = generateTestCertificates();

  it("creates identically configured clients via shared factory for all 50 clients (including 0-retry arms)", () => {
    const cZero = Array.from({ length: 50 }, () =>
      createBenchmarkWitnessClient({
        endpoint: "127.0.0.1:1",
        caCert: certs.caCert,
        clientCert: certs.engineClientCert,
        clientKey: certs.engineClientKey,
        maxUnavailableRetries: 2,
        maxAdmissionRetries: 0,
      }),
    );
    expect(cZero).toHaveLength(50);
    for (const c of cZero) {
      expect(c).toBeInstanceOf(RemoteDurableWitnessClient);
      expect((c as any).maxAdmissionRetries).toBe(0);
      c.close();
    }

    const cTwo = Array.from({ length: 50 }, () =>
      createBenchmarkWitnessClient({
        endpoint: "127.0.0.1:1",
        caCert: certs.caCert,
        clientCert: certs.engineClientCert,
        clientKey: certs.engineClientKey,
        maxUnavailableRetries: 2,
        maxAdmissionRetries: 2,
      }),
    );
    for (const c of cTwo) {
      expect((c as any).maxAdmissionRetries).toBe(2);
      c.close();
    }
  });

  it("aggregates 50-client telemetry accurately, surfaces failures/missing telemetry, and preserves JSON", () => {
    const makeRec = (id: number, overrides: Partial<B4PerClientTelemetry> = {}): B4PerClientTelemetry => ({
      clientId: `b4-client-${id}`,
      initialized: true,
      initError: null,
      configuredMaxAdmissionRetries: 0,
      admissionRetryAttempts: 0,
      admissionRetryExhausted: 0,
      grpcUnavailableCount: 0,
      grpcDeadlineExceededCount: 0,
      logicalRequestsAttempted: 4,
      logicalSuccesses: 4,
      logicalFailures: 0,
      rpcAttempts: "unavailable",
      partitionProbeOutcome: { participated: id === 0, attempted: id === 0 ? 16 : 0, succeeded: id === 0 ? 16 : 0, failed: 0, errorCodes: {} },
      connectionAndStreamErrors: {},
      teardownSucceeded: true,
      teardownError: null,
      telemetryPresent: true,
      ...overrides,
    });

    // 1. Clean 50-client aggregation with exact sum checks and configuredMaxAdmissionRetries=0 preserved
    const clean50 = Array.from({ length: 50 }, (_, i) =>
      makeRec(i, {
        configuredMaxAdmissionRetries: 0,
        admissionRetryAttempts: i < 10 ? 2 : 0,
        admissionRetryExhausted: i === 0 ? 1 : 0,
        grpcUnavailableCount: i < 3 ? 1 : 0,
      }),
    );
    const aggClean = aggregateB4ClientTelemetry(clean50, 50);
    expect(aggClean).toEqual({
      expectedClientCount: 50,
      initializedClientCount: 50,
      failedInitClientCount: 0,
      disconnectedClientCount: 0,
      missingTelemetryCount: 0,
      completenessPassed: true,
      configuredMaxAdmissionRetries: 0,
      admissionRetryAttempts: 20,
      admissionRetryExhausted: 1,
      grpcUnavailableCount: 3,
      grpcDeadlineExceededCount: 0,
      logicalRequestsAttempted: 200,
      logicalSuccesses: 200,
      logicalFailures: 0,
      rpcAttempts: "unavailable",
      teardownVerified: true,
    });

    // JSON round-trip preserves perClient + aggregate
    const roundTrip = JSON.parse(JSON.stringify({ aggregate: aggClean, perClient: clean50 }));
    expect(roundTrip.perClient).toHaveLength(50);
    expect(roundTrip.aggregate.configuredMaxAdmissionRetries).toBe(0);
    expect(roundTrip.aggregate.rpcAttempts).toBe("unavailable");

    // 2. Partial initialization failure, stream disconnect, and missing telemetry fail completeness check
    const broken50 = Array.from({ length: 50 }, (_, i) => {
      if (i === 5) return makeRec(i, { initialized: false, initError: "TLS_FAIL", telemetryPresent: false, logicalRequestsAttempted: 0, logicalSuccesses: 0 });
      if (i === 12) return makeRec(i, { telemetryPresent: false, teardownSucceeded: false, teardownError: "CLOSE_ERR" });
      if (i === 20) return makeRec(i, { connectionAndStreamErrors: { GRPC_UNAVAILABLE: 1 }, logicalSuccesses: 3, logicalFailures: 1 });
      return makeRec(i);
    });
    const aggBroken = aggregateB4ClientTelemetry(broken50, 50);
    expect(aggBroken.expectedClientCount).toBe(50);
    expect(aggBroken.initializedClientCount).toBe(49);
    expect(aggBroken.failedInitClientCount).toBe(1);
    expect(aggBroken.missingTelemetryCount).toBe(2);
    expect(aggBroken.disconnectedClientCount).toBe(3);
    expect(aggBroken.teardownVerified).toBe(false);
    expect(aggBroken.completenessPassed).toBe(false);
  });
});
