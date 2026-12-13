/**
 * Web3User BLK-03 Stage 5I.40
 * Benchmark Harness Enablement (`P7_BENCH_ADMISSION_RETRIES`) and Client Retry Telemetry Tests.
 */

import { describe, it, expect } from "vitest";
import * as grpc from "@grpc/grpc-js";
import {
  RemoteDurableWitnessClient,
  WitnessGrpcError,
  WitnessGrpcResourceExhaustedError,
  WITNESS_ERROR_REASON_ADMISSION_LIMIT,
} from "../../src/witness/remote-witness-client.js";
import {
  parseBenchmarkAdmissionRetries,
  buildBenchmarkClientTelemetry,
  buildBenchmarkArtifactPayload,
} from "../../scripts/benchmark/run-p4-benchmarks.js";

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

function createMockedClient(opts: {
  maxAdmissionRetries?: number;
  timeoutMs?: number;
} = {}) {
  const client = new RemoteDurableWitnessClient({
    endpoint: "127.0.0.1:1",
    timeoutMs: opts.timeoutMs ?? 5000,
    maxAdmissionRetries: opts.maxAdmissionRetries,
  });
  let mockImpl!: (req: any, meta: any, callOpts: any, cb: any) => void;
  (client as any).client = {
    ReserveTicket: (req: any, meta: any, callOpts: any, cb: any) => {
      mockImpl(req, meta, callOpts, cb);
    },
    CommitTicket: (req: any, meta: any, callOpts: any, cb: any) => {
      mockImpl(req, meta, callOpts, cb);
    },
  };
  return {
    client,
    setHandler: (fn: (req: any, meta: any, callOpts: any, cb: any) => void) => {
      mockImpl = fn;
    },
  };
}

const baseReq = {
  authorizationId: "auth-5i40-1",
  bindingDigest: "sha256:" + "a".repeat(64),
  policyId: "pol-1",
  policyRevision: 1,
  idempotencyKey: "idem-5i40-1",
};

describe("BLK-03 Stage 5I.40: Benchmark P7_BENCH_ADMISSION_RETRIES Validation", () => {
  it("accepts unset, 0, 1, and 2 strictly", () => {
    expect(parseBenchmarkAdmissionRetries(undefined)).toBe(0);
    expect(parseBenchmarkAdmissionRetries("0")).toBe(0);
    expect(parseBenchmarkAdmissionRetries("1")).toBe(1);
    expect(parseBenchmarkAdmissionRetries("2")).toBe(2);
    expect(parseBenchmarkAdmissionRetries(" 2 ")).toBe(2);
  });

  it("rejects negative, fractional, out-of-range, malformed, and non-finite values without clamping", () => {
    for (const invalid of ["-1", "1.5", "3", "10", "abc", "", "NaN", "Infinity", "-Infinity"]) {
      expect(() => parseBenchmarkAdmissionRetries(invalid)).toThrow(/INVALID_BENCH_CONFIG/);
    }
  });
});

describe("BLK-03 Stage 5I.40: RemoteDurableWitnessClient Retry Telemetry", () => {
  it("initializes admission retry counters at 0 alongside existing metrics", () => {
    const client = new RemoteDurableWitnessClient({ endpoint: "127.0.0.1:1" });
    expect(client.getMetricsSnapshot()).toEqual({
      grpcUnavailableCount: 0,
      grpcDeadlineExceededCount: 0,
      admissionRetryAttempts: 0,
      admissionRetryExhausted: 0,
    });
  });

  it("counts scheduled retries accurately on 1 retry, 2 retries, and exhaustion", async () => {
    // 1 retry -> success
    const c1 = createMockedClient({ maxAdmissionRetries: 2 });
    let n1 = 0;
    c1.setHandler((_r, _m, _o, cb) => {
      n1++;
      if (n1 === 1) {
        return cb(
          makeGrpcResourceExhausted("full", {
            "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
            "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
            "x-witness-retryable": "true",
            "retry-after-ms": "25",
          }),
        );
      }
      cb(null, { decision: "DECISION_ALLOW", ticket_id: "t1", state: "TICKET_STATE_RESERVED" });
    });
    await c1.client.reserveTicket(baseReq);
    expect(c1.client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 1,
      admissionRetryExhausted: 0,
    });

    // 2 retries -> success
    const c2 = createMockedClient({ maxAdmissionRetries: 2 });
    let n2 = 0;
    c2.setHandler((_r, _m, _o, cb) => {
      n2++;
      if (n2 <= 2) {
        return cb(
          makeGrpcResourceExhausted("timeout", {
            "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
            "x-witness-error-detail": "ADMISSION_QUEUE_TIMEOUT",
            "x-witness-retryable": "true",
            "retry-after-ms": "25",
          }),
        );
      }
      cb(null, { decision: "DECISION_ALLOW", ticket_id: "t2", state: "TICKET_STATE_RESERVED" });
    });
    await c2.client.reserveTicket(baseReq);
    expect(c2.client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 2,
      admissionRetryExhausted: 0,
    });

    // Exhaustion (maxAdmissionRetries=2, 3 rejections -> 2 attempts + 1 exhausted)
    const c3 = createMockedClient({ maxAdmissionRetries: 2 });
    c3.setHandler((_r, _m, _o, cb) => {
      cb(
        makeGrpcResourceExhausted("full", {
          "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
          "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
          "x-witness-retryable": "true",
          "retry-after-ms": "25",
        }),
      );
    });
    await expect(c3.client.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(c3.client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 2,
      admissionRetryExhausted: 1,
    });
  });

  it("does not increment attempts or exhaustion on default=0, shutdown, cancel, expired deadline, generic/malformed errors, or CommitTicket", async () => {
    // Production default maxAdmissionRetries=0
    const cDef = createMockedClient();
    cDef.setHandler((_r, _m, _o, cb) => {
      cb(
        makeGrpcResourceExhausted("full", {
          "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
          "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
          "x-witness-retryable": "true",
          "retry-after-ms": "25",
        }),
      );
    });
    await expect(cDef.client.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(cDef.client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 0,
      admissionRetryExhausted: 0,
    });

    const nonRetryableMeta: Array<Record<string, string>> = [
      { "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED", "x-witness-error-detail": "ADMISSION_SHUTDOWN", "x-witness-retryable": "false" },
      { "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED", "x-witness-error-detail": "ADMISSION_CANCELLED", "x-witness-retryable": "false" },
      { "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED", "x-witness-error-detail": "ADMISSION_DEADLINE_EXCEEDED", "x-witness-retryable": "false" },
      {},
      { "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED", "x-witness-error-detail": "ADMISSION_QUEUE_FULL", "x-witness-retryable": "maybe", "retry-after-ms": "25" },
      { "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED", "x-witness-error-detail": "ADMISSION_QUEUE_FULL", "x-witness-retryable": "false", "retry-after-ms": "25" },
    ];
    for (const meta of nonRetryableMeta) {
      const c = createMockedClient({ maxAdmissionRetries: 2 });
      c.setHandler((_r, _m, _o, cb) => cb(makeGrpcResourceExhausted("no-retry", meta)));
      await expect(c.client.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcError);
      expect(c.client.getMetricsSnapshot()).toMatchObject({
        admissionRetryAttempts: 0,
        admissionRetryExhausted: 0,
      });
    }

    // Deadline prevents retry (remainingAfterErr <= delay)
    const cDl = createMockedClient({ maxAdmissionRetries: 2, timeoutMs: 50 });
    cDl.setHandler((_r, _m, _o, cb) => {
      cb(
        makeGrpcResourceExhausted("full", {
          "x-witness-error-reason": "ADMISSION_LIMIT_EXCEEDED",
          "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
          "x-witness-retryable": "true",
          "retry-after-ms": "80",
        }),
      );
    });
    await expect(cDl.client.reserveTicket(baseReq)).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(cDl.client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 0,
      admissionRetryExhausted: 0,
    });

    // Cancellation before attempt
    const ac = new AbortController();
    ac.abort();
    await expect(cDl.client.reserveTicket({ ...baseReq, signal: ac.signal })).rejects.toMatchObject({
      grpcCode: grpc.status.CANCELLED,
    });
    expect(cDl.client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 0,
      admissionRetryExhausted: 0,
    });

    // CommitTicket never increments admission retry counters
    const cCom = createMockedClient({ maxAdmissionRetries: 2 });
    cCom.setHandler((_r, _m, _o, cb) => {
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
      cCom.client.commitTicket({
        ticketId: "t-1",
        authorizationId: "auth-1",
        bindingDigest: baseReq.bindingDigest,
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: "idem-c-1",
      }),
    ).rejects.toBeInstanceOf(WitnessGrpcResourceExhaustedError);
    expect(cCom.client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 0,
      admissionRetryExhausted: 0,
    });
  });

  it("preserves exact counter increments under concurrent ReserveTicket requests", async () => {
    const { client, setHandler } = createMockedClient({ maxAdmissionRetries: 2 });
    const perAuthAttempts = new Map<string, number>();
    setHandler((req, _m, _o, cb) => {
      const count = (perAuthAttempts.get(req.authorization_id) ?? 0) + 1;
      perAuthAttempts.set(req.authorization_id, count);
      if (count <= 2) {
        return cb(
          makeGrpcResourceExhausted("full", {
            "x-witness-error-reason": WITNESS_ERROR_REASON_ADMISSION_LIMIT,
            "x-witness-error-detail": "ADMISSION_QUEUE_FULL",
            "x-witness-retryable": "true",
            "retry-after-ms": "25",
          }),
        );
      }
      cb(null, { decision: "DECISION_ALLOW", ticket_id: `t-${req.authorization_id}`, state: "TICKET_STATE_RESERVED" });
    });

    // 8 concurrent requests, each needing 2 retries -> 16 total retry attempts, 0 exhausted
    await Promise.all(
      Array.from({ length: 8 }, (_, idx) =>
        client.reserveTicket({
          ...baseReq,
          authorizationId: `auth-conc-${idx}`,
          idempotencyKey: `idem-conc-${idx}`,
        }),
      ),
    );
    expect(client.getMetricsSnapshot()).toMatchObject({
      admissionRetryAttempts: 16,
      admissionRetryExhausted: 0,
    });
  });
});

describe("BLK-03 Stage 5I.40: Benchmark JSON Telemetry Payload", () => {
  it("serializes clientTelemetry alongside existing benchmark fields accurately", () => {
    const fakeClient = {
      getMetricsSnapshot: () => ({
        grpcUnavailableCount: 1,
        grpcDeadlineExceededCount: 0,
        admissionRetryAttempts: 14,
        admissionRetryExhausted: 3,
      }),
    };
    const payload = buildBenchmarkArtifactPayload(
      { benchmarkId: "B5", passed: true, sharedApproved: 10 },
      () =>
        buildBenchmarkClientTelemetry(fakeClient, {
          maxAdmissionRetries: 2,
          e2Enabled: true,
          e3Enabled: true,
        }),
    );

    const parsed = JSON.parse(JSON.stringify(payload));
    expect(parsed.benchmarkId).toBe("B5");
    expect(parsed.passed).toBe(true);
    expect(parsed.sharedApproved).toBe(10);
    expect(parsed.clientTelemetry).toEqual({
      admissionRetryAttempts: 14,
      admissionRetryExhausted: 3,
      maxAdmissionRetries: 2,
      e2Enabled: true,
      e3Enabled: true,
    });
  });
});
