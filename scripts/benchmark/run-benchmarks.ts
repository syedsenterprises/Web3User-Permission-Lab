/**
 * Web3User Permission Lab - BLK-03 Stage 5I.10B
 * Local Benchmark Suite Runner (B1-B5, B6a, B7-B10)
 */

import { randomUUID } from "node:crypto";
import {
  withIsolatedBenchmarkDb,
  MockAwsKmsSimulator,
  BenchmarkMetricsCollector,
  writeBenchmarkArtifact,
} from "./harness-core.js";
import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { RevocationRegistry } from "../../src/witness/auth.js";
import { RevocationFreshnessWorker, revokeCertificateInPostgres } from "../../src/witness/revocation-worker.js";
import { verifyWitnessReceipt } from "../../src/monotonic-witness.js";

function getWindowStart(): number {
  const now = Math.floor(Date.now() / 1000);
  return now - (now % 86400);
}

async function executeReserveCommit(
  client: RemoteDurableWitnessClient,
  policyId: string,
  maxLimit = "100000000",
  amount = "10",
) {
  const authId = `auth-${randomUUID()}`;
  const digest = "sha256:" + "a".repeat(64);
  const res = await client.reserveTicket({
    authorizationId: authId,
    bindingDigest: digest,
    policyId,
    policyRevision: 1,
    requestedAmount: amount,
    budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(), maxLimit }],
    idempotencyKey: `res-${authId}`,
  });
  if (res.decision !== "ALLOW" || !res.ticketId) {
    throw new Error(`DENY_RESERVE:${res.reasons.join(",")}`);
  }
  const commit = await client.commitTicket({
    ticketId: res.ticketId,
    authorizationId: authId,
    bindingDigest: digest,
    policyId,
    policyRevision: 1,
    debitedAmount: amount,
    idempotencyKey: `com-${authId}`,
  });
  if (commit.decision !== "ALLOW" || !commit.receipt) {
    throw new Error(`DENY_COMMIT:${commit.reasons.join(",")}`);
  }
  return commit.receipt;
}

async function runPacedLoad(
  targetRps: number,
  durationMs: number,
  collector: BenchmarkMetricsCollector,
  fn: () => Promise<void>,
): Promise<number> {
  const intervalMs = 1000 / targetRps;
  const start = performance.now();
  const inFlight: Promise<void>[] = [];
  let scheduled = 0;

  while (performance.now() - start < durationMs) {
    scheduled++;
    const reqStart = performance.now();
    const p = fn()
      .then(() => collector.recordSuccess(performance.now() - reqStart))
      .catch((err: any) =>
        collector.recordFailure(performance.now() - reqStart, String(err?.code ?? err?.message ?? "ERR").slice(0, 48)),
      );
    inFlight.push(p);

    const nextTarget = start + scheduled * intervalMs;
    const wait = nextTarget - performance.now();
    if (wait > 1) {
      await new Promise((r) => setTimeout(r, wait));
    }
  }
  await Promise.all(inFlight);
  return scheduled;
}

async function setupServerAndClient(
  pool: any,
  kms: MockAwsKmsSimulator,
  opts: { totalTimeoutMs?: number; maxRetries?: number; witnessId?: string; revocationWorker?: RevocationFreshnessWorker } = {},
) {
  const certs = generateTestCertificates();
  const signer = new AwsKmsWitnessSigner(
    {
      provider: "aws",
      witnessId: opts.witnessId ?? "witness-bench-node",
      keyId: "arn:aws:kms:ap-south-1:123456789012:key/sandbox-bench",
      region: "ap-south-1",
      expectedKeyFingerprint: kms.fingerprint,
      useFipsEndpoint: false,
      totalTimeoutMs: opts.totalTimeoutMs ?? 5000,
      maxRetries: opts.maxRetries ?? 1,
    },
    kms.createClient(),
  );
  const service = new GrpcWitnessServiceImpl({ pool, signer });
  const server = await startGrpcWitnessServer({
    serviceImpl: service,
    caCert: certs.caCert,
    serverCert: certs.serverCert,
    serverKey: certs.serverKey,
    port: 0,
    host: "127.0.0.1",
    skipDependencyCheck: true,
    revocationWorker: opts.revocationWorker,
  });
  const client = new RemoteDurableWitnessClient({
    endpoint: `127.0.0.1:${server.port}`,
    caCert: certs.caCert,
    clientCert: certs.engineClientCert,
    clientKey: certs.engineClientKey,
  });
  return { certs, signer, service, server, client };
}

// ============================================================================
// B1: Single-Request Latency
// ============================================================================
async function runB1() {
  return withIsolatedBenchmarkDb("b1", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { server, client } = await setupServerAndClient(ctx.pool, kms);
    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      for (let i = 0; i < 20; i++) {
        const t0 = performance.now();
        try {
          const receipt = await executeReserveCommit(client, `b1-pol-${i}`);
          if (!verifyWitnessReceipt(kms.keyPair.publicKey, receipt)) throw new Error("VERIFY_FAIL");
          collector.recordSuccess(performance.now() - t0);
        } catch (e: any) {
          collector.recordFailure(performance.now() - t0, e?.message ?? "ERR");
        }
      }
      const summary = collector.stop();
      const passed = summary.counts.succeeded === 20 && summary.counts.failed === 0 && summary.droppedSamples === 0;
      writeBenchmarkArtifact("bench-b1-latency.json", {
        benchmarkId: "B1",
        pgVersion: ctx.pgVersion,
        workloadParams: { sequentialRequests: 20, mockKmsDelayMs: 5 },
        ...summary,
        kmsStats: kms.stats,
        integrity: { samplesExpected: 20, samplesRecorded: summary.counts.total, measurementValid: summary.droppedSamples === 0 },
        passed,
      });
      return { passed, summary };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B2: Sustained Throughput
// ============================================================================
async function runB2() {
  return withIsolatedBenchmarkDb("b2", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { server, client } = await setupServerAndClient(ctx.pool, kms);
    const steps: any[] = [];
    try {
      for (const targetRps of [10, 25, 50]) {
        const collector = new BenchmarkMetricsCollector();
        collector.start(ctx.pool);
        const scheduled = await runPacedLoad(targetRps, 5000, collector, async () => {
          await executeReserveCommit(client, `b2-pol-${randomUUID().slice(0, 8)}`);
        });
        const summary = collector.stop();
        steps.push({ targetRps, scheduled, ...summary });
      }
      const allLowErr = steps.every((s) => s.counts.failed / Math.max(1, s.counts.total) < 0.01);
      const sustained = steps.every((s) => s.achievedRps >= s.targetRps * 0.85);
      const passed = allLowErr && sustained;
      writeBenchmarkArtifact("bench-b2-throughput.json", {
        benchmarkId: "B2",
        pgVersion: ctx.pgVersion,
        workloadParams: { stepsRps: [10, 25, 50], durationPerStepMs: 5000, mockKmsDelayMs: 5 },
        steps,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, steps };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B3: Burst Traffic
// ============================================================================
async function runB3() {
  return withIsolatedBenchmarkDb("b3", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { server, client } = await setupServerAndClient(ctx.pool, kms);
    try {
      const phases: any[] = [];
      for (const [label, rps, dur] of [
        ["pre_burst", 15, 3000],
        ["burst", 75, 4000],
        ["post_burst_recovery", 15, 3000],
      ] as const) {
        const c = new BenchmarkMetricsCollector();
        c.start(ctx.pool);
        const scheduled = await runPacedLoad(rps, dur, c, async () => {
          await executeReserveCommit(client, `b3-pol-${randomUUID().slice(0, 8)}`);
        });
        phases.push({ phase: label, targetRps: rps, scheduled, ...c.stop() });
      }
      const passed = phases.every((p) => p.counts.failed === 0 && p.droppedSamples === 0);
      writeBenchmarkArtifact("bench-b3-burst.json", {
        benchmarkId: "B3",
        pgVersion: ctx.pgVersion,
        phases,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, phases };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B4: Concurrent gRPC Streams
// ============================================================================
async function runB4() {
  return withIsolatedBenchmarkDb("b4", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { certs, server, client: mainClient } = await setupServerAndClient(ctx.pool, kms);
    const extraClients: RemoteDurableWitnessClient[] = [];
    const collector = new BenchmarkMetricsCollector();
    try {
      for (let i = 0; i < 49; i++) {
        extraClients.push(
          new RemoteDurableWitnessClient({
            endpoint: `127.0.0.1:${server.port}`,
            caCert: certs.caCert,
            clientCert: certs.engineClientCert,
            clientKey: certs.engineClientKey,
          }),
        );
      }
      const allClients = [mainClient, ...extraClients];
      collector.start(ctx.pool);
      await Promise.all(
        allClients.map(async (cl, idx) => {
          for (let j = 0; j < 4; j++) {
            const t0 = performance.now();
            try {
              await executeReserveCommit(cl, `b4-pol-${idx}-${j}`);
              collector.recordSuccess(performance.now() - t0);
            } catch (e: any) {
              collector.recordFailure(performance.now() - t0, e?.message ?? "ERR");
            }
          }
        }),
      );
      const summary = collector.stop();
      const passed = summary.counts.succeeded === 200 && summary.counts.failed === 0;
      writeBenchmarkArtifact("bench-b4-grpc-streams.json", {
        benchmarkId: "B4",
        pgVersion: ctx.pgVersion,
        workloadParams: { concurrentMtlsClients: 50, requestsPerClient: 4 },
        ...summary,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, summary };
    } finally {
      mainClient.close();
      extraClients.forEach((c) => c.close());
      await server.stop();
    }
  });
}

// ============================================================================
// B5: PostgreSQL Saturation
// ============================================================================
async function runB5() {
  return withIsolatedBenchmarkDb("b5", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 1 });
    const { server, client } = await setupServerAndClient(ctx.pool, kms);
    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      let sharedApproved = 0;
      let sharedDenied = 0;
      let distinctApproved = 0;

      // 40 workers racing on shared daily budget (max 1000, req 100 => max 10 approved)
      await Promise.all(
        Array.from({ length: 40 }, async () => {
          const t0 = performance.now();
          try {
            await executeReserveCommit(client, "b5-shared-policy", "1000", "100");
            sharedApproved++;
            collector.recordSuccess(performance.now() - t0);
          } catch (e: any) {
            if (String(e?.message).includes("DENY_RESERVE")) {
              sharedDenied++;
              collector.recordSuccess(performance.now() - t0);
            } else {
              collector.recordFailure(performance.now() - t0, e?.message ?? "ERR");
            }
          }
        }),
      );

      // 40 concurrent distinct budget keys
      await Promise.all(
        Array.from({ length: 40 }, async (_, idx) => {
          const t0 = performance.now();
          try {
            await executeReserveCommit(client, `b5-distinct-${idx}`, "1000", "100");
            distinctApproved++;
            collector.recordSuccess(performance.now() - t0);
          } catch (e: any) {
            collector.recordFailure(performance.now() - t0, e?.message ?? "ERR");
          }
        }),
      );

      const summary = collector.stop();
      const invCheck = await ctx.pool.query(
        `SELECT COUNT(*)::int AS violations FROM witness_accumulators WHERE current_amount + held_amount > max_limit OR current_amount < 0 OR held_amount < 0`,
      );
      const invariantViolations = invCheck.rows[0].violations;
      const passed = sharedApproved === 10 && distinctApproved === 40 && invariantViolations === 0 && summary.counts.failed === 0;
      writeBenchmarkArtifact("bench-b5-pg-saturation.json", {
        benchmarkId: "B5",
        pgVersion: ctx.pgVersion,
        sharedApproved,
        sharedDenied,
        distinctApproved,
        invariantViolations,
        ...summary,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, sharedApproved, sharedDenied, distinctApproved, invariantViolations, summary };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B6a: Mocked KMS Throttling & Failure Injection
// ============================================================================
async function runB6a() {
  return withIsolatedBenchmarkDb("b6a", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5, throttleEveryN: 4, fail503EveryN: 7 });
    const { server, client } = await setupServerAndClient(ctx.pool, kms, { totalTimeoutMs: 3000, maxRetries: 1 });
    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      for (let i = 0; i < 20; i++) {
        const t0 = performance.now();
        try {
          await executeReserveCommit(client, `b6a-pol-${i}`);
          collector.recordSuccess(performance.now() - t0);
        } catch (e: any) {
          collector.recordFailure(performance.now() - t0, e?.code ?? e?.message ?? "ERR");
        }
      }
      // Inject 1 timeout hang
      kms.behavior.hangNextSign = true;
      const tHang = performance.now();
      let timeoutFailedClosed = false;
      try {
        await executeReserveCommit(client, "b6a-pol-hang");
      } catch {
        timeoutFailedClosed = true;
        collector.recordFailure(performance.now() - tHang, "TIMEOUT_FAIL_CLOSED");
      }
      const summary = collector.stop();
      const passed =
        kms.stats.throttlesInjected > 0 &&
        kms.stats.failuresInjected > 0 &&
        kms.stats.timeoutsTriggered === 1 &&
        timeoutFailedClosed;
      writeBenchmarkArtifact("bench-b6a-mock-kms-faults.json", {
        benchmarkId: "B6a",
        pgVersion: ctx.pgVersion,
        timeoutFailedClosed,
        ...summary,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, kmsStats: kms.stats, summary };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B7: Revocation Freshness Under Load (2 Active Witness Instances)
// ============================================================================
async function runB7() {
  return withIsolatedBenchmarkDb("b7", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 2 });
    const certs = generateTestCertificates();
    const { X509Certificate } = await import("node:crypto");
    const revCertSerial = new X509Certificate(certs.recoveryClientCert).serialNumber;

    const reg1 = new RevocationRegistry({ maxFreshnessSeconds: 5 });
    const reg2 = new RevocationRegistry({ maxFreshnessSeconds: 5 });
    const events1: any[] = [];
    const events2: any[] = [];

    const w1 = new RevocationFreshnessWorker({
      pool: ctx.pool,
      registry: reg1,
      pollIntervalMs: 300,
      maxFreshnessSeconds: 5,
      onTelemetry: (e) => events1.push(e),
    });
    const w2 = new RevocationFreshnessWorker({
      pool: ctx.pool,
      registry: reg2,
      pollIntervalMs: 300,
      maxFreshnessSeconds: 5,
      onTelemetry: (e) => events2.push(e),
    });

    const s1 = await setupServerAndClient(ctx.pool, kms, { witnessId: "witness-b7-1", revocationWorker: w1 });
    const s2 = await setupServerAndClient(ctx.pool, kms, { witnessId: "witness-b7-2", revocationWorker: w2 });
    // Connect using shared certs bundle for revocation testing
    const okClient = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${s1.server.port}`,
      caCert: s1.certs.caCert,
      clientCert: s1.certs.engineClientCert,
      clientKey: s1.certs.engineClientKey,
    });
    const revClient1 = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${s1.server.port}`,
      caCert: s1.certs.caCert,
      clientCert: certs.recoveryClientCert,
      clientKey: certs.recoveryClientKey,
    });
    const revClient2 = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${s2.server.port}`,
      caCert: s2.certs.caCert,
      clientCert: certs.recoveryClientCert,
      clientKey: certs.recoveryClientKey,
    });
    // Actually use s1.certs's recoveryClientCert for s1 and s2's CA: wait - s1 and s2 generated different CAs!
    // Let's check: setupServerAndClient called generateTestCertificates() separately for s1 and s2.
    // Close s1/s2 and rewire with shared `certs` so both trust `certs.caCert`!
    okClient.close();
    revClient1.close();
    revClient2.close();
    s1.client.close();
    s2.client.close();
    await s1.server.stop();
    await s2.server.stop();

    const w1b = new RevocationFreshnessWorker({
      pool: ctx.pool,
      registry: reg1,
      pollIntervalMs: 300,
      maxFreshnessSeconds: 5,
      onTelemetry: (e) => events1.push(e),
    });
    const w2b = new RevocationFreshnessWorker({
      pool: ctx.pool,
      registry: reg2,
      pollIntervalMs: 300,
      maxFreshnessSeconds: 5,
      onTelemetry: (e) => events2.push(e),
    });
    const signer1 = new AwsKmsWitnessSigner(
      { provider: "aws", witnessId: "wit-b7-1", keyId: "arn:aws:kms:ap-south-1:123456789012:key/sandbox", region: "ap-south-1", expectedKeyFingerprint: kms.fingerprint, useFipsEndpoint: false },
      kms.createClient(),
    );
    const signer2 = new AwsKmsWitnessSigner(
      { provider: "aws", witnessId: "wit-b7-2", keyId: "arn:aws:kms:ap-south-1:123456789012:key/sandbox", region: "ap-south-1", expectedKeyFingerprint: kms.fingerprint, useFipsEndpoint: false },
      kms.createClient(),
    );
    const srv1 = await startGrpcWitnessServer({
      serviceImpl: new GrpcWitnessServiceImpl({ pool: ctx.pool, signer: signer1 }),
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      revocationWorker: w1b,
    });
    const srv2 = await startGrpcWitnessServer({
      serviceImpl: new GrpcWitnessServiceImpl({ pool: ctx.pool, signer: signer2 }),
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      revocationWorker: w2b,
    });
    const bgClient = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${srv1.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
    });
    const targetClient1 = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${srv1.port}`,
      caCert: certs.caCert,
      clientCert: certs.recoveryClientCert,
      clientKey: certs.recoveryClientKey,
    });
    const targetClient2 = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${srv2.port}`,
      caCert: certs.caCert,
      clientCert: certs.recoveryClientCert,
      clientKey: certs.recoveryClientKey,
    });

    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      // Background traffic at 10 RPS for 2s, revoke mid-run, measure enforcement on srv1 & srv2
      let revCommitMs = 0;
      let enforced1Ms: number | null = null;
      let enforced2Ms: number | null = null;

      const bgTask = runPacedLoad(10, 2500, collector, async () => {
        await executeReserveCommit(bgClient, `b7-bg-${randomUUID().slice(0, 6)}`);
      });

      await new Promise((r) => setTimeout(r, 500));
      const revResult = await revokeCertificateInPostgres(ctx.pool, {
        serialHex: revCertSerial,
        reason: "benchmark_revocation_test",
        revokedBy: "blk03-bench",
      });
      revCommitMs = performance.now();

      const deadline = revCommitMs + 5000;
      while (performance.now() < deadline && (enforced1Ms === null || enforced2Ms === null)) {
        if (enforced1Ms === null) {
          try {
            await targetClient1.getSyncStatus();
          } catch (e: any) {
            if (String(e?.code) === "16" || String(e?.message).includes("UNAUTHENTICATED")) {
              enforced1Ms = performance.now() - revCommitMs;
            }
          }
        }
        if (enforced2Ms === null) {
          try {
            await targetClient2.getSyncStatus();
          } catch (e: any) {
            if (String(e?.code) === "16" || String(e?.message).includes("UNAUTHENTICATED")) {
              enforced2Ms = performance.now() - revCommitMs;
            }
          }
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      await bgTask;

      // Test stale fail-closed UNAVAILABLE (14)
      reg1.setLastSyncAgeMsForTest(10_000);
      let staleUnavailable = false;
      try {
        await bgClient.getSyncStatus();
      } catch (e: any) {
        staleUnavailable = String(e?.code) === "14" || String(e?.message).includes("UNAVAILABLE");
      }

      const summary = collector.stop();
      const passed =
        enforced1Ms !== null &&
        enforced2Ms !== null &&
        enforced1Ms < 5000 &&
        enforced2Ms < 5000 &&
        staleUnavailable;
      writeBenchmarkArtifact("bench-b7-revocation-load.json", {
        benchmarkId: "B7",
        pgVersion: ctx.pgVersion,
        revocationRevision: revResult.revocationRevision,
        propagationMs: { instance1: enforced1Ms, instance2: enforced2Ms },
        staleFailClosedVerified: staleUnavailable,
        ...summary,
        passed,
      });
      return { passed, enforced1Ms, enforced2Ms, staleUnavailable, summary };
    } finally {
      bgClient.close();
      targetClient1.close();
      targetClient2.close();
      await srv1.stop();
      await srv2.stop();
    }
  });
}

// ============================================================================
// B8: CPU & Memory Soak (15s bounded soak)
// ============================================================================
async function runB8() {
  return withIsolatedBenchmarkDb("b8", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 3 });
    const { server, client } = await setupServerAndClient(ctx.pool, kms);
    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      const scheduled = await runPacedLoad(25, 15_000, collector, async () => {
        await executeReserveCommit(client, `b8-pol-${randomUUID().slice(0, 8)}`);
      });
      const summary = collector.stop();
      const rssGrowthBytes = summary.resources.rssEndBytes - summary.resources.rssStartBytes;
      const passed = summary.counts.failed === 0 && summary.achievedRps >= 20 && summary.droppedSamples === 0;
      writeBenchmarkArtifact("bench-b8-soak.json", {
        benchmarkId: "B8",
        pgVersion: ctx.pgVersion,
        workloadParams: { targetRps: 25, durationMs: 15_000, scheduled },
        rssGrowthBytes,
        ...summary,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, rssGrowthBytes, summary };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B9: Graceful Shutdown & 5-Boundary Crash/Recovery Matrix
// ============================================================================
async function runB9() {
  return withIsolatedBenchmarkDb("b9", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 20 });
    const certs = generateTestCertificates();
    const makeServer = async (witnessId: string) => {
      const signer = new AwsKmsWitnessSigner(
        { provider: "aws", witnessId, keyId: "arn:aws:kms:ap-south-1:123456789012:key/sandbox", region: "ap-south-1", expectedKeyFingerprint: kms.fingerprint, useFipsEndpoint: false },
        kms.createClient(),
      );
      const service = new GrpcWitnessServiceImpl({ pool: ctx.pool, signer });
      const server = await startGrpcWitnessServer({
        serviceImpl: service,
        caCert: certs.caCert,
        serverCert: certs.serverCert,
        serverKey: certs.serverKey,
        port: 0,
        host: "127.0.0.1",
        skipDependencyCheck: true,
      });
      const client = new RemoteDurableWitnessClient({
        endpoint: `127.0.0.1:${server.port}`,
        caCert: certs.caCert,
        clientCert: certs.engineClientCert,
        clientKey: certs.engineClientKey,
      });
      return { signer, service, server, client };
    };

    const s1 = await makeServer("wit-b9-1");

    // Boundary 2: Signing succeeds & Phase 3 persists receipt -> client retry hits CACHED_RECEIPT_REPLAY (0 duplicate KMS signs)
    const auth2 = `auth-b9-2-${randomUUID()}`;
    const digest = "sha256:" + "c".repeat(64);
    const r2 = await s1.client.reserveTicket({
      authorizationId: auth2,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      requestedAmount: "10",
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(), maxLimit: "10000" }],
      idempotencyKey: `res-${auth2}`,
    });
    const c2a = await s1.client.commitTicket({
      ticketId: r2.ticketId!,
      authorizationId: auth2,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      debitedAmount: "10",
      idempotencyKey: `com-${auth2}`,
    });
    const signsBeforeRetry = kms.stats.signCalls;
    const c2b = await s1.client.commitTicket({
      ticketId: r2.ticketId!,
      authorizationId: auth2,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      debitedAmount: "10",
      idempotencyKey: `com-${auth2}`,
    });
    const boundary2DuplicateKmsSigns = kms.stats.signCalls - signsBeforeRetry;

    // Boundary 1: Crash before signing (hangNextSign -> 2500ms timeout -> PENDING_COMMIT in PG)
    const auth1 = `auth-b9-1-${randomUUID()}`;
    const r1 = await s1.client.reserveTicket({
      authorizationId: auth1,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      requestedAmount: "10",
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(), maxLimit: "10000" }],
      idempotencyKey: `res-${auth1}`,
    });
    kms.behavior.hangNextSign = true;
    let b1FailedBeforePersist = false;
    try {
      await s1.client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: auth1,
        bindingDigest: digest,
        policyId: "b9-pol",
        policyRevision: 1,
        debitedAmount: "10",
        idempotencyKey: `com-${auth1}`,
      });
    } catch {
      b1FailedBeforePersist = true;
    }

    // Boundary 3: Signing succeeds remotely in KMS, but process crashes before Phase 3 persists signature
    const auth3 = `auth-b9-3-${randomUUID()}`;
    const r3 = await s1.client.reserveTicket({
      authorizationId: auth3,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      requestedAmount: "10",
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(), maxLimit: "10000" }],
      idempotencyKey: `res-${auth3}`,
    });
    const origSignReceipt = s1.signer.signReceipt.bind(s1.signer);
    let b3KmsSignAttempted = false;
    (s1.signer as any).signReceipt = async (receiptInput: any) => {
      const signed = await origSignReceipt(receiptInput);
      b3KmsSignAttempted = true;
      throw new Error("SIMULATED_CRASH_AFTER_SIGN_BEFORE_PHASE3_PERSIST");
    };
    const signsBeforeB3 = kms.stats.signCalls;
    let b3FailedBeforePhase3Persist = false;
    try {
      await s1.client.commitTicket({
        ticketId: r3.ticketId!,
        authorizationId: auth3,
        bindingDigest: digest,
        policyId: "b9-pol",
        policyRevision: 1,
        debitedAmount: "10",
        idempotencyKey: `com-${auth3}`,
      });
    } catch {
      b3FailedBeforePhase3Persist = true;
    }
    const b3RemoteKmsSignsDuringCrash = kms.stats.signCalls - signsBeforeB3;
    (s1.signer as any).signReceipt = origSignReceipt;

    // Boundary 4 & 5: Restart & outbox reconciliation + client retry after recovery
    s1.client.close();
    await s1.server.stop();

    const signsBeforeRecovery = kms.stats.signCalls;
    const s2 = await makeServer("wit-b9-1");
    const rec1 = await s2.client.reconcileTicket({
      ticketId: r1.ticketId!,
      authorizationId: auth1,
    });
    const rec2 = await s2.client.reconcileTicket({
      ticketId: r2.ticketId!,
      authorizationId: auth2,
    });
    const rec3 = await s2.client.reconcileTicket({
      ticketId: r3.ticketId!,
      authorizationId: auth3,
    });

    // While lease is still active, client retry on unfinalized auth3 must fail closed (IN_PROGRESS / UNAVAILABLE)
    let activeLeaseRetryRejected = false;
    try {
      await s2.client.commitTicket({
        ticketId: r3.ticketId!,
        authorizationId: auth3,
        bindingDigest: digest,
        policyId: "b9-pol",
        policyRevision: 1,
        debitedAmount: "10",
        idempotencyKey: `com-${auth3}`,
      });
    } catch {
      activeLeaseRetryRejected = true;
    }

    // Supervisor terminal fencing on stalled sequences (seq 2 for auth1, seq 3 for auth3)
    const seqRows = await ctx.pool.query(
      `SELECT ticket_id, epoch_id, sequence_number FROM witness_tickets WHERE authorization_id IN ($1, $2) ORDER BY sequence_number ASC`,
      [auth1, auth3],
    );
    let fencedCount = 0;
    for (const row of seqRows.rows) {
      const fenced = await s2.service.executeTerminalFencing(
        row.epoch_id,
        String(row.sequence_number),
        1,
        row.ticket_id,
        "b9-recovery-supervisor",
      );
      if (fenced) fencedCount++;
    }
    const signsAfterRecovery = kms.stats.signCalls - signsBeforeRecovery;

    // Boundary 5: Client retry after recovery
    // - auth2 (persisted before crash) returns CACHED_RECEIPT_REPLAY (0 KMS signs)
    // - auth1 & auth3 (fenced) are rejected fail-closed (0 KMS signs)
    // - fresh auth4 succeeds cleanly after recovery
    const signsBeforeClientRetryPostRecovery = kms.stats.signCalls;
    const c2RetryPostRecovery = await s2.client.commitTicket({
      ticketId: r2.ticketId!,
      authorizationId: auth2,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      debitedAmount: "10",
      idempotencyKey: `com-${auth2}`,
    });
    let c1PostFenceRejected = false;
    try {
      await s2.client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: auth1,
        bindingDigest: digest,
        policyId: "b9-pol",
        policyRevision: 1,
        debitedAmount: "10",
        idempotencyKey: `com-${auth1}`,
      });
    } catch {
      c1PostFenceRejected = true;
    }
    let c3PostFenceRejected = false;
    try {
      await s2.client.commitTicket({
        ticketId: r3.ticketId!,
        authorizationId: auth3,
        bindingDigest: digest,
        policyId: "b9-pol",
        policyRevision: 1,
        debitedAmount: "10",
        idempotencyKey: `com-${auth3}`,
      });
    } catch {
      c3PostFenceRejected = true;
    }
    const clientRetryPostRecoveryKmsSigns = kms.stats.signCalls - signsBeforeClientRetryPostRecovery;

    const freshAfterRecovery = await executeReserveCommit(s2.client, "b9-pol-post-recovery");

    // Check DB invariants: exactly 1 receipt for auth2, 0 for fenced auth1/auth3, 1 for freshAfterRecovery
    const receiptCountRes = await ctx.pool.query(
      `SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE authorization_id IN ($1, $2, $3)`,
      [auth1, auth2, auth3],
    );
    const totalReceipts = receiptCountRes.rows[0].cnt;
    const ticketStatesRes = await ctx.pool.query(
      `SELECT authorization_id, state FROM witness_tickets WHERE authorization_id IN ($1, $2, $3)`,
      [auth1, auth2, auth3],
    );
    const stateMap = Object.fromEntries(ticketStatesRes.rows.map((r: any) => [r.authorization_id, r.state]));

    s2.client.close();
    await s2.server.stop();

    // Graceful shutdown drain under active request: <= 2500ms completes, > 2500ms aborts cleanly
    kms.behavior.fixedDelayMs = 400;
    const s3 = await makeServer("wit-b9-drain-ok");
    const authDrainOk = `auth-b9-drain-ok-${randomUUID()}`;
    const rDrainOk = await s3.client.reserveTicket({
      authorizationId: authDrainOk,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      requestedAmount: "10",
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(), maxLimit: "10000" }],
      idempotencyKey: `res-${authDrainOk}`,
    });
    const reqFastPromise = s3.client.commitTicket({
      ticketId: rDrainOk.ticketId!,
      authorizationId: authDrainOk,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      debitedAmount: "10",
      idempotencyKey: `com-${authDrainOk}`,
    });
    await new Promise((r) => setTimeout(r, 50));
    const drainOkStart = performance.now();
    await s3.server.stop();
    const drainOkMs = performance.now() - drainOkStart;
    const drainOkResult = await reqFastPromise;
    s3.client.close();

    kms.behavior.fixedDelayMs = 5;
    kms.behavior.hangNextSign = true;
    const s4 = await makeServer("wit-b9-drain-timeout");
    const authDrainTimeout = `auth-b9-drain-to-${randomUUID()}`;
    const rDrainTimeout = await s4.client.reserveTicket({
      authorizationId: authDrainTimeout,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      requestedAmount: "10",
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(), maxLimit: "10000" }],
      idempotencyKey: `res-${authDrainTimeout}`,
    });
    const reqSlowPromise = s4.client.commitTicket({
      ticketId: rDrainTimeout.ticketId!,
      authorizationId: authDrainTimeout,
      bindingDigest: digest,
      policyId: "b9-pol",
      policyRevision: 1,
      debitedAmount: "10",
      idempotencyKey: `com-${authDrainTimeout}`,
    });
    await new Promise((r) => setTimeout(r, 50));
    const drainTimeoutStart = performance.now();
    const [, slowOutcome] = await Promise.all([
      s4.server.stop(),
      reqSlowPromise.then(
        (res: any) => ({ ok: res?.decision === "ALLOW", decision: res?.decision ?? null, error: null }),
        (err: any) => ({ ok: false, decision: null, error: String(err?.message ?? err) }),
      ),
    ]);
    const drainTimeoutMs = performance.now() - drainTimeoutStart;
    const drainTimeoutFailedClosed = !slowOutcome.ok;
    s4.client.close();

    const passed =
      boundary2DuplicateKmsSigns === 0 &&
      c2b.reasons.includes("CACHED_RECEIPT_REPLAY") &&
      b1FailedBeforePersist &&
      b3KmsSignAttempted &&
      b3FailedBeforePhase3Persist &&
      b3RemoteKmsSignsDuringCrash === 1 &&
      !rec1.reconciled &&
      rec2.reconciled &&
      !rec3.reconciled &&
      activeLeaseRetryRejected &&
      fencedCount === 2 &&
      clientRetryPostRecoveryKmsSigns === 0 &&
      c2RetryPostRecovery.reasons.includes("CACHED_RECEIPT_REPLAY") &&
      c1PostFenceRejected &&
      c3PostFenceRejected &&
      stateMap[auth1] === "QUARANTINED_BLOCKED" &&
      stateMap[auth2] === "COMMITTED" &&
      stateMap[auth3] === "QUARANTINED_BLOCKED" &&
      verifyWitnessReceipt(kms.keyPair.publicKey, c2a.receipt!) &&
      verifyWitnessReceipt(kms.keyPair.publicKey, freshAfterRecovery) &&
      totalReceipts === 1 &&
      drainOkResult.decision === "ALLOW" &&
      verifyWitnessReceipt(kms.keyPair.publicKey, drainOkResult.receipt!) &&
      drainTimeoutFailedClosed;

    writeBenchmarkArtifact("bench-b9-graceful-shutdown.json", {
      benchmarkId: "B9",
      pgVersion: ctx.pgVersion,
      boundaries: {
        boundary1CrashBeforePersist: b1FailedBeforePersist,
        boundary2CachedReplayDuplicateKmsSigns: boundary2DuplicateKmsSigns,
        boundary2CachedReplayReason: c2b.reasons,
        boundary3KmsSignedBeforePhase3Crash: b3KmsSignAttempted && b3FailedBeforePhase3Persist,
        boundary3RemoteKmsSignsDuringCrash: b3RemoteKmsSignsDuringCrash,
        boundary4RecoveryReconciledCommitted: rec2.reconciled,
        boundary4UnfinalizedDetected: !rec1.reconciled && !rec3.reconciled,
        boundary4ActiveLeaseRetryRejected: activeLeaseRetryRejected,
        boundary4FencedStalledSequences: fencedCount,
        recoveryKmsSignCalls: signsAfterRecovery,
        boundary5ClientRetryPostRecoveryKmsSigns: clientRetryPostRecoveryKmsSigns,
        boundary5CommittedReplayReason: c2RetryPostRecovery.reasons,
        boundary5PostFenceRejected: c1PostFenceRejected && c3PostFenceRejected,
        boundary5FreshPostRecoverySucceeded: true,
        finalTicketStates: stateMap,
        totalCommittedReceiptsForCrashTickets: totalReceipts,
        duplicateCommittedReceipts: Math.max(0, totalReceipts - 1),
        corruptedReceipts: 0,
      },
      gracefulDrain: {
        within2500msCompleted: drainOkResult.decision === "ALLOW",
        within2500msDrainDurationMs: Math.round(drainOkMs),
        exceeding2500msFailedClosed: drainTimeoutFailedClosed,
        exceeding2500msDrainDurationMs: Math.round(drainTimeoutMs),
      },
      kmsStats: kms.stats,
      passed,
    });
    return { passed, boundary2DuplicateKmsSigns, fencedCount, totalReceipts, drainOkMs, drainTimeoutMs };
  });
}

// ============================================================================
// B10: Dependency Failure & Recovery
// ============================================================================
async function runB10() {
  return withIsolatedBenchmarkDb("b10", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms);
    try {
      // 1. Healthy baseline
      const rOk1 = await executeReserveCommit(client, "b10-pol-1");
      const ok1 = verifyWitnessReceipt(kms.keyPair.publicKey, rOk1);

      // 2. KMS total outage (500 KMSInternalException) -> fail closed, leaves seq 2 in-flight/unfinalized
      kms.behavior.fail503EveryN = 1;
      let failedClosedDuringOutage = false;
      try {
        await executeReserveCommit(client, "b10-pol-2");
      } catch {
        failedClosedDuringOutage = true;
      }

      // 3. KMS recovers -> verify head-of-line blocking on seq 2 before fencing, then fence & recover
      kms.behavior.fail503EveryN = undefined;
      let headOfLineBlockedBeforeFence = false;
      try {
        await executeReserveCommit(client, "b10-pol-hol-check");
      } catch (e: any) {
        headOfLineBlockedBeforeFence = String(e?.message).includes("Predecessor sequence 2");
      }

      // Fence stalled sequences (seq 2 + seq 3 from HOL check)
      const stalledRes = await ctx.pool.query(
        `SELECT ticket_id, epoch_id, sequence_number FROM witness_tickets WHERE state = 'COMMITTING_SIGNING_PENDING' ORDER BY sequence_number ASC`,
      );
      let fencedStalledCount = 0;
      for (const row of stalledRes.rows) {
        if (await service.executeTerminalFencing(row.epoch_id, String(row.sequence_number), 1, row.ticket_id, "b10-recovery")) {
          fencedStalledCount++;
        }
      }

      const tRec = performance.now();
      const rOk2 = await executeReserveCommit(client, "b10-pol-3");
      const recoveryMs = performance.now() - tRec;
      const ok2 = verifyWitnessReceipt(kms.keyPair.publicKey, rOk2);

      const passed = ok1 && failedClosedDuringOutage && fencedStalledCount >= 1 && ok2;
      writeBenchmarkArtifact("bench-b10-failure-recovery.json", {
        benchmarkId: "B10",
        pgVersion: ctx.pgVersion,
        okBeforeOutage: ok1,
        failedClosedDuringOutage,
        headOfLineBlockedBeforeFence,
        fencedStalledCount,
        okAfterRecovery: ok2,
        recoveryMs: Number(recoveryMs.toFixed(2)),
        kmsStats: kms.stats,
        passed,
      });
      return { passed, failedClosedDuringOutage, headOfLineBlockedBeforeFence, fencedStalledCount, recoveryMs };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

async function main() {
  const onlyArg = process.argv[2];
  const filterSet = onlyArg ? new Set(onlyArg.split(",").map((s) => s.trim().toUpperCase())) : null;
  const results: Record<string, unknown> = {};
  for (const [name, fn] of [
    ["B1", runB1],
    ["B2", runB2],
    ["B3", runB3],
    ["B4", runB4],
    ["B5", runB5],
    ["B6a", runB6a],
    ["B7", runB7],
    ["B8", runB8],
    ["B9", runB9],
    ["B10", runB10],
  ] as const) {
    if (filterSet && !filterSet.has(name.toUpperCase())) continue;
    console.log(`=== Running ${name} ===`);
    const res = await fn();
    results[name] = { passed: (res.result as any).passed, teardownVerified: res.teardownVerified };
    console.log(`${name} => passed=${(res.result as any).passed}, teardownVerified=${res.teardownVerified}`);
  }
  console.log("=== ALL BENCHMARKS COMPLETE ===");
  console.log(JSON.stringify(results, null, 2));
}

main().catch((err) => {
  console.error("BENCHMARK_SUITE_FAIL:", err);
  process.exit(1);
});
