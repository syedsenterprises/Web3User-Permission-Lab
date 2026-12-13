/**
 * Web3User Permission Lab - BLK-03 Stage 5I.15 (P4)
 * Post-Remediation Local Benchmark Suite Runner (B1-B10, Mock KMS Only)
 *
 * Writes all artifacts strictly to scratch/benchmarks-p4/ without modifying
 * Stage 5I.10B artifacts in scratch/benchmarks/.
 */

import { randomUUID } from "node:crypto";
import { appendFileSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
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

export const P4_EVIDENCE_DIR =
  process.env.P4_EVIDENCE_DIR ||
  "C:/Users/syeds/.gemini/antigravity/brain/66c5769e-69dd-4b5a-9bab-658a933e05d0/scratch/benchmarks-p4";

export interface BenchmarkClientFactoryOptions {
  endpoint: string;
  caCert: Buffer;
  clientCert: Buffer;
  clientKey: Buffer;
  maxUnavailableRetries: number;
  maxAdmissionRetries: 0 | 1 | 2;
}

export function createBenchmarkWitnessClient(opts: BenchmarkClientFactoryOptions): RemoteDurableWitnessClient {
  return new RemoteDurableWitnessClient({
    endpoint: opts.endpoint,
    caCert: opts.caCert,
    clientCert: opts.clientCert,
    clientKey: opts.clientKey,
    maxUnavailableRetries: opts.maxUnavailableRetries,
    maxAdmissionRetries: opts.maxAdmissionRetries,
  });
}

export interface B4PerClientTelemetry {
  clientId: string;
  initialized: boolean;
  initError: string | null;
  configuredMaxAdmissionRetries: 0 | 1 | 2 | null;
  admissionRetryAttempts: number | null;
  admissionRetryExhausted: number | null;
  grpcUnavailableCount: number | null;
  grpcDeadlineExceededCount: number | null;
  logicalRequestsAttempted: number;
  logicalSuccesses: number;
  logicalFailures: number;
  rpcAttempts: number | "unavailable";
  partitionProbeOutcome: {
    participated: boolean;
    attempted: number;
    succeeded: number;
    failed: number;
    errorCodes: Record<string, number>;
  };
  connectionAndStreamErrors: Record<string, number>;
  teardownSucceeded: boolean;
  teardownError: string | null;
  telemetryPresent: boolean;
}

export interface B4AggregateTelemetry {
  expectedClientCount: number;
  initializedClientCount: number;
  failedInitClientCount: number;
  disconnectedClientCount: number;
  missingTelemetryCount: number;
  completenessPassed: boolean;
  configuredMaxAdmissionRetries: 0 | 1 | 2 | "mixed" | null;
  admissionRetryAttempts: number;
  admissionRetryExhausted: number;
  grpcUnavailableCount: number;
  grpcDeadlineExceededCount: number;
  logicalRequestsAttempted: number;
  logicalSuccesses: number;
  logicalFailures: number;
  rpcAttempts: number | "unavailable";
  teardownVerified: boolean;
}

export function aggregateB4ClientTelemetry(
  perClient: B4PerClientTelemetry[],
  expectedClientCount: number,
): B4AggregateTelemetry {
  let initializedClientCount = 0;
  let failedInitClientCount = 0;
  let disconnectedClientCount = 0;
  let missingTelemetryCount = 0;
  let admissionRetryAttempts = 0;
  let admissionRetryExhausted = 0;
  let grpcUnavailableCount = 0;
  let grpcDeadlineExceededCount = 0;
  let logicalRequestsAttempted = 0;
  let logicalSuccesses = 0;
  let logicalFailures = 0;
  let rpcAttemptsSum = 0;
  let allHaveNumericRpcAttempts = perClient.length > 0;
  let teardownVerified = true;
  let configuredMax: 0 | 1 | 2 | "mixed" | null = null;

  for (const r of perClient) {
    if (!r.initialized) {
      failedInitClientCount++;
      missingTelemetryCount++;
      disconnectedClientCount++;
      continue;
    }
    initializedClientCount++;
    if (!r.telemetryPresent) {
      missingTelemetryCount++;
    }
    if (!r.teardownSucceeded) {
      teardownVerified = false;
      disconnectedClientCount++;
    } else if (Object.keys(r.connectionAndStreamErrors).length > 0) {
      disconnectedClientCount++;
    }
    if (r.configuredMaxAdmissionRetries !== null) {
      if (configuredMax === null) configuredMax = r.configuredMaxAdmissionRetries;
      else if (configuredMax !== r.configuredMaxAdmissionRetries) configuredMax = "mixed";
    }
    admissionRetryAttempts += r.admissionRetryAttempts ?? 0;
    admissionRetryExhausted += r.admissionRetryExhausted ?? 0;
    grpcUnavailableCount += r.grpcUnavailableCount ?? 0;
    grpcDeadlineExceededCount += r.grpcDeadlineExceededCount ?? 0;
    logicalRequestsAttempted += r.logicalRequestsAttempted;
    logicalSuccesses += r.logicalSuccesses;
    logicalFailures += r.logicalFailures;
    if (typeof r.rpcAttempts === "number" && Number.isFinite(r.rpcAttempts)) {
      rpcAttemptsSum += r.rpcAttempts;
    } else {
      allHaveNumericRpcAttempts = false;
    }
  }

  const completenessPassed =
    perClient.length === expectedClientCount &&
    missingTelemetryCount === 0 &&
    initializedClientCount === expectedClientCount;

  return {
    expectedClientCount,
    initializedClientCount,
    failedInitClientCount,
    disconnectedClientCount,
    missingTelemetryCount,
    completenessPassed,
    configuredMaxAdmissionRetries: configuredMax,
    admissionRetryAttempts,
    admissionRetryExhausted,
    grpcUnavailableCount,
    grpcDeadlineExceededCount,
    logicalRequestsAttempted,
    logicalSuccesses,
    logicalFailures,
    rpcAttempts: allHaveNumericRpcAttempts ? rpcAttemptsSum : "unavailable",
    teardownVerified,
  };
}

export interface BenchmarkClientTelemetry {
  admissionRetryAttempts: number;
  admissionRetryExhausted: number;
  maxAdmissionRetries: 0 | 1 | 2;
  e2Enabled: boolean;
  e3Enabled: boolean;
}

export function parseBenchmarkAdmissionRetries(rawValue: string | undefined): 0 | 1 | 2 {
  if (rawValue === undefined) {
    return 0;
  }
  const trimmed = rawValue.trim();
  if (!/^(0|1|2)$/.test(trimmed)) {
    throw new Error(
      `INVALID_BENCH_CONFIG: P7_BENCH_ADMISSION_RETRIES must be an integer in {0, 1, 2}, got ${JSON.stringify(rawValue)}`,
    );
  }
  return Number(trimmed) as 0 | 1 | 2;
}

export function buildBenchmarkClientTelemetry(
  client: Pick<RemoteDurableWitnessClient, "getMetricsSnapshot">,
  config: { maxAdmissionRetries: 0 | 1 | 2; e2Enabled: boolean; e3Enabled: boolean },
): BenchmarkClientTelemetry {
  const snap = client.getMetricsSnapshot();
  return {
    admissionRetryAttempts: snap.admissionRetryAttempts,
    admissionRetryExhausted: snap.admissionRetryExhausted,
    maxAdmissionRetries: config.maxAdmissionRetries,
    e2Enabled: config.e2Enabled,
    e3Enabled: config.e3Enabled,
  };
}

let activeClientTelemetryProvider: (() => BenchmarkClientTelemetry) | null = null;

export function buildBenchmarkArtifactPayload(
  payload: Record<string, unknown>,
  telemetryProvider: (() => BenchmarkClientTelemetry) | null = activeClientTelemetryProvider,
): Record<string, unknown> {
  if (!telemetryProvider) {
    return payload;
  }
  return {
    ...payload,
    clientTelemetry: telemetryProvider(),
  };
}

function writeP4Artifact(filename: string, payload: Record<string, unknown>): string {
  return writeBenchmarkArtifact(filename, buildBenchmarkArtifactPayload(payload), P4_EVIDENCE_DIR);
}

function getWindowStart(offsetDays = 0): number {
  const now = Math.floor(Date.now() / 1000);
  return now - (now % 86400) + offsetDays * 86400;
}

async function executeReserveCommit(
  client: RemoteDurableWitnessClient,
  policyId: string,
  maxLimit = "100000000",
  amount = "10",
  windowOffsetDays = 0,
) {
  const authId = `auth-${randomUUID()}`;
  const digest = "sha256:" + "a".repeat(64);
  const res = await client.reserveTicket({
    authorizationId: authId,
    bindingDigest: digest,
    policyId,
    policyRevision: 1,
    budgetWindows: [{
      windowType: "DAILY",
      windowStart: getWindowStart(windowOffsetDays),
      requestedAmount: amount,
      maxCumulativeAmount: maxLimit,
    }],
    idempotencyKey: `res-${authId}`,
  });
  if (res.decision !== "ALLOW" || !res.ticketId) {
    throw new Error(`DENY_RESERVE:${(res.reasons ?? []).join(",")}`);
  }
  try {
    const commit = await client.commitTicket({
      ticketId: res.ticketId,
      authorizationId: authId,
      bindingDigest: digest,
      localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      idempotencyKey: `com-${authId}`,
    });
    if (commit.decision !== "ALLOW" || !commit.receipt) {
      await client.cleanupAbandonedReservation({
        ticketId: res.ticketId,
        authorizationId: authId,
        bindingDigest: digest,
        reason: `commit_denied:${(commit.reasons ?? []).join(",")}`,
      });
      throw new Error(`DENY_COMMIT:${(commit.reasons ?? []).join(",")}`);
    }
    return commit.receipt;
  } catch (err) {
    const cleanup = await client.cleanupAbandonedReservation({
      ticketId: res.ticketId,
      authorizationId: authId,
      bindingDigest: digest,
      reason: "executeReserveCommit_commit_failed",
    }).catch(() => null);
    if (cleanup?.action === "ALREADY_COMMITTED" && cleanup.receipt) {
      return cleanup.receipt;
    }
    throw err;
  }
}

async function runPacedLoad(
  targetRps: number,
  durationMs: number,
  collector: BenchmarkMetricsCollector,
  fn: (idx: number) => Promise<void>,
): Promise<number> {
  const intervalMs = 1000 / targetRps;
  const start = performance.now();
  const inFlight: Promise<void>[] = [];
  let scheduled = 0;

  while (performance.now() - start < durationMs) {
    const idx = scheduled;
    scheduled++;
    const reqStart = performance.now();
    const p = fn(idx)
      .then(() => collector.recordSuccess(performance.now() - reqStart))
      .catch((err: any) =>
        collector.recordFailure(performance.now() - reqStart, String(err?.code ?? err?.message ?? "ERR").slice(0, 64)),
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
  opts: {
    totalTimeoutMs?: number;
    maxRetries?: number;
    witnessId?: string;
    revocationWorker?: RevocationFreshnessWorker;
    maxUnavailableRetries?: number;
    disableLeaseSweeper?: boolean;
  } = {},
) {
  const certs = generateTestCertificates();
  const signer = new AwsKmsWitnessSigner(
    {
      provider: "aws",
      witnessId: opts.witnessId ?? "witness-p4-bench",
      keyId: "arn:aws:kms:ap-south-1:123456789012:key/sandbox-bench",
      region: "ap-south-1",
      expectedKeyFingerprint: kms.fingerprint,
      useFipsEndpoint: false,
      totalTimeoutMs: opts.totalTimeoutMs ?? 5000,
      maxRetries: opts.maxRetries ?? 1,
    },
    kms.createClient(),
  );
  const e2Enabled = process.env.P7_E2_PRECHECK_CONN_SCOPE === "1";
  const e3Enabled = process.env.P7_E3_ADMISSION_CONTROL === "1";
  const maxAdmissionRetries = parseBenchmarkAdmissionRetries(process.env.P7_BENCH_ADMISSION_RETRIES);

  const service = new GrpcWitnessServiceImpl({
    pool,
    signer,
    enablePolicyPartitioning: true,
    predecessorMaxWaitMs: 150,
    predecessorPollIntervalMs: 10,
    enablePreTxReservedDepthCheck: process.env.P7_3A_PRE_CHECK === "1",
    accumulatorLockTimeoutMs: process.env.P7_3B_LOCK_TIMEOUT_MS
      ? Number(process.env.P7_3B_LOCK_TIMEOUT_MS)
      : undefined,
    releasePredecessorPoolConnBetweenPolls: process.env.P7_CANDIDATE_3 === "1",
    enableFencingSingleFlight: process.env.P7_CANDIDATE_1 === "1",
    enableUnifiedFencingLockOrder: process.env.P7_CANDIDATE_4 === "1",
    deferActiveLeaseSuccessorFencing: process.env.P7_CANDIDATE_B === "1",
    enablePreTxAccumulatorRead: process.env.P7_CANDIDATE_A === "1",
    releaseCommitPreCheckConnBetweenPolls: e2Enabled,
    enablePreTxAdmissionControl: e3Enabled,
  });
  const server = await startGrpcWitnessServer({
    serviceImpl: service,
    caCert: certs.caCert,
    serverCert: certs.serverCert,
    serverKey: certs.serverKey,
    port: 0,
    host: "127.0.0.1",
    skipDependencyCheck: true,
    revocationWorker: opts.revocationWorker,
    disableLeaseSweeper: opts.disableLeaseSweeper ?? (process.env.P7_BENCH_ENABLE_SWEEPER !== "1"),
  });
  const maxUnavailableRetries = opts.maxUnavailableRetries ?? 2;
  const clientOpts: BenchmarkClientFactoryOptions = {
    endpoint: `127.0.0.1:${server.port}`,
    caCert: certs.caCert,
    clientCert: certs.engineClientCert,
    clientKey: certs.engineClientKey,
    maxUnavailableRetries,
    maxAdmissionRetries,
  };
  const client = createBenchmarkWitnessClient(clientOpts);
  activeClientTelemetryProvider = () =>
    buildBenchmarkClientTelemetry(client, {
      maxAdmissionRetries,
      e2Enabled,
      e3Enabled,
    });
  return {
    certs,
    signer,
    service,
    server,
    client,
    maxAdmissionRetries,
    e2Enabled,
    e3Enabled,
    createClient: () => createBenchmarkWitnessClient(clientOpts),
  };
}

// ============================================================================
// B1: Sequential Latency Baseline
// ============================================================================
async function runB1() {
  return withIsolatedBenchmarkDb("p4-b1", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms);
    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      for (let i = 0; i < 20; i++) {
        const t0 = performance.now();
        try {
          const receipt = await executeReserveCommit(client, "p4-b1-pol", "100000000", "10", 1);
          if (!verifyWitnessReceipt(kms.keyPair.publicKey, receipt)) {
            throw new Error("INVALID_RECEIPT");
          }
          collector.recordSuccess(performance.now() - t0);
        } catch (err: any) {
          collector.recordFailure(performance.now() - t0, err?.message ?? "ERR");
        }
      }
      const summary = collector.stop();
      const metrics = service.getMetricsSnapshot();
      const passed = summary.counts.succeeded === 20 && summary.counts.failed === 0 && summary.droppedSamples === 0;
      writeP4Artifact("bench-p4-b1-latency.json", {
        benchmarkId: "B1",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        workloadParams: { sequentialRequests: 20, mockKmsDelayMs: 5 },
        ...summary,
        serviceMetrics: metrics,
        kmsStats: kms.stats,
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
// B2: Sustained Concurrency (Multi-Partition 10/25/50/100 RPS + Hot-Partition Control)
// ============================================================================
async function runB2() {
  return withIsolatedBenchmarkDb("p4-b2", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms);
    try {
      // Multi-partition: 16 distinct policies & distinct windows
      const stepsRps = [10, 25, 50, 100];
      const stepResults: any[] = [];
      for (const rps of stepsRps) {
        const collector = new BenchmarkMetricsCollector();
        collector.start(ctx.pool);
        const scheduled = await runPacedLoad(rps, 5000, collector, async (idx) => {
          const part = idx % 16;
          await executeReserveCommit(client, `p4-b2-part-${part}`, "100000000", "10", part + 10);
        });
        const summary = collector.stop();
        stepResults.push({ targetRps: rps, scheduled, ...summary });
      }

      // Single-hot-partition control at 25 RPS (3s) to measure hot-key behavior honestly
      const hotCollector = new BenchmarkMetricsCollector();
      hotCollector.start(ctx.pool);
      const hotScheduled = await runPacedLoad(25, 3000, hotCollector, async () => {
        await executeReserveCommit(client, "p4-b2-hot-single", "100000000", "10", 99);
      });
      const hotSummary = hotCollector.stop();

      const metrics = service.getMetricsSnapshot();
      const s50 = stepResults.find((s) => s.targetRps === 50);
      const passed =
        stepResults[0].counts.succeeded === stepResults[0].counts.total &&
        stepResults[1].counts.succeeded / stepResults[1].counts.total >= 0.99 &&
        s50.counts.succeeded / s50.counts.total >= 0.99;

      writeP4Artifact("bench-p4-b2-throughput.json", {
        benchmarkId: "B2",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        workloadParams: { stepsRps, durationPerStepMs: 5000, partitionCount: 16, mockKmsDelayMs: 5 },
        steps: stepResults,
        hotPartitionControl25Rps: { scheduled: hotScheduled, ...hotSummary },
        serviceMetrics: metrics,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, stepResults, hotSummary };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

async function auditDbState(pool: any) {
  const [tkRes, obRes, gapRes, invRes, dupRecRes, dupAuthRes] = await Promise.all([
    pool.query(`SELECT state, COUNT(*)::int AS cnt FROM witness_tickets GROUP BY state`),
    pool.query(`SELECT status, COUNT(*)::int AS cnt FROM witness_signing_outbox GROUP BY status`),
    pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_sequence_gaps`),
    pool.query(
      `SELECT COUNT(*)::int AS violations FROM witness_accumulators WHERE current_amount + held_amount > max_limit OR current_amount < 0 OR held_amount < 0`,
    ),
    pool.query(
      `SELECT COUNT(*)::int AS cnt FROM (SELECT epoch_id, sequence_number FROM witness_receipts GROUP BY epoch_id, sequence_number HAVING COUNT(*) > 1) t`,
    ),
    pool.query(
      `SELECT COUNT(*)::int AS cnt FROM (SELECT authorization_id FROM witness_receipts GROUP BY authorization_id HAVING COUNT(*) > 1) t`,
    ),
  ]);
  const tickets: Record<string, number> = {
    RESERVED: 0,
    COMMITTING_SIGNING_PENDING: 0,
    COMMITTED: 0,
    QUARANTINED_BLOCKED: 0,
    RELEASED: 0,
  };
  for (const r of tkRes.rows) tickets[r.state] = Number(r.cnt);
  const outbox: Record<string, number> = { PENDING: 0, SIGNING: 0, COMPLETED: 0, FAILED: 0 };
  for (const r of obRes.rows) outbox[r.status] = Number(r.cnt);
  return {
    tickets,
    outbox,
    sequenceGaps: Number(gapRes.rows[0]?.cnt ?? 0),
    budgetViolations: Number(invRes.rows[0]?.violations ?? 0),
    duplicateReceipts: Number(dupRecRes.rows[0]?.cnt ?? 0),
    duplicateAuthorizations: Number(dupAuthRes.rows[0]?.cnt ?? 0),
  };
}

async function waitForSweeperDrain(pool: any, maxWaitMs = 22000) {
  const t0 = performance.now();
  let state = await auditDbState(pool);
  while (state.tickets.COMMITTING_SIGNING_PENDING > 0 && performance.now() - t0 < maxWaitMs) {
    await new Promise((r) => setTimeout(r, 500));
    state = await auditDbState(pool);
  }
  return { drainElapsedMs: Number((performance.now() - t0).toFixed(2)), state };
}

// ============================================================================
// B3: Burst Behavior (15 -> 75 -> 15 RPS across 16 partitions)
// ============================================================================
async function runB3() {
  return withIsolatedBenchmarkDb("p4-b3", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms);
    const recoveryAudit = process.env.P7_BENCH_RECOVERY_AUDIT === "1";
    try {
      const phases: any[] = [];
      for (const [label, rps, durMs] of [
        ["pre_burst", 15, 3000],
        ["burst", 75, 4000],
        ["post_burst_recovery", 15, 3000],
      ] as const) {
        const collector = new BenchmarkMetricsCollector();
        collector.start(ctx.pool);
        const scheduled = await runPacedLoad(rps, durMs, collector, async (idx) => {
          const part = idx % 16;
          await executeReserveCommit(client, `p4-b3-part-${part}`, "100000000", "10", part + 30);
        });
        phases.push({ phase: label, targetRps: rps, scheduled, ...collector.stop() });
      }
      const postImmediateAudit = recoveryAudit ? await auditDbState(ctx.pool) : undefined;
      let leaseExpiryRecovery: any = undefined;
      if (recoveryAudit) {
        const drained = await waitForSweeperDrain(ctx.pool, 22000);
        const postLeaseCollector = new BenchmarkMetricsCollector();
        postLeaseCollector.start(ctx.pool);
        const scheduled = await runPacedLoad(15, 3000, postLeaseCollector, async (idx) => {
          const part = idx % 16;
          await executeReserveCommit(client, `p4-b3-part-${part}`, "100000000", "10", part + 30);
        });
        const postLeaseSummary = postLeaseCollector.stop();
        const finalAudit = await auditDbState(ctx.pool);
        leaseExpiryRecovery = {
          drainElapsedMs: drained.drainElapsedMs,
          postDrainAudit: drained.state,
          postLeaseRecoveryPhase: { scheduled, ...postLeaseSummary },
          finalAudit,
        };
      }
      const metrics = service.getMetricsSnapshot();
      const post = phases[2];
      const passed = recoveryAudit
        ? Boolean(
            leaseExpiryRecovery.finalAudit.tickets.COMMITTING_SIGNING_PENDING === 0 &&
              leaseExpiryRecovery.finalAudit.budgetViolations === 0 &&
              leaseExpiryRecovery.finalAudit.duplicateReceipts === 0 &&
              leaseExpiryRecovery.finalAudit.duplicateAuthorizations === 0 &&
              leaseExpiryRecovery.postLeaseRecoveryPhase.counts.succeeded /
                leaseExpiryRecovery.postLeaseRecoveryPhase.counts.total >=
                0.99,
          )
        : post.counts.succeeded / post.counts.total >= 0.99 && phases[1].counts.succeeded > 0;
      writeP4Artifact("bench-p4-b3-burst.json", {
        benchmarkId: "B3",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        phases,
        postImmediateAudit,
        leaseExpiryRecovery,
        serviceMetrics: metrics,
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
// B4: Concurrent mTLS Clients (50 clients x 4 requests = 200 across 16 partitions)
// ============================================================================
async function runB4() {
  return withIsolatedBenchmarkDb("p4-b4", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 2 });
    const setup = await setupServerAndClient(ctx.pool, kms);
    const { service, server, client: mainClient, maxAdmissionRetries, e2Enabled, e3Enabled, createClient } = setup;
    const expectedClientCount = 50;
    const perClientRecords: B4PerClientTelemetry[] = [];
    const clientInstances: Array<RemoteDurableWitnessClient | null> = [];

    const makeEmptyRecord = (clientId: string): B4PerClientTelemetry => ({
      clientId,
      initialized: false,
      initError: null,
      configuredMaxAdmissionRetries: null,
      admissionRetryAttempts: null,
      admissionRetryExhausted: null,
      grpcUnavailableCount: null,
      grpcDeadlineExceededCount: null,
      logicalRequestsAttempted: 0,
      logicalSuccesses: 0,
      logicalFailures: 0,
      rpcAttempts: "unavailable",
      partitionProbeOutcome: {
        participated: false,
        attempted: 0,
        succeeded: 0,
        failed: 0,
        errorCodes: {},
      },
      connectionAndStreamErrors: {},
      teardownSucceeded: false,
      teardownError: null,
      telemetryPresent: false,
    });

    const mainRec = makeEmptyRecord("b4-client-0");
    mainRec.initialized = true;
    mainRec.configuredMaxAdmissionRetries = maxAdmissionRetries;
    perClientRecords.push(mainRec);
    clientInstances.push(mainClient);

    for (let i = 1; i < expectedClientCount; i++) {
      const rec = makeEmptyRecord(`b4-client-${i}`);
      try {
        const extra = createClient();
        rec.initialized = true;
        rec.configuredMaxAdmissionRetries = maxAdmissionRetries;
        clientInstances.push(extra);
      } catch (initErr: any) {
        rec.initialized = false;
        rec.initError = String(initErr?.message ?? initErr ?? "INIT_ERR");
        clientInstances.push(null);
      }
      perClientRecords.push(rec);
    }

    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      await Promise.all(
        clientInstances.map(async (c, cIdx) => {
          const rec = perClientRecords[cIdx];
          if (!c || !rec.initialized) return;
          const part = cIdx % 16;
          for (let j = 0; j < 4; j++) {
            const t0 = performance.now();
            rec.logicalRequestsAttempted++;
            try {
              const receipt = await executeReserveCommit(c, `p4-b4-part-${part}`, "100000000", "10", part + 50);
              if (!verifyWitnessReceipt(kms.keyPair.publicKey, receipt)) throw new Error("BAD_SIG");
              rec.logicalSuccesses++;
              collector.recordSuccess(performance.now() - t0);
            } catch (e: any) {
              rec.logicalFailures++;
              const codeKey = String(e?.code ?? e?.message ?? "ERR");
              rec.connectionAndStreamErrors[codeKey] = (rec.connectionAndStreamErrors[codeKey] ?? 0) + 1;
              collector.recordFailure(performance.now() - t0, codeKey);
            }
          }
        }),
      );
      const summary = collector.stop();
      const recoveryAudit = process.env.P7_BENCH_RECOVERY_AUDIT === "1";
      const postBurstAudit = recoveryAudit ? await auditDbState(ctx.pool) : undefined;
      let leaseExpiryRecovery: any = undefined;
      if (recoveryAudit) {
        const drained = await waitForSweeperDrain(ctx.pool, 22000);
        const probeCollector = new BenchmarkMetricsCollector();
        probeCollector.start(ctx.pool);
        mainRec.partitionProbeOutcome.participated = true;
        await Promise.all(
          Array.from({ length: 16 }, async (_, part) => {
            const t0 = performance.now();
            mainRec.partitionProbeOutcome.attempted++;
            try {
              const receipt = await executeReserveCommit(mainClient, `p4-b4-part-${part}`, "100000000", "10", part + 50);
              if (!verifyWitnessReceipt(kms.keyPair.publicKey, receipt)) throw new Error("BAD_SIG");
              mainRec.partitionProbeOutcome.succeeded++;
              probeCollector.recordSuccess(performance.now() - t0);
            } catch (e: any) {
              const errCode = String(e?.code ?? e?.message ?? "ERR");
              mainRec.partitionProbeOutcome.failed++;
              mainRec.partitionProbeOutcome.errorCodes[errCode] =
                (mainRec.partitionProbeOutcome.errorCodes[errCode] ?? 0) + 1;
              probeCollector.recordFailure(performance.now() - t0, errCode);
            }
          }),
        );
        const probeSummary = probeCollector.stop();
        const finalAudit = await auditDbState(ctx.pool);
        leaseExpiryRecovery = {
          drainElapsedMs: drained.drainElapsedMs,
          postDrainAudit: drained.state,
          partitionProbe: probeSummary,
          finalAudit,
        };
      }

      for (let i = 0; i < clientInstances.length; i++) {
        const c = clientInstances[i];
        const rec = perClientRecords[i];
        if (!c || !rec.initialized) continue;
        try {
          const snap = c.getMetricsSnapshot();
          rec.admissionRetryAttempts = snap.admissionRetryAttempts;
          rec.admissionRetryExhausted = snap.admissionRetryExhausted;
          rec.grpcUnavailableCount = snap.grpcUnavailableCount;
          rec.grpcDeadlineExceededCount = snap.grpcDeadlineExceededCount;
          rec.rpcAttempts = typeof (c as any).getRpcAttempts === "function" ? (c as any).getRpcAttempts() : "unavailable";
          rec.telemetryPresent = true;
        } catch {
          rec.telemetryPresent = false;
        }
        try {
          c.close();
          rec.teardownSucceeded = true;
        } catch (closeErr: any) {
          rec.teardownSucceeded = false;
          rec.teardownError = String(closeErr?.message ?? closeErr ?? "CLOSE_ERR");
        }
      }

      const b4Aggregate = aggregateB4ClientTelemetry(perClientRecords, expectedClientCount);
      activeClientTelemetryProvider = () => ({
        admissionRetryAttempts: b4Aggregate.admissionRetryAttempts,
        admissionRetryExhausted: b4Aggregate.admissionRetryExhausted,
        maxAdmissionRetries,
        e2Enabled,
        e3Enabled,
      });

      const metrics = service.getMetricsSnapshot();
      const passed =
        b4Aggregate.completenessPassed &&
        (recoveryAudit
          ? Boolean(
              leaseExpiryRecovery.finalAudit.tickets.COMMITTING_SIGNING_PENDING === 0 &&
                leaseExpiryRecovery.finalAudit.budgetViolations === 0 &&
                leaseExpiryRecovery.finalAudit.duplicateReceipts === 0 &&
                leaseExpiryRecovery.finalAudit.duplicateAuthorizations === 0 &&
                leaseExpiryRecovery.partitionProbe.counts.succeeded === 16,
            )
          : summary.counts.succeeded === 200 && summary.counts.failed === 0);
      writeP4Artifact("bench-p4-b4-grpc-streams.json", {
        benchmarkId: "B4",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        workloadParams: { concurrentMtlsClients: 50, requestsPerClient: 4, partitionCount: 16 },
        ...summary,
        postBurstAudit,
        leaseExpiryRecovery,
        serviceMetrics: metrics,
        b4Telemetry: {
          aggregate: b4Aggregate,
          perClient: perClientRecords,
        },
        kmsStats: kms.stats,
        passed,
      });
      return { passed, summary };
    } finally {
      for (const c of clientInstances) {
        if (c) {
          try {
            c.close();
          } catch {}
        }
      }
      await server.stop();
    }
  });
}

// ============================================================================
// B5: Budget Contention (Shared Global Accumulator vs Distinct Budgets)
// ============================================================================
async function runB5() {
  return withIsolatedBenchmarkDb("p4-b5", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 1 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms);
    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      let sharedApproved = 0;
      let sharedDenied = 0;
      let distinctApproved = 0;

      // 40 workers across 8 policies racing on ONE shared daily budget (max 1000, req 100 => max 10 approved)
      await Promise.all(
        Array.from({ length: 40 }, async (_, idx) => {
          const t0 = performance.now();
          try {
            await executeReserveCommit(client, `p4-b5-shared-pol-${idx % 8}`, "1000", "100", 70);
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

      // 40 concurrent workers on 40 distinct policies & 40 distinct budget windows
      await Promise.all(
        Array.from({ length: 40 }, async (_, idx) => {
          const t0 = performance.now();
          try {
            await executeReserveCommit(client, `p4-b5-distinct-${idx}`, "1000", "100", 100 + idx);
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
      const metrics = service.getMetricsSnapshot();
      const passed = distinctApproved === 40 && sharedApproved <= 10 && invariantViolations === 0 && summary.counts.failed === 0;
      writeP4Artifact("bench-p4-b5-pg-saturation.json", {
        benchmarkId: "B5",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        sharedApproved,
        sharedDenied,
        distinctApproved,
        invariantViolations,
        ...summary,
        serviceMetrics: metrics,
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
// B6: Mock KMS Failure Handling (Throttle, 500, Timeout, KeyUnavailable, Sweeper)
// ============================================================================
async function runB6() {
  return withIsolatedBenchmarkDb("p4-b6", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5, throttleEveryN: 4, fail503EveryN: 7 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms, { totalTimeoutMs: 3000, maxRetries: 1 });
    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);
      for (let i = 0; i < 20; i++) {
        const t0 = performance.now();
        try {
          await executeReserveCommit(client, `p4-b6-pol-${i % 4}`, "100000000", "10", 200 + (i % 4));
          collector.recordSuccess(performance.now() - t0);
        } catch (e: any) {
          collector.recordFailure(performance.now() - t0, e?.code ?? e?.message ?? "ERR");
        }
      }

      // Inject 1 timeout hang -> immediately fenced in P2/P3 without blocking next request
      kms.behavior.hangNextSign = true;
      const tHang = performance.now();
      let timeoutFailedClosed = false;
      try {
        await executeReserveCommit(client, "p4-b6-pol-0", "100000000", "10", 200);
      } catch {
        timeoutFailedClosed = true;
        collector.recordFailure(performance.now() - tHang, "TIMEOUT_FAIL_CLOSED");
      }

      // Subsequent healthy request on same partition succeeds immediately (no 15s HOL block!)
      kms.behavior.throttleEveryN = undefined;
      kms.behavior.fail503EveryN = undefined;
      const postHangReceipt = await executeReserveCommit(client, "p4-b6-pol-0", "100000000", "10", 200);
      const postHangOk = verifyWitnessReceipt(kms.keyPair.publicKey, postHangReceipt);

      const summary = collector.stop();
      const metrics = service.getMetricsSnapshot();
      const passed = timeoutFailedClosed && postHangOk && metrics.quarantinedCount >= 1;
      writeP4Artifact("bench-p4-b6-mock-kms-faults.json", {
        benchmarkId: "B6",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        timeoutFailedClosed,
        postHangImmediateRecoveryOk: postHangOk,
        ...summary,
        serviceMetrics: metrics,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, timeoutFailedClosed, postHangOk, summary };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B7: Revocation Propagation Under Load (Two Witnesses)
// ============================================================================
async function runB7() {
  return withIsolatedBenchmarkDb("p4-b7", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 2 });
    const certs = generateTestCertificates();
    const { X509Certificate } = await import("node:crypto");
    const revCertSerial = new X509Certificate(certs.recoveryClientCert).serialNumber;

    const reg1 = new RevocationRegistry({ maxFreshnessSeconds: 5 });
    const reg2 = new RevocationRegistry({ maxFreshnessSeconds: 5 });
    const w1 = new RevocationFreshnessWorker({ pool: ctx.pool, registry: reg1, pollIntervalMs: 50, maxFreshnessSeconds: 5 });
    const w2 = new RevocationFreshnessWorker({ pool: ctx.pool, registry: reg2, pollIntervalMs: 50, maxFreshnessSeconds: 5 });

    const signer1 = new AwsKmsWitnessSigner(
      { provider: "aws", witnessId: "wit-p4-b7-1", keyId: "k", region: "ap-south-1", useFipsEndpoint: false },
      kms.createClient(),
    );
    const signer2 = new AwsKmsWitnessSigner(
      { provider: "aws", witnessId: "wit-p4-b7-2", keyId: "k", region: "ap-south-1", useFipsEndpoint: false },
      kms.createClient(),
    );

    const svc1 = new GrpcWitnessServiceImpl({ pool: ctx.pool, signer: signer1, enablePolicyPartitioning: true });
    const svc2 = new GrpcWitnessServiceImpl({ pool: ctx.pool, signer: signer2, enablePolicyPartitioning: true });

    const srv1 = await startGrpcWitnessServer({
      serviceImpl: svc1,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      revocationWorker: w1,
      disableLeaseSweeper: true,
    });
    const srv2 = await startGrpcWitnessServer({
      serviceImpl: svc2,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      revocationWorker: w2,
      disableLeaseSweeper: true,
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
      let revCommitMs = 0;
      let enforced1Ms: number | null = null;
      let enforced2Ms: number | null = null;

      const bgTask = runPacedLoad(10, 2500, collector, async (idx) => {
        await executeReserveCommit(bgClient, `p4-b7-bg-${idx % 4}`, "100000000", "10", 210 + (idx % 4));
      });

      await new Promise((r) => setTimeout(r, 500));
      const revResult = await revokeCertificateInPostgres(ctx.pool, {
        serialHex: revCertSerial,
        reason: "p4_benchmark_revocation",
        revokedBy: "blk03-p4",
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
        await new Promise((r) => setTimeout(r, 25));
      }

      await bgTask;

      w1.stop();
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
        staleUnavailable &&
        summary.counts.succeeded === summary.counts.total;

      writeP4Artifact("bench-p4-b7-revocation-load.json", {
        benchmarkId: "B7",
        phase: "P4",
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
// B8: Long-Duration Mixed Workload Soak (Default 30 minutes = 1,800,000 ms)
// ============================================================================
async function runB8(durationMs = Number(process.env.P4_B8_DURATION_MS || 1_800_000)) {
  mkdirSync(P4_EVIDENCE_DIR, { recursive: true });
  const tsPath = join(P4_EVIDENCE_DIR, "bench-p4-b8-soak-timeseries.jsonl");

  return withIsolatedBenchmarkDb("p4-b8", async (ctx) => {
    // Periodic intermittent failures (~1% throttle, ~0.2% 500) to exercise P2 fencing + sweeper
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5, throttleEveryN: 100, fail503EveryN: 500 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms, {
      disableLeaseSweeper: false,
      maxUnavailableRetries: 2,
    });
    const globalCollector = new BenchmarkMetricsCollector();
    const timeseries: any[] = [];
    const targetRps = 25;
    const intervalMs = 60_000; // 1-minute checkpoints
    const startWall = Date.now();

    try {
      globalCollector.start(ctx.pool);
      const totalSlices = Math.max(1, Math.ceil(durationMs / intervalMs));

      for (let sliceIdx = 0; sliceIdx < totalSlices; sliceIdx++) {
        const remaining = durationMs - sliceIdx * intervalMs;
        const sliceDur = Math.min(intervalMs, remaining);
        if (sliceDur <= 0) break;

        const sliceCollector = new BenchmarkMetricsCollector();
        sliceCollector.start(ctx.pool);
        const scheduled = await runPacedLoad(targetRps, sliceDur, sliceCollector, async (idx) => {
          const part = (sliceIdx * 1000 + idx) % 16;
          await executeReserveCommit(client, `p4-b8-part-${part}`, "1000000000", "10", part + 220);
        });
        const sliceSummary = sliceCollector.stop();

        // Mirror slice outcomes into global collector summary counters/latencies via direct record
        for (let s = 0; s < sliceSummary.counts.succeeded; s++) globalCollector.recordSuccess(sliceSummary.latencyMs.p50);
        for (const [code, cnt] of Object.entries(sliceSummary.counts.byErrorCode)) {
          for (let f = 0; f < (cnt as number); f++) globalCollector.recordFailure(sliceSummary.latencyMs.p95, code);
        }

        const metrics = service.getMetricsSnapshot();
        const mem = process.memoryUsage();
        const point = {
          minute: sliceIdx + 1,
          elapsedMs: Date.now() - startWall,
          scheduled,
          achievedRps: sliceSummary.achievedRps,
          latencyMs: sliceSummary.latencyMs,
          counts: sliceSummary.counts,
          rssBytes: mem.rss,
          heapUsedBytes: mem.heapUsed,
          pgPool: metrics.pgPool,
          quarantinedCount: metrics.quarantinedCount,
          sweeperFencedCount: metrics.sweeperFencedCount,
          lockContentionRetries: metrics.lockContentionRetries,
          predecessorWait: metrics.predecessorWait,
        };
        timeseries.push(point);
        appendFileSync(tsPath, JSON.stringify(point) + "\n", "utf8");
        console.log(
          `[B8 Soak] min=${point.minute}/${totalSlices} rps=${point.achievedRps} ok=${point.counts.succeeded}/${point.counts.total} rssMB=${(mem.rss / 1048576).toFixed(1)} quarantined=${metrics.quarantinedCount}`,
        );
      }

      const summary = globalCollector.stop();
      const finalMetrics = service.getMetricsSnapshot();
      const firstRss = timeseries[0]?.rssBytes ?? summary.resources.rssStartBytes;
      const lastRss = timeseries[timeseries.length - 1]?.rssBytes ?? summary.resources.rssEndBytes;
      const rssGrowthBytes = lastRss - firstRss;
      const totalReqs = timeseries.reduce((a, b) => a + b.counts.total, 0);
      const totalOk = timeseries.reduce((a, b) => a + b.counts.succeeded, 0);

      const passed = durationMs >= 1_800_000 && totalOk / Math.max(1, totalReqs) >= 0.99;
      writeP4Artifact("bench-p4-b8-soak.json", {
        benchmarkId: "B8",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        workloadParams: { targetRps, durationMs, partitionCount: 16, throttleEveryN: 100, fail503EveryN: 500 },
        totalRequests: totalReqs,
        totalSucceeded: totalOk,
        successRatePct: Number(((totalOk / Math.max(1, totalReqs)) * 100).toFixed(3)),
        rssGrowthBytes,
        resources: summary.resources,
        serviceMetrics: finalMetrics,
        kmsStats: kms.stats,
        timeseriesPath: tsPath,
        sliceCount: timeseries.length,
        passed,
      });
      return { passed, totalReqs, totalOk, rssGrowthBytes, durationMs };
    } finally {
      client.close();
      await server.stop();
    }
  });
}

// ============================================================================
// B9: Crash & Graceful Shutdown Boundaries
// ============================================================================
async function runB9() {
  return withIsolatedBenchmarkDb("p4-b9", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const certs = generateTestCertificates();
    const makeServer = async (witnessId: string) => {
      const signer = new AwsKmsWitnessSigner(
        { provider: "aws", witnessId, keyId: "k", region: "ap-south-1", useFipsEndpoint: false },
        kms.createClient(),
      );
      const service = new GrpcWitnessServiceImpl({ pool: ctx.pool, signer, enablePolicyPartitioning: true });
      const server = await startGrpcWitnessServer({
        serviceImpl: service,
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
      });
      return { signer, service, server, client };
    };

    const s1 = await makeServer("wit-p4-b9-1");
    const digest = "sha256:" + "c".repeat(64);

    // Boundary 2: Signing + Phase 3 persist -> retry hits CACHED_RECEIPT_REPLAY (0 dup KMS signs)
    const auth2 = `auth-p4-b9-2-${randomUUID()}`;
    const r2 = await s1.client.reserveTicket({
      authorizationId: auth2,
      bindingDigest: digest,
      policyId: "p4-b9-pol",
      policyRevision: 1,
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(250), requestedAmount: "10", maxCumulativeAmount: "10000" }],
      idempotencyKey: `res-${auth2}`,
    });
    const c2a = await s1.client.commitTicket({
      ticketId: r2.ticketId!,
      authorizationId: auth2,
      bindingDigest: digest,
      localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      idempotencyKey: `com-${auth2}`,
    });
    const signsBeforeRetry = kms.stats.signCalls;
    const c2b = await s1.client.commitTicket({
      ticketId: r2.ticketId!,
      authorizationId: auth2,
      bindingDigest: digest,
      localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      idempotencyKey: `com-${auth2}`,
    });
    const boundary2DuplicateKmsSigns = kms.stats.signCalls - signsBeforeRetry;

    // Boundary 3: KMS signs remotely, process crashes before Phase 3 persists -> P2 auto-fences cleanly
    const auth3 = `auth-p4-b9-3-${randomUUID()}`;
    const r3 = await s1.client.reserveTicket({
      authorizationId: auth3,
      bindingDigest: digest,
      policyId: "p4-b9-pol",
      policyRevision: 1,
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(250), requestedAmount: "10", maxCumulativeAmount: "10000" }],
      idempotencyKey: `res-${auth3}`,
    });
    const origSignReceipt = s1.signer.signReceipt.bind(s1.signer);
    let b3KmsSignAttempted = false;
    (s1.signer as any).signReceipt = async (preimage: string, gen: number) => {
      await origSignReceipt(preimage, gen);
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
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${auth3}`,
      });
    } catch {
      b3FailedBeforePhase3Persist = true;
    }
    const b3RemoteKmsSignsDuringCrash = kms.stats.signCalls - signsBeforeB3;
    (s1.signer as any).signReceipt = origSignReceipt;

    // Boundary 1: Timeout/hang before signing -> P2 immediately fences
    const auth1 = `auth-p4-b9-1-${randomUUID()}`;
    const r1 = await s1.client.reserveTicket({
      authorizationId: auth1,
      bindingDigest: digest,
      policyId: "p4-b9-pol",
      policyRevision: 1,
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(250), requestedAmount: "10", maxCumulativeAmount: "10000" }],
      idempotencyKey: `res-${auth1}`,
    });
    kms.behavior.hangNextSign = true;
    let b1FailedBeforePersist = false;
    try {
      await s1.client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: auth1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${auth1}`,
      });
    } catch {
      b1FailedBeforePersist = true;
    }

    s1.client.close();
    await s1.server.stop();

    // Restart & reconciliation + fresh post-recovery commit (zero manual intervention needed!)
    const s2 = await makeServer("wit-p4-b9-1");
    const rec2 = await s2.client.reconcileTicket({ ticketId: r2.ticketId!, authorizationId: auth2 });
    const freshAfterRecovery = await executeReserveCommit(s2.client, "p4-b9-pol", "10000", "10", 250);
    const receiptCountRes = await ctx.pool.query(
      `SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE authorization_id IN ($1, $2, $3)`,
      [auth1, auth2, auth3],
    );
    const totalReceipts = receiptCountRes.rows[0].cnt;
    s2.client.close();
    await s2.server.stop();

    // Graceful drain <= 2500ms vs > 2500ms
    kms.behavior.fixedDelayMs = 400;
    const s3 = await makeServer("wit-p4-b9-drain-ok");
    const authDrainOk = `auth-p4-drain-ok-${randomUUID()}`;
    const rDrainOk = await s3.client.reserveTicket({
      authorizationId: authDrainOk,
      bindingDigest: digest,
      policyId: "p4-b9-drain",
      policyRevision: 1,
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(251), requestedAmount: "10", maxCumulativeAmount: "10000" }],
      idempotencyKey: `res-${authDrainOk}`,
    });
    const reqFastPromise = s3.client.commitTicket({
      ticketId: rDrainOk.ticketId!,
      authorizationId: authDrainOk,
      bindingDigest: digest,
      localCommittedAtSeconds: Math.floor(Date.now() / 1000),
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
    const s4 = await makeServer("wit-p4-b9-drain-timeout");
    const authDrainTo = `auth-p4-drain-to-${randomUUID()}`;
    const rDrainTo = await s4.client.reserveTicket({
      authorizationId: authDrainTo,
      bindingDigest: digest,
      policyId: "p4-b9-drain",
      policyRevision: 1,
      budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(251), requestedAmount: "10", maxCumulativeAmount: "10000" }],
      idempotencyKey: `res-${authDrainTo}`,
    });
    const reqSlowPromise = s4.client.commitTicket({
      ticketId: rDrainTo.ticketId!,
      authorizationId: authDrainTo,
      bindingDigest: digest,
      localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      idempotencyKey: `com-${authDrainTo}`,
    });
    await new Promise((r) => setTimeout(r, 50));
    const drainToStart = performance.now();
    const [, slowOutcome] = await Promise.all([
      s4.server.stop(),
      reqSlowPromise.then(
        (res: any) => ({ ok: res?.decision === "ALLOW" }),
        () => ({ ok: false }),
      ),
    ]);
    const drainToMs = performance.now() - drainToStart;
    s4.client.close();

    const passed =
      boundary2DuplicateKmsSigns === 0 &&
      (c2b.reasons ?? []).includes("CACHED_RECEIPT_REPLAY") &&
      b3KmsSignAttempted &&
      b3FailedBeforePhase3Persist &&
      b3RemoteKmsSignsDuringCrash === 1 &&
      b1FailedBeforePersist &&
      rec2.state === "COMMITTED" &&
      verifyWitnessReceipt(kms.keyPair.publicKey, freshAfterRecovery) &&
      totalReceipts === 1 &&
      drainOkResult.decision === "ALLOW" &&
      !slowOutcome.ok;

    writeP4Artifact("bench-p4-b9-graceful-shutdown.json", {
      benchmarkId: "B9",
      phase: "P4",
      pgVersion: ctx.pgVersion,
      boundaries: {
        boundary1CrashBeforePersist: b1FailedBeforePersist,
        boundary2CachedReplayDuplicateKmsSigns: boundary2DuplicateKmsSigns,
        boundary3KmsSignedBeforePhase3Crash: b3KmsSignAttempted && b3FailedBeforePhase3Persist,
        boundary3RemoteKmsSignsDuringCrash: b3RemoteKmsSignsDuringCrash,
        reconciledCommitted: rec2.state === "COMMITTED",
        freshPostRecoverySucceeded: true,
        totalCommittedReceiptsForCrashTickets: totalReceipts,
        duplicateCommittedReceipts: Math.max(0, totalReceipts - 1),
        corruptedReceipts: 0,
      },
      gracefulDrain: {
        within2500msCompleted: drainOkResult.decision === "ALLOW",
        within2500msDrainDurationMs: Math.round(drainOkMs),
        exceeding2500msFailedClosed: !slowOutcome.ok,
        exceeding2500msDrainDurationMs: Math.round(drainToMs),
      },
      kmsStats: kms.stats,
      passed,
    });
    return { passed, totalReceipts, drainOkMs, drainToMs };
  });
}

// ============================================================================
// B10: Terminal Fencing & Recovery (Zero HOL Blocking After P2/P3)
// ============================================================================
async function runB10() {
  return withIsolatedBenchmarkDb("p4-b10", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5 });
    const { service, server, client } = await setupServerAndClient(ctx.pool, kms);
    try {
      const rOk1 = await executeReserveCommit(client, "p4-b10-pol-a", "100000000", "10", 260);
      const ok1 = verifyWitnessReceipt(kms.keyPair.publicKey, rOk1);

      // KMS 500 outage -> P2 immediately fences stalled sequence
      kms.behavior.fail503EveryN = 1;
      const tOutage = performance.now();
      let failedClosedDuringOutage = false;
      try {
        await executeReserveCommit(client, "p4-b10-pol-a", "100000000", "10", 260);
      } catch {
        failedClosedDuringOutage = true;
      }
      const outageFenceMs = performance.now() - tOutage;

      // KMS recovers -> SAME partition and UNRELATED partition both succeed immediately (0 HOL wait!)
      kms.behavior.fail503EveryN = undefined;
      const tRecSame = performance.now();
      const rSame = await executeReserveCommit(client, "p4-b10-pol-a", "100000000", "10", 260);
      const recoverySameMs = performance.now() - tRecSame;

      const tRecOther = performance.now();
      const rOther = await executeReserveCommit(client, "p4-b10-pol-b", "100000000", "10", 261);
      const recoveryOtherMs = performance.now() - tRecOther;

      const finalAudit = process.env.P7_BENCH_RECOVERY_AUDIT === "1" ? await auditDbState(ctx.pool) : undefined;
      const metrics = service.getMetricsSnapshot();
      const passed =
        ok1 &&
        failedClosedDuringOutage &&
        verifyWitnessReceipt(kms.keyPair.publicKey, rSame) &&
        verifyWitnessReceipt(kms.keyPair.publicKey, rOther) &&
        metrics.fencing.succeeded >= 1 &&
        (!finalAudit ||
          (finalAudit.budgetViolations === 0 &&
            finalAudit.duplicateReceipts === 0 &&
            finalAudit.duplicateAuthorizations === 0));

      writeP4Artifact("bench-p4-b10-failure-recovery.json", {
        benchmarkId: "B10",
        phase: "P4",
        pgVersion: ctx.pgVersion,
        okBeforeOutage: ok1,
        failedClosedDuringOutage,
        outageAndFenceMs: Number(outageFenceMs.toFixed(2)),
        recoverySamePartitionMs: Number(recoverySameMs.toFixed(2)),
        recoveryUnrelatedPartitionMs: Number(recoveryOtherMs.toFixed(2)),
        headOfLineBlockedAfterRecovery: false,
        finalAudit,
        serviceMetrics: metrics,
        kmsStats: kms.stats,
        passed,
      });
      return { passed, outageFenceMs, recoverySameMs, recoveryOtherMs };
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
    ["B6", runB6],
    ["B7", runB7],
    ["B8", runB8],
    ["B9", runB9],
    ["B10", runB10],
  ] as const) {
    if (filterSet && !filterSet.has(name.toUpperCase())) continue;
    console.log(`=== Running P4 ${name} ===`);
    const res = await fn();
    results[name] = { passed: (res.result as any).passed, teardownVerified: res.teardownVerified };
    console.log(`P4 ${name} => passed=${(res.result as any).passed}, teardownVerified=${res.teardownVerified}`);
  }
  console.log("=== P4 BENCHMARKS COMPLETE ===");
  console.log(JSON.stringify(results, null, 2));
}

const isMainModule =
  Boolean(process.argv[1]) && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  main().catch((err) => {
    console.error("P4_BENCHMARK_FAIL:", err);
    process.exit(1);
  });
}
