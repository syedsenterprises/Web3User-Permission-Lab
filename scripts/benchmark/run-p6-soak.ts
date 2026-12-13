/**
 * Web3User BLK-03 Stage 5I.17 (P6)
 * Full 30-Minute B8 Mixed-Workload Re-Validation After P5.
 *
 * Replicates the exact P4 B8 workload (25 RPS, 16 partitions, 1,800,000 ms,
 * MockAwsKmsSimulator throttleEveryN=100, fail503EveryN=500) with full per-minute
 * Section 5 telemetry written strictly to scratch/benchmarks-p6/.
 */

import { randomUUID } from "node:crypto";
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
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

const P6_EVIDENCE_DIR =
  "C:/Users/syeds/.gemini/antigravity/brain/66c5769e-69dd-4b5a-9bab-658a933e05d0/scratch/benchmarks-p6";

function getWindowStart(offsetDays = 0): number {
  const now = Math.floor(Date.now() / 1000);
  return now - (now % 86400) + offsetDays * 86400;
}

interface CleanupStats {
  attempts: number;
  released: number;
  alreadyCommitted: number;
  alreadyTerminal: number;
  skippedAmbiguous: number;
  failed: number;
}

async function runPacedLoad(
  targetRps: number,
  durationMs: number,
  collector: BenchmarkMetricsCollector,
  fn: (idx: number) => Promise<void>,
): Promise<number> {
  const intervalMs = 1000 / targetRps;
  const start = performance.now();
  const tasks: Promise<void>[] = [];
  let idx = 0;

  while (performance.now() - start < durationMs) {
    const i = idx++;
    const t0 = performance.now();
    const p = fn(i)
      .then(() => collector.recordSuccess(performance.now() - t0))
      .catch((err: any) => collector.recordFailure(performance.now() - t0, err?.code ?? err?.message ?? "ERR"));
    tasks.push(p);

    const nextAt = start + idx * intervalMs;
    const wait = nextAt - performance.now();
    if (wait > 0) {
      await new Promise((r) => setTimeout(r, wait));
    }
  }
  await Promise.all(tasks);
  return idx;
}

async function main() {
  const durationMs = Number(process.env.P6_B8_DURATION_MS || 1_800_000);
  const targetRps = 25;
  const intervalMs = 60_000;
  mkdirSync(P6_EVIDENCE_DIR, { recursive: true });
  const tsPath = join(P6_EVIDENCE_DIR, "bench-p6-b8-soak-timeseries.jsonl");
  writeFileSync(tsPath, "", "utf8");

  const runOutcome = await withIsolatedBenchmarkDb("p6-b8", async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5, throttleEveryN: 100, fail503EveryN: 500 });
    const certs = generateTestCertificates();
    const signer = new AwsKmsWitnessSigner(
      { provider: "aws", witnessId: "witness-p6-soak", keyId: "mock-key-p6", region: "ap-south-1", useFipsEndpoint: false },
      kms.createClient(),
    );
    const service = new GrpcWitnessServiceImpl({
      pool: ctx.pool,
      signer,
      enablePolicyPartitioning: true,
      predecessorMaxWaitMs: 150,
      predecessorPollIntervalMs: 10,
    });
    const server = await startGrpcWitnessServer({
      serviceImpl: service,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: false,
    });
    const client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxUnavailableRetries: 2,
    });

    const globalCollector = new BenchmarkMetricsCollector();
    const cleanupTotals: CleanupStats = {
      attempts: 0,
      released: 0,
      alreadyCommitted: 0,
      alreadyTerminal: 0,
      skippedAmbiguous: 0,
      failed: 0,
    };
    const timeseries: any[] = [];
    const startIso = new Date().toISOString();
    const startWall = Date.now();
    let prevKms = { ...kms.stats };
    let prevCleanup = { ...cleanupTotals };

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
          const policyId = `p4-b8-part-${part}`;
          const authId = `auth-${randomUUID()}`;
          const digest = "sha256:" + "a".repeat(64);
          const res = await client.reserveTicket({
            authorizationId: authId,
            bindingDigest: digest,
            policyId,
            policyRevision: 1,
            budgetWindows: [{
              windowType: "DAILY",
              windowStart: getWindowStart(part + 220),
              requestedAmount: "10",
              maxCumulativeAmount: "1000000000",
            }],
            idempotencyKey: `res-${authId}`,
          });
          if (res.decision !== "ALLOW" || !res.ticketId) {
            throw new Error(`DENY_RESERVE:${res.reasons.join(",")}`);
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
              cleanupTotals.attempts++;
              const cRes = await client.cleanupAbandonedReservation({
                ticketId: res.ticketId,
                authorizationId: authId,
                bindingDigest: digest,
                reason: `commit_denied:${commit.reasons.join(",")}`,
              });
              if (cRes.action === "RELEASED") cleanupTotals.released++;
              else if (cRes.action === "ALREADY_COMMITTED") cleanupTotals.alreadyCommitted++;
              else if (cRes.action === "ALREADY_TERMINAL") cleanupTotals.alreadyTerminal++;
              else if (cRes.action.startsWith("SKIPPED_AMBIGUOUS")) cleanupTotals.skippedAmbiguous++;
              else cleanupTotals.failed++;
              if (cRes.action === "ALREADY_COMMITTED" && cRes.receipt) return;
              throw new Error(`DENY_COMMIT:${commit.reasons.join(",")}`);
            }
          } catch (err) {
            cleanupTotals.attempts++;
            try {
              const cRes = await client.cleanupAbandonedReservation({
                ticketId: res.ticketId,
                authorizationId: authId,
                bindingDigest: digest,
                reason: "p6_commit_failed",
              });
              if (cRes.action === "RELEASED") cleanupTotals.released++;
              else if (cRes.action === "ALREADY_COMMITTED") cleanupTotals.alreadyCommitted++;
              else if (cRes.action === "ALREADY_TERMINAL") cleanupTotals.alreadyTerminal++;
              else if (cRes.action.startsWith("SKIPPED_AMBIGUOUS")) cleanupTotals.skippedAmbiguous++;
              else cleanupTotals.failed++;
              if (cRes.action === "ALREADY_COMMITTED" && cRes.receipt) return;
            } catch {
              cleanupTotals.failed++;
            }
            throw err;
          }
        });

        const sliceSummary = sliceCollector.stop();
        for (let s = 0; s < sliceSummary.counts.succeeded; s++) globalCollector.recordSuccess(sliceSummary.latencyMs.p50);
        for (const [code, cnt] of Object.entries(sliceSummary.counts.byErrorCode)) {
          for (let f = 0; f < (cnt as number); f++) globalCollector.recordFailure(sliceSummary.latencyMs.p95, code);
        }

        const metrics = service.getMetricsSnapshot();
        const mem = process.memoryUsage();
        const curKms = { ...kms.stats };

        const [stateRows, reservedDepthRows] = await Promise.all([
          ctx.pool.query(`SELECT state, COUNT(*)::int AS cnt FROM witness_tickets GROUP BY state`),
          ctx.pool.query(
            `SELECT epoch_id, COUNT(*)::int AS cnt FROM witness_tickets WHERE state = 'RESERVED' GROUP BY epoch_id`,
          ),
        ]);
        const stateMap: Record<string, number> = {};
        for (const r of stateRows.rows) stateMap[r.state] = r.cnt;
        const reservedDepthByPartition: Record<string, number> = {};
        for (const r of reservedDepthRows.rows) reservedDepthByPartition[r.epoch_id] = r.cnt;

        const point = {
          minute: sliceIdx + 1,
          timestampIso: new Date().toISOString(),
          elapsedMs: Date.now() - startWall,
          scheduled,
          achievedRps: sliceSummary.achievedRps,
          latencyMs: sliceSummary.latencyMs,
          counts: sliceSummary.counts,
          pg40001Count: Number(sliceSummary.counts.byErrorCode["40001"] ?? 0),
          dbTicketStates: {
            RESERVED: stateMap.RESERVED ?? 0,
            COMMITTING_SIGNING_PENDING: stateMap.COMMITTING_SIGNING_PENDING ?? 0,
            COMMITTED: stateMap.COMMITTED ?? 0,
            RELEASED: stateMap.RELEASED ?? 0,
            QUARANTINED_BLOCKED: stateMap.QUARANTINED_BLOCKED ?? 0,
            QUARANTINED_UNCONFIRMED: stateMap.QUARANTINED_UNCONFIRMED ?? 0,
          },
          reservedDepthByPartition,
          perPartition: metrics.perPartition,
          sweeperFencedCount: metrics.sweeperFencedCount,
          fencing: metrics.fencing,
          predecessorWait: metrics.predecessorWait,
          lockContentionRetries: metrics.lockContentionRetries,
          kmsDelta: {
            signCalls: curKms.signCalls - prevKms.signCalls,
            throttlesInjected: curKms.throttlesInjected - prevKms.throttlesInjected,
            failuresInjected: curKms.failuresInjected - prevKms.failuresInjected,
            timeoutsTriggered: curKms.timeoutsTriggered - prevKms.timeoutsTriggered,
          },
          kmsCumulative: curKms,
          pgPool: {
            ...metrics.pgPool,
            maxActiveInSlice: sliceSummary.resources.pgPoolMaxActive,
            maxWaitingInSlice: sliceSummary.resources.pgPoolMaxWaiting,
          },
          resources: {
            peakCpuPct: sliceSummary.resources.peakCpuPct,
            rssBytes: mem.rss,
            heapUsedBytes: mem.heapUsed,
            maxEventLoopLagMs: sliceSummary.resources.maxEventLoopLagMs,
          },
          cleanupDelta: {
            attempts: cleanupTotals.attempts - prevCleanup.attempts,
            released: cleanupTotals.released - prevCleanup.released,
            alreadyCommitted: cleanupTotals.alreadyCommitted - prevCleanup.alreadyCommitted,
            alreadyTerminal: cleanupTotals.alreadyTerminal - prevCleanup.alreadyTerminal,
            skippedAmbiguous: cleanupTotals.skippedAmbiguous - prevCleanup.skippedAmbiguous,
            failed: cleanupTotals.failed - prevCleanup.failed,
          },
          cleanupCumulative: { ...cleanupTotals },
        };
        prevKms = curKms;
        prevCleanup = { ...cleanupTotals };

        timeseries.push(point);
        appendFileSync(tsPath, JSON.stringify(point) + "\n", "utf8");
        console.log(
          `[P6 B8] min=${point.minute}/${totalSlices} rps=${point.achievedRps} ok=${point.counts.succeeded}/${point.counts.total} resv=${point.dbTicketStates.RESERVED} pending=${point.dbTicketStates.COMMITTING_SIGNING_PENDING} qBlk=${point.dbTicketStates.QUARANTINED_BLOCKED} rssMB=${(mem.rss / 1048576).toFixed(1)} heapMB=${(mem.heapUsed / 1048576).toFixed(1)}`,
        );
      }

      const endIso = new Date().toISOString();
      const actualDurationMs = Date.now() - startWall;
      const summary = globalCollector.stop();
      const finalMetrics = service.getMetricsSnapshot();

      // Verify DB invariants directly before schema drop
      const [dupSeqRes, dupAuthRes, budgetInvRes, finalStatesRes] = await Promise.all([
        ctx.pool.query(
          `SELECT COUNT(*)::int AS cnt FROM (
             SELECT epoch_id, sequence_number FROM witness_receipts GROUP BY epoch_id, sequence_number HAVING COUNT(*) > 1
           ) t`,
        ),
        ctx.pool.query(
          `SELECT COUNT(*)::int AS cnt FROM (
             SELECT authorization_id FROM witness_receipts GROUP BY authorization_id HAVING COUNT(*) > 1
           ) t`,
        ),
        ctx.pool.query(
          `SELECT COUNT(*)::int AS cnt FROM witness_accumulators
           WHERE current_amount < 0 OR held_amount < 0 OR (current_amount + held_amount) > max_limit`,
        ),
        ctx.pool.query(`SELECT state, COUNT(*)::int AS cnt FROM witness_tickets GROUP BY state ORDER BY state`),
      ]);

      const totalReqs = timeseries.reduce((a, b) => a + b.counts.total, 0);
      const totalOk = timeseries.reduce((a, b) => a + b.counts.succeeded, 0);
      const total40001 = timeseries.reduce((a, b) => a + b.pg40001Count, 0);
      const firstRss = timeseries[0]?.resources?.rssBytes ?? summary.resources.rssStartBytes;
      const lastRss = timeseries[timeseries.length - 1]?.resources?.rssBytes ?? summary.resources.rssEndBytes;

      const invariants = {
        duplicateEpochSequenceReceipts: dupSeqRes.rows[0].cnt,
        duplicateAuthorizationReceipts: dupAuthRes.rows[0].cnt,
        budgetInvariantViolations: budgetInvRes.rows[0].cnt,
        finalTicketStates: finalStatesRes.rows,
      };

      const artifactPath = writeBenchmarkArtifact(
        "bench-p6-b8-soak.json",
        {
          benchmarkId: "B8",
          phase: "P6",
          pgVersion: ctx.pgVersion,
          startIso,
          endIso,
          actualDurationMs,
          workloadParams: { targetRps, durationMs, partitionCount: 16, throttleEveryN: 100, fail503EveryN: 500 },
          totalRequests: totalReqs,
          totalSucceeded: totalOk,
          totalFailed: totalReqs - totalOk,
          total40001,
          successRatePct: Number(((totalOk / Math.max(1, totalReqs)) * 100).toFixed(3)),
          rssGrowthBytes: lastRss - firstRss,
          resources: summary.resources,
          serviceMetrics: finalMetrics,
          cleanupTotals,
          kmsStats: kms.stats,
          invariants,
          timeseriesPath: tsPath,
          sliceCount: timeseries.length,
          passed: actualDurationMs >= 1_800_000 && totalOk / Math.max(1, totalReqs) >= 0.99 &&
            invariants.duplicateEpochSequenceReceipts === 0 &&
            invariants.duplicateAuthorizationReceipts === 0 &&
            invariants.budgetInvariantViolations === 0,
        },
        P6_EVIDENCE_DIR,
      );

      console.log(`P6 B8 artifact written: ${artifactPath}`);
      return { totalReqs, totalOk, actualDurationMs, invariants };
    } finally {
      client.close();
      await server.stop();
    }
  });

  console.log("P6 B8 teardownVerified=" + runOutcome.teardownVerified);
  if (!runOutcome.teardownVerified) process.exit(1);
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error("P6 soak failed:", err);
    process.exit(1);
  });
