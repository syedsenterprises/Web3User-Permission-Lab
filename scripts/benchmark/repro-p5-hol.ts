/**
 * Web3User BLK-03 Stage 5I.16 (P5)
 * Reduced reproduction of P4 B8 cascading HOL collapse and RESERVED-ticket accumulation.
 */
import { randomUUID } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import {
  withIsolatedBenchmarkDb,
  MockAwsKmsSimulator,
  BenchmarkMetricsCollector,
} from "./harness-core.js";
import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { RevocationRegistry } from "../../src/witness/auth.js";

const P5_EVIDENCE_DIR =
  "C:/Users/syeds/.gemini/antigravity/brain/66c5769e-69dd-4b5a-9bab-658a933e05d0/scratch/benchmarks-p5";

function getWindowStart(offsetDays = 0): number {
  const now = Math.floor(Date.now() / 1000);
  return now - (now % 86400) + offsetDays * 86400;
}

async function runRepro(label: string) {
  mkdirSync(P5_EVIDENCE_DIR, { recursive: true });
  return withIsolatedBenchmarkDb(`p5-repro-${label}`, async (ctx) => {
    const kms = new MockAwsKmsSimulator({ fixedDelayMs: 5, throttleEveryN: 15, fail503EveryN: 40 });
    const certs = generateTestCertificates();
    const signer = new AwsKmsWitnessSigner(
      { provider: "aws", witnessId: `wit-p5-${label}`, keyId: "k", region: "ap-south-1", useFipsEndpoint: false },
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

    const collector = new BenchmarkMetricsCollector();
    try {
      collector.start(ctx.pool);

      // 1. Seed controlled commit failure on partition 0 (reserve succeeds, commit fails/abandons)
      const seedAuth = `seed-fail-${randomUUID()}`;
      const seedRes = await client.reserveTicket({
        authorizationId: seedAuth,
        bindingDigest: "sha256:" + "a".repeat(64),
        policyId: "p5-repro-part-0",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: getWindowStart(10), requestedAmount: "10", maxCumulativeAmount: "1000000" }],
        idempotencyKey: `res-${seedAuth}`,
      });
      // Inject KMS 500 on commit
      kms.behavior.hangNextSign = true;
      try {
        await client.commitTicket({
          ticketId: seedRes.ticketId!,
          authorizationId: seedAuth,
          bindingDigest: "sha256:" + "a".repeat(64),
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-${seedAuth}`,
        });
      } catch {
        // Expected controlled commit failure
      }

      // 2. Run 15s mixed load at 25 RPS across 4 partitions (including p5-repro-part-0)
      const targetRps = 25;
      const durationMs = 15_000;
      const intervalMs = 1000 / targetRps;
      const tStart = performance.now();
      const tasks: Promise<void>[] = [];
      let idx = 0;
      while (performance.now() - tStart < durationMs) {
        const i = idx++;
        const part = i % 4;
        const t0 = performance.now();
        const p = (async () => {
          const authId = `auth-${randomUUID()}`;
          const digest = "sha256:" + "a".repeat(64);
          const pol = `p5-repro-part-${part}`;
          const win = getWindowStart(10 + part);
          const r = await client.reserveTicket({
            authorizationId: authId,
            bindingDigest: digest,
            policyId: pol,
            policyRevision: 1,
            budgetWindows: [{ windowType: "DAILY", windowStart: win, requestedAmount: "10", maxCumulativeAmount: "100000000" }],
            idempotencyKey: `res-${authId}`,
          });
          if (r.decision !== "ALLOW" || !r.ticketId) throw new Error(`DENY:${r.reasons.join(",")}`);
          try {
            const c = await client.commitTicket({
              ticketId: r.ticketId,
              authorizationId: authId,
              bindingDigest: digest,
              localCommittedAtSeconds: Math.floor(Date.now() / 1000),
              idempotencyKey: `com-${authId}`,
            });
            if (c.decision !== "ALLOW") throw new Error(`COMMIT_DENY:${c.reasons.join(",")}`);
          } catch (commitErr) {
            // If client exposes safe cleanup, P5 will clean up definitively uncommitted reservations
            if (typeof (client as any).cleanupAbandonedReservation === "function") {
              await (client as any).cleanupAbandonedReservation({
                ticketId: r.ticketId,
                authorizationId: authId,
                bindingDigest: digest,
                reason: "repro_commit_failed",
              });
            }
            throw commitErr;
          }
        })()
          .then(() => collector.recordSuccess(performance.now() - t0))
          .catch((e: any) => collector.recordFailure(performance.now() - t0, e?.code ?? e?.message ?? "ERR"));
        tasks.push(p);
        const nextAt = tStart + idx * intervalMs;
        const wait = nextAt - performance.now();
        if (wait > 0) await new Promise((r) => setTimeout(r, wait));
      }
      await Promise.all(tasks);

      const summary = collector.stop();
      const metrics = service.getMetricsSnapshot();
      const stateCounts = await ctx.pool.query(
        `SELECT state, COUNT(*)::int AS cnt FROM witness_tickets GROUP BY state ORDER BY state`,
      );
      const result = {
        label,
        durationMs,
        summary,
        serviceMetrics: metrics,
        ticketStates: stateCounts.rows,
        kmsStats: kms.stats,
      };
      writeFileSync(`${P5_EVIDENCE_DIR}/repro-${label}.json`, JSON.stringify(result, null, 2), "utf8");
      console.log(`[Repro ${label}] ok=${summary.counts.succeeded}/${summary.counts.total} states=${JSON.stringify(stateCounts.rows)} predTimeouts=${metrics.predecessorWait.timeouts} sweeperFenced=${metrics.sweeperFencedCount}`);
      return result;
    } finally {
      client.close();
      await server.stop();
    }
  });
}

const label = process.argv[2] || "before";
runRepro(label)
  .then(() => process.exit(0))
  .catch((e) => {
    console.error(e);
    process.exit(1);
  });
