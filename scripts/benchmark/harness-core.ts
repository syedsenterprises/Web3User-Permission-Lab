/**
 * Web3User Permission Lab - BLK-03 Stage 5I.10B
 * Isolated Local Benchmark Harness Core
 *
 * Enforces strict loopback-only execution, zero live AWS/GCP egress,
 * dedicated disposable PostgreSQL database per run, high-resolution latency
 * percentiles, resource/pool sampling, and reproducible JSON evidence output.
 */

import { execSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { join } from "node:path";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { computeKeyFingerprint, ED25519_SPKI_HEADER } from "../../src/witness/cloud-kms-signer.js";

export const EVIDENCE_DIR =
  "C:/Users/syeds/.gemini/antigravity/brain/66c5769e-69dd-4b5a-9bab-658a933e05d0/scratch/benchmarks";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1"]);

let egressGuardInstalled = false;
export const blockedExternalAttempts: string[] = [];

/**
 * Installs a process-wide TCP connect guard refusing any non-loopback network egress.
 */
export function installLoopbackEgressGuard(): void {
  if (egressGuardInstalled) return;
  egressGuardInstalled = true;

  const origConnect = net.Socket.prototype.connect as (...args: any[]) => any;
  (net.Socket.prototype as any).connect = function (...args: any[]) {
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    let host: string | undefined;
    if (typeof first === "object" && first !== null) {
      host = first.host || first.path;
      // Unix domain / named pipe paths are local
      if (first.path && !first.host) {
        return origConnect.apply(this, args);
      }
    } else if (typeof args[1] === "string") {
      host = args[1];
    } else if (typeof first === "string") {
      // Named pipe or socket path
      return origConnect.apply(this, args);
    }

    if (host && !LOOPBACK_HOSTS.has(host)) {
      const msg = `EGRESS_BLOCKED: Refused non-loopback TCP connection to '${host}' during local benchmark`;
      blockedExternalAttempts.push(msg);
      throw new Error(msg);
    }
    return origConnect.apply(this, args);
  };
}

export function assertLocalIsolation(): void {
  if (process.env.NODE_ENV === "production") {
    throw new Error("REFUSED: Local benchmark harness cannot run when NODE_ENV=production");
  }
  if (process.env.WEB3USER_KMS_LIVE_TEST === "1") {
    throw new Error("REFUSED: WEB3USER_KMS_LIVE_TEST=1 is prohibited in Stage 5I.10B local benchmarks");
  }
  const pgHost = (process.env.PGHOST || "127.0.0.1").trim();
  if (!LOOPBACK_HOSTS.has(pgHost)) {
    throw new Error(`REFUSED: PGHOST '${pgHost}' is not loopback`);
  }
  installLoopbackEgressGuard();
}

export interface IsolatedDbContext {
  dbName: string;
  pool: pg.Pool;
  store: PostgresWitnessStore;
  pgVersion: string;
}

export async function withIsolatedBenchmarkDb<T>(
  runLabel: string,
  fn: (ctx: IsolatedDbContext) => Promise<T>,
): Promise<{ result: T; teardownVerified: boolean }> {
  assertLocalIsolation();

  const safeLabel = runLabel.replace(/[^a-z0-9_]/gi, "_").toLowerCase();
  const dbName = `blk03_bench_${safeLabel}_${randomUUID().slice(0, 8)}`;
  const host = process.env.PGHOST || "127.0.0.1";
  const port = Number(process.env.PGPORT || 5432);
  const user = process.env.PGUSER || "postgres";
  const password = process.env.PGPASSWORD || "postgres";

  const adminPool = new pg.Pool({ host, port, user, password, database: "postgres", max: 2 });
  let benchPool: pg.Pool | null = null;
  let store: PostgresWitnessStore | null = null;
  let teardownVerified = false;

  try {
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    benchPool = new pg.Pool({ host, port, user, password, database: dbName, max: Number(process.env.P7_BENCH_PG_POOL_MAX || 30) });
    const idCheck = await benchPool.query(`SELECT current_database() AS db, version() AS ver`);
    if (idCheck.rows[0].db !== dbName) {
      throw new Error(`DB isolation check failed: expected ${dbName}, got ${idCheck.rows[0].db}`);
    }
    const pgVersion = String(idCheck.rows[0].ver).split(",")[0];

    store = new PostgresWitnessStore({ pool: benchPool, epochId: `epoch-${safeLabel}-1` });
    await store.initializeSchema();
    await store.registerEpoch(`epoch-${safeLabel}-1`, 1);

    const result = await fn({ dbName, pool: benchPool, store, pgVersion });
    return { result, teardownVerified: true };
  } finally {
    try {
      if (store) await store.close();
    } catch {}
    try {
      if (benchPool) await benchPool.end();
    } catch {}
    try {
      await adminPool.query(
        `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
        [dbName],
      );
      await adminPool.query(`DROP DATABASE IF EXISTS "${dbName}"`);
      const check = await adminPool.query(`SELECT 1 FROM pg_database WHERE datname = $1`, [dbName]);
      teardownVerified = check.rowCount === 0;
    } finally {
      await adminPool.end();
    }
  }
}

export interface MockKmsStats {
  getPublicKeyCalls: number;
  signCalls: number;
  throttlesInjected: number;
  failuresInjected: number;
  timeoutsTriggered: number;
}

export interface MockKmsBehavior {
  fixedDelayMs?: number;
  throttleEveryN?: number;
  fail503EveryN?: number;
  hangNextSign?: boolean;
  onSignCalled?: (callIndex: number) => Promise<void> | void;
}

export class MockAwsKmsSimulator {
  readonly keyPair = generateKeyPairSync("ed25519");
  readonly spkiDer: Buffer;
  readonly fingerprint: string;
  readonly stats: MockKmsStats = {
    getPublicKeyCalls: 0,
    signCalls: 0,
    throttlesInjected: 0,
    failuresInjected: 0,
    timeoutsTriggered: 0,
  };
  behavior: MockKmsBehavior;

  constructor(behavior: MockKmsBehavior = {}) {
    this.behavior = behavior;
    const rawPub = this.keyPair.publicKey.export({ type: "spki", format: "der" }) as Buffer;
    // Node exports 44-byte SPKI for Ed25519
    if (rawPub.length !== 44 || !rawPub.subarray(0, 12).equals(ED25519_SPKI_HEADER)) {
      throw new Error("Unexpected Ed25519 SPKI export");
    }
    this.spkiDer = rawPub;
    this.fingerprint = computeKeyFingerprint(rawPub.subarray(12));
  }

  createClient(): any {
    return {
      send: async (cmd: any, opts?: { abortSignal?: AbortSignal }) => {
        if (cmd.constructor.name === "GetPublicKeyCommand") {
          this.stats.getPublicKeyCalls++;
          return {
            KeySpec: "ECC_NIST_EDWARDS25519",
            PublicKey: new Uint8Array(this.spkiDer),
          };
        }
        if (cmd.constructor.name === "SignCommand") {
          this.stats.signCalls++;
          const idx = this.stats.signCalls;

          if (this.behavior.onSignCalled) {
            await this.behavior.onSignCalled(idx);
          }

          if (this.behavior.hangNextSign) {
            this.behavior.hangNextSign = false;
            await new Promise((_resolve, reject) => {
              opts?.abortSignal?.addEventListener("abort", () => {
                this.stats.timeoutsTriggered++;
                const err: any = new Error("Simulated KMS timeout");
                err.name = "AbortError";
                reject(err);
              });
            });
          }

          if (this.behavior.fixedDelayMs && this.behavior.fixedDelayMs > 0) {
            await new Promise((r) => setTimeout(r, this.behavior.fixedDelayMs));
          }

          if (this.behavior.throttleEveryN && idx % this.behavior.throttleEveryN === 0) {
            this.stats.throttlesInjected++;
            const err: any = new Error("Rate exceeded (mock)");
            err.name = "ThrottlingException";
            err.$metadata = { httpStatusCode: 400 };
            throw err;
          }

          if (this.behavior.fail503EveryN && idx % this.behavior.fail503EveryN === 0) {
            this.stats.failuresInjected++;
            const err: any = new Error("Service unavailable (mock)");
            err.name = "KMSInternalException";
            err.$metadata = { httpStatusCode: 500 };
            throw err;
          }

          const sig = sign(null, Buffer.from(cmd.input.Message), this.keyPair.privateKey);
          return { Signature: new Uint8Array(sig) };
        }
        throw new Error(`Unsupported command: ${cmd.constructor.name}`);
      },
      destroy: () => {},
    };
  }
}

export class BenchmarkMetricsCollector {
  private latenciesMs: number[] = [];
  private succeeded = 0;
  private failed = 0;
  private byErrorCode: Record<string, number> = {};
  private droppedSamples = 0;
  private rssSamples: number[] = [];
  private maxHeapUsedBytes = 0;
  private maxPoolActive = 0;
  private maxPoolWaiting = 0;
  private peakCpuPct = 0;
  private maxEventLoopLagMs = 0;
  private timer: NodeJS.Timeout | null = null;
  private elMonitor = monitorEventLoopDelay({ resolution: 10 });
  private lastCpu = process.cpuUsage();
  private lastSampleTime = process.hrtime.bigint();
  private startNs = 0n;
  private endNs = 0n;

  start(pool?: pg.Pool): void {
    this.startNs = process.hrtime.bigint();
    this.lastCpu = process.cpuUsage();
    this.lastSampleTime = this.startNs;
    this.elMonitor.enable();

    this.timer = setInterval(() => {
      const now = process.hrtime.bigint();
      const mem = process.memoryUsage();
      this.rssSamples.push(mem.rss);
      if (mem.heapUsed > this.maxHeapUsedBytes) this.maxHeapUsedBytes = mem.heapUsed;

      const cpu = process.cpuUsage(this.lastCpu);
      const elapsedUs = Number(now - this.lastSampleTime) / 1000;
      if (elapsedUs > 0) {
        const pct = ((cpu.user + cpu.system) / elapsedUs) * 100;
        if (pct > this.peakCpuPct) this.peakCpuPct = pct;
      }
      this.lastCpu = process.cpuUsage();
      this.lastSampleTime = now;

      const lagMs = this.elMonitor.max / 1e6;
      if (Number.isFinite(lagMs) && lagMs > this.maxEventLoopLagMs) {
        this.maxEventLoopLagMs = lagMs;
      }
      this.elMonitor.reset();

      if (pool) {
        const active = pool.totalCount - pool.idleCount;
        if (active > this.maxPoolActive) this.maxPoolActive = active;
        if (pool.waitingCount > this.maxPoolWaiting) this.maxPoolWaiting = pool.waitingCount;
      }
    }, 200);
  }

  recordSuccess(latencyMs: number): void {
    if (!Number.isFinite(latencyMs) || latencyMs < 0) {
      this.droppedSamples++;
      return;
    }
    this.latenciesMs.push(latencyMs);
    this.succeeded++;
  }

  recordFailure(latencyMs: number, codeKey: string): void {
    if (Number.isFinite(latencyMs) && latencyMs >= 0) {
      this.latenciesMs.push(latencyMs);
    } else {
      this.droppedSamples++;
    }
    this.failed++;
    this.byErrorCode[codeKey] = (this.byErrorCode[codeKey] ?? 0) + 1;
  }

  stop(): {
    durationMs: number;
    achievedRps: number;
    latencyMs: { p50: number; p95: number; p99: number; min: number; max: number; mean: number };
    counts: { total: number; succeeded: number; failed: number; byErrorCode: Record<string, number> };
    resources: {
      peakRssBytes: number;
      rssStartBytes: number;
      rssEndBytes: number;
      maxHeapUsedBytes: number;
      peakCpuPct: number;
      maxEventLoopLagMs: number;
      pgPoolMaxActive: number;
      pgPoolMaxWaiting: number;
    };
    droppedSamples: number;
  } {
    this.endNs = process.hrtime.bigint();
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.elMonitor.disable();

    const memNow = process.memoryUsage();
    if (this.rssSamples.length === 0) this.rssSamples.push(memNow.rss);
    if (memNow.heapUsed > this.maxHeapUsedBytes) this.maxHeapUsedBytes = memNow.heapUsed;

    const durationMs = Math.max(1, Number(this.endNs - this.startNs) / 1e6);
    const total = this.succeeded + this.failed;
    const achievedRps = (total / durationMs) * 1000;

    const sorted = [...this.latenciesMs].sort((a, b) => a - b);
    const pct = (p: number) => {
      if (sorted.length === 0) return 0;
      const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
      return Number(sorted[idx].toFixed(3));
    };
    const sum = sorted.reduce((a, b) => a + b, 0);

    return {
      durationMs: Number(durationMs.toFixed(2)),
      achievedRps: Number(achievedRps.toFixed(2)),
      latencyMs: {
        p50: pct(50),
        p95: pct(95),
        p99: pct(99),
        min: sorted.length ? Number(sorted[0].toFixed(3)) : 0,
        max: sorted.length ? Number(sorted[sorted.length - 1].toFixed(3)) : 0,
        mean: sorted.length ? Number((sum / sorted.length).toFixed(3)) : 0,
      },
      counts: { total, succeeded: this.succeeded, failed: this.failed, byErrorCode: this.byErrorCode },
      resources: {
        peakRssBytes: Math.max(...this.rssSamples),
        rssStartBytes: this.rssSamples[0],
        rssEndBytes: this.rssSamples[this.rssSamples.length - 1],
        maxHeapUsedBytes: this.maxHeapUsedBytes,
        peakCpuPct: Number(this.peakCpuPct.toFixed(2)),
        maxEventLoopLagMs: Number(this.maxEventLoopLagMs.toFixed(2)),
        pgPoolMaxActive: this.maxPoolActive,
        pgPoolMaxWaiting: this.maxPoolWaiting,
      },
      droppedSamples: this.droppedSamples,
    };
  }
}

export function getGitHead(): string {
  try {
    return execSync("git rev-parse HEAD", { encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

export function writeBenchmarkArtifact(
  filename: string,
  payload: Record<string, unknown>,
  outDir = EVIDENCE_DIR,
): string {
  mkdirSync(outDir, { recursive: true });
  const outPath = join(outDir, filename);
  writeFileSync(
    outPath,
    JSON.stringify(
      {
        system: {
          timestampIso: new Date().toISOString(),
          gitHead: getGitHead(),
          nodeVersion: process.version,
          cpuCount: os.cpus().length,
          totalMemBytes: os.totalmem(),
          kmsMode: "SYNTHETIC_MOCK_ONLY",
          blockedExternalAttempts: [...blockedExternalAttempts],
        },
        ...payload,
      },
      null,
      2,
    ),
    "utf8",
  );
  return outPath;
}
