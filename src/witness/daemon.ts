/**
 * Web3User Permission Lab - Stage 5I.67: Witness Service Daemon Entrypoint
 *
 * Initializes PostgreSQL storage, signer, GrpcWitnessServiceImpl, and mTLS gRPC server
 * (plus opt-in HTTP /healthz, /readyz, /metrics) with idempotent SIGTERM/SIGINT graceful drain.
 */

import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { PostgresWitnessStore } from "./postgres-store.js";
import { GrpcWitnessServiceImpl } from "./grpc-service.js";
import { startGrpcWitnessServer, type StartedGrpcWitnessServer } from "./grpc-server.js";
import {
  loadWitnessSignerConfigFromEnv,
  createWitnessSignerFromConfig,
  type WitnessSignerConfig,
} from "./signer-factory.js";
import type { WitnessSigner } from "./signing.js";

const { Pool } = pg;

export interface WitnessDaemonConfig {
  databaseUrl: string;
  pgPoolMax: number;
  grpcHost: string;
  grpcPort: number;
  healthHost: string;
  healthPort: number | undefined;
  healthCheckTimeoutMs: number;
  drainGraceMs: number;
  enablePolicyPartitioning: boolean;
  releaseCommitPreCheckConnBetweenPolls: boolean;
  enablePreTxAdmissionControl: boolean;
  skipDependencyCheck: boolean;
  disableLeaseSweeper: boolean;
  allowInsecureGrpc: boolean;
  caCert?: Buffer;
  serverCert?: Buffer;
  serverKey?: Buffer;
  signerConfig: WitnessSignerConfig;
}

export interface StartedWitnessDaemon {
  config: WitnessDaemonConfig;
  pool: pg.Pool;
  server: StartedGrpcWitnessServer;
  shutdown: (signal?: string) => Promise<void>;
}

function parseBool(val: string | undefined, defaultValue: boolean, name: string): boolean {
  if (val === undefined || val.trim() === "") return defaultValue;
  const lower = val.trim().toLowerCase();
  if (lower === "true" || lower === "1") return true;
  if (lower === "false" || lower === "0") return false;
  throw new Error(`Invalid boolean configuration for ${name}`);
}

function parsePort(val: string | undefined, defaultValue: number | undefined, name: string): number | undefined {
  if (val === undefined || val.trim() === "") return defaultValue;
  const parsed = Number(val.trim());
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`Invalid TCP port for ${name}: expected integer 0..65535`);
  }
  return parsed;
}

function parseNonNegInt(val: string | undefined, defaultValue: number, name: string): number {
  if (val === undefined || val.trim() === "") return defaultValue;
  const parsed = Number(val.trim());
  if (!Number.isInteger(parsed) || parsed < 0) {
    throw new Error(`Invalid non-negative integer for ${name}`);
  }
  return parsed;
}

/**
 * Loads and validates daemon configuration from environment variables.
 * Preserves production defaults: healthPort=undefined, E2=false, E3=false, retries=0.
 */
export function loadWitnessDaemonConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): WitnessDaemonConfig {
  const databaseUrl = env.DATABASE_URL?.trim();
  if (!databaseUrl || !/^postgres(ql)?:\/\//i.test(databaseUrl)) {
    throw new Error("Missing or invalid DATABASE_URL: expected postgres:// or postgresql:// URI");
  }

  const pgPoolMax = Math.max(1, parseNonNegInt(env.WITNESS_PG_POOL_MAX, 20, "WITNESS_PG_POOL_MAX"));
  const grpcHost = env.WITNESS_GRPC_HOST?.trim() || "127.0.0.1";
  const grpcPort = parsePort(env.WITNESS_GRPC_PORT, 50051, "WITNESS_GRPC_PORT")!;
  const healthHost = env.WITNESS_HEALTH_HOST?.trim() || grpcHost;
  // Preserve healthPort=undefined production default unless explicitly configured.
  const healthPort = parsePort(env.WITNESS_HEALTH_PORT, undefined, "WITNESS_HEALTH_PORT");
  const healthCheckTimeoutMs = Math.max(
    1,
    parseNonNegInt(env.WITNESS_HEALTH_CHECK_TIMEOUT_MS, 1500, "WITNESS_HEALTH_CHECK_TIMEOUT_MS"),
  );
  const drainGraceMs = parseNonNegInt(env.WITNESS_DRAIN_GRACE_MS, 2000, "WITNESS_DRAIN_GRACE_MS");

  const enablePolicyPartitioning = parseBool(
    env.WITNESS_ENABLE_POLICY_PARTITIONING,
    true,
    "WITNESS_ENABLE_POLICY_PARTITIONING",
  );
  const releaseCommitPreCheckConnBetweenPolls = parseBool(
    env.WITNESS_E2_RELEASE_COMMIT_PRECHECK_CONN,
    false,
    "WITNESS_E2_RELEASE_COMMIT_PRECHECK_CONN",
  );
  const enablePreTxAdmissionControl = parseBool(
    env.WITNESS_E3_ENABLE_PRE_TX_ADMISSION,
    false,
    "WITNESS_E3_ENABLE_PRE_TX_ADMISSION",
  );
  const skipDependencyCheck = parseBool(
    env.WITNESS_SKIP_DEPENDENCY_CHECK,
    false,
    "WITNESS_SKIP_DEPENDENCY_CHECK",
  );
  const disableLeaseSweeper = parseBool(
    env.WITNESS_DISABLE_LEASE_SWEEPER,
    false,
    "WITNESS_DISABLE_LEASE_SWEEPER",
  );

  const caPath = env.WITNESS_TLS_CA_CERT_FILE?.trim();
  const certPath = env.WITNESS_TLS_SERVER_CERT_FILE?.trim();
  const keyPath = env.WITNESS_TLS_SERVER_KEY_FILE?.trim();
  const hasAnyTls = Boolean(caPath || certPath || keyPath);
  const allowInsecureGrpc = parseBool(
    env.WITNESS_ALLOW_INSECURE_GRPC,
    false,
    "WITNESS_ALLOW_INSECURE_GRPC",
  );

  let caCert: Buffer | undefined;
  let serverCert: Buffer | undefined;
  let serverKey: Buffer | undefined;

  if (hasAnyTls) {
    if (!caPath || !certPath || !keyPath) {
      throw new Error(
        "Incomplete TLS configuration: WITNESS_TLS_CA_CERT_FILE, WITNESS_TLS_SERVER_CERT_FILE, and WITNESS_TLS_SERVER_KEY_FILE must all be set together",
      );
    }
    caCert = readFileSync(caPath);
    serverCert = readFileSync(certPath);
    serverKey = readFileSync(keyPath);
  } else {
    const isProd = env.NODE_ENV === "production";
    if (isProd || !allowInsecureGrpc) {
      throw new Error(
        "TLS certificates are required (set WITNESS_TLS_*_FILE, or WITNESS_ALLOW_INSECURE_GRPC=true in non-production only)",
      );
    }
  }

  const signerConfig = loadWitnessSignerConfigFromEnv(env);

  return {
    databaseUrl,
    pgPoolMax,
    grpcHost,
    grpcPort,
    healthHost,
    healthPort,
    healthCheckTimeoutMs,
    drainGraceMs,
    enablePolicyPartitioning,
    releaseCommitPreCheckConnBetweenPolls,
    enablePreTxAdmissionControl,
    skipDependencyCheck,
    disableLeaseSweeper,
    allowInsecureGrpc,
    caCert,
    serverCert,
    serverKey,
    signerConfig,
  };
}

export interface StartWitnessDaemonDeps {
  createPool?: (cfg: WitnessDaemonConfig) => pg.Pool;
  createSigner?: (cfg: WitnessSignerConfig) => WitnessSigner;
  startServer?: typeof startGrpcWitnessServer;
}

/**
 * Starts the Witness daemon and cleans up partially initialized resources on startup failure.
 */
export async function startWitnessDaemon(
  config: WitnessDaemonConfig,
  deps?: StartWitnessDaemonDeps,
): Promise<StartedWitnessDaemon> {
  const pool = deps?.createPool
    ? deps.createPool(config)
    : new Pool({ connectionString: config.databaseUrl, max: config.pgPoolMax });

  // Prevent unhandled EventEmitter crashes when Postgres drops idle connections.
  pool.on("error", (err) => {
    console.error("[witness-daemon] PostgreSQL pool idle error:", err?.message ?? String(err));
  });

  let signer: WitnessSigner | null = null;
  let server: StartedGrpcWitnessServer | null = null;

  try {
    const store = new PostgresWitnessStore({ pool, epochId: "witness-bootstrap" });
    await store.initializeSchema();

    signer = deps?.createSigner
      ? deps.createSigner(config.signerConfig)
      : createWitnessSignerFromConfig(config.signerConfig);

    const serviceImpl = new GrpcWitnessServiceImpl({
      pool,
      signer,
      enablePolicyPartitioning: config.enablePolicyPartitioning,
      releaseCommitPreCheckConnBetweenPolls: config.releaseCommitPreCheckConnBetweenPolls,
      enablePreTxAdmissionControl: config.enablePreTxAdmissionControl,
    });

    const startFn = deps?.startServer ?? startGrpcWitnessServer;
    server = await startFn({
      serviceImpl,
      caCert: config.caCert,
      serverCert: config.serverCert,
      serverKey: config.serverKey,
      host: config.grpcHost,
      port: config.grpcPort,
      healthHost: config.healthHost,
      healthPort: config.healthPort,
      healthCheckTimeoutMs: config.healthCheckTimeoutMs,
      drainGraceMs: config.drainGraceMs,
      skipDependencyCheck: config.skipDependencyCheck,
      disableLeaseSweeper: config.disableLeaseSweeper,
    });

    console.log(
      JSON.stringify({
        event: "witness_daemon_started",
        grpcPort: server.port,
        healthPort: server.healthPort ?? null,
        signerProvider: config.signerConfig.provider,
        tlsEnabled: Boolean(config.caCert && config.serverCert && config.serverKey),
      }),
    );

    let shutdownPromise: Promise<void> | null = null;
    const shutdown = (signal = "MANUAL"): Promise<void> => {
      if (shutdownPromise) return shutdownPromise;
      shutdownPromise = (async () => {
        console.log(JSON.stringify({ event: "witness_daemon_stopping", signal }));
        // Drain gRPC & HTTP servers and close signer/workers before closing caller-owned pg.Pool.
        await server!.stop();
        await pool.end();
        console.log(JSON.stringify({ event: "witness_daemon_stopped", signal }));
      })();
      return shutdownPromise;
    };

    return { config, pool, server, shutdown };
  } catch (err) {
    if (server) {
      await server.stop().catch(() => {});
    } else if (signer && typeof signer.close === "function") {
      await signer.close().catch(() => {});
    }
    await pool.end().catch(() => {});
    throw err;
  }
}

export async function runWitnessDaemonCli(
  env: NodeJS.ProcessEnv = process.env,
  onExit: (code: number) => void = (code) => process.exit(code),
): Promise<void> {
  const cfg = loadWitnessDaemonConfigFromEnv(env);
  const daemon = await startWitnessDaemon(cfg);

  const handleSignal = (sig: string) => {
    void daemon
      .shutdown(sig)
      .then(() => onExit(0))
      .catch((err) => {
        console.error("[witness-daemon] Shutdown failed:", err?.message ?? String(err));
        onExit(1);
      });
  };

  process.on("SIGTERM", () => handleSignal("SIGTERM"));
  process.on("SIGINT", () => handleSignal("SIGINT"));
}

const isMainModule = (): boolean => {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
};

if (isMainModule()) {
  runWitnessDaemonCli().catch((err) => {
    console.error("[witness-daemon] Startup failed:", err?.message ?? String(err));
    process.exit(1);
  });
}
