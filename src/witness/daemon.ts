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
import { EtcdClientAdapter, type IEtcdClientAdapter } from "./etcd-client-adapter.js";
import { PostgresConsensusStore, type ConsensusSnapshotLoader } from "./consensus-store.js";
import type { BootstrapTrustedKeyEntry } from "./state-machine-types.js";
import { EtcdConsensusLogWriter, CrossStoreRecoveryCoordinator } from "./cross-store-recovery.js";
import { ConsensusCoordinator } from "./consensus-coordinator.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
  S3SnapshotStorageBackend,
} from "./snapshot-manager.js";
import {
  PosixExternalCheckpointProvider,
  validateOperatorTrustedKeys,
  type EpochTrustBundle,
  type ExternalCheckpointProvider,
  type OperatorTrustedKeyEntry,
  type SignedInitialGenesisAuthorizationV1,
} from "./snapshot-manifest.js";
import { AwsS3ObjectStorageAdapter } from "./aws-s3-adapter.js";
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
  consensusMode?: "pg-only" | "etcd-consensus";
  clusterId?: string;
  epochId?: string;
  etcdEndpoints?: string[];
  etcdConsensusLeaseTtlSeconds?: number;
  bootstrapTrustedKeys?: ReadonlyArray<BootstrapTrustedKeyEntry>;
  epochTrustBundle?: EpochTrustBundle;
  checkpointFileDir?: string;
  strictExternalMonotonicity?: boolean;
  requireMultiWriterCheckpointCas?: boolean;
  requireEtcdClusterId?: boolean;
  operatorTrustedKeys?: ReadonlyArray<OperatorTrustedKeyEntry>;
  initialGenesisAuthorization?: SignedInitialGenesisAuthorizationV1;
  installRecoveryFences?: boolean;
  revokedKeyFingerprints?: ReadonlyArray<string>;
  etcdTls?: {
    caCert: Buffer;
    clientCert: Buffer;
    clientKey: Buffer;
    serverNameOverride?: string;
  };
  snapshotConfig?:
    | { backend: "posix_fs"; dir: string; workerId?: string }
    | {
        backend: "s3";
        bucket: string;
        region: string;
        keyPrefix?: string;
        endpoint?: string;
        forcePathStyle?: boolean;
        workerId?: string;
      };
}

export interface StartedWitnessDaemon {
  config: WitnessDaemonConfig;
  pool: pg.Pool;
  server: StartedGrpcWitnessServer;
  consensusCoordinator?: ConsensusCoordinator;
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

function readRequiredPemFile(filePath: string, envVarName: string): Buffer {
  let content: Buffer;
  try {
    content = readFileSync(filePath);
  } catch (err) {
    throw new Error(
      `Failed to read ${envVarName} at '${filePath}': ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (content.byteLength === 0 || !content.toString("utf8").includes("-----BEGIN ")) {
    throw new Error(`Invalid PEM material in ${envVarName}: file is empty or missing PEM header`);
  }
  return content;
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

  const rawConsensusMode = env.WITNESS_CONSENSUS_MODE?.trim() || "pg-only";
  if (rawConsensusMode !== "pg-only" && rawConsensusMode !== "etcd-consensus") {
    throw new Error(
      `Invalid WITNESS_CONSENSUS_MODE=${rawConsensusMode}; expected 'pg-only' or 'etcd-consensus'`,
    );
  }
  const consensusMode: "pg-only" | "etcd-consensus" = rawConsensusMode;
  if (env.WITNESS_CLUSTER_ID !== undefined && env.WITNESS_CLUSTER_ID.trim().length === 0) {
    throw new Error("WITNESS_CLUSTER_ID cannot be empty when set");
  }
  if (env.WITNESS_EPOCH_ID !== undefined && env.WITNESS_EPOCH_ID.trim().length === 0) {
    throw new Error("WITNESS_EPOCH_ID cannot be empty when set");
  }
  const clusterId = env.WITNESS_CLUSTER_ID?.trim() || "default-cluster";
  const epochId = env.WITNESS_EPOCH_ID?.trim() || "epoch-1";
  const etcdEndpoints = (env.WITNESS_ETCD_ENDPOINTS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (consensusMode === "etcd-consensus" && etcdEndpoints.length === 0) {
    throw new Error(
      "WITNESS_ETCD_ENDPOINTS must be set when WITNESS_CONSENSUS_MODE=etcd-consensus",
    );
  }
  const rawLeaseTtl = env.WITNESS_ETCD_CONSENSUS_LEASE_TTL_SECONDS?.trim();
  const parsedLeaseTtl = rawLeaseTtl ? Number(rawLeaseTtl) : 30;
  if (!Number.isFinite(parsedLeaseTtl) || parsedLeaseTtl <= 0) {
    throw new Error(
      `Invalid WITNESS_ETCD_CONSENSUS_LEASE_TTL_SECONDS=${rawLeaseTtl ?? ""}`,
    );
  }
  const etcdConsensusLeaseTtlSeconds = Math.max(30, Math.floor(parsedLeaseTtl));

  let bootstrapTrustedKeys: ReadonlyArray<BootstrapTrustedKeyEntry> | undefined;
  const rawBootstrapKeys = env.WITNESS_BOOTSTRAP_TRUSTED_KEYS_JSON?.trim();
  if (rawBootstrapKeys) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBootstrapKeys);
    } catch {
      throw new Error("Invalid WITNESS_BOOTSTRAP_TRUSTED_KEYS_JSON: must be valid JSON array");
    }
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error("Invalid WITNESS_BOOTSTRAP_TRUSTED_KEYS_JSON: must be a non-empty array");
    }
    bootstrapTrustedKeys = parsed as BootstrapTrustedKeyEntry[];
  }

  const etcdCaPath = env.WITNESS_ETCD_TLS_CA_CERT_FILE?.trim();
  const etcdCertPath = env.WITNESS_ETCD_TLS_CLIENT_CERT_FILE?.trim();
  const etcdKeyPath = env.WITNESS_ETCD_TLS_CLIENT_KEY_FILE?.trim();
  const etcdServerNameOverride = env.WITNESS_ETCD_TLS_SERVER_NAME_OVERRIDE?.trim() || undefined;
  const hasAnyEtcdTls = Boolean(etcdCaPath || etcdCertPath || etcdKeyPath);

  let etcdTls: WitnessDaemonConfig["etcdTls"];
  if (hasAnyEtcdTls) {
    if (!etcdCaPath || !etcdCertPath || !etcdKeyPath) {
      throw new Error(
        "Incomplete etcd mTLS configuration: WITNESS_ETCD_TLS_CA_CERT_FILE, WITNESS_ETCD_TLS_CLIENT_CERT_FILE, and WITNESS_ETCD_TLS_CLIENT_KEY_FILE must all be set together",
      );
    }
    etcdTls = {
      caCert: readRequiredPemFile(etcdCaPath, "WITNESS_ETCD_TLS_CA_CERT_FILE"),
      clientCert: readRequiredPemFile(etcdCertPath, "WITNESS_ETCD_TLS_CLIENT_CERT_FILE"),
      clientKey: readRequiredPemFile(etcdKeyPath, "WITNESS_ETCD_TLS_CLIENT_KEY_FILE"),
      serverNameOverride: etcdServerNameOverride,
    };
  } else if (etcdServerNameOverride) {
    throw new Error(
      "WITNESS_ETCD_TLS_SERVER_NAME_OVERRIDE requires WITNESS_ETCD_TLS_CA_CERT_FILE, WITNESS_ETCD_TLS_CLIENT_CERT_FILE, and WITNESS_ETCD_TLS_CLIENT_KEY_FILE",
    );
  }

  const rawSnapshotBackend = env.WITNESS_SNAPSHOT_BACKEND?.trim().toLowerCase();
  const snapshotPosixDir = env.WITNESS_SNAPSHOT_POSIX_DIR?.trim();
  const snapshotS3Bucket = env.WITNESS_SNAPSHOT_S3_BUCKET?.trim();
  const snapshotWorkerId = env.WITNESS_SNAPSHOT_WORKER_ID?.trim() || undefined;
  let snapshotConfig: WitnessDaemonConfig["snapshotConfig"];

  if (rawSnapshotBackend) {
    if (rawSnapshotBackend === "posix_fs") {
      if (!snapshotPosixDir) {
        throw new Error("WITNESS_SNAPSHOT_POSIX_DIR is required when WITNESS_SNAPSHOT_BACKEND=posix_fs");
      }
      snapshotConfig = {
        backend: "posix_fs",
        dir: snapshotPosixDir,
        workerId: snapshotWorkerId,
      };
    } else if (rawSnapshotBackend === "s3") {
      const region = env.WITNESS_SNAPSHOT_S3_REGION?.trim();
      if (!snapshotS3Bucket || !region) {
        throw new Error(
          "WITNESS_SNAPSHOT_S3_BUCKET and WITNESS_SNAPSHOT_S3_REGION are required when WITNESS_SNAPSHOT_BACKEND=s3",
        );
      }
      const forcePathStyle = parseBool(
        env.WITNESS_SNAPSHOT_S3_FORCE_PATH_STYLE,
        false,
        "WITNESS_SNAPSHOT_S3_FORCE_PATH_STYLE",
      );
      snapshotConfig = {
        backend: "s3",
        bucket: snapshotS3Bucket,
        region,
        keyPrefix: env.WITNESS_SNAPSHOT_S3_PREFIX?.trim() || undefined,
        endpoint: env.WITNESS_SNAPSHOT_S3_ENDPOINT?.trim() || undefined,
        forcePathStyle,
        workerId: snapshotWorkerId,
      };
    } else {
      throw new Error(
        `Unsupported WITNESS_SNAPSHOT_BACKEND='${rawSnapshotBackend}'; supported backends are 'posix_fs' and 's3'`,
      );
    }
  } else if (snapshotPosixDir || snapshotS3Bucket) {
    throw new Error(
      "WITNESS_SNAPSHOT_BACKEND must be set explicitly when snapshot storage environment variables are configured",
    );
  }

  const epochTrustBundleFile = env.WITNESS_EPOCH_TRUST_BUNDLE_FILE?.trim() || undefined;
  let epochTrustBundle: EpochTrustBundle | undefined;
  if (epochTrustBundleFile) {
    epochTrustBundle = JSON.parse(readFileSync(epochTrustBundleFile, "utf8")) as EpochTrustBundle;
  }
  const checkpointFileDir = env.WITNESS_CHECKPOINT_POSIX_DIR?.trim() || undefined;
  const strictExternalMonotonicity = parseBool(
    env.WITNESS_STRICT_EXTERNAL_MONOTONICITY,
    false,
    "WITNESS_STRICT_EXTERNAL_MONOTONICITY",
  );
  const requireMultiWriterCheckpointCas = parseBool(
    env.WITNESS_REQUIRE_MULTI_WRITER_CHECKPOINT_CAS,
    false,
    "WITNESS_REQUIRE_MULTI_WRITER_CHECKPOINT_CAS",
  );
  const requireEtcdClusterId = parseBool(
    env.WITNESS_REQUIRE_ETCD_CLUSTER_ID,
    consensusMode === "etcd-consensus",
    "WITNESS_REQUIRE_ETCD_CLUSTER_ID",
  );
  let operatorTrustedKeys: ReadonlyArray<OperatorTrustedKeyEntry> | undefined;
  const rawOpKeys = env.WITNESS_OPERATOR_TRUSTED_KEYS?.trim();
  if (rawOpKeys) {
    let parsedOpKeys: unknown;
    try {
      parsedOpKeys = JSON.parse(rawOpKeys);
    } catch {
      throw new Error("Invalid WITNESS_OPERATOR_TRUSTED_KEYS JSON");
    }
    operatorTrustedKeys = validateOperatorTrustedKeys(parsedOpKeys);
  }
  let initialGenesisAuthorization: SignedInitialGenesisAuthorizationV1 | undefined;
  const rawGenesisAuth = env.WITNESS_INITIAL_GENESIS_AUTHORIZATION?.trim();
  if (rawGenesisAuth) {
    try {
      initialGenesisAuthorization = JSON.parse(rawGenesisAuth) as SignedInitialGenesisAuthorizationV1;
    } catch {
      throw new Error("Invalid WITNESS_INITIAL_GENESIS_AUTHORIZATION JSON");
    }
  }
  const installRecoveryFences =
    env.WITNESS_INSTALL_RECOVERY_FENCES !== undefined && env.WITNESS_INSTALL_RECOVERY_FENCES.trim() !== ""
      ? parseBool(env.WITNESS_INSTALL_RECOVERY_FENCES, true, "WITNESS_INSTALL_RECOVERY_FENCES")
      : undefined;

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
    consensusMode,
    clusterId,
    epochId,
    etcdEndpoints,
    etcdConsensusLeaseTtlSeconds,
    bootstrapTrustedKeys,
    epochTrustBundle,
    checkpointFileDir,
    strictExternalMonotonicity,
    requireMultiWriterCheckpointCas,
    requireEtcdClusterId,
    operatorTrustedKeys,
    initialGenesisAuthorization,
    installRecoveryFences,
    etcdTls,
    snapshotConfig,
  };
}

export interface StartWitnessDaemonDeps {
  pool?: pg.Pool;
  ownsPool?: boolean;
  createPool?: (cfg: WitnessDaemonConfig) => pg.Pool;
  createSigner?: (cfg: WitnessSignerConfig) => WitnessSigner;
  etcdClient?: IEtcdClientAdapter;
  ownsEtcdClient?: boolean;
  createEtcdClient?: (endpoints: string[]) => IEtcdClientAdapter;
  snapshotLoader?: ConsensusSnapshotLoader;
  createSnapshotLoader?: (pool: pg.Pool, cfg: WitnessDaemonConfig) => ConsensusSnapshotLoader;
  snapshotManager?: SnapshotManager;
  epochTrustBundle?: EpochTrustBundle;
  checkpointProvider?: ExternalCheckpointProvider;
  createCheckpointProvider?: (cfg: WitnessDaemonConfig) => ExternalCheckpointProvider;
  startServer?: typeof startGrpcWitnessServer;
}

/**
 * Starts the Witness daemon and cleans up partially initialized resources on startup failure.
 */
export async function startWitnessDaemon(
  config: WitnessDaemonConfig,
  deps?: StartWitnessDaemonDeps,
): Promise<StartedWitnessDaemon> {
  if (config.clusterId !== undefined && config.clusterId.trim().length === 0) {
    throw new Error("WitnessDaemonConfig.clusterId cannot be empty");
  }
  if (config.epochId !== undefined && config.epochId.trim().length === 0) {
    throw new Error("WitnessDaemonConfig.epochId cannot be empty");
  }

  const ownsPool = deps?.ownsPool ?? !deps?.pool;
  const pool = deps?.pool
    ? deps.pool
    : deps?.createPool
      ? deps.createPool(config)
      : new Pool({ connectionString: config.databaseUrl, max: config.pgPoolMax });

  // Prevent unhandled EventEmitter crashes when Postgres drops idle connections.
  pool.on("error", (err) => {
    console.error("[witness-daemon] PostgreSQL pool idle error:", err?.message ?? String(err));
  });

  let signer: WitnessSigner | null = null;
  let server: StartedGrpcWitnessServer | null = null;
  let etcdClient: IEtcdClientAdapter | null = null;
  let ownsEtcdClient = false;
  let consensusStore: PostgresConsensusStore | null = null;
  let consensusCoordinator: ConsensusCoordinator | null = null;

  const consensusMode = config.consensusMode ?? "pg-only";
  const clusterId = config.clusterId ?? "default-cluster";
  const epochId = config.epochId ?? "epoch-1";
  const etcdConsensusLeaseTtlSeconds = Math.max(
    30,
    Math.floor(config.etcdConsensusLeaseTtlSeconds ?? 30),
  );

  try {
    const store = new PostgresWitnessStore({ pool, epochId: "witness-bootstrap" });
    await store.initializeSchema({
      blk05Complete: consensusMode === "etcd-consensus",
      allowProvisioningResume: false,
      requireMigrationHistory: true,
    });

    signer = deps?.createSigner
      ? deps.createSigner(config.signerConfig)
      : createWitnessSignerFromConfig(config.signerConfig);

    let consensusRecoveryCheck:
      | (() => Promise<{ ready: boolean; status: string; reason?: string }>)
      | undefined;
    let etcdHealthCheck: (() => Promise<boolean>) | undefined;
    let etcdAdapterForServer: EtcdClientAdapter | undefined;

    if (consensusMode === "etcd-consensus") {
      const endpoints = config.etcdEndpoints ?? [];
      if (endpoints.length === 0 && !deps?.createEtcdClient && !deps?.etcdClient) {
        throw new Error(
          "etcdEndpoints must be non-empty when consensusMode is 'etcd-consensus'",
        );
      }
      if (deps?.etcdClient) {
        etcdClient = deps.etcdClient;
        ownsEtcdClient = deps.ownsEtcdClient ?? false;
      } else if (deps?.createEtcdClient) {
        etcdClient = deps.createEtcdClient(endpoints);
        ownsEtcdClient = deps.ownsEtcdClient ?? true;
      } else {
        const hasHttpsEndpoint = endpoints.some((ep) => /^https:\/\//i.test(ep));
        if (hasHttpsEndpoint && !config.etcdTls) {
          throw new Error(
            "etcd https:// endpoints require mTLS configuration (set WITNESS_ETCD_TLS_CA_CERT_FILE, WITNESS_ETCD_TLS_CLIENT_CERT_FILE, WITNESS_ETCD_TLS_CLIENT_KEY_FILE)",
          );
        }
        etcdClient = new EtcdClientAdapter({
          endpoints,
          credentials: config.etcdTls
            ? {
                rootCertificate: config.etcdTls.caCert,
                certChain: config.etcdTls.clientCert,
                privateKey: config.etcdTls.clientKey,
              }
            : undefined,
          grpcOptions: config.etcdTls?.serverNameOverride
            ? { "grpc.ssl_target_name_override": config.etcdTls.serverNameOverride }
            : undefined,
        });
        ownsEtcdClient = deps?.ownsEtcdClient ?? true;
      }
      if (etcdClient instanceof EtcdClientAdapter) {
        etcdAdapterForServer = etcdClient;
      }

      let snapshotLoader: ConsensusSnapshotLoader | undefined;
      if (deps?.snapshotLoader) {
        snapshotLoader = deps.snapshotLoader;
      } else if (deps?.createSnapshotLoader) {
        snapshotLoader = deps.createSnapshotLoader(pool, config);
      } else if (config.snapshotConfig) {
        if (config.snapshotConfig.backend === "posix_fs") {
          snapshotLoader = new SnapshotManager({
            pool,
            storageBackend: new PosixSnapshotStorageBackend(config.snapshotConfig.dir),
            workerId: config.snapshotConfig.workerId,
          });
        } else {
          snapshotLoader = new SnapshotManager({
            pool,
            storageBackend: new S3SnapshotStorageBackend(
              config.snapshotConfig.bucket,
              new AwsS3ObjectStorageAdapter({
                bucket: config.snapshotConfig.bucket,
                region: config.snapshotConfig.region,
                keyPrefix: config.snapshotConfig.keyPrefix,
                endpoint: config.snapshotConfig.endpoint,
                forcePathStyle: config.snapshotConfig.forcePathStyle,
              }),
            ),
            workerId: config.snapshotConfig.workerId,
          });
        }
      }
      const snapshotManager =
        deps?.snapshotManager ?? (snapshotLoader instanceof SnapshotManager ? snapshotLoader : undefined);
      const epochTrustBundle = deps?.epochTrustBundle ?? config.epochTrustBundle;
      const checkpointProvider =
        deps?.checkpointProvider ??
        (deps?.createCheckpointProvider
          ? deps.createCheckpointProvider(config)
          : config.checkpointFileDir
            ? new PosixExternalCheckpointProvider(config.checkpointFileDir)
            : undefined);
      if (config.strictExternalMonotonicity && (!checkpointProvider || checkpointProvider.isDurable !== true)) {
        throw new Error(
          "STRICT_EXTERNAL_MONOTONICITY_REQUIRES_DURABLE_CHECKPOINT_PROVIDER: strictExternalMonotonicity requires a durable ExternalCheckpointProvider (isDurable === true)",
        );
      }
      if (config.requireMultiWriterCheckpointCas && (!checkpointProvider || checkpointProvider.supportsMultiWriterCas !== true)) {
        throw new Error(
          "MULTI_WRITER_CAS_REQUIRED: requireMultiWriterCheckpointCas requires a distributed multi-writer ExternalCheckpointProvider (supportsMultiWriterCas === true)",
        );
      }
      if (config.operatorTrustedKeys !== undefined) {
        validateOperatorTrustedKeys(config.operatorTrustedKeys);
      }
      consensusStore = new PostgresConsensusStore({
        pool,
        clusterId,
        bootstrapTrustedKeys: config.bootstrapTrustedKeys,
      });
      const logWriter = new EtcdConsensusLogWriter(etcdClient, clusterId);
      consensusCoordinator = new ConsensusCoordinator({
        clusterId,
        etcd: etcdClient,
        consensusStore,
        writer: logWriter,
      });
      const recoveryCoordinator = new CrossStoreRecoveryCoordinator(
        pool,
        etcdClient,
        consensusStore,
      );
      consensusRecoveryCheck = async () => {
        // Verify complete Gate B schema, triggers, constraints, and migration history before recovery
        await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true });

        await consensusStore!.verifyBootstrapTrustConsistency(epochId);

        // Reconcile any prior-epoch unfinalized outbox rows before verifying the active epoch.
        const pendingEpochsRes = await pool.query<{ epoch_id: string }>(
          `SELECT DISTINCT epoch_id FROM witness_signing_outbox WHERE status IN ('PENDING', 'SIGNING') ORDER BY epoch_id ASC`,
        );
        for (const row of pendingEpochsRes.rows) {
          if (row.epoch_id !== epochId) {
            await consensusStore!.verifyBootstrapTrustConsistency(row.epoch_id);
            await consensusCoordinator!.reconcileCommittedEpoch(row.epoch_id);
          }
        }
        const res = await recoveryCoordinator.recoverAndVerify({
          clusterId,
          epochId,
          snapshotLoader,
          snapshotManager,
          epochTrustBundle,
          bootstrapTrustedKeys: config.bootstrapTrustedKeys,
          checkpointProvider,
          installRecoveryFences: config.installRecoveryFences,
          strictExternalMonotonicity: config.strictExternalMonotonicity,
          requireEtcdClusterId: config.requireEtcdClusterId ?? true,
          operatorTrustedKeys: config.operatorTrustedKeys,
          initialGenesisAuthorization: config.initialGenesisAuthorization,
          consumeGenesisAuthorization: true,
          revokedKeyFingerprints: config.revokedKeyFingerprints
            ? new Set(config.revokedKeyFingerprints.map((fp) => fp.trim().toLowerCase()))
            : undefined,
        });
        return {
          ready: res.ready,
          status: res.finalStatus,
          reason: res.verification.reason,
        };
      };
      etcdHealthCheck = async () => {
        const status = await etcdClient!.healthCheck(config.healthCheckTimeoutMs);
        return status.healthy;
      };
    }

    const serviceImpl = new GrpcWitnessServiceImpl({
      pool,
      signer,
      enablePolicyPartitioning: config.enablePolicyPartitioning,
      releaseCommitPreCheckConnBetweenPolls: config.releaseCommitPreCheckConnBetweenPolls,
      enablePreTxAdmissionControl: config.enablePreTxAdmissionControl,
      clusterId,
      consensusMode,
      consensusCoordinator: consensusCoordinator ?? undefined,
      etcdConsensusLeaseTtlSeconds,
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
      etcdAdapter: etcdAdapterForServer,
      consensusMode,
      consensusRecoveryCheck,
      etcdHealthCheck,
    });

    console.log(
      JSON.stringify({
        event: "witness_daemon_started",
        grpcPort: server.port,
        healthPort: server.healthPort ?? null,
        signerProvider: config.signerConfig.provider,
        tlsEnabled: Boolean(config.caCert && config.serverCert && config.serverKey),
        consensusMode,
      }),
    );

    let shutdownPromise: Promise<void> | null = null;
    const shutdown = (signal = "MANUAL"): Promise<void> => {
      if (shutdownPromise) return shutdownPromise;
      shutdownPromise = (async () => {
        console.log(JSON.stringify({ event: "witness_daemon_stopping", signal }));
        // Drain gRPC & HTTP servers and close signer/workers before closing owned consensus/pg resources.
        await server!.stop();
        if (consensusCoordinator) {
          consensusCoordinator.close();
        }
        if (consensusStore) {
          await consensusStore.close();
        }
        if (etcdClient && ownsEtcdClient) {
          await etcdClient.close();
        }
        if (ownsPool) {
          await pool.end();
        }
        console.log(JSON.stringify({ event: "witness_daemon_stopped", signal }));
      })();
      return shutdownPromise;
    };

    return {
      config,
      pool,
      server,
      ...(consensusCoordinator ? { consensusCoordinator } : {}),
      shutdown,
    };
  } catch (err) {
    if (server) {
      await server.stop().catch(() => {});
    } else if (signer && typeof signer.close === "function") {
      await signer.close().catch(() => {});
    }
    if (consensusCoordinator) {
      consensusCoordinator.close();
    }
    if (consensusStore) {
      await consensusStore.close().catch(() => {});
    }
    if (etcdClient && ownsEtcdClient) {
      await etcdClient.close().catch(() => {});
    }
    if (ownsPool) {
      await pool.end().catch(() => {});
    }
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
