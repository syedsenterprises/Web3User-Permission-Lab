/**
 * Web3User Permission Lab — BLK-05 Phase 4B
 * Real 3-Node mTLS etcd v3.5.18 + Disposable PostgreSQL 16.15
 * Standalone Daemon mTLS & SnapshotManager Catch-Up Integration Suite
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import * as http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import pg from "pg";
import { fileURLToPath } from "node:url";

import { RealEtcdCluster } from "./helpers/real-etcd-cluster.js";
import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";
import {
  loadWitnessDaemonConfigFromEnv,
  startWitnessDaemon,
} from "../../src/witness/daemon.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
} from "../../src/witness/snapshot-manager.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { ConsensusCoordinator } from "../../src/witness/consensus-coordinator.js";
import { CompactionCoordinator, Etcd3CompactionClient } from "../../src/witness/compaction-coordinator.js";
import { getClusterAnchorPath } from "../../src/witness/cross-store-recovery.js";
import { computeCanonicalPayloadHash } from "../../src/witness/state-machine.js";
import type {
  EpochInitializePayload,
  PolicyUpdatePayload,
} from "../../src/witness/state-machine-types.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIG_004_FILE = path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql");
const MIG_005_FILE = path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql");
const MIG_006_FILE = path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql");
const MIG_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql");

function httpGetRaw(port: number, urlPath: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get(`http://127.0.0.1:${port}${urlPath}`, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: data }));
    });
    req.on("error", reject);
  });
}

describe("BLK-05 Phase 4B: Live 3-Node mTLS etcd v3.5.18 Standalone Daemon Snapshot & mTLS Startup", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const activeClusters: RealEtcdCluster[] = [];
  const activeDaemons: Array<Awaited<ReturnType<typeof startWitnessDaemon>>> = [];
  const activePools: Array<{ dbName: string; pool: pg.Pool }> = [];
  const tempDirs: string[] = [];

  beforeAll(() => {
    adminPool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: "postgres",
    });
  });

  afterEach(async () => {
    while (activeDaemons.length > 0) {
      const d = activeDaemons.pop()!;
      await d.shutdown("PHASE4B_CLEANUP").catch(() => {});
    }
    while (activeClusters.length > 0) {
      const c = activeClusters.pop()!;
      await c.stop().catch(() => {});
    }
    while (activePools.length > 0) {
      const { dbName, pool } = activePools.pop()!;
      await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
    }
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  it("connects via WITNESS_ETCD_TLS_* env vars (without deps.createEtcdClient) and recovers compacted epoch via POSIX SnapshotManager", async () => {
    const cluster = new RealEtcdCluster({ tls: true });
    activeClusters.push(cluster);
    await cluster.start(30_000);

    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "p4b-live-"));
    tempDirs.push(workDir);
    const snapDir = path.join(workDir, "snaps");
    fs.mkdirSync(snapDir);

    const tlsCreds = cluster.tlsCredentials!;
    const caPath = path.join(workDir, "etcd-ca.crt");
    const certPath = path.join(workDir, "etcd-client.crt");
    const keyPath = path.join(workDir, "etcd-client.key");
    fs.writeFileSync(caPath, tlsCreds.rootCertificate!);
    fs.writeFileSync(certPath, tlsCreds.certChain!);
    fs.writeFileSync(keyPath, tlsCreds.privateKey!);

    const dbName = `web3user_p4b_live_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const host = process.env.PGHOST || "127.0.0.1";
    const port = Number(process.env.PGPORT || 5432);
    const user = process.env.PGUSER || "postgres";
    const password = process.env.PGPASSWORD || "postgres";
    const pool = createManagedTestPool({ host, port, user, password, database: dbName });
    activePools.push({ dbName, pool });
    await new PostgresWitnessStore({ pool, epochId: "p4b-live-boot" }).initializeBlk05Schema();
    const dbUrl = `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${dbName}`;

    const clusterId = "cl-4b-live";
    const epochId = "ep-4b-live";
    const seedAdapter = cluster.createAdapter();
    let snapRecord: Awaited<ReturnType<SnapshotManager["createAndPublishSnapshot"]>>;
    try {
      const store = new PostgresConsensusStore({ pool, clusterId });
      const coord = new ConsensusCoordinator({ clusterId, etcd: seedAdapter, consensusStore: store });

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0) ON CONFLICT (epoch_id) DO NOTHING`,
        [epochId],
      );
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: `init-${epochId}`,
        payload: { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 } satisfies EpochInitializePayload,
      });
      const def = JSON.stringify({ schemaVersion: 1, policyId: "pol-4b-live", revision: 1, windowLimits: { DAILY: "750" } });
      await coord.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: `pol-${epochId}`,
        payload: {
          policyId: "pol-4b-live",
          revision: 1,
          policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
          definitionJson: def,
        } satisfies PolicyUpdatePayload,
      });

      const state = await store.recover(epochId);
      const snapMgr = new SnapshotManager({
        pool,
        storageBackend: new PosixSnapshotStorageBackend(snapDir),
        workerId: "seed-4b-live",
      });
      snapRecord = await snapMgr.createAndPublishSnapshot(state);

      // Compact real etcd log and delete log keys so only snapshot catch-up can recover PG
      const anchorKv = await seedAdapter.get(getClusterAnchorPath(clusterId));
      const rawClient = cluster.createClient();
      try {
        const compClient = new Etcd3CompactionClient(rawClient);
        await compClient.compact(anchorKv!.modRevision, 5000);
      } finally {
        rawClient.close();
      }
      await seedAdapter.deleteRange(`/web3user/clusters/${clusterId}/epochs/${epochId}/log/`);
    } finally {
      await seedAdapter.close();
    }

    // Create a fresh lagging replica DB with only witness_epochs + COMMITTED witness_snapshots metadata
    const repDbName = `web3user_p4b_rep_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${repDbName}"`);
    createdDatabases.push(repDbName);
    const repPool = createManagedTestPool({ host, port, user, password, database: repDbName });
    activePools.push({ dbName: repDbName, pool: repPool });
    await new PostgresWitnessStore({ pool: repPool, epochId: "p4b-live-rep-boot" }).initializeBlk05Schema();
    await repPool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
       VALUES ($1, 1, 1700000000, '', 0) ON CONFLICT (epoch_id) DO NOTHING`,
      [epochId],
    );
    await repPool.query(
      `INSERT INTO witness_snapshots (
         snapshot_id, cluster_id, epoch_id, snapshot_index, snapshot_hash, chain_head_hash,
         etcd_revision, sub_index, format_version, canonicalization_version,
         storage_backend, storage_uri, byte_size, status, created_at_seconds
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'COMMITTED', $14)`,
      [
        snapRecord.snapshotId,
        snapRecord.clusterId,
        snapRecord.epochId,
        snapRecord.snapshotIndex.toString(),
        snapRecord.snapshotHash,
        snapRecord.chainHeadHash,
        snapRecord.etcdRevision.toString(),
        snapRecord.subIndex,
        snapRecord.formatVersion,
        snapRecord.canonicalizationVersion,
        snapRecord.storageBackend,
        snapRecord.storageUri,
        snapRecord.byteSize.toString(),
        snapRecord.createdAtSeconds,
      ],
    );
    const repDbUrl = `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${repDbName}`;

    // Boot standalone daemon using ONLY env vars (real mTLS + POSIX SnapshotManager, NO deps.createEtcdClient)
    const cfg = loadWitnessDaemonConfigFromEnv({
      NODE_ENV: "test",
      DATABASE_URL: repDbUrl,
      WITNESS_SIGNER_PROVIDER: "local",
      WITNESS_ID: "witness-4b-live",
      WITNESS_ALLOW_INSECURE_GRPC: "true",
      WITNESS_GRPC_PORT: "0",
      WITNESS_HEALTH_PORT: "0",
      WITNESS_CONSENSUS_MODE: "etcd-consensus",
      WITNESS_CLUSTER_ID: clusterId,
      WITNESS_EPOCH_ID: epochId,
      WITNESS_ETCD_ENDPOINTS: cluster.grpcEndpoints.map((ep) => `https://${ep}`).join(","),
      WITNESS_ETCD_TLS_CA_CERT_FILE: caPath,
      WITNESS_ETCD_TLS_CLIENT_CERT_FILE: certPath,
      WITNESS_ETCD_TLS_CLIENT_KEY_FILE: keyPath,
      WITNESS_ETCD_TLS_SERVER_NAME_OVERRIDE: "localhost",
      WITNESS_SNAPSHOT_BACKEND: "posix_fs",
      WITNESS_SNAPSHOT_POSIX_DIR: snapDir,
      WITNESS_DISABLE_LEASE_SWEEPER: "true",
    });

    const daemon = await startWitnessDaemon(cfg, { pool: repPool, ownsPool: false });
    activeDaemons.push(daemon);

    const h = await httpGetRaw(daemon.server.healthPort!, "/readyz");
    expect(h.status).toBe(200);

    const raftRow = await repPool.query(
      `SELECT last_applied_index, last_snapshot_index FROM witness_raft_state WHERE cluster_id = $1 AND epoch_id = $2`,
      [clusterId, epochId],
    );
    expect(raftRow.rows[0].last_applied_index.toString()).toBe("2");
    expect(raftRow.rows[0].last_snapshot_index.toString()).toBe("2");
  }, 60_000);
});
