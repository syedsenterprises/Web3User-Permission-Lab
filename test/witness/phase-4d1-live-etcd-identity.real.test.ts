/**
 * Web3User Permission Lab — BLK-05 Phase 4D-1
 * Live 3-Node mTLS etcd v3.5.18 + Disposable PostgreSQL 16.15
 * Verifies real etcd maintenance status cluster_id uint64 binding and wrong-cluster rejection.
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import pg from "pg";
import { fileURLToPath } from "node:url";

import { RealEtcdCluster } from "./helpers/real-etcd-cluster.js";
import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { ConsensusCoordinator } from "../../src/witness/consensus-coordinator.js";
import { CrossStoreCursorVerifier } from "../../src/witness/cross-store-recovery.js";
import {
  computeBootstrapTrustDigest,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import type { EpochInitializePayload } from "../../src/witness/state-machine-types.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIG_004_FILE = path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql");
const MIG_005_FILE = path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql");
const MIG_006_FILE = path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql");
const MIG_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql");
const MIG_008_FILE = path.resolve(__dirname, "../../src/witness/migrations/008_blk05_durable_signing_evidence.sql");
const MIG_009_FILE = path.resolve(__dirname, "../../src/witness/migrations/009_blk05_recovery_fences_and_quarantine.sql");
const MIG_010_FILE = path.resolve(__dirname, "../../src/witness/migrations/010_blk05_etcd_cluster_identity.sql");

describe("BLK-05 Phase 4D-1: Live 3-Node mTLS etcd v3.5.18 Cluster Identity Binding", () => {
  let etcdCluster: RealEtcdCluster;
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const activePools: Array<{ dbName: string; pool: pg.Pool }> = [];

  beforeAll(async () => {
    etcdCluster = new RealEtcdCluster({ tls: true });
    await etcdCluster.start(30_000);
    adminPool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: "postgres",
    });
  }, 60_000);

  afterEach(async () => {
    while (activePools.length > 0) {
      const { dbName, pool } = activePools.pop()!;
      await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
    }
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
    if (etcdCluster) {
      await etcdCluster.stop();
    }
  }, 30_000);

  it("binds real etcd v3.5.18 uint64 cluster_id across anchor & PG and rejects mismatched PG cluster_id", async () => {
    const dbName = `w3u_4d1_real_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const databaseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const pool = createManagedTestPool({ connectionString: databaseUrl, max: 5 });
    activePools.push({ dbName, pool });
    for (const file of [
      SCHEMA_FILE,
      MIG_004_FILE,
      MIG_005_FILE,
      MIG_006_FILE,
      MIG_007_FILE,
      MIG_008_FILE,
      MIG_009_FILE,
      MIG_010_FILE,
    ]) {
      await pool.query(fs.readFileSync(file, "utf8"));
    }

    const adapter = etcdCluster.createAdapter();
    await adapter.connect();
    try {
      const health = await adapter.healthCheck();
      expect(health.healthy).toBe(true);
      expect(health.clusterId).toMatch(/^[1-9]\d{0,19}$/);

      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const signer = new LocalEd25519WitnessSigner("w-real-4d1", privateKey, publicKey);
      const pkHex = signer.getPublicKeyHex();
      const fp = computeKeyFingerprint(Buffer.from(pkHex, "hex"));
      const trustDigest = computeBootstrapTrustDigest("cl-real-4d1", [
        { witnessId: "w-real-4d1", publicKeyHex: pkHex, keyFingerprint: fp },
      ]);
      const initMsg = formatEpochInitializeBootstrapMessage("cl-real-4d1", {
        epochId: "ep-real-4d1",
        epochHeight: 1,
        sequenceFloor: 1n,
        issuerWitnessId: "w-real-4d1",
        issuerPublicKey: pkHex,
        issuerKeyFingerprint: fp,
        bootstrapTrustDigest: trustDigest,
      });
      const initSig = await signer.signManifest(initMsg);
      const initPayload: EpochInitializePayload = {
        epochId: "ep-real-4d1",
        epochHeight: 1,
        sequenceFloor: 1n,
        createdSeconds: 1700000000,
        issuerWitnessId: "w-real-4d1",
        issuerPublicKey: pkHex,
        issuerKeyFingerprint: fp,
        bootstrapSignatureHex: initSig.signatureHex,
        bootstrapTrustDigest: trustDigest,
      };

      const store = new PostgresConsensusStore({
        pool,
        clusterId: "cl-real-4d1",
        bootstrapTrustedKeys: [{ witnessId: "w-real-4d1", publicKeyHex: pkHex, keyFingerprint: fp }],
      });
      const coord = new ConsensusCoordinator({ clusterId: "cl-real-4d1", etcd: adapter, consensusStore: store });
      await coord.proposeAndCommit({
        epochId: "ep-real-4d1",
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        payload: initPayload,
        proposalIdentityKey: "init",
      });

      const verifier = new CrossStoreCursorVerifier(pool, adapter);
      const ok = await verifier.verify({
        clusterId: "cl-real-4d1",
        epochId: "ep-real-4d1",
        requireEtcdClusterId: true,
      });
      expect(ok.status).toBe("CONSISTENT");
      expect(ok.ready).toBe(true);
      expect(ok.etcdClusterId).toBe(health.clusterId);
      expect((await store.getRaftState("ep-real-4d1"))?.etcdClusterId).toBe(health.clusterId);

      // Mutate PG etcd_cluster_id to simulate wrong etcd cluster -> ANCHOR_MISMATCH
      await pool.query(
        `UPDATE witness_raft_state SET etcd_cluster_id = '999999999999999999' WHERE cluster_id = 'cl-real-4d1'`,
      );
      const mismatch = await verifier.verify({
        clusterId: "cl-real-4d1",
        epochId: "ep-real-4d1",
        requireEtcdClusterId: true,
      });
      expect(mismatch.status).toBe("ANCHOR_MISMATCH");
      expect(mismatch.ready).toBe(false);
    } finally {
      await adapter.close();
    }
  }, 30_000);
});
