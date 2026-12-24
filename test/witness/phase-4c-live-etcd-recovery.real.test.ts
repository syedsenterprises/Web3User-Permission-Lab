/**
 * Web3User Permission Lab — BLK-05 Phase 4C
 * Real 3-Node mTLS etcd v3.5.18 + Disposable PostgreSQL 16.15
 * Complete PostgreSQL Loss Recovery via Signed Snapshot Manifest + Suffix Log Replay
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { generateKeyPairSync } from "node:crypto";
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
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import {
  SnapshotManager,
  PosixSnapshotStorageBackend,
} from "../../src/witness/snapshot-manager.js";
import {
  InMemoryExternalCheckpointProvider,
  verifyEpochTrustBundle,
  type EpochTrustBundle,
} from "../../src/witness/snapshot-manifest.js";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import { ConsensusCoordinator } from "../../src/witness/consensus-coordinator.js";
import { Etcd3CompactionClient } from "../../src/witness/compaction-coordinator.js";
import {
  CrossStoreRecoveryCoordinator,
  getClusterAnchorPath,
  getEpochLogPrefix,
} from "../../src/witness/cross-store-recovery.js";
import {
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  computeConsensusEntryHash,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import type {
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
} from "../../src/witness/state-machine-types.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIG_004_FILE = path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql");
const MIG_005_FILE = path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql");
const MIG_006_FILE = path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql");
const MIG_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql");
const MIG_008_FILE = path.resolve(__dirname, "../../src/witness/migrations/008_blk05_durable_signing_evidence.sql");
const MIG_009_FILE = path.resolve(__dirname, "../../src/witness/migrations/009_blk05_recovery_fences_and_quarantine.sql");

describe("BLK-05 Phase 4C: Live 3-Node mTLS etcd v3.5.18 Complete PG Loss Recovery", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const activeClusters: RealEtcdCluster[] = [];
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
    while (activeClusters.length > 0) {
      await activeClusters.pop()!.stop().catch(() => {});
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

  async function createDb(suffix: string): Promise<pg.Pool> {
    const dbName = `w3u_p4c_live_${suffix}_${Date.now()}_${Math.floor(Math.random() * 1000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const pool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: dbName,
    });
    activePools.push({ dbName, pool });
    for (const file of [SCHEMA_FILE, MIG_004_FILE, MIG_005_FILE, MIG_006_FILE, MIG_007_FILE, MIG_008_FILE, MIG_009_FILE]) {
      await pool.query(fs.readFileSync(file, "utf8"));
    }
    return pool;
  }

  it("recovers brand-new empty PostgreSQL DB from signed manifest + EpochTrustBundle + real mTLS etcd suffix replay", async () => {
    const cluster = new RealEtcdCluster({ tls: true });
    activeClusters.push(cluster);
    await cluster.start(30_000);

    const snapDir = fs.mkdtempSync(path.join(os.tmpdir(), "w3u-p4c-live-"));
    tempDirs.push(snapDir);

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const signer = new LocalEd25519WitnessSigner("witness-4c-live", privateKey, publicKey);
    const publicKeyHex = signer.getPublicKeyHex();
    const fingerprint = computeKeyFingerprint(Buffer.from(publicKeyHex, "hex"));

    const clusterId = "cl-4c-live";
    const epochId = "ep-4c-live";
    const trustDigest = computeBootstrapTrustDigest(clusterId, [
      { witnessId: "witness-4c-live", publicKeyHex, keyFingerprint: fingerprint },
    ]);

    const pool1 = await createDb("seed");
    const backend = new PosixSnapshotStorageBackend(snapDir);
    const adapter1 = cluster.createAdapter();
    await adapter1.connect();

    const checkpointProvider = new InMemoryExternalCheckpointProvider();
    let trustBundle: EpochTrustBundle;

    try {
      const store1 = new PostgresConsensusStore({
        pool: pool1,
        clusterId,
        bootstrapTrustedKeys: [{ witnessId: "witness-4c-live", publicKeyHex, keyFingerprint: fingerprint }],
      });
      const coord1 = new ConsensusCoordinator({ clusterId, etcd: adapter1, consensusStore: store1 });

      await pool1.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0) ON CONFLICT (epoch_id) DO NOTHING`,
        [epochId],
      );

      const bootSig = await signer.signManifest(
        formatEpochInitializeBootstrapMessage(clusterId, {
          epochId,
          epochHeight: 1,
          sequenceFloor: 1n,
          issuerWitnessId: "witness-4c-live",
          issuerPublicKey: publicKeyHex,
          issuerKeyFingerprint: fingerprint,
          bootstrapTrustDigest: trustDigest,
        }),
      );
      const initPayload: EpochInitializePayload = {
        epochId,
        epochHeight: 1,
        sequenceFloor: 1n,
        createdSeconds: 1700000000,
        issuerWitnessId: "witness-4c-live",
        issuerPublicKey: publicKeyHex,
        issuerKeyFingerprint: fingerprint,
        bootstrapTrustDigest: trustDigest,
        bootstrapSignatureHex: bootSig.signatureHex,
      };
      await coord1.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalIdentityKey: `init-${epochId}`,
        payload: initPayload,
      });

      const defJson = JSON.stringify({
        schemaVersion: 1,
        policyId: "pol-4c-live",
        revision: 1,
        windowLimits: { DAILY: "500" },
      });
      const polRes = await coord1.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalIdentityKey: `pol-${epochId}`,
        payload: {
          policyId: "pol-4c-live",
          revision: 1,
          policyHash: computeCanonicalPayloadHash(JSON.parse(defJson), 2),
          definitionJson: defJson,
        } satisfies PolicyUpdatePayload,
      });

      trustBundle = {
        clusterId,
        bootstrapTrustDigest: trustDigest,
        epochInitializes: [{ appLogIndex: "1", payload: initPayload }],
        epochAdvances: [],
      };
      verifyEpochTrustBundle({
        bundle: trustBundle,
        bootstrapTrustedKeys: [{ witnessId: "witness-4c-live", publicKeyHex, keyFingerprint: fingerprint }],
      });

      const stateAt2 = await store1.recover(epochId);
      const snapMgr1 = new SnapshotManager({ pool: pool1, storageBackend: backend, workerId: "seed-4c-live" });
      const snapHash2 = computeConsensusEntryHash({
        clusterId,
        epochId,
        epochHeight: 1,
        appLogIndex: 2n,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalId: polRes.entry.proposalId,
        canonicalizationVersion: 1,
        payloadHash: polRes.entry.payloadHash,
        committedAtSeconds: 1700000000,
      });

      const pub = await snapMgr1.createAndPublishSignedSnapshot({
        state: stateAt2,
        signer,
        consensusEntryHash: snapHash2,
        epochTrustChainDigest: trustDigest,
        checkpointProvider,
        expectedPriorCheckpoint: null,
      });
      expect(pub.manifest.snapshotIndex).toBe("2");

      // Commit subIndex=3 AFTER the snapshot
      const dayStart = Math.floor(Date.now() / 1000 / 86400) * 86400;
      await coord1.proposeAndCommit({
        epochId,
        epochHeight: 1,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalIdentityKey: "t-4c-live-3",
        payload: {
          ticketId: "t-4c-live-3",
          epochId,
          authorizationId: "auth-4c-live-3",
          bindingDigest: "a".repeat(64),
          policyId: "pol-4c-live",
          policyRevision: 1,
          debitedAmount: 75n,
          budgetWindows: [
            {
              windowType: "DAILY",
              windowStart: dayStart,
              cumulativeSpentAfter: 75n,
              maxLimit: 500n,
            },
          ],
        } satisfies TicketCommitPayload,
      });

      // Compact real etcd MVCC and delete pre-snapshot log entries (1..2), leaving suffix (3) & anchor
      const anchorKv = await adapter1.get(getClusterAnchorPath(clusterId));
      const rawClient = cluster.createClient();
      try {
        const compClient = new Etcd3CompactionClient(rawClient);
        await compClient.compact(anchorKv!.modRevision, 5000);
      } finally {
        rawClient.close();
      }
      await adapter1.delete(getEpochLogPrefix(clusterId, epochId) + "00000000000000000001");
      await adapter1.delete(getEpochLogPrefix(clusterId, epochId) + "00000000000000000002");
    } finally {
      await adapter1.close();
    }

    // Complete PG loss: brand-new empty DB
    const pool2 = await createDb("recovered");
    const adapter2 = cluster.createAdapter();
    await adapter2.connect();
    try {
      const store2 = new PostgresConsensusStore({
        pool: pool2,
        clusterId,
        bootstrapTrustedKeys: [{ witnessId: "witness-4c-live", publicKeyHex, keyFingerprint: fingerprint }],
      });
      const snapMgr2 = new SnapshotManager({ pool: pool2, storageBackend: backend, workerId: "rec-4c-live" });
      const recCoord = new CrossStoreRecoveryCoordinator(pool2, adapter2, store2);
      const rec = await recCoord.recoverAndVerify({
        clusterId,
        epochId,
        snapshotManager: snapMgr2,
        epochTrustBundle: trustBundle,
        bootstrapTrustedKeys: [{ witnessId: "witness-4c-live", publicKeyHex, keyFingerprint: fingerprint }],
        checkpointProvider,
        installRecoveryFences: true,
        strictExternalMonotonicity: true,
      });

      expect(rec.ready).toBe(true);
      expect(rec.replayedCount).toBe(2);
      expect(rec.verification.pgAppIndex).toBe(3n);

      const accRow = await pool2.query(
        `SELECT current_amount, recovery_fenced, operator_reconciled FROM witness_accumulators WHERE policy_id = 'pol-4c-live'`,
      );
      expect(accRow.rowCount).toBe(1);
      expect(Number(accRow.rows[0].current_amount)).toBe(75);
      expect(accRow.rows[0].recovery_fenced).toBe(true);
      expect(accRow.rows[0].operator_reconciled).toBe(false);
    } finally {
      await adapter2.close();
    }
  }, 60_000);
});
