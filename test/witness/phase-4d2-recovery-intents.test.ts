/**
 * Web3User Permission Lab — BLK-05 Phase 4D-2
 * Adversarial Test Suite for Migration 011 & Two-Person Cryptographic Recovery-Intent Workflow
 *
 * Uses real disposable PostgreSQL 16.15 and real Ed25519 signatures.
 */

import { describe, it, expect, beforeAll, afterEach, afterAll } from "vitest";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import pg from "pg";
import { fileURLToPath } from "node:url";

import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import type { OperatorTrustedKeyEntry } from "../../src/witness/snapshot-manifest.js";
import {
  RecoveryIntentError,
  RecoveryIntentService,
  computeRecoveryApprovalDigest,
  reconcileRecoveryIntent,
  serializeRecoveryIntentAbortPreimage,
  signRecoveryIntentAbort,
  signRecoveryIntentApproval,
  signRecoveryIntentProposal,
  verifyRecoveryIntentAbort,
  verifyRecoveryIntentApproval,
  verifyRecoveryIntentProposal,
  type CheckpointAdvancedEvidenceV1,
  type EtcdSeededEvidenceV1,
  type PgProjectedEvidenceV1,
  type UnsignedRecoveryIntentAbortV1,
  type UnsignedRecoveryIntentProposalV1,
} from "../../src/witness/recovery-intents.js";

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
const MIG_011_FILE = path.resolve(__dirname, "../../src/witness/migrations/011_blk05_etcd_recovery_intents.sql");
const MIG_011_ROLLBACK_FILE = path.resolve(__dirname, "../../src/witness/migrations/011_blk05_etcd_recovery_intents.rollback.sql");

function makeOp(operatorId: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalEd25519WitnessSigner(operatorId, privateKey, publicKey);
  const publicKeyHex = signer.getPublicKeyHex();
  const keyFingerprint = computeKeyFingerprint(Buffer.from(publicKeyHex, "hex"));
  return { operatorId, signer, publicKeyHex, keyFingerprint };
}

describe("BLK-05 Phase 4D-2: Migration 011 & Two-Person Cryptographic Recovery-Intent Workflow", () => {
  let adminPool: pg.Pool;
  const createdDatabases: string[] = [];
  const activePools: Array<{ dbName: string; pool: pg.Pool }> = [];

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
    while (activePools.length > 0) {
      const { dbName, pool } = activePools.pop()!;
      await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
    }
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  async function createDisposableDb() {
    const dbName = `w3u_4d2_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const databaseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const pool = createManagedTestPool({ connectionString: databaseUrl, max: 6 });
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
      MIG_011_FILE,
    ]) {
      await pool.query(fs.readFileSync(file, "utf8"));
    }
    return { pool, dbName };
  }

  function makeBaseProposal(
    op1: ReturnType<typeof makeOp>,
    nowSec: number,
    overrides: Partial<UnsignedRecoveryIntentProposalV1> = {},
  ): UnsignedRecoveryIntentProposalV1 {
    return {
      schemaVersion: 1,
      purpose: "RECOVERY_INTENT_PROPOSAL_V1",
      intentId: `intent-${randomUUID()}`,
      clusterId: "cl-4d2",
      expectedEtcdClusterId: "9876543210123456789",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      sourceEpochHeight: 1,
      targetEpochHeight: 2,
      operationType: "ETCD_TOTAL_LOSS_RESEED",
      recoveryCheckpointDigest: "a".repeat(64),
      recoveryManifestDigest: "b".repeat(64),
      proposedAppLogIndex: "1",
      proposedChainHeadHash: "c".repeat(64),
      proposerOperatorId: op1.operatorId,
      proposerKeyFingerprint: op1.keyFingerprint,
      proposedAtSeconds: nowSec,
      expiresAtSeconds: nowSec + 3600,
      ...overrides,
    };
  }

  it("1. Authorization matrix: two-person approval, self-approval, same-fingerprint, tampered/expired/future/replayed signatures", async () => {
    const op1 = makeOp("op-alice");
    const op2 = makeOp("op-bob");
    const opKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, publicKeyHex: op1.publicKeyHex, keyFingerprint: op1.keyFingerprint },
      { operatorId: op2.operatorId, publicKeyHex: op2.publicKeyHex, keyFingerprint: op2.keyFingerprint },
    ];
    const nowSec = Math.floor(Date.now() / 1000);
    const prop = await signRecoveryIntentProposal(makeBaseProposal(op1, nowSec), op1.signer);
    const app = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        expectedEtcdClusterId: prop.expectedEtcdClusterId,
        proposalDigest: prop.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: prop.expiresAtSeconds,
      },
      op2.signer,
    );

    expect(() =>
      verifyRecoveryIntentApproval({ proposal: prop, approval: app, operatorTrustedKeys: opKeys, nowSeconds: nowSec + 2 }),
    ).not.toThrow();

    // Self-approval (same operatorId)
    const selfApp = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        expectedEtcdClusterId: prop.expectedEtcdClusterId,
        proposalDigest: prop.proposalDigest,
        approverOperatorId: op1.operatorId,
        approverKeyFingerprint: op1.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: prop.expiresAtSeconds,
      },
      op1.signer,
    );
    expect(() =>
      verifyRecoveryIntentApproval({ proposal: prop, approval: selfApp, operatorTrustedKeys: opKeys, nowSeconds: nowSec + 2 }),
    ).toThrow(/Self-approval prohibited/i);

    // Same fingerprint under different operator IDs -> rejected by validateOperatorTrustedKeys
    expect(() =>
      verifyRecoveryIntentProposal({
        proposal: prop,
        operatorTrustedKeys: [
          { operatorId: "op-alice", publicKeyHex: op1.publicKeyHex, keyFingerprint: op1.keyFingerprint },
          { operatorId: "op-alice-alias", publicKeyHex: op1.publicKeyHex, keyFingerprint: op1.keyFingerprint },
        ],
        nowSeconds: nowSec,
      }),
    ).toThrow(/Duplicate keyFingerprint/i);

    // Invalid proposal & approval signatures
    expect(() =>
      verifyRecoveryIntentProposal({
        proposal: { ...prop, proposerSignatureHex: "0".repeat(128) },
        operatorTrustedKeys: opKeys,
        nowSeconds: nowSec,
      }),
    ).toThrow(/Invalid recovery proposal Ed25519 signature/i);
    expect(() =>
      verifyRecoveryIntentApproval({
        proposal: prop,
        approval: { ...app, approverSignatureHex: "0".repeat(128) },
        operatorTrustedKeys: opKeys,
        nowSeconds: nowSec + 2,
      }),
    ).toThrow(/Invalid recovery approval Ed25519 signature/i);

    // Approval over modified proposal (digest mismatch)
    expect(() =>
      verifyRecoveryIntentApproval({
        proposal: { ...prop, recoveryCheckpointDigest: "f".repeat(64) },
        approval: app,
        operatorTrustedKeys: opKeys,
        nowSeconds: nowSec + 2,
      }),
    ).toThrow(/PROPOSAL_DIGEST_MISMATCH|digest mismatch/i);

    // Expired proposal & future-issued beyond 300s clock skew
    const expProp = await signRecoveryIntentProposal(
      makeBaseProposal(op1, nowSec - 500, { expiresAtSeconds: nowSec - 10 }),
      op1.signer,
    );
    expect(() =>
      verifyRecoveryIntentProposal({ proposal: expProp, operatorTrustedKeys: opKeys, nowSeconds: nowSec }),
    ).toThrow(/expired/i);

    const futProp = await signRecoveryIntentProposal(
      makeBaseProposal(op1, nowSec + 301, { expiresAtSeconds: nowSec + 3600 }),
      op1.signer,
    );
    expect(() =>
      verifyRecoveryIntentProposal({ proposal: futProp, operatorTrustedKeys: opKeys, nowSeconds: nowSec }),
    ).toThrow(/clock skew/i);

    // Replayed approval bound to another intentId / clusterId / expectedEtcdClusterId
    const otherProp = await signRecoveryIntentProposal(makeBaseProposal(op1, nowSec), op1.signer);
    expect(() =>
      verifyRecoveryIntentApproval({
        proposal: otherProp,
        approval: app,
        operatorTrustedKeys: opKeys,
        nowSeconds: nowSec + 2,
      }),
    ).toThrow(/does not match proposal/i);
  });

  it("2. State machine, DB triggers, concurrency, unique active-intent index, and full lifecycle", async () => {
    const { pool } = await createDisposableDb();
    const op1 = makeOp("op-1");
    const op2 = makeOp("op-2");
    const opKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, publicKeyHex: op1.publicKeyHex, keyFingerprint: op1.keyFingerprint },
      { operatorId: op2.operatorId, publicKeyHex: op2.publicKeyHex, keyFingerprint: op2.keyFingerprint },
    ];
    const svc = new RecoveryIntentService(pool, opKeys);
    const nowSec = Math.floor(Date.now() / 1000);

    const prop = await signRecoveryIntentProposal(makeBaseProposal(op1, nowSec), op1.signer);
    const created = await svc.createProposal(prop, nowSec);
    expect(created.status).toBe("PROPOSED");
    expect(created.version).toBe(1n);

    // Active-cluster uniqueness: second active intent for same clusterId rejected by PostgreSQL
    const propCompeting = await signRecoveryIntentProposal(makeBaseProposal(op1, nowSec), op1.signer);
    await expect(svc.createProposal(propCompeting, nowSec)).rejects.toThrow(/uq_witness_etcd_recovery_active_cluster|duplicate key/i);

    // Direct jump PROPOSED -> COMPLETED rejected
    await expect(svc.completeIntent({ intentId: prop.intentId, expectedVersion: 1n })).rejects.toThrow(/INVALID_STATE_TRANSITION|Cannot complete/i);

    // Concurrent approvals -> 1 succeeds, 1 fails with STALE_VERSION_CONFLICT or serialization failure
    const app = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        expectedEtcdClusterId: prop.expectedEtcdClusterId,
        proposalDigest: prop.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: prop.expiresAtSeconds,
      },
      op2.signer,
    );
    const appRace = await Promise.allSettled([
      svc.approveIntent({ intentId: prop.intentId, expectedVersion: 1n, approval: app, nowSeconds: nowSec + 2 }),
      svc.approveIntent({ intentId: prop.intentId, expectedVersion: 1n, approval: app, nowSeconds: nowSec + 2 }),
    ]);
    // Note: idempotent retry or serialization race — verify version is strictly 2 and status is APPROVED
    const afterApprove = (await svc.getIntent(prop.intentId))!;
    expect(afterApprove.status).toBe("APPROVED");
    expect(afterApprove.version).toBe(2n);
    expect(appRace.some((r) => r.status === "fulfilled")).toBe(true);

    // Stale version conflict
    await expect(
      svc.recordEtcdSeeded({
        intentId: prop.intentId,
        expectedVersion: 1n,
        evidence: {
          intentId: prop.intentId,
          clusterId: prop.clusterId,
          etcdClusterId: prop.expectedEtcdClusterId,
          targetEpochId: prop.targetEpochId,
          targetEpochHeight: prop.targetEpochHeight,
          etcdTxnRevision: "42",
          anchorModRevision: "42",
          seededLogKey: `/web3user/clusters/${prop.clusterId}/epochs/${prop.targetEpochId}/log/00000000000000000001`,
          seededEntryHash: "d".repeat(64),
          recordedAtSeconds: nowSec + 5,
        },
        nowSeconds: nowSec + 5,
      }),
    ).rejects.toThrow(/Stale version/i);

    // Valid ETCD_SEEDED transition
    const etcdEv: EtcdSeededEvidenceV1 = {
      intentId: prop.intentId,
      clusterId: prop.clusterId,
      etcdClusterId: prop.expectedEtcdClusterId,
      targetEpochId: prop.targetEpochId,
      targetEpochHeight: prop.targetEpochHeight,
      etcdTxnRevision: "42",
      anchorModRevision: "42",
      seededLogKey: `/web3user/clusters/${prop.clusterId}/epochs/${prop.targetEpochId}/log/00000000000000000001`,
      seededEntryHash: "d".repeat(64),
      recordedAtSeconds: nowSec + 5,
    };
    const seeded = await svc.recordEtcdSeeded({ intentId: prop.intentId, expectedVersion: 2n, evidence: etcdEv, nowSeconds: nowSec + 5 });
    expect(seeded.status).toBe("ETCD_SEEDED");
    expect(seeded.version).toBe(3n);

    // ABORTED after ETCD_SEEDED is prohibited
    const abortSig = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        proposalDigest: prop.proposalDigest,
        fromStatus: "APPROVED",
        expectedVersion: "2",
        abortOperatorId: op1.operatorId,
        abortKeyFingerprint: op1.keyFingerprint,
        abortReason: "too late",
        abortedAtSeconds: nowSec + 6,
      },
      op1.signer,
    );
    await expect(
      svc.abortIntent({ intentId: prop.intentId, expectedVersion: 3n, abort: abortSig, nowSeconds: nowSec + 6 }),
    ).rejects.toThrow(/Cannot abort/i);

    // CHECKPOINT_ADVANCED without PG_PROJECTED is prohibited
    const cpEv: CheckpointAdvancedEvidenceV1 = {
      intentId: prop.intentId,
      clusterId: prop.clusterId,
      targetEpochId: prop.targetEpochId,
      targetEpochHeight: prop.targetEpochHeight,
      priorCheckpointDigest: prop.recoveryCheckpointDigest,
      newCheckpointDigest: "e".repeat(64),
      recordedAtSeconds: nowSec + 8,
    };
    await expect(
      svc.recordCheckpointAdvanced({ intentId: prop.intentId, expectedVersion: 3n, evidence: cpEv }),
    ).rejects.toThrow(/Cannot record CHECKPOINT_ADVANCED/i);

    // Valid PG_PROJECTED (evidence for different intent rejected first)
    const pgEv: PgProjectedEvidenceV1 = {
      intentId: prop.intentId,
      clusterId: prop.clusterId,
      etcdClusterId: prop.expectedEtcdClusterId,
      targetEpochId: prop.targetEpochId,
      targetEpochHeight: prop.targetEpochHeight,
      etcdTxnRevision: "42",
      projectedAppLogIndex: "1",
      projectedChainHeadHash: "c".repeat(64),
      recordedAtSeconds: nowSec + 7,
    };
    await expect(
      svc.recordPgProjected({ intentId: prop.intentId, expectedVersion: 3n, evidence: { ...pgEv, intentId: "wrong-intent" } }),
    ).rejects.toThrow(/conflicts with intent/i);
    const pgProj = await svc.recordPgProjected({ intentId: prop.intentId, expectedVersion: 3n, evidence: pgEv });
    expect(pgProj.status).toBe("PG_PROJECTED");

    const cpAdv = await svc.recordCheckpointAdvanced({ intentId: prop.intentId, expectedVersion: 4n, evidence: cpEv });
    expect(cpAdv.status).toBe("CHECKPOINT_ADVANCED");

    const completed = await svc.completeIntent({ intentId: prop.intentId, expectedVersion: 5n, completedAtSeconds: nowSec + 10 });
    expect(completed.status).toBe("COMPLETED");
    expect(completed.terminalAuditDigest).toMatch(/^[0-9a-f]{64}$/);

    // Terminal state cannot be reopened or deleted (DB triggers)
    await expect(
      pool.query(`UPDATE witness_etcd_recovery_intents SET status = 'PROPOSED', version = 7 WHERE intent_id = $1`, [prop.intentId]),
    ).rejects.toThrow(/cannot be modified or reopened/i);
    await expect(pool.query(`DELETE FROM witness_etcd_recovery_intents WHERE intent_id = $1`, [prop.intentId])).rejects.toThrow(
      /cannot be deleted/i,
    );

    // Guarded rollback aborts when durable rows exist
    await expect(pool.query(fs.readFileSync(MIG_011_ROLLBACK_FILE, "utf8"))).rejects.toThrow(/Refusing to roll back Migration 011/i);

    // New intent for the same cluster is permitted once previous is COMPLETED
    const prop2 = await signRecoveryIntentProposal(
      makeBaseProposal(op1, nowSec + 20, { sourceEpochId: "ep-2", targetEpochId: "ep-3", sourceEpochHeight: 2, targetEpochHeight: 3 }),
      op1.signer,
    );
    const created2 = await svc.createProposal(prop2, nowSec + 20);
    expect(created2.status).toBe("PROPOSED");
  });

  it("3. Crash reconciliation, abort before ETCD_SEEDED, and clean Migration 011 rollback on empty DB", async () => {
    const { pool } = await createDisposableDb();
    const op1 = makeOp("op-rec-1");
    const op2 = makeOp("op-rec-2");
    const opKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, publicKeyHex: op1.publicKeyHex, keyFingerprint: op1.keyFingerprint },
      { operatorId: op2.operatorId, publicKeyHex: op2.publicKeyHex, keyFingerprint: op2.keyFingerprint },
    ];
    const svc = new RecoveryIntentService(pool, opKeys);
    const nowSec = Math.floor(Date.now() / 1000);

    const prop = await signRecoveryIntentProposal(makeBaseProposal(op1, nowSec), op1.signer);
    await svc.createProposal(prop, nowSec);
    const app = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        expectedEtcdClusterId: prop.expectedEtcdClusterId,
        proposalDigest: prop.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: prop.expiresAtSeconds,
      },
      op2.signer,
    );
    const approved = await svc.approveIntent({ intentId: prop.intentId, expectedVersion: 1n, approval: app, nowSeconds: nowSec + 2 });

    // Crash reconciliation: APPROVED + unreachable etcd -> AMBIGUOUS (never infers success)
    expect(
      reconcileRecoveryIntent({ intent: approved, etcdObservation: { reachable: false } }).outcome,
    ).toBe("AMBIGUOUS");

    // APPROVED + empty etcd -> NOT_STARTED
    expect(
      reconcileRecoveryIntent({ intent: approved, etcdObservation: { reachable: true } }).nextStep,
    ).toBe("READY_FOR_ETCD_SEED");

    // APPROVED + etcd already seeded with matching target epoch -> AMBIGUOUS -> RECORD_ETCD_SEEDED
    const recMatched = reconcileRecoveryIntent({
      intent: approved,
      etcdObservation: {
        reachable: true,
        clusterId: prop.clusterId,
        etcdClusterId: prop.expectedEtcdClusterId,
        epochId: prop.targetEpochId,
        epochHeight: prop.targetEpochHeight,
      },
    });
    expect(recMatched.outcome).toBe("AMBIGUOUS");
    expect(recMatched.nextStep).toBe("RECORD_ETCD_SEEDED");

    // APPROVED -> ABORTED permitted before ETCD_SEEDED
    const abortSig = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        proposalDigest: prop.proposalDigest,
        fromStatus: "APPROVED",
        expectedVersion: "2",
        abortOperatorId: op2.operatorId,
        abortKeyFingerprint: op2.keyFingerprint,
        abortReason: "operator cancelled prior to seed",
        abortedAtSeconds: nowSec + 3,
      },
      op2.signer,
    );
    const aborted = await svc.abortIntent({ intentId: prop.intentId, expectedVersion: 2n, abort: abortSig, nowSeconds: nowSec + 3 });
    expect(aborted.status).toBe("ABORTED");

    // Clean rollback succeeds on an empty witness_etcd_recovery_intents table
    const { pool: emptyPool } = await createDisposableDb();
    await emptyPool.query(fs.readFileSync(MIG_011_ROLLBACK_FILE, "utf8"));
    const tblGone = await emptyPool.query(
      `SELECT COUNT(*)::INT AS cnt FROM information_schema.tables WHERE table_name = 'witness_etcd_recovery_intents'`,
    );
    expect(tblGone.rows[0].cnt).toBe(0);
    await emptyPool.query(fs.readFileSync(MIG_011_FILE, "utf8"));
    const tblBack = await emptyPool.query(
      `SELECT COUNT(*)::INT AS cnt FROM information_schema.tables WHERE table_name = 'witness_etcd_recovery_intents'`,
    );
    expect(tblBack.rows[0].cnt).toBe(1);
  });

  it("4. F-4D2-03: abort signature binds fromStatus & expectedVersion and rejects replay/stale/incomplete payloads", async () => {
    const { pool } = await createDisposableDb();
    const op1 = makeOp("op-1");
    const op2 = makeOp("op-2");
    const trustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, keyFingerprint: op1.keyFingerprint, publicKeyHex: op1.publicKeyHex },
      { operatorId: op2.operatorId, keyFingerprint: op2.keyFingerprint, publicKeyHex: op2.publicKeyHex },
    ];
    const svc = new RecoveryIntentService(pool, trustedKeys);
    const nowSec = Math.floor(Date.now() / 1000);

    const makeProposal = (id: string) =>
      signRecoveryIntentProposal(
        makeBaseProposal(op1, nowSec, { intentId: id, clusterId: "cluster-4d2-abort-bind" }),
        op1.signer,
      );

    // 4a. Incomplete/legacy abort payload without fromStatus/expectedVersion is rejected
    const incompleteAbort = {
      schemaVersion: 1,
      purpose: "RECOVERY_INTENT_ABORT_V1",
      intentId: "intent-incomplete",
      clusterId: "cluster-4d2-abort-bind",
      proposalDigest: "d".repeat(64),
      abortOperatorId: op1.operatorId,
      abortKeyFingerprint: op1.keyFingerprint,
      abortReason: "legacy",
      abortedAtSeconds: nowSec,
    } as unknown as UnsignedRecoveryIntentAbortV1;
    expect(() => serializeRecoveryIntentAbortPreimage(incompleteAbort)).toThrow(/fromStatus/i);

    const badVerAbort: UnsignedRecoveryIntentAbortV1 = {
      ...incompleteAbort,
      fromStatus: "PROPOSED",
      expectedVersion: "0",
    };
    expect(() => serializeRecoveryIntentAbortPreimage(badVerAbort)).toThrow(/expectedVersion/i);

    // 4b. Abort signed for PROPOSED v1 succeeds on PROPOSED
    const p1 = await makeProposal("intent-abort-proposed-1");
    await svc.createProposal(p1, nowSec);
    const abortProposedV1 = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: p1.intentId,
        clusterId: p1.clusterId,
        proposalDigest: p1.proposalDigest,
        fromStatus: "PROPOSED",
        expectedVersion: "1",
        abortOperatorId: op1.operatorId,
        abortKeyFingerprint: op1.keyFingerprint,
        abortReason: "abort while proposed",
        abortedAtSeconds: nowSec + 1,
      },
      op1.signer,
    );
    const aborted1 = await svc.abortIntent({ intentId: p1.intentId, expectedVersion: 1n, abort: abortProposedV1, nowSeconds: nowSec + 1 });
    expect(aborted1.status).toBe("ABORTED");
    expect(aborted1.abort?.fromStatus).toBe("PROPOSED");
    expect(aborted1.abort?.expectedVersion).toBe("1");

    // 4c. Replay of PROPOSED v1 abort after approveIntent() (now APPROVED v2) is rejected
    const p2 = await makeProposal("intent-abort-replay-2");
    await svc.createProposal(p2, nowSec);
    const staleProposedAbort = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: p2.intentId,
        clusterId: p2.clusterId,
        proposalDigest: p2.proposalDigest,
        fromStatus: "PROPOSED",
        expectedVersion: "1",
        abortOperatorId: op1.operatorId,
        abortKeyFingerprint: op1.keyFingerprint,
        abortReason: "stale proposed abort",
        abortedAtSeconds: nowSec + 1,
      },
      op1.signer,
    );
    const approval2 = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: p2.intentId,
        clusterId: p2.clusterId,
        expectedEtcdClusterId: p2.expectedEtcdClusterId,
        proposalDigest: p2.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 2,
        expiresAtSeconds: p2.expiresAtSeconds,
      },
      op2.signer,
    );
    await svc.approveIntent({ intentId: p2.intentId, expectedVersion: 1n, approval: approval2, nowSeconds: nowSec + 2 });

    await expect(
      svc.abortIntent({ intentId: p2.intentId, expectedVersion: 2n, abort: staleProposedAbort, nowSeconds: nowSec + 3 }),
    ).rejects.toMatchObject({ code: "ABORT_STATE_MISMATCH" });
    await expect(
      svc.abortIntent({ intentId: p2.intentId, expectedVersion: 1n, abort: staleProposedAbort, nowSeconds: nowSec + 3 }),
    ).rejects.toMatchObject({ code: "STALE_VERSION_CONFLICT" });

    // 4d. Abort with wrong expectedVersion in signature fails ABORT_VERSION_MISMATCH
    const wrongVerAbort = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: p2.intentId,
        clusterId: p2.clusterId,
        proposalDigest: p2.proposalDigest,
        fromStatus: "APPROVED",
        expectedVersion: "99",
        abortOperatorId: op2.operatorId,
        abortKeyFingerprint: op2.keyFingerprint,
        abortReason: "wrong version",
        abortedAtSeconds: nowSec + 3,
      },
      op2.signer,
    );
    await expect(
      svc.abortIntent({ intentId: p2.intentId, expectedVersion: 2n, abort: wrongVerAbort, nowSeconds: nowSec + 3 }),
    ).rejects.toMatchObject({ code: "ABORT_VERSION_MISMATCH" });

    const validApprovedAbort = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: p2.intentId,
        clusterId: p2.clusterId,
        proposalDigest: p2.proposalDigest,
        fromStatus: "APPROVED",
        expectedVersion: "2",
        abortOperatorId: op2.operatorId,
        abortKeyFingerprint: op2.keyFingerprint,
        abortReason: "valid approved abort",
        abortedAtSeconds: nowSec + 3,
      },
      op2.signer,
    );
    expect(() =>
      verifyRecoveryIntentAbort({
        proposal: p2,
        abort: validApprovedAbort,
        operatorTrustedKeys: trustedKeys,
        currentStatus: "APPROVED",
        currentVersion: 2n,
        nowSeconds: nowSec + 3,
      }),
    ).not.toThrow();
  });

  it("5. F-4D2-02: concurrency races, direct SQL attacks, forged DB approval rejection, and pre-011 upgrade/rollback", async () => {
    const { pool } = await createDisposableDb();
    const op1 = makeOp("op-1");
    const op2 = makeOp("op-2");
    const trustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, keyFingerprint: op1.keyFingerprint, publicKeyHex: op1.publicKeyHex },
      { operatorId: op2.operatorId, keyFingerprint: op2.keyFingerprint, publicKeyHex: op2.publicKeyHex },
    ];
    const svc = new RecoveryIntentService(pool, trustedKeys);
    const nowSec = Math.floor(Date.now() / 1000);

    const makeProposal = (id: string, clusterId: string) =>
      signRecoveryIntentProposal(
        makeBaseProposal(op1, nowSec, { intentId: id, clusterId }),
        op1.signer,
      );

    // 5a. Concurrency: approveIntent vs abortIntent on PROPOSED v1
    const pRace1 = await makeProposal("intent-race-approve-abort", "cluster-race-1");
    await svc.createProposal(pRace1, nowSec);
    const appRace1 = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: pRace1.intentId,
        clusterId: pRace1.clusterId,
        expectedEtcdClusterId: pRace1.expectedEtcdClusterId,
        proposalDigest: pRace1.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: pRace1.expiresAtSeconds,
      },
      op2.signer,
    );
    const abtRace1 = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: pRace1.intentId,
        clusterId: pRace1.clusterId,
        proposalDigest: pRace1.proposalDigest,
        fromStatus: "PROPOSED",
        expectedVersion: "1",
        abortOperatorId: op1.operatorId,
        abortKeyFingerprint: op1.keyFingerprint,
        abortReason: "race abort",
        abortedAtSeconds: nowSec + 1,
      },
      op1.signer,
    );
    const [resApp, resAbt] = await Promise.allSettled([
      svc.approveIntent({ intentId: pRace1.intentId, expectedVersion: 1n, approval: appRace1, nowSeconds: nowSec + 1 }),
      svc.abortIntent({ intentId: pRace1.intentId, expectedVersion: 1n, abort: abtRace1, nowSeconds: nowSec + 1 }),
    ]);
    expect([resApp, resAbt].filter((r) => r.status === "fulfilled").length).toBe(1);
    expect([resApp, resAbt].filter((r) => r.status === "rejected").length).toBe(1);

    // 5b. Concurrency: recordEtcdSeeded vs abortIntent on APPROVED v2, plus concurrent idempotent retries
    const pRace2 = await makeProposal("intent-race-seed-abort", "cluster-race-2");
    await svc.createProposal(pRace2, nowSec);
    const appRace2 = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: pRace2.intentId,
        clusterId: pRace2.clusterId,
        expectedEtcdClusterId: pRace2.expectedEtcdClusterId,
        proposalDigest: pRace2.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: pRace2.expiresAtSeconds,
      },
      op2.signer,
    );
    await svc.approveIntent({ intentId: pRace2.intentId, expectedVersion: 1n, approval: appRace2, nowSeconds: nowSec + 1 });

    const etcdEv2: EtcdSeededEvidenceV1 = {
      intentId: pRace2.intentId,
      clusterId: pRace2.clusterId,
      etcdClusterId: pRace2.expectedEtcdClusterId,
      targetEpochId: pRace2.targetEpochId,
      targetEpochHeight: pRace2.targetEpochHeight,
      etcdTxnRevision: "42",
      anchorModRevision: "42",
      seededLogKey: "/w3u/log/1",
      seededEntryHash: "c".repeat(64),
      recordedAtSeconds: nowSec + 2,
    };
    const abtRace2 = await signRecoveryIntentAbort(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_ABORT_V1",
        intentId: pRace2.intentId,
        clusterId: pRace2.clusterId,
        proposalDigest: pRace2.proposalDigest,
        fromStatus: "APPROVED",
        expectedVersion: "2",
        abortOperatorId: op2.operatorId,
        abortKeyFingerprint: op2.keyFingerprint,
        abortReason: "race abort vs seed",
        abortedAtSeconds: nowSec + 2,
      },
      op2.signer,
    );
    const [resSeed, resAbt2] = await Promise.allSettled([
      svc.recordEtcdSeeded({ intentId: pRace2.intentId, expectedVersion: 2n, evidence: etcdEv2, nowSeconds: nowSec + 2 }),
      svc.abortIntent({ intentId: pRace2.intentId, expectedVersion: 2n, abort: abtRace2, nowSeconds: nowSec + 2 }),
    ]);
    expect([resSeed, resAbt2].filter((r) => r.status === "fulfilled").length).toBe(1);
    expect([resSeed, resAbt2].filter((r) => r.status === "rejected").length).toBe(1);

    // Concurrent idempotent retries on APPROVED -> ETCD_SEEDED both succeed
    const pIdemp = await makeProposal("intent-race-idemp", "cluster-race-idemp");
    await svc.createProposal(pIdemp, nowSec);
    const appIdemp = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: pIdemp.intentId,
        clusterId: pIdemp.clusterId,
        expectedEtcdClusterId: pIdemp.expectedEtcdClusterId,
        proposalDigest: pIdemp.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: pIdemp.expiresAtSeconds,
      },
      op2.signer,
    );
    await svc.approveIntent({ intentId: pIdemp.intentId, expectedVersion: 1n, approval: appIdemp, nowSeconds: nowSec + 1 });
    const etcdEvIdemp: EtcdSeededEvidenceV1 = {
      intentId: pIdemp.intentId,
      clusterId: pIdemp.clusterId,
      etcdClusterId: pIdemp.expectedEtcdClusterId,
      targetEpochId: pIdemp.targetEpochId,
      targetEpochHeight: pIdemp.targetEpochHeight,
      etcdTxnRevision: "77",
      anchorModRevision: "77",
      seededLogKey: "/w3u/log/1",
      seededEntryHash: "c".repeat(64),
      recordedAtSeconds: nowSec + 2,
    };
    const [retryA, retryB] = await Promise.allSettled([
      svc.recordEtcdSeeded({ intentId: pIdemp.intentId, expectedVersion: 2n, evidence: etcdEvIdemp, nowSeconds: nowSec + 2 }),
      svc.recordEtcdSeeded({ intentId: pIdemp.intentId, expectedVersion: 2n, evidence: etcdEvIdemp, nowSeconds: nowSec + 2 }),
    ]);
    const succeededRetries = [retryA, retryB].filter((r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof svc.recordEtcdSeeded>>> => r.status === "fulfilled");
    const failedRetries = [retryA, retryB].filter((r): r is PromiseRejectedResult => r.status === "rejected");
    expect(succeededRetries.length).toBeGreaterThanOrEqual(1);
    for (const s of succeededRetries) {
      expect(s.value.status).toBe("ETCD_SEEDED");
      expect(s.value.version).toBe(3n);
    }
    for (const f of failedRetries) {
      expect((f.reason as { code?: string })?.code).toBe("40001");
    }
    // Sequential idempotent retry after commit succeeds with identical record
    const seqRetry = await svc.recordEtcdSeeded({
      intentId: pIdemp.intentId,
      expectedVersion: 2n,
      evidence: etcdEvIdemp,
      nowSeconds: nowSec + 2,
    });
    expect(seqRetry.status).toBe("ETCD_SEEDED");
    expect(seqRetry.version).toBe(3n);

    // 5c. Direct SQL attacks against DB triggers
    await expect(
      pool.query(`UPDATE witness_etcd_recovery_intents SET cluster_id = 'tampered', version = version + 1 WHERE intent_id = $1`, [pIdemp.intentId]),
    ).rejects.toThrow(/immutable/i);
    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents
         SET status = 'PG_PROJECTED', pg_projected_evidence = '{}'::jsonb, pg_projected_at_seconds = 1, approver_operator_id = 'op-1', version = version + 1
         WHERE intent_id = $1`,
        [pIdemp.intentId],
      ),
    ).rejects.toThrow(/immutable/i);

    const pSql = await makeProposal("intent-sql-attack", "cluster-sql-attack");
    await svc.createProposal(pSql, nowSec);
    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents SET status = 'COMPLETED', terminal_audit_digest = $1, version = 2 WHERE intent_id = $2`,
        ["e".repeat(64), pSql.intentId],
      ),
    ).rejects.toThrow(/Invalid recovery intent transition|cannot/i);
    await expect(
      pool.query(
        `UPDATE witness_etcd_recovery_intents
         SET status = 'ABORTED', abort_operator_id = 'op-1', abort_key_fingerprint = $1, abort_signature_hex = $2, abort_reason = 'x', aborted_at_seconds = $3, version = 1
         WHERE intent_id = $4`,
        [op1.keyFingerprint, "f".repeat(128), nowSec + 2, pSql.intentId],
      ),
    ).rejects.toThrow(/version/i);
    await svc.abortIntent({
      intentId: pSql.intentId,
      expectedVersion: 1n,
      abort: await signRecoveryIntentAbort(
        {
          schemaVersion: 1,
          purpose: "RECOVERY_INTENT_ABORT_V1",
          intentId: pSql.intentId,
          clusterId: pSql.clusterId,
          proposalDigest: pSql.proposalDigest,
          fromStatus: "PROPOSED",
          expectedVersion: "1",
          abortOperatorId: op1.operatorId,
          abortKeyFingerprint: op1.keyFingerprint,
          abortReason: "terminal test",
          abortedAtSeconds: nowSec + 2,
        },
        op1.signer,
      ),
      nowSeconds: nowSec + 2,
    });
    await expect(
      pool.query(`UPDATE witness_etcd_recovery_intents SET status = 'PROPOSED', version = 3 WHERE intent_id = $1`, [pSql.intentId]),
    ).rejects.toThrow(/terminal|Invalid recovery intent transition/i);

    // 5d. Forged approval signature directly injected in PG is rejected by RecoveryIntentService
    const pForged = await makeProposal("intent-forged-db-approval", "cluster-forged-db");
    await svc.createProposal(pForged, nowSec);
    const forgedApprovalDigest = computeRecoveryApprovalDigest({
      schemaVersion: 1,
      purpose: "RECOVERY_INTENT_APPROVAL_V1",
      intentId: pForged.intentId,
      clusterId: pForged.clusterId,
      expectedEtcdClusterId: pForged.expectedEtcdClusterId,
      proposalDigest: pForged.proposalDigest,
      approverOperatorId: op2.operatorId,
      approverKeyFingerprint: op2.keyFingerprint,
      approvedAtSeconds: nowSec + 1,
      expiresAtSeconds: pForged.expiresAtSeconds,
    });
    await pool.query(
      `UPDATE witness_etcd_recovery_intents
       SET status = 'APPROVED',
           approver_operator_id = $1,
           approver_key_fingerprint = $2,
           approver_signature_hex = $3,
           approval_digest = $4,
           approved_at_seconds = $5,
           version = 2
       WHERE intent_id = $6`,
      [op2.operatorId, op2.keyFingerprint, "a".repeat(128), forgedApprovalDigest, nowSec + 1, pForged.intentId],
    );
    await expect(
      svc.recordEtcdSeeded({
        intentId: pForged.intentId,
        expectedVersion: 2n,
        evidence: {
          intentId: pForged.intentId,
          clusterId: pForged.clusterId,
          etcdClusterId: pForged.expectedEtcdClusterId,
          targetEpochId: pForged.targetEpochId,
          targetEpochHeight: pForged.targetEpochHeight,
          etcdTxnRevision: "88",
          anchorModRevision: "88",
          seededLogKey: "/w3u/log/1",
          seededEntryHash: "c".repeat(64),
          recordedAtSeconds: nowSec + 2,
        },
        nowSeconds: nowSec + 2,
      }),
    ).rejects.toMatchObject({ code: "INVALID_RECOVERY_SIGNATURE" });

    // 5e. Pre-Migration-011 upgrade -> verify schema objects -> non-empty rollback guard
    const { pool: pre011Pool } = await createDisposableDb();
    await pre011Pool.query(`DROP TABLE IF EXISTS witness_etcd_recovery_intents CASCADE`);
    await pre011Pool.query(fs.readFileSync(MIG_011_FILE, "utf8"));
    const idxRes = await pre011Pool.query(
      `SELECT indexname FROM pg_indexes WHERE tablename = 'witness_etcd_recovery_intents' AND indexname = 'uq_witness_etcd_recovery_active_cluster'`,
    );
    expect(idxRes.rows).toHaveLength(1);
    const trigRes = await pre011Pool.query(
      `SELECT trigger_name FROM information_schema.triggers WHERE event_object_table = 'witness_etcd_recovery_intents'`,
    );
    expect(trigRes.rows.length).toBeGreaterThanOrEqual(2);
    const preSvc = new RecoveryIntentService(pre011Pool, trustedKeys);
    await preSvc.createProposal(await makeProposal("intent-nonempty-rb", "cluster-nonempty-rb"), nowSec);
    await expect(pre011Pool.query(fs.readFileSync(MIG_011_ROLLBACK_FILE, "utf8"))).rejects.toThrow(/Refusing to roll back Migration 011|contains durable audit records/i);
  });

  it("6. F-4D2-01: reconcileRecoveryIntent() validates evidence and external observations across all post-APPROVED states", async () => {
    const { pool } = await createDisposableDb();
    const op1 = makeOp("op-1");
    const op2 = makeOp("op-2");
    const trustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, keyFingerprint: op1.keyFingerprint, publicKeyHex: op1.publicKeyHex },
      { operatorId: op2.operatorId, keyFingerprint: op2.keyFingerprint, publicKeyHex: op2.publicKeyHex },
    ];
    const svc = new RecoveryIntentService(pool, trustedKeys);
    const nowSec = Math.floor(Date.now() / 1000);

    const prop = await signRecoveryIntentProposal(
      makeBaseProposal(op1, nowSec, {
        intentId: "intent-reconcile-matrix",
        clusterId: "cluster-reconcile-matrix",
        proposedAppLogIndex: "10",
      }),
      op1.signer,
    );
    await svc.createProposal(prop, nowSec);
    const app = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        expectedEtcdClusterId: prop.expectedEtcdClusterId,
        proposalDigest: prop.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: prop.expiresAtSeconds,
      },
      op2.signer,
    );
    await svc.approveIntent({ intentId: prop.intentId, expectedVersion: 1n, approval: app, nowSeconds: nowSec + 1 });

    const validEtcdObs = {
      reachable: true,
      clusterId: prop.clusterId,
      etcdClusterId: prop.expectedEtcdClusterId,
      epochId: prop.targetEpochId,
      epochHeight: prop.targetEpochHeight,
      modRevision: "11",
    };
    const validPgObs = {
      epochId: prop.targetEpochId,
      etcdClusterId: prop.expectedEtcdClusterId,
      lastAppliedIndex: "10",
      lastAppliedEtcdRevision: "11",
    };
    const validCpObs = {
      reachable: true,
      minEpochId: prop.targetEpochId,
      minEpochHeight: prop.targetEpochHeight,
    };

    // ETCD_SEEDED checks
    const seeded = await svc.recordEtcdSeeded({
      intentId: prop.intentId,
      expectedVersion: 2n,
      evidence: {
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        etcdClusterId: prop.expectedEtcdClusterId,
        targetEpochId: prop.targetEpochId,
        targetEpochHeight: prop.targetEpochHeight,
        etcdTxnRevision: "11",
        anchorModRevision: "11",
        seededLogKey: "/w3u/log/10",
        seededEntryHash: prop.proposedChainHeadHash,
        recordedAtSeconds: nowSec + 2,
      },
      nowSeconds: nowSec + 2,
    });
    expect(reconcileRecoveryIntent({ intent: seeded, etcdObservation: { reachable: false } }).outcome).toBe("AMBIGUOUS");
    expect(reconcileRecoveryIntent({ intent: seeded, etcdObservation: validEtcdObs }).outcome).toBe("AMBIGUOUS");
    expect(
      reconcileRecoveryIntent({
        intent: seeded,
        etcdObservation: { ...validEtcdObs, epochId: "ep-wrong" },
        pgObservation: null,
      }).outcome,
    ).toBe("FAILED");
    expect(
      reconcileRecoveryIntent({
        intent: { ...seeded, etcdSeededEvidence: { ...seeded.etcdSeededEvidence!, intentId: "wrong-intent" } },
        etcdObservation: validEtcdObs,
        pgObservation: null,
      }).outcome,
    ).toBe("FAILED");
    expect(
      reconcileRecoveryIntent({ intent: seeded, etcdObservation: validEtcdObs, pgObservation: null }).nextStep,
    ).toBe("RECORD_PG_PROJECTED");

    // PG_PROJECTED checks
    const pgProj = await svc.recordPgProjected({
      intentId: prop.intentId,
      expectedVersion: 3n,
      evidence: {
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        etcdClusterId: prop.expectedEtcdClusterId,
        targetEpochId: prop.targetEpochId,
        targetEpochHeight: prop.targetEpochHeight,
        etcdTxnRevision: "11",
        projectedAppLogIndex: "10",
        projectedChainHeadHash: prop.proposedChainHeadHash,
        recordedAtSeconds: nowSec + 3,
      },
    });
    expect(
      reconcileRecoveryIntent({
        intent: pgProj,
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: { reachable: false },
      }).outcome,
    ).toBe("AMBIGUOUS");
    expect(
      reconcileRecoveryIntent({
        intent: pgProj,
        etcdObservation: validEtcdObs,
        pgObservation: { ...validPgObs, epochId: "epoch-wrong" },
        checkpointObservation: { reachable: true, minEpochId: prop.sourceEpochId, minEpochHeight: prop.sourceEpochHeight },
      }).outcome,
    ).toBe("FAILED");
    expect(
      reconcileRecoveryIntent({
        intent: pgProj,
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: { reachable: true, minEpochId: prop.sourceEpochId, minEpochHeight: prop.sourceEpochHeight },
      }).nextStep,
    ).toBe("RECORD_CHECKPOINT_ADVANCED");

    // CHECKPOINT_ADVANCED checks
    const cpAdv = await svc.recordCheckpointAdvanced({
      intentId: prop.intentId,
      expectedVersion: 4n,
      evidence: {
        intentId: prop.intentId,
        clusterId: prop.clusterId,
        targetEpochId: prop.targetEpochId,
        targetEpochHeight: prop.targetEpochHeight,
        priorCheckpointDigest: prop.recoveryCheckpointDigest,
        newCheckpointDigest: "f".repeat(64),
        recordedAtSeconds: nowSec + 4,
      },
    });
    expect(
      reconcileRecoveryIntent({
        intent: cpAdv,
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: { reachable: false },
      }).outcome,
    ).toBe("AMBIGUOUS");
    expect(
      reconcileRecoveryIntent({
        intent: cpAdv,
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: { reachable: true, minEpochId: prop.sourceEpochId, minEpochHeight: prop.sourceEpochHeight },
      }).outcome,
    ).toBe("FAILED");
    expect(
      reconcileRecoveryIntent({
        intent: cpAdv,
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: validCpObs,
      }).nextStep,
    ).toBe("COMPLETE_INTENT");

    // COMPLETED checks
    const completed = await svc.completeIntent({ intentId: prop.intentId, expectedVersion: 5n });
    expect(
      reconcileRecoveryIntent({
        intent: completed,
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: validCpObs,
      }).outcome,
    ).toBe("COMPLETED_VERIFIED");
    expect(
      reconcileRecoveryIntent({
        intent: completed,
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: { reachable: false },
      }).outcome,
    ).toBe("AMBIGUOUS");
    expect(
      reconcileRecoveryIntent({
        intent: { ...completed, terminalAuditDigest: "0".repeat(64) },
        etcdObservation: validEtcdObs,
        pgObservation: validPgObs,
        checkpointObservation: validCpObs,
      }).outcome,
    ).toBe("FAILED");

    // ABORTED checks
    const pAbt = await signRecoveryIntentProposal(
      makeBaseProposal(op1, nowSec, { intentId: "intent-aborted-reconcile", clusterId: "cluster-abt-rec" }),
      op1.signer,
    );
    await svc.createProposal(pAbt, nowSec);
    const abortedRec = await svc.abortIntent({
      intentId: pAbt.intentId,
      expectedVersion: 1n,
      abort: await signRecoveryIntentAbort(
        {
          schemaVersion: 1,
          purpose: "RECOVERY_INTENT_ABORT_V1",
          intentId: pAbt.intentId,
          clusterId: pAbt.clusterId,
          proposalDigest: pAbt.proposalDigest,
          fromStatus: "PROPOSED",
          expectedVersion: "1",
          abortOperatorId: op1.operatorId,
          abortKeyFingerprint: op1.keyFingerprint,
          abortReason: "aborted clean",
          abortedAtSeconds: nowSec + 1,
        },
        op1.signer,
      ),
      nowSeconds: nowSec + 1,
    });
    expect(reconcileRecoveryIntent({ intent: abortedRec }).outcome).toBe("COMPLETED_VERIFIED");
    expect(
      reconcileRecoveryIntent({
        intent: abortedRec,
        etcdObservation: {
          reachable: true,
          clusterId: pAbt.clusterId,
          etcdClusterId: pAbt.expectedEtcdClusterId,
          epochId: pAbt.targetEpochId,
          epochHeight: pAbt.targetEpochHeight,
        },
      }).outcome,
    ).toBe("FAILED");
    expect(
      reconcileRecoveryIntent({
        intent: { ...abortedRec, abort: null },
      }).outcome,
    ).toBe("FAILED");
  });
});
