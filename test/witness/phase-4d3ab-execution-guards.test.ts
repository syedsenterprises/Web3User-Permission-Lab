/**
 * Web3User Permission Lab — BLK-05 Phase 4D-3A & 4D-3B
 * Unit & Disposable PostgreSQL Integration Tests for:
 *   - 4D-3A: OperationalRecoveryAuthorizationV1
 *   - 4D-3B: PostgresRecoveryExecutionLock (Migration 012)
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
  RecoveryIntentService,
  signRecoveryIntentApproval,
  signRecoveryIntentProposal,
  type PersistedRecoveryIntentRecord,
  type UnsignedRecoveryIntentProposalV1,
} from "../../src/witness/recovery-intents.js";
import {
  PostgresRecoveryExecutionLock,
  RecoveryExecutionGuardError,
  serializeOperationalRecoveryAuthorizationPreimage,
  signOperationalRecoveryAuthorization,
  verifyHistoricalOperationalRecoveryAuthorizationV1,
  verifyOperationalRecoveryAuthorization,
  type UnsignedOperationalRecoveryAuthorizationV1,
} from "../../src/witness/recovery-execution-guards.js";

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
const MIG_012_FILE = path.resolve(__dirname, "../../src/witness/migrations/012_blk05_recovery_execution_locks.sql");
const MIG_012_ROLLBACK_FILE = path.resolve(__dirname, "../../src/witness/migrations/012_blk05_recovery_execution_locks.rollback.sql");

function makeOp(operatorId: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalEd25519WitnessSigner(operatorId, privateKey, publicKey);
  const publicKeyHex = signer.getPublicKeyHex();
  const keyFingerprint = computeKeyFingerprint(Buffer.from(publicKeyHex, "hex"));
  return { operatorId, signer, publicKeyHex, keyFingerprint };
}

describe("BLK-05 Phase 4D-3A & 4D-3B: Operational Recovery Authorization & Distributed Execution Lock", () => {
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
    const dbName = `w3u_4d3ab_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDatabases.push(dbName);
    const databaseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${dbName}`;
    const pool = createManagedTestPool({ connectionString: databaseUrl, max: 8 });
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
      MIG_012_FILE,
    ]) {
      await pool.query(fs.readFileSync(file, "utf8"));
    }
    return { pool, dbName };
  }

  async function buildApprovedIntent(
    op1: ReturnType<typeof makeOp>,
    op2: ReturnType<typeof makeOp>,
    nowSec: number,
  ): Promise<PersistedRecoveryIntentRecord> {
    const unsignedProp: UnsignedRecoveryIntentProposalV1 = {
      schemaVersion: 1,
      purpose: "RECOVERY_INTENT_PROPOSAL_V1",
      intentId: `intent-${randomUUID()}`,
      clusterId: "cl-4d3a",
      expectedEtcdClusterId: "9876543210123456789",
      sourceEpochId: "ep-1",
      targetEpochId: "ep-2",
      sourceEpochHeight: 1,
      targetEpochHeight: 2,
      operationType: "ETCD_TOTAL_LOSS_RESEED",
      recoveryCheckpointDigest: "a".repeat(64),
      recoveryManifestDigest: "b".repeat(64),
      proposedAppLogIndex: "10",
      proposedChainHeadHash: "c".repeat(64),
      proposerOperatorId: op1.operatorId,
      proposerKeyFingerprint: op1.keyFingerprint,
      proposedAtSeconds: nowSec,
      expiresAtSeconds: nowSec + 3600,
    };
    const proposal = await signRecoveryIntentProposal(unsignedProp, op1.signer);
    const approval = await signRecoveryIntentApproval(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_APPROVAL_V1",
        intentId: proposal.intentId,
        clusterId: proposal.clusterId,
        expectedEtcdClusterId: proposal.expectedEtcdClusterId,
        proposalDigest: proposal.proposalDigest,
        approverOperatorId: op2.operatorId,
        approverKeyFingerprint: op2.keyFingerprint,
        approvedAtSeconds: nowSec + 1,
        expiresAtSeconds: proposal.expiresAtSeconds,
      },
      op2.signer,
    );
    return {
      proposal,
      approval,
      status: "APPROVED",
      version: 2n,
      etcdSeededEvidence: null,
      etcdSeededAtSeconds: null,
      pgProjectedEvidence: null,
      pgProjectedAtSeconds: null,
      checkpointAdvancedEvidence: null,
      checkpointAdvancedAtSeconds: null,
      abort: null,
      completedAtSeconds: null,
      terminalAuditDigest: null,
    };
  }

  it("1. Phase 4D-3A: OperationalRecoveryAuthorizationV1 verification matrix", async () => {
    const op1 = makeOp("op-proposer");
    const op2 = makeOp("op-approver");
    const op3 = makeOp("op-executor");
    const opUnknown = makeOp("op-unknown");
    const trustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, keyFingerprint: op1.keyFingerprint, publicKeyHex: op1.publicKeyHex },
      { operatorId: op2.operatorId, keyFingerprint: op2.keyFingerprint, publicKeyHex: op2.publicKeyHex },
      { operatorId: op3.operatorId, keyFingerprint: op3.keyFingerprint, publicKeyHex: op3.publicKeyHex },
    ];
    const nowSec = Math.floor(Date.now() / 1000);
    const intent = await buildApprovedIntent(op1, op2, nowSec);

    const baseAuth: UnsignedOperationalRecoveryAuthorizationV1 = {
      schemaVersion: 1,
      purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V1",
      intentId: intent.proposal.intentId,
      clusterId: intent.proposal.clusterId,
      proposalDigest: intent.proposal.proposalDigest,
      targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
      operatorId: op3.operatorId,
      operatorKeyFingerprint: op3.keyFingerprint,
      issuedAt: nowSec + 2,
      expiresAt: nowSec + 600,
    };
    const validAuth = await signOperationalRecoveryAuthorization(baseAuth, op3.signer);

    // Execution verifier rejects V1 unconditionally (Decision 5 / B1)
    expect(() =>
      verifyOperationalRecoveryAuthorization({
        authorization: validAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/rejected for execution/i);

    // Historical V1 audit verifier passes
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: validAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).not.toThrow();

    // Invalid signature
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: {
          ...validAuth,
          signature: `${validAuth.signature.slice(0, -1)}${validAuth.signature.endsWith("0") ? "1" : "0"}`,
        },
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/Invalid operational recovery Ed25519 signature/i);

    // Unknown signer
    const unknownAuth = await signOperationalRecoveryAuthorization(
      { ...baseAuth, operatorId: opUnknown.operatorId, operatorKeyFingerprint: opUnknown.keyFingerprint },
      opUnknown.signer,
    );
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: unknownAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/Untrusted operational recovery operator/i);

    // Wrong fingerprint
    const wrongFpAuth = await signOperationalRecoveryAuthorization(
      { ...baseAuth, operatorKeyFingerprint: "d".repeat(64) },
      op3.signer,
    );
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: wrongFpAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/Untrusted operational recovery operator/i);

    // Expired authorization
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: validAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 601,
      }),
    ).toThrow(/expired/i);

    // Future-issued authorization
    const futureAuth = await signOperationalRecoveryAuthorization(
      { ...baseAuth, issuedAt: nowSec + 1000, expiresAt: nowSec + 2000 },
      op3.signer,
    );
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: futureAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/clock skew/i);

    // Wrong intentId / clusterId / proposalDigest
    for (const [field, val] of [
      ["intentId", "wrong-intent"],
      ["clusterId", "wrong-cluster"],
      ["proposalDigest", "e".repeat(64)],
    ] as const) {
      const bad = await signOperationalRecoveryAuthorization({ ...baseAuth, [field]: val }, op3.signer);
      expect(() =>
        verifyHistoricalOperationalRecoveryAuthorizationV1({
          authorization: bad,
          intent,
          targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
          operatorTrustedKeys: trustedKeys,
          nowSeconds: nowSec + 5,
        }),
      ).toThrow(/does not match target recovery intent/i);
    }

    // Wrong targetEtcdClusterId
    const wrongTargetAuth = await signOperationalRecoveryAuthorization(
      { ...baseAuth, targetEtcdClusterId: "1111111111111111111" },
      op3.signer,
    );
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: wrongTargetAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/targetEtcdClusterId/i);

    // Non-APPROVED intent rejected
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: validAuth,
        intent: { ...intent, status: "PROPOSED", approval: null },
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/requires an APPROVED intent/i);

    // Malformed canonical encoding rejected
    expect(() =>
      serializeOperationalRecoveryAuthorizationPreimage({
        ...baseAuth,
        targetEtcdClusterId: "09876",
      }),
    ).toThrow(/targetEtcdClusterId/i);
    expect(() =>
      serializeOperationalRecoveryAuthorizationPreimage({
        ...baseAuth,
        expiresAt: baseAuth.issuedAt,
      }),
    ).toThrow(/expiresAt must exceed issuedAt/i);
    expect(() =>
      serializeOperationalRecoveryAuthorizationPreimage({
        ...baseAuth,
        purpose: "WRONG_PURPOSE" as "RECOVERY_EXECUTION_AUTHORIZATION_V1",
      }),
    ).toThrow(/Unsupported operational authorization/i);

    // Operator separation: proposer or approver cannot sign operational authorization
    const proposerOpAuth = await signOperationalRecoveryAuthorization(
      { ...baseAuth, operatorId: op1.operatorId, operatorKeyFingerprint: op1.keyFingerprint },
      op1.signer,
    );
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: proposerOpAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/distinct from intent proposer and approver/i);

    const approverOpAuth = await signOperationalRecoveryAuthorization(
      { ...baseAuth, operatorId: op2.operatorId, operatorKeyFingerprint: op2.keyFingerprint },
      op2.signer,
    );
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: approverOpAuth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/distinct from intent proposer and approver/i);
  });

  it("2. Phase 4D-3B: concurrent lock acquisition, expiry takeover, stale owner rejection, and monotonic fencing tokens", async () => {
    const { pool } = await createDisposableDb();
    const lockA = new PostgresRecoveryExecutionLock(pool);
    const lockB = new PostgresRecoveryExecutionLock(pool);
    const lockC = new PostgresRecoveryExecutionLock(pool);
    const lockD = new PostgresRecoveryExecutionLock(pool);
    const nowSec = Math.floor(Date.now() / 1000);

    // Concurrent acquisition by 4 separate clients -> exactly 1 succeeds with fencingToken = 1n
    const results = await Promise.allSettled([
      lockA.acquire({ clusterId: "cl-lock-1", intentId: "int-1", ownerId: "worker-a", ttlSeconds: 30, nowSeconds: nowSec }),
      lockB.acquire({ clusterId: "cl-lock-1", intentId: "int-1", ownerId: "worker-b", ttlSeconds: 30, nowSeconds: nowSec }),
      lockC.acquire({ clusterId: "cl-lock-1", intentId: "int-1", ownerId: "worker-c", ttlSeconds: 30, nowSeconds: nowSec }),
      lockD.acquire({ clusterId: "cl-lock-1", intentId: "int-1", ownerId: "worker-d", ttlSeconds: 30, nowSeconds: nowSec }),
    ]);
    const winners = results.filter((r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof lockA.acquire>>> => r.status === "fulfilled");
    const losers = results.filter((r) => r.status === "rejected");
    expect(winners).toHaveLength(1);
    expect(losers).toHaveLength(3);
    const lease1 = winners[0].value;
    expect(lease1.fencingToken).toBe(1n);
    expect(lease1.leaseVersion).toBe(1n);

    // Idempotent retry by same owner with same lockId before expiry returns exact same lease
    const idemp = await lockA.acquire({
      clusterId: "cl-lock-1",
      intentId: "int-1",
      ownerId: lease1.ownerId,
      lockId: lease1.lockId,
      ttlSeconds: 30,
      nowSeconds: nowSec + 5,
    });
    expect(idemp.fencingToken).toBe(1n);
    expect(idemp.leaseVersion).toBe(1n);

    // Active renewal extends lease and increments leaseVersion, keeping fencingToken = 1n
    const renewed = await lockA.renew({
      clusterId: "cl-lock-1",
      ownerId: lease1.ownerId,
      lockId: lease1.lockId,
      fencingToken: lease1.fencingToken,
      ttlSeconds: 30,
      nowSeconds: nowSec + 10,
    });
    expect(renewed.fencingToken).toBe(1n);
    expect(renewed.leaseVersion).toBe(2n);
    expect(renewed.expiresAtSeconds).toBe(nowSec + 40);

    // After lease expires, successor acquires with fencingToken = 2n
    const lease2 = await lockB.acquire({
      clusterId: "cl-lock-1",
      intentId: "int-1",
      ownerId: "worker-successor",
      ttlSeconds: 30,
      nowSeconds: nowSec + 40,
    });
    expect(lease2.fencingToken).toBe(2n);
    expect(lease2.leaseVersion).toBe(3n);
    expect(lease2.ownerId).toBe("worker-successor");

    // Stale owner renewal and release are rejected
    await expect(
      lockA.renew({
        clusterId: "cl-lock-1",
        ownerId: lease1.ownerId,
        lockId: lease1.lockId,
        fencingToken: lease1.fencingToken,
        ttlSeconds: 30,
        nowSeconds: nowSec + 45,
      }),
    ).rejects.toMatchObject({ code: "STALE_FENCING_TOKEN" });

    await expect(
      lockA.release({
        clusterId: "cl-lock-1",
        ownerId: lease1.ownerId,
        lockId: lease1.lockId,
        fencingToken: lease1.fencingToken,
        nowSeconds: nowSec + 45,
      }),
    ).rejects.toMatchObject({ code: "STALE_FENCING_TOKEN" });

    // Successor releases cleanly, preserving fencingToken = 2n
    const rel = await lockB.release({
      clusterId: "cl-lock-1",
      ownerId: lease2.ownerId,
      lockId: lease2.lockId,
      fencingToken: lease2.fencingToken,
      nowSeconds: nowSec + 45,
    });
    expect(rel.released).toBe(true);
    expect(rel.fencingToken).toBe(2n);

    // Process restart (new lock instance) re-acquires -> fencingToken = 3n (never resets!)
    const restartedLock = new PostgresRecoveryExecutionLock(pool);
    const lease3 = await restartedLock.acquire({
      clusterId: "cl-lock-1",
      intentId: "int-2",
      ownerId: "worker-restarted",
      ttlSeconds: 30,
      nowSeconds: nowSec + 50,
    });
    expect(lease3.fencingToken).toBe(3n);
    expect(lease3.leaseVersion).toBe(5n);

    // DB DELETE is blocked so fencing_token history cannot be wiped
    await expect(
      pool.query(`DELETE FROM witness_recovery_execution_locks WHERE cluster_id = 'cl-lock-1'`),
    ).rejects.toThrow(/cannot be deleted/i);
  });

  it("3. Phase 4D-3B: ambiguous outcome reconciliation, tx rollback, fenced state transitions, and Migration 012 guards", async () => {
    const { pool } = await createDisposableDb();
    const lock = new PostgresRecoveryExecutionLock(pool);
    const op1 = makeOp("op-1");
    const op2 = makeOp("op-2");
    const trustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, keyFingerprint: op1.keyFingerprint, publicKeyHex: op1.publicKeyHex },
      { operatorId: op2.operatorId, keyFingerprint: op2.keyFingerprint, publicKeyHex: op2.publicKeyHex },
    ];
    const intentSvc = new RecoveryIntentService(pool, trustedKeys);
    const nowSec = Math.floor(Date.now() / 1000);

    // Absent reconciliation
    expect((await lock.reconcileAmbiguousLockOutcome({ clusterId: "cl-ambig", ownerId: "w1", nowSeconds: nowSec })).status).toBe("ABSENT");

    // Acquire lock -> HELD_BY_CALLER vs HELD_BY_OTHER -> EXPIRED -> RELEASED
    const lease1 = await lock.acquire({ clusterId: "cl-ambig", intentId: "int-a", ownerId: "w1", ttlSeconds: 20, nowSeconds: nowSec });
    expect(
      (await lock.reconcileAmbiguousLockOutcome({ clusterId: "cl-ambig", ownerId: "w1", lockId: lease1.lockId, expectedFencingToken: lease1.fencingToken, nowSeconds: nowSec + 5 })).status,
    ).toBe("HELD_BY_CALLER");
    expect(
      (await lock.reconcileAmbiguousLockOutcome({ clusterId: "cl-ambig", ownerId: "w2", nowSeconds: nowSec + 5 })).status,
    ).toBe("HELD_BY_OTHER");
    expect(
      (await lock.reconcileAmbiguousLockOutcome({ clusterId: "cl-ambig", ownerId: "w1", nowSeconds: nowSec + 25 })).status,
    ).toBe("EXPIRED");

    // Protected fenced state transition: rollback on error leaves DB untouched
    const prop = await signRecoveryIntentProposal(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_INTENT_PROPOSAL_V1",
        intentId: "int-fenced-tx",
        clusterId: "cl-ambig",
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
      },
      op1.signer,
    );
    await intentSvc.createProposal(prop, nowSec);

    await expect(
      lock.withFencedPgTransaction(
        { clusterId: "cl-ambig", ownerId: "w1", lockId: lease1.lockId, fencingToken: lease1.fencingToken, nowSeconds: nowSec + 5 },
        async (client) => {
          await client.query(`INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-rollback-test', 99, 1000)`);
          throw new Error("simulated crash inside fenced tx");
        },
      ),
    ).rejects.toThrow(/simulated crash/i);

    const epRes = await pool.query(`SELECT COUNT(*)::INT AS cnt FROM witness_epochs WHERE epoch_id = 'ep-rollback-test'`);
    expect(epRes.rows[0].cnt).toBe(0);

    // Expired lease cannot execute protected transition
    await expect(
      lock.withFencedPgTransaction(
        { clusterId: "cl-ambig", ownerId: "w1", lockId: lease1.lockId, fencingToken: lease1.fencingToken, nowSeconds: nowSec + 25 },
        async () => "should-not-run",
      ),
    ).rejects.toMatchObject({ code: "LEASE_EXPIRED" });

    // Successor acquires (fencingToken = 2n) and executes protected transition; stale w1 write fails STALE_FENCING_TOKEN
    const lease2 = await lock.acquire({ clusterId: "cl-ambig", intentId: "int-fenced-tx", ownerId: "w2", ttlSeconds: 30, nowSeconds: nowSec + 25 });
    expect(lease2.fencingToken).toBe(2n);

    await expect(
      lock.withFencedPgTransaction(
        { clusterId: "cl-ambig", ownerId: "w1", lockId: lease1.lockId, fencingToken: lease1.fencingToken, nowSeconds: nowSec + 26 },
        async () => "stale-owner-must-fail",
      ),
    ).rejects.toMatchObject({ code: "STALE_FENCING_TOKEN" });

    const committed = await lock.withFencedPgTransaction(
      { clusterId: "cl-ambig", ownerId: "w2", lockId: lease2.lockId, fencingToken: lease2.fencingToken, nowSeconds: nowSec + 26 },
      async (_client, activeLease) => activeLease.fencingToken,
    );
    expect(committed).toBe(2n);

    await lock.release({ clusterId: "cl-ambig", ownerId: "w2", lockId: lease2.lockId, fencingToken: lease2.fencingToken, nowSeconds: nowSec + 27 });
    expect(
      (await lock.reconcileAmbiguousLockOutcome({ clusterId: "cl-ambig", ownerId: "w2", nowSeconds: nowSec + 28 })).status,
    ).toBe("RELEASED");

    // Migration 012 rollback refuses when lock history exists
    await expect(pool.query(fs.readFileSync(MIG_012_ROLLBACK_FILE, "utf8"))).rejects.toThrow(
      /Refusing to roll back Migration 012|durable fencing-token history/i,
    );

    // Migration 012 rollback succeeds on an empty witness_recovery_execution_locks table and re-applies cleanly
    const { pool: emptyPool } = await createDisposableDb();
    await emptyPool.query(fs.readFileSync(MIG_012_ROLLBACK_FILE, "utf8"));
    const gone = await emptyPool.query(
      `SELECT COUNT(*)::INT AS cnt FROM information_schema.tables WHERE table_name = 'witness_recovery_execution_locks'`,
    );
    expect(gone.rows[0].cnt).toBe(0);
    await emptyPool.query(fs.readFileSync(MIG_012_FILE, "utf8"));
    const back = await emptyPool.query(
      `SELECT COUNT(*)::INT AS cnt FROM information_schema.tables WHERE table_name = 'witness_recovery_execution_locks'`,
    );
    expect(back.rows[0].cnt).toBe(1);
  });

  it("4. F-4D3AB-01: rejects malformed numeric time inputs (NaN, +/-Infinity, negative, fractional, unsafe int) and preserves boundary behavior", async () => {
    const op1 = makeOp("op-prop");
    const op2 = makeOp("op-app");
    const op3 = makeOp("op-exec");
    const trustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, keyFingerprint: op1.keyFingerprint, publicKeyHex: op1.publicKeyHex },
      { operatorId: op2.operatorId, keyFingerprint: op2.keyFingerprint, publicKeyHex: op2.publicKeyHex },
      { operatorId: op3.operatorId, keyFingerprint: op3.keyFingerprint, publicKeyHex: op3.publicKeyHex },
    ];
    const nowSec = Math.floor(Date.now() / 1000);
    const intent = await buildApprovedIntent(op1, op2, nowSec);
    const auth = await signOperationalRecoveryAuthorization(
      {
        schemaVersion: 1,
        purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V1",
        intentId: intent.proposal.intentId,
        clusterId: intent.proposal.clusterId,
        proposalDigest: intent.proposal.proposalDigest,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorId: op3.operatorId,
        operatorKeyFingerprint: op3.keyFingerprint,
        issuedAt: nowSec + 2,
        expiresAt: nowSec + 60,
      },
      op3.signer,
    );

    const invalidNums = [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      -1,
      1.5,
      Number.MAX_SAFE_INTEGER + 1,
    ];

    for (const bad of invalidNums) {
      expect(() =>
        verifyHistoricalOperationalRecoveryAuthorizationV1({
          authorization: auth,
          intent,
          targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
          operatorTrustedKeys: trustedKeys,
          nowSeconds: bad,
        }),
      ).toThrow(/nowSeconds must be a non-negative safe integer/i);

      expect(() =>
        verifyHistoricalOperationalRecoveryAuthorizationV1({
          authorization: auth,
          intent,
          targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
          operatorTrustedKeys: trustedKeys,
          nowSeconds: nowSec + 5,
          maxClockSkewSeconds: bad,
        }),
      ).toThrow(/maxClockSkewSeconds must be a non-negative safe integer/i);
    }

    // Boundary positive checks: exact expiresAt and maxClockSkewSeconds = 0
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: auth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: auth.expiresAt,
        maxClockSkewSeconds: 0,
      }),
    ).not.toThrow();
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: auth,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: auth.expiresAt + 1,
        maxClockSkewSeconds: 0,
      }),
    ).toThrow(/expired/i);

    // PG lock checks: reconcileAmbiguousLockOutcome & withFencedPgTransaction reject invalid nowSeconds with zero mutation
    const { pool } = await createDisposableDb();
    const lock = new PostgresRecoveryExecutionLock(pool);
    const lease = await lock.acquire({
      clusterId: "cl-f4d3ab01",
      intentId: "int-f4d3ab01",
      ownerId: "w-1",
      ttlSeconds: 30,
      nowSeconds: nowSec,
    });

    for (const bad of invalidNums) {
      await expect(
        lock.reconcileAmbiguousLockOutcome({
          clusterId: "cl-f4d3ab01",
          ownerId: "w-1",
          nowSeconds: bad,
        }),
      ).rejects.toThrow(/nowSeconds must be a non-negative safe integer/i);

      let mutated = false;
      await expect(
        lock.withFencedPgTransaction(
          {
            clusterId: "cl-f4d3ab01",
            ownerId: "w-1",
            lockId: lease.lockId,
            fencingToken: lease.fencingToken,
            nowSeconds: bad,
          },
          async (client) => {
            mutated = true;
            await client.query(
              `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('ep-should-not-exist', 999, 1000)`,
            );
          },
        ),
      ).rejects.toThrow(/nowSeconds must be a non-negative safe integer/i);
      expect(mutated).toBe(false);
    }

    const epCheck = await pool.query(`SELECT COUNT(*)::INT AS cnt FROM witness_epochs WHERE epoch_id = 'ep-should-not-exist'`);
    expect(epCheck.rows[0].cnt).toBe(0);
  });
});
