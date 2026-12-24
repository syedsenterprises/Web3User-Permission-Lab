/**
 * Web3User Permission Lab — BLK-05 Phase 4D-3C Gate A
 * Unit & Disposable PostgreSQL Integration Tests for:
 *   - Opaque AuthoritativeEtcdGenerationProof contract (zero minting API in Gate A)
 *   - Stage 1A: OperationalRecoveryAuthorizationV2, V1 rejection/audit, PostgresOperatorKeyRevocationStore, Migration 013
 *   - Stage 2: AwsS3ObjectStorageAdapter conditional ETag/If-Match, CheckpointResultIdentityV1, signed NOOP_SAME, CheckpointReattestationV1
 */

import { describe, it, expect, beforeAll, afterEach, afterAll, vi } from "vitest";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import pg from "pg";
import { fileURLToPath } from "node:url";
import { GetObjectCommand, PutObjectCommand } from "@aws-sdk/client-s3";

import {
  createManagedTestPool,
  destroyDisposableTestDb,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { computeKeyFingerprint } from "../../src/witness/cloud-kms-signer.js";
import * as EtcdGenProofModule from "../../src/witness/etcd-generation-proof.js";
import * as RecoveryGuardsModule from "../../src/witness/recovery-execution-guards.js";
import {
  assertAuthoritativeEtcdGenerationProof,
  computeConservativeMonotonicDeadlineNs,
  type AuthoritativeEtcdGenerationProof,
} from "../../src/witness/etcd-generation-proof.js";
import {
  PostgresOperatorKeyRevocationStore,
  RecoveryExecutionGuardError,
  computeOperationalAuthDigestV2,
  serializeOperationalRecoveryAuthorizationV2Preimage,
  signOperationalRecoveryAuthorization,
  signOperationalRecoveryAuthorizationV2,
  verifyHistoricalOperationalRecoveryAuthorizationV1,
  verifyOperationalRecoveryAuthorization,
  verifyOperationalRecoveryAuthorizationV2,
  type UnsignedOperationalRecoveryAuthorizationV1,
  type UnsignedOperationalRecoveryAuthorizationV2,
} from "../../src/witness/recovery-execution-guards.js";
import {
  RecoveryIntentService,
  signRecoveryIntentApproval,
  signRecoveryIntentProposal,
  type PersistedRecoveryIntentRecord,
  type UnsignedRecoveryIntentProposalV1,
} from "../../src/witness/recovery-intents.js";
import {
  S3ExternalCheckpointProvider,
  SnapshotManifestError,
  computeCheckpointResultDigest,
  computeSignedCheckpointObjectDigest,
  signCheckpointReattestationV1,
  signExternalCheckpointV1,
  verifyCheckpointForAdoption,
  verifyCheckpointReattestationV1,
  type AuthorizedEpochKey,
  type ExternalMonotonicityCheckpointV1,
  type OperatorTrustedKeyEntry,
  type S3ConditionalCheckpointAdapter,
} from "../../src/witness/snapshot-manifest.js";
import { AwsS3ObjectStorageAdapter, type S3ClientLike } from "../../src/witness/aws-s3-adapter.js";
import { SnapshotError, SnapshotIntegrityError } from "../../src/witness/snapshot-manager.js";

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
const MIG_013_FILE = path.resolve(__dirname, "../../src/witness/migrations/013_blk05_op_auth_and_operator_revocations.sql");
const MIG_013_ROLLBACK_FILE = path.resolve(
  __dirname,
  "../../src/witness/migrations/013_blk05_op_auth_and_operator_revocations.rollback.sql",
);

function makeOp(operatorId: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalEd25519WitnessSigner(operatorId, privateKey, publicKey);
  const publicKeyHex = signer.getPublicKeyHex();
  const keyFingerprint = computeKeyFingerprint(Buffer.from(publicKeyHex, "hex"));
  return { operatorId, signer, publicKeyHex, keyFingerprint };
}

describe("BLK-05 Phase 4D-3C Gate A: Stage 1A + Stage 2 Foundations", () => {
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
    vi.useRealTimers();
    while (activePools.length > 0) {
      const { dbName, pool } = activePools.pop()!;
      await destroyDisposableTestDb({ adminPool, dbName, pool, trackedDatabases: createdDatabases });
    }
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDatabases);
  });

  async function createDisposableDb() {
    const dbName = `w3u_4d3c_ga_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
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
      MIG_013_FILE,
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
      clusterId: "cl-gate-a",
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

  it("1. Opaque AuthoritativeEtcdGenerationProof rejects structural/cast/deserialized forgeries and exposes no Gate A minting or consumption API", () => {
    const proofExports = Object.keys(EtcdGenProofModule);
    expect(proofExports.filter((k) => /mint|create|issue|forge|setClock/i.test(k))).toEqual([]);
    const guardExports = Object.keys(RecoveryGuardsModule);
    expect(guardExports.filter((k) => /consumeOperationalAuthorization/i.test(k))).toEqual([]);

    expect(assertAuthoritativeEtcdGenerationProof.length).toBe(2);

    const binding = {
      clusterId: "cl-gate-a",
      intentId: "int-1",
      proposalDigest: "a".repeat(64),
      ownerId: "worker-1",
      lockId: "lock-1",
      etcdGeneration: 1n,
    };

    const plainObj = { ...binding } as unknown as AuthoritativeEtcdGenerationProof;
    expect(() => assertAuthoritativeEtcdGenerationProof(plainObj, binding)).toThrow(/forged/i);

    const frozenObj = Object.freeze({ ...binding }) as unknown as AuthoritativeEtcdGenerationProof;
    expect(() => assertAuthoritativeEtcdGenerationProof(frozenObj, binding)).toThrow(/Unregistered/i);

    const deserializedObj = Object.freeze(
      JSON.parse(JSON.stringify({ ...binding, etcdGeneration: "1" })),
    ) as unknown as AuthoritativeEtcdGenerationProof;
    expect(() => assertAuthoritativeEtcdGenerationProof(deserializedObj, binding)).toThrow(/Unregistered/i);

    const proxiedObj = Object.freeze(new Proxy({ ...binding }, {})) as unknown as AuthoritativeEtcdGenerationProof;
    expect(() => assertAuthoritativeEtcdGenerationProof(proxiedObj, binding)).toThrow(/Unregistered/i);

    // Conservative monotonic deadline deducts verification latency and never exceeds lease expiry
    const d1 = computeConservativeMonotonicDeadlineNs({
      leaseExpiresAtSeconds: 1700000010,
      verifiedAtWallMs: 1700000000_000,
      verificationLatencyMs: 250,
      nowMonotonicNs: 1_000_000_000n,
    });
    expect(d1).toBe(1_000_000_000n + 9_750n * 1_000_000n);

    // If latency exceeds remaining lease lifetime, deadline collapses immediately to nowMonotonicNs
    const dExpired = computeConservativeMonotonicDeadlineNs({
      leaseExpiresAtSeconds: 1700000001,
      verifiedAtWallMs: 1700000000_800,
      verificationLatencyMs: 300,
      nowMonotonicNs: 5_000_000_000n,
    });
    expect(dExpired).toBe(5_000_000_000n);

    // Empirically verify Vitest fake timers advance both Date.now() and process.hrtime.bigint()
    vi.useFakeTimers({ toFake: ["Date", "hrtime", "setTimeout", "clearTimeout"] });
    const tWall0 = Date.now();
    const tHr0 = process.hrtime.bigint();
    vi.advanceTimersByTime(5000);
    expect(Date.now() - tWall0).toBe(5000);
    expect(process.hrtime.bigint() - tHr0).toBe(5_000_000_000n);
  });

  it("2. Stage 1A: OperationalRecoveryAuthorizationV2 verification, V1 rejection vs historical V1 audit, mandatory SoD, and revocation enforcement", async () => {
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

    const unsignedV2: UnsignedOperationalRecoveryAuthorizationV2 = {
      schemaVersion: 2,
      purpose: "RECOVERY_EXECUTION_AUTHORIZATION_V2",
      intentId: intent.proposal.intentId,
      clusterId: intent.proposal.clusterId,
      proposalDigest: intent.proposal.proposalDigest,
      targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
      targetEpochId: intent.proposal.targetEpochId,
      targetEpochHeight: intent.proposal.targetEpochHeight,
      proposedAppLogIndex: intent.proposal.proposedAppLogIndex,
      proposedChainHeadHash: intent.proposal.proposedChainHeadHash,
      recoveryCheckpointDigest: intent.proposal.recoveryCheckpointDigest,
      recoveryManifestDigest: intent.proposal.recoveryManifestDigest,
      expectedEtcdGeneration: "2",
      expectedFencingToken: "3",
      operatorId: op3.operatorId,
      operatorKeyFingerprint: op3.keyFingerprint,
      issuedAt: nowSec + 2,
      expiresAt: nowSec + 600,
    };
    const signedV2 = await signOperationalRecoveryAuthorizationV2(unsignedV2, op3.signer);
    expect(signedV2.opAuthDigest).toBe(computeOperationalAuthDigestV2(signedV2));

    // Passes for APPROVED and all resumable post-seed statuses (Decisions 1B + 2A)
    for (const status of ["APPROVED", "ETCD_SEEDED", "PG_PROJECTED", "CHECKPOINT_ADVANCED"] as const) {
      const res = verifyOperationalRecoveryAuthorization({
        authorization: signedV2,
        intent: { ...intent, status },
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        expectedEtcdGeneration: "2",
        expectedFencingToken: "3",
        nowSeconds: nowSec + 5,
      });
      expect(res.opAuthDigest).toBe(signedV2.opAuthDigest);
    }

    // Rejects COMPLETED / ABORTED / PROPOSED
    for (const badStatus of ["PROPOSED", "COMPLETED", "ABORTED"] as const) {
      expect(() =>
        verifyOperationalRecoveryAuthorizationV2({
          authorization: signedV2,
          intent: { ...intent, status: badStatus },
          targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
          operatorTrustedKeys: trustedKeys,
          nowSeconds: nowSec + 5,
        }),
      ).toThrow(/resumable intent/i);
    }

    // Rejects V1 for new execution (Decision 5 / B1), while historical V1 audit passes
    const unsignedV1: UnsignedOperationalRecoveryAuthorizationV1 = {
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
    const signedV1 = await signOperationalRecoveryAuthorization(unsignedV1, op3.signer);
    expect(() =>
      verifyOperationalRecoveryAuthorization({
        authorization: signedV1,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/OperationalRecoveryAuthorizationV1 is rejected for execution/i);
    expect(() =>
      verifyHistoricalOperationalRecoveryAuthorizationV1({
        authorization: signedV1,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).not.toThrow();

    // Rejects generation / fencing token / target boundary mismatches
    expect(() =>
      verifyOperationalRecoveryAuthorizationV2({
        authorization: signedV2,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        expectedEtcdGeneration: "3",
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/expectedEtcdGeneration mismatch/i);
    expect(() =>
      verifyOperationalRecoveryAuthorizationV2({
        authorization: signedV2,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        expectedFencingToken: "4",
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/expectedFencingToken mismatch/i);

    const badBoundary = await signOperationalRecoveryAuthorizationV2(
      { ...unsignedV2, proposedAppLogIndex: "99" },
      op3.signer,
    );
    expect(() =>
      verifyOperationalRecoveryAuthorizationV2({
        authorization: badBoundary,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/target recovery intent or boundary/i);

    // Rejects tampered opAuthDigest
    expect(() =>
      verifyOperationalRecoveryAuthorizationV2({
        authorization: { ...signedV2, opAuthDigest: "f".repeat(64) },
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/opAuthDigest mismatch/i);

    // Rejects revoked operator key fingerprint
    expect(() =>
      verifyOperationalRecoveryAuthorizationV2({
        authorization: signedV2,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        revokedKeyFingerprints: new Set([op3.keyFingerprint.toUpperCase()]),
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/is revoked/i);

    // Mandatory 3-party SoD cannot be bypassed
    const selfPropV2 = await signOperationalRecoveryAuthorizationV2(
      { ...unsignedV2, operatorId: op1.operatorId, operatorKeyFingerprint: op1.keyFingerprint },
      op1.signer,
    );
    expect(() =>
      verifyOperationalRecoveryAuthorizationV2({
        authorization: selfPropV2,
        intent,
        targetEtcdClusterId: intent.proposal.expectedEtcdClusterId,
        operatorTrustedKeys: trustedKeys,
        nowSeconds: nowSec + 5,
      }),
    ).toThrow(/distinct from intent proposer and approver/i);

    expect(() =>
      serializeOperationalRecoveryAuthorizationV2Preimage({
        ...unsignedV2,
        expectedEtcdGeneration: "0",
      }),
    ).toThrow(/expectedEtcdGeneration/i);
  });

  it("3. Migration 013 schema, rollback guards, durable operator revocation registry, and per-gen consumption constraints in disposable PG", async () => {
    const { pool } = await createDisposableDb();
    const op1 = makeOp("op-mig-1");
    const op2 = makeOp("op-mig-2");
    const op3 = makeOp("op-mig-3");
    const trustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: op1.operatorId, keyFingerprint: op1.keyFingerprint, publicKeyHex: op1.publicKeyHex },
      { operatorId: op2.operatorId, keyFingerprint: op2.keyFingerprint, publicKeyHex: op2.publicKeyHex },
      { operatorId: op3.operatorId, keyFingerprint: op3.keyFingerprint, publicKeyHex: op3.publicKeyHex },
    ];
    const nowSec = Math.floor(Date.now() / 1000);
    const intent = await buildApprovedIntent(op1, op2, nowSec);
    const intentSvc = new RecoveryIntentService(pool, trustedKeys);
    await intentSvc.createProposal(intent.proposal, nowSec + 1);

    const revStore = new PostgresOperatorKeyRevocationStore(pool);

    // Concurrent revocations allocate monotonic gap-free revocation_revision
    const [r1, r2] = await Promise.all([
      revStore.revokeOperatorKey({
        keyFingerprint: op1.keyFingerprint,
        operatorId: op1.operatorId,
        reason: "compromised-test-1",
        revokedBy: "sec-admin",
        revokedAtSeconds: nowSec,
      }),
      revStore.revokeOperatorKey({
        keyFingerprint: op2.keyFingerprint,
        operatorId: op2.operatorId,
        reason: "compromised-test-2",
        revokedBy: "sec-admin",
        revokedAtSeconds: nowSec,
      }),
    ]);
    expect([r1.revocationRevision, r2.revocationRevision].sort()).toEqual([1n, 2n]);

    // Duplicate revocation fails closed
    await expect(
      revStore.revokeOperatorKey({
        keyFingerprint: op1.keyFingerprint,
        operatorId: op1.operatorId,
        reason: "dup",
        revokedBy: "sec-admin",
        revokedAtSeconds: nowSec,
      }),
    ).rejects.toThrow(/already revoked/i);

    // Runtime revokedKeyFingerprints cannot suppress durable revocation
    await expect(
      revStore.assertOperatorKeysNotRevoked({
        fingerprints: [op1.keyFingerprint],
        runtimeRevokedKeyFingerprints: new Set(),
      }),
    ).rejects.toThrow(/is revoked/i);

    // Runtime set unions with durable revocations
    await expect(
      revStore.assertOperatorKeysNotRevoked({
        fingerprints: [op3.keyFingerprint],
        runtimeRevokedKeyFingerprints: new Set([op3.keyFingerprint]),
      }),
    ).rejects.toThrow(/is revoked/i);

    // Append-only triggers block UPDATE / DELETE on witness_operator_key_revocations
    await expect(
      pool.query(`UPDATE witness_operator_key_revocations SET reason = 'tamper' WHERE key_fingerprint = $1`, [
        op1.keyFingerprint,
      ]),
    ).rejects.toThrow(/append-only/i);
    await expect(
      pool.query(`DELETE FROM witness_operator_key_revocations WHERE key_fingerprint = $1`, [op1.keyFingerprint]),
    ).rejects.toThrow(/append-only/i);

    // Check witness_recovery_op_auth_consumptions SQL constraints (V2 only, PK, UNIQUE gen, UNIQUE token, NO UPDATE/DELETE)
    const d1 = "1".repeat(64);
    const d2 = "2".repeat(64);
    const d3 = "3".repeat(64);

    // schema_version = 1 rejected by CHECK constraint
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_op_auth_consumptions (
           op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
           target_etcd_cluster_id, target_epoch_id, target_epoch_height, proposed_app_log_index,
           proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
           etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
           issued_at_seconds, expires_at_seconds, consumed_at_seconds
         ) VALUES ($1, 1, $2, $3, $4, $5, 'ep-2', 2, 10, $6, $7, $8, 1, 1, 'l1', 'w1', 'op3', $9, $10, $11, $10)`,
        [
          d1,
          intent.proposal.intentId,
          intent.proposal.clusterId,
          intent.proposal.proposalDigest,
          intent.proposal.expectedEtcdClusterId,
          intent.proposal.proposedChainHeadHash,
          intent.proposal.recoveryCheckpointDigest,
          intent.proposal.recoveryManifestDigest,
          op3.keyFingerprint,
          nowSec,
          nowSec + 600,
        ],
      ),
    ).rejects.toThrow(/chk_op_auth_cons_schema_v2/i);

    // Valid V2 row inserts cleanly
    await pool.query(
      `INSERT INTO witness_recovery_op_auth_consumptions (
         op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
         target_etcd_cluster_id, target_epoch_id, target_epoch_height, proposed_app_log_index,
         proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
         etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
         issued_at_seconds, expires_at_seconds, consumed_at_seconds
       ) VALUES ($1, 2, $2, $3, $4, $5, 'ep-2', 2, 10, $6, $7, $8, 1, 1, 'l1', 'w1', 'op3', $9, $10, $11, $10)`,
      [
        d1,
        intent.proposal.intentId,
        intent.proposal.clusterId,
        intent.proposal.proposalDigest,
        intent.proposal.expectedEtcdClusterId,
        intent.proposal.proposedChainHeadHash,
        intent.proposal.recoveryCheckpointDigest,
        intent.proposal.recoveryManifestDigest,
        op3.keyFingerprint,
        nowSec,
        nowSec + 600,
      ],
    );

    // Reuse of same op_auth_digest on gen=2, tok=2 fails PK
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_op_auth_consumptions (
           op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
           target_etcd_cluster_id, target_epoch_id, target_epoch_height, proposed_app_log_index,
           proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
           etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
           issued_at_seconds, expires_at_seconds, consumed_at_seconds
         ) VALUES ($1, 2, $2, $3, $4, $5, 'ep-2', 2, 10, $6, $7, $8, 2, 2, 'l2', 'w2', 'op3', $9, $10, $11, $10)`,
        [
          d1,
          intent.proposal.intentId,
          intent.proposal.clusterId,
          intent.proposal.proposalDigest,
          intent.proposal.expectedEtcdClusterId,
          intent.proposal.proposedChainHeadHash,
          intent.proposal.recoveryCheckpointDigest,
          intent.proposal.recoveryManifestDigest,
          op3.keyFingerprint,
          nowSec,
          nowSec + 600,
        ],
      ),
    ).rejects.toThrow(/duplicate key/i);

    // Second auth for same (cluster_id, intent_id, etcd_generation=1) fails uq_op_auth_cons_intent_gen
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_op_auth_consumptions (
           op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
           target_etcd_cluster_id, target_epoch_id, target_epoch_height, proposed_app_log_index,
           proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
           etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
           issued_at_seconds, expires_at_seconds, consumed_at_seconds
         ) VALUES ($1, 2, $2, $3, $4, $5, 'ep-2', 2, 10, $6, $7, $8, 1, 2, 'l2', 'w2', 'op3', $9, $10, $11, $10)`,
        [
          d2,
          intent.proposal.intentId,
          intent.proposal.clusterId,
          intent.proposal.proposalDigest,
          intent.proposal.expectedEtcdClusterId,
          intent.proposal.proposedChainHeadHash,
          intent.proposal.recoveryCheckpointDigest,
          intent.proposal.recoveryManifestDigest,
          op3.keyFingerprint,
          nowSec,
          nowSec + 600,
        ],
      ),
    ).rejects.toThrow(/uq_op_auth_cons_intent_gen/i);

    // Second auth for same (cluster_id, intent_id, fencing_token=1) fails uq_op_auth_cons_intent_token
    await expect(
      pool.query(
        `INSERT INTO witness_recovery_op_auth_consumptions (
           op_auth_digest, schema_version, intent_id, cluster_id, proposal_digest,
           target_etcd_cluster_id, target_epoch_id, target_epoch_height, proposed_app_log_index,
           proposed_chain_head_hash, recovery_checkpoint_digest, recovery_manifest_digest,
           etcd_generation, fencing_token, lock_id, owner_id, operator_id, operator_key_fingerprint,
           issued_at_seconds, expires_at_seconds, consumed_at_seconds
         ) VALUES ($1, 2, $2, $3, $4, $5, 'ep-2', 2, 10, $6, $7, $8, 2, 1, 'l2', 'w2', 'op3', $9, $10, $11, $10)`,
        [
          d3,
          intent.proposal.intentId,
          intent.proposal.clusterId,
          intent.proposal.proposalDigest,
          intent.proposal.expectedEtcdClusterId,
          intent.proposal.proposedChainHeadHash,
          intent.proposal.recoveryCheckpointDigest,
          intent.proposal.recoveryManifestDigest,
          op3.keyFingerprint,
          nowSec,
          nowSec + 600,
        ],
      ),
    ).rejects.toThrow(/uq_op_auth_cons_intent_token/i);

    // Guarded rollback refuses while history exists
    const rollbackSql = fs.readFileSync(MIG_013_ROLLBACK_FILE, "utf8");
    await expect(pool.query(rollbackSql)).rejects.toThrow(/Refusing to roll back Migration 013/i);

    // Fails closed if singleton row is missing (simulated via fresh DB without singleton)
    await pool.query(`SET blk05.allow_destructive_rollback = 'true'`);
    await pool.query(rollbackSql);
    await expect(revStore.getRevocationSnapshot()).rejects.toThrow(/REVOCATION_STATE_UNAVAILABLE|Failed to read/i);

    // Re-applying Migration 013 cleanly restores schema (idempotency check too)
    await pool.query(fs.readFileSync(MIG_013_FILE, "utf8"));
    await pool.query(fs.readFileSync(MIG_013_FILE, "utf8"));
    const snap = await revStore.getRevocationSnapshot();
    expect(snap.currentRevision).toBe(0n);
  });

  it("4. Stage 2: AwsS3ObjectStorageAdapter conditional getObjectWithETag / putObjectConditional, 412 handling, and checksum checks", async () => {
    const store = new Map<string, { body: Buffer; eTag: string; shaB64: string }>();
    let seq = 0;

    const mockClient: S3ClientLike = {
      send: vi.fn(async (cmd: unknown) => {
        if (cmd instanceof PutObjectCommand) {
          const key = cmd.input.Key!;
          const existing = store.get(key);
          if (cmd.input.IfNoneMatch === "*" && existing) {
            throw Object.assign(new Error("PreconditionFailed"), {
              name: "PreconditionFailed",
              $metadata: { httpStatusCode: 412 },
            });
          }
          if (cmd.input.IfMatch !== undefined && (!existing || existing.eTag !== cmd.input.IfMatch)) {
            throw Object.assign(new Error("PreconditionFailed"), {
              name: "PreconditionFailed",
              $metadata: { httpStatusCode: 412 },
            });
          }
          const body = Buffer.from(cmd.input.Body as Buffer);
          const shaB64 = createHash("sha256").update(body).digest("base64");
          const eTag = `"etag-${++seq}"`;
          store.set(key, { body, eTag, shaB64 });
          return { $metadata: { httpStatusCode: 200 }, ChecksumSHA256: shaB64, ETag: eTag };
        }
        if (cmd instanceof GetObjectCommand) {
          const key = cmd.input.Key!;
          const obj = store.get(key);
          if (!obj) {
            throw Object.assign(new Error("NoSuchKey"), {
              name: "NoSuchKey",
              $metadata: { httpStatusCode: 404 },
            });
          }
          return {
            $metadata: { httpStatusCode: 200 },
            ChecksumSHA256: obj.shaB64,
            ETag: obj.eTag,
            Body: { transformToByteArray: async () => new Uint8Array(obj.body) },
          };
        }
        throw new Error("Unexpected command");
      }),
    };

    const adapter = new AwsS3ObjectStorageAdapter(
      { bucket: "staging-cp-bucket", region: "us-east-1", keyPrefix: "gate-a/", retryBaseDelayMs: 0 },
      mockClient,
    );

    // Absent returns null
    expect(await adapter.getObjectWithETag("checkpoints/c1.checkpoint.json")).toBeNull();

    // Invalid precondition rejected
    await expect(
      adapter.putObjectConditional({ key: "checkpoints/c1.checkpoint.json", body: Buffer.from("a") }),
    ).rejects.toThrow(/requires exactly one/i);
    await expect(
      adapter.putObjectConditional({
        key: "checkpoints/c1.checkpoint.json",
        body: Buffer.from("a"),
        ifMatch: '"etag-1"',
        ifNoneMatch: "*",
      }),
    ).rejects.toThrow(/requires exactly one/i);

    // If-None-Match: * succeeds, second fails with 412
    const b1 = Buffer.from(JSON.stringify({ v: 1 }));
    const put1 = await adapter.putObjectConditional({
      key: "checkpoints/c1.checkpoint.json",
      body: b1,
      ifNoneMatch: "*",
    });
    expect(put1.statusCode).toBe(200);
    expect(put1.eTag).toBe('"etag-1"');

    const putDup = await adapter.putObjectConditional({
      key: "checkpoints/c1.checkpoint.json",
      body: b1,
      ifNoneMatch: "*",
    });
    expect(putDup.statusCode).toBe(412);

    // getObjectWithETag returns body + ETag
    const read1 = await adapter.getObjectWithETag("checkpoints/c1.checkpoint.json");
    expect(read1).toEqual({ body: b1, eTag: '"etag-1"' });

    // If-Match with stale ETag returns 412; valid ETag advances
    const putStale = await adapter.putObjectConditional({
      key: "checkpoints/c1.checkpoint.json",
      body: Buffer.from(JSON.stringify({ v: 2 })),
      ifMatch: '"wrong"',
    });
    expect(putStale.statusCode).toBe(412);

    const put2 = await adapter.putObjectConditional({
      key: "checkpoints/c1.checkpoint.json",
      body: Buffer.from(JSON.stringify({ v: 2 })),
      ifMatch: read1!.eTag,
    });
    expect(put2.statusCode).toBe(200);
    expect(put2.eTag).toBe('"etag-2"');

    // Missing ETag on getObjectWithETag fails closed
    const badEtagClient: S3ClientLike = {
      send: vi.fn(async () => ({
        $metadata: { httpStatusCode: 200 },
        ETag: "   ",
        Body: Buffer.from("abc"),
      })),
    };
    const badEtagAdapter = new AwsS3ObjectStorageAdapter(
      { bucket: "staging-cp-bucket", region: "us-east-1", retryBaseDelayMs: 0 },
      badEtagClient,
    );
    await expect(badEtagAdapter.getObjectWithETag("checkpoints/c1.checkpoint.json")).rejects.toThrow(
      /missing non-empty ETag/i,
    );

    // Checksum mismatch on conditional read fails closed with SnapshotIntegrityError
    const badShaClient: S3ClientLike = {
      send: vi.fn(async () => ({
        $metadata: { httpStatusCode: 200 },
        ETag: '"e1"',
        ChecksumSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        Body: Buffer.from("abc"),
      })),
    };
    const badShaAdapter = new AwsS3ObjectStorageAdapter(
      { bucket: "staging-cp-bucket", region: "us-east-1", retryBaseDelayMs: 0 },
      badShaClient,
    );
    await expect(badShaAdapter.getObjectWithETag("checkpoints/c1.checkpoint.json")).rejects.toBeInstanceOf(
      SnapshotIntegrityError,
    );
  });

  it("5. Stage 2: CheckpointResultIdentityV1, signed NOOP_SAME, revoked signer preservation, CheckpointReattestationV1, and ambiguous timeout reread", async () => {
    const w1 = makeOp("w-cp-1");
    const w2 = makeOp("w-cp-2");
    const reAttester = makeOp("op-reattest");
    const authorizedKeys = new Map<string, AuthorizedEpochKey>([
      [
        "ep-2",
        {
          epochId: "ep-2",
          epochHeight: 2,
          witnessId: w1.operatorId,
          publicKeyHex: w1.publicKeyHex,
          keyFingerprint: w1.keyFingerprint,
          bootstrapTrustDigest: "a".repeat(64),
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ],
    ]);
    const operatorTrustedKeys: OperatorTrustedKeyEntry[] = [
      { operatorId: reAttester.operatorId, keyFingerprint: reAttester.keyFingerprint, publicKeyHex: reAttester.publicKeyHex },
    ];

    const objects = new Map<string, { body: Buffer; eTag: string }>();
    let seq = 0;
    const memS3: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag(key) {
        const o = objects.get(key);
        return o ? { body: Buffer.from(o.body), eTag: o.eTag } : null;
      },
      async putObjectConditional(params) {
        const ex = objects.get(params.key);
        if (params.ifNoneMatch === "*" && ex) return { statusCode: 412 };
        if (params.ifMatch !== undefined && (!ex || ex.eTag !== params.ifMatch)) return { statusCode: 412 };
        const eTag = `"etag-${++seq}"`;
        objects.set(params.key, { body: Buffer.from(params.body), eTag });
        return { statusCode: 200, eTag };
      },
    };
    const provider = new S3ExternalCheckpointProvider(memS3);

    const cp1 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-s2",
        minEpochId: "ep-2",
        minEpochHeight: 2,
        minAppLogIndex: "10",
        minChainHeadHash: "c".repeat(64),
        minConsensusEntryHash: "d".repeat(64),
        manifestDigest: "b".repeat(64),
        signerWitnessId: w1.operatorId,
        signerKeyFingerprint: w1.keyFingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000100,
      },
      w1.signer,
    );
    const cp1SameResultDifferentProvenance = await signExternalCheckpointV1(
      {
        ...cp1,
        signingGeneration: 2,
        issuedAtSeconds: 1700000200,
      },
      w1.signer,
    );

    // Result identity is independent of execution provenance
    expect(computeCheckpointResultDigest(cp1)).toBe(computeCheckpointResultDigest(cp1SameResultDifferentProvenance));
    expect(computeSignedCheckpointObjectDigest(cp1)).not.toBe(
      computeSignedCheckpointObjectDigest(cp1SameResultDifferentProvenance),
    );

    const approvedBinding = {
      clusterId: "cl-s2",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      proposedAppLogIndex: "10",
      proposedChainHeadHash: "c".repeat(64),
      recoveryManifestDigest: "b".repeat(64),
    };

    await provider.advanceCheckpoint({
      nextCheckpoint: cp1,
      expectedPrior: null,
      verification: { authorizedKeys, approvedIntentBinding: approvedBinding },
    });
    const storedRawBefore = Buffer.from(objects.get("checkpoints/cl-s2.checkpoint.json")!.body);

    // Valid NOOP_SAME adoption succeeds without overwriting original checkpoint
    const noopRes = await provider.advanceCheckpoint({
      nextCheckpoint: cp1SameResultDifferentProvenance,
      expectedPrior: null,
      verification: { authorizedKeys, approvedIntentBinding: approvedBinding },
    });
    expect(noopRes.advanced).toBe(false);
    expect(noopRes.checkpoint).toEqual(cp1);
    expect(objects.get("checkpoints/cl-s2.checkpoint.json")!.body.equals(storedRawBefore)).toBe(true);

    // Tampered signature in S3 on NOOP_SAME fails closed
    const parsedStored = JSON.parse(storedRawBefore.toString("utf8")) as { checkpoint: ExternalMonotonicityCheckpointV1 };
    const tamperedStored = {
      ...parsedStored,
      checkpoint: {
        ...parsedStored.checkpoint,
        signatureHex: `${parsedStored.checkpoint.signatureHex.slice(0, -1)}${
          parsedStored.checkpoint.signatureHex.endsWith("0") ? "1" : "0"
        }`,
      },
    };
    objects.set("checkpoints/cl-s2.checkpoint.json", { body: Buffer.from(JSON.stringify(tamperedStored)), eTag: '"tampered"' });
    await expect(
      provider.advanceCheckpoint({
        nextCheckpoint: cp1,
        expectedPrior: null,
        verification: { authorizedKeys, approvedIntentBinding: approvedBinding },
      }),
    ).rejects.toThrow(/signature invalid/i);

    // Restore valid original checkpoint, then revoke original signer -> verifyCheckpointForAdoption fails closed with CHECKPOINT_SIGNER_REVOKED_REATTESTATION_REQUIRED and preserves original bytes
    objects.set("checkpoints/cl-s2.checkpoint.json", { body: storedRawBefore, eTag: '"restored"' });
    const storedCp = (await provider.getCheckpoint("cl-s2"))!;
    try {
      verifyCheckpointForAdoption(storedCp, {
        authorizedKeys,
        revokedKeyFingerprints: new Set([w1.keyFingerprint]),
        approvedIntentBinding: approvedBinding,
      });
      throw new Error("Expected CHECKPOINT_SIGNER_REVOKED_REATTESTATION_REQUIRED");
    } catch (err) {
      expect(err).toBeInstanceOf(SnapshotManifestError);
      expect((err as SnapshotManifestError).code).toBe("CHECKPOINT_SIGNER_REVOKED_REATTESTATION_REQUIRED");
    }
    expect(objects.get("checkpoints/cl-s2.checkpoint.json")!.body.equals(storedRawBefore)).toBe(true);

    // Manual CheckpointReattestationV1 by non-revoked trusted signer unblocks adoption while preserving original checkpoint
    const reAtt = await signCheckpointReattestationV1(
      {
        schemaVersion: 1,
        purpose: "CHECKPOINT_REATTESTATION_V1",
        clusterId: "cl-s2",
        intentId: "intent-reattest-1",
        proposalDigest: "e".repeat(64),
        originalCheckpointObjectDigest: computeSignedCheckpointObjectDigest(cp1),
        checkpointResultDigest: computeCheckpointResultDigest(cp1),
        originalSignerKeyFingerprint: w1.keyFingerprint,
        reAttesterWitnessId: reAttester.operatorId,
        reAttesterKeyFingerprint: reAttester.keyFingerprint,
        issuedAtSeconds: 1700000300,
      },
      reAttester.signer,
    );
    expect(() =>
      verifyCheckpointReattestationV1({
        reAttestation: reAtt,
        originalCheckpoint: cp1,
        trustedKeys: operatorTrustedKeys,
        revokedKeyFingerprints: new Set([w1.keyFingerprint]),
        expectedIntentId: "intent-reattest-1",
        expectedProposalDigest: "e".repeat(64),
      }),
    ).not.toThrow();

    const adoptedViaReAtt = await provider.advanceCheckpoint({
      nextCheckpoint: cp1SameResultDifferentProvenance,
      expectedPrior: null,
      verification: {
        authorizedKeys,
        revokedKeyFingerprints: new Set([w1.keyFingerprint]),
        reAttestation: reAtt,
        reAttestationTrustedKeys: operatorTrustedKeys,
        approvedIntentBinding: approvedBinding,
        expectedIntentId: "intent-reattest-1",
        expectedProposalDigest: "e".repeat(64),
      },
    });
    expect(adoptedViaReAtt.advanced).toBe(false);
    expect(adoptedViaReAtt.checkpoint).toEqual(cp1);
    expect(objects.get("checkpoints/cl-s2.checkpoint.json")!.body.equals(storedRawBefore)).toBe(true);

    // expectedPrior manifestDigest mismatch fails closed (M1 fix)
    const cpAdvance = await signExternalCheckpointV1({ ...cp1, minAppLogIndex: "11", manifestDigest: "f".repeat(64) }, w1.signer);
    await expect(
      provider.advanceCheckpoint({
        nextCheckpoint: cpAdvance,
        expectedPrior: {
          minEpochId: cp1.minEpochId,
          minEpochHeight: cp1.minEpochHeight,
          minAppLogIndex: cp1.minAppLogIndex,
          minChainHeadHash: cp1.minChainHeadHash,
          manifestDigest: "0".repeat(64),
        },
      }),
    ).rejects.toThrow(/Stale checkpoint expectedPrior/i);

    // Ambiguous timeout after S3 commit verifies signature & revocation on reread
    const timeoutAfterCommitAdapter: S3ConditionalCheckpointAdapter = {
      getObjectWithETag: (k) => memS3.getObjectWithETag(k),
      async putObjectConditional(p) {
        await memS3.putObjectConditional(p);
        throw new SnapshotError("Simulated socket timeout after S3 commit", "STORAGE_TIMEOUT");
      },
    };
    const cpAmbig = await signExternalCheckpointV1({ ...cp1, clusterId: "cl-ambig" }, w1.signer);
    const ambigOk = await new S3ExternalCheckpointProvider(timeoutAfterCommitAdapter).advanceCheckpoint({
      nextCheckpoint: cpAmbig,
      expectedPrior: null,
      verification: {
        authorizedKeys,
        approvedIntentBinding: { ...approvedBinding, clusterId: "cl-ambig" },
      },
    });
    expect(ambigOk.advanced).toBe(true);

    // Ambiguous timeout reread rejects signer revoked mid-flight on reread (preserving committed S3 checkpoint)
    const midFlightRevoked = new Set<string>();
    const midFlightRevokeAdapter: S3ConditionalCheckpointAdapter = {
      getObjectWithETag: (k) => memS3.getObjectWithETag(k),
      async putObjectConditional(p) {
        await memS3.putObjectConditional(p);
        midFlightRevoked.add(w1.keyFingerprint);
        throw new SnapshotError("Simulated socket timeout after S3 commit", "STORAGE_TIMEOUT");
      },
    };
    await expect(
      new S3ExternalCheckpointProvider(midFlightRevokeAdapter).advanceCheckpointStrict({
        nextCheckpoint: await signExternalCheckpointV1({ ...cp1, clusterId: "cl-ambig-rev" }, w1.signer),
        expectedPrior: null,
        verification: {
          authorizedKeys,
          revokedKeyFingerprints: midFlightRevoked,
          approvedIntentBinding: { ...approvedBinding, clusterId: "cl-ambig-rev" },
        },
      }),
    ).rejects.toThrow(/manual re-attestation required/i);

    // Pure verifyCheckpointForAdoption rejects intent mismatch
    expect(() =>
      verifyCheckpointForAdoption(cp1, {
        authorizedKeys,
        approvedIntentBinding: { ...approvedBinding, proposedAppLogIndex: "99" },
      }),
    ).toThrow(/does not match approved intent boundary/i);
  });

  it("6. H1: advanceCheckpointStrict requires verification inputs, validates nextCheckpoint signature/revocation/intent before S3 calls", async () => {
    const w1 = makeOp("w-strict-1");
    const wOther = makeOp("w-strict-other");
    const authorizedKeys = new Map<string, AuthorizedEpochKey>([
      [
        "ep-2",
        {
          epochId: "ep-2",
          epochHeight: 2,
          witnessId: w1.operatorId,
          publicKeyHex: w1.publicKeyHex,
          keyFingerprint: w1.keyFingerprint,
          bootstrapTrustDigest: "a".repeat(64),
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ],
    ]);

    const objects = new Map<string, { body: Buffer; eTag: string }>();
    let s3CallCount = 0;
    const spiedAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag(key) {
        s3CallCount += 1;
        const o = objects.get(key);
        return o ? { body: Buffer.from(o.body), eTag: o.eTag } : null;
      },
      async putObjectConditional(params) {
        s3CallCount += 1;
        const ex = objects.get(params.key);
        if (params.ifNoneMatch === "*" && ex) return { statusCode: 412 };
        if (params.ifMatch !== undefined && (!ex || ex.eTag !== params.ifMatch)) return { statusCode: 412 };
        const eTag = `"strict-etag-${s3CallCount}"`;
        objects.set(params.key, { body: Buffer.from(params.body), eTag });
        return { statusCode: 200, eTag };
      },
    };
    const provider = new S3ExternalCheckpointProvider(spiedAdapter);

    const cpValid = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-strict",
        minEpochId: "ep-2",
        minEpochHeight: 2,
        minAppLogIndex: "10",
        minChainHeadHash: "c".repeat(64),
        minConsensusEntryHash: "d".repeat(64),
        manifestDigest: "b".repeat(64),
        signerWitnessId: w1.operatorId,
        signerKeyFingerprint: w1.keyFingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000100,
      },
      w1.signer,
    );
    const binding = {
      clusterId: "cl-strict",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      proposedAppLogIndex: "10",
      proposedChainHeadHash: "c".repeat(64),
      recoveryManifestDigest: "b".repeat(64),
    };

    // Missing verification inputs rejected BEFORE any S3 operation
    await expect(
      provider.advanceCheckpoint({ nextCheckpoint: cpValid, expectedPrior: null, strictMode: true }),
    ).rejects.toThrow(/requires non-empty verification\.authorizedKeys/i);
    await expect(
      provider.advanceCheckpoint({
        nextCheckpoint: cpValid,
        expectedPrior: null,
        strictMode: true,
        verification: { authorizedKeys },
      }),
    ).rejects.toThrow(/requires verification\.approvedIntentBinding/i);
    expect(s3CallCount).toBe(0);

    // Tampered / unsigned signature rejected BEFORE any S3 operation
    const cpBadSig: ExternalMonotonicityCheckpointV1 = {
      ...cpValid,
      signatureHex: `${cpValid.signatureHex.slice(0, -1)}${cpValid.signatureHex.endsWith("0") ? "1" : "0"}`,
    };
    await expect(
      provider.advanceCheckpointStrict({
        nextCheckpoint: cpBadSig,
        expectedPrior: null,
        verification: { authorizedKeys, approvedIntentBinding: binding },
      }),
    ).rejects.toThrow(/signature invalid/i);
    expect(s3CallCount).toBe(0);

    // Untrusted signer rejected BEFORE S3 operation
    const cpUntrusted = await signExternalCheckpointV1(
      { ...cpValid, signerWitnessId: wOther.operatorId, signerKeyFingerprint: wOther.keyFingerprint },
      wOther.signer,
    );
    await expect(
      provider.advanceCheckpointStrict({
        nextCheckpoint: cpUntrusted,
        expectedPrior: null,
        verification: { authorizedKeys, approvedIntentBinding: binding },
      }),
    ).rejects.toThrow(/fingerprint mismatch/i);
    expect(s3CallCount).toBe(0);

    // Revoked nextCheckpoint signer rejected BEFORE S3 operation
    await expect(
      provider.advanceCheckpointStrict({
        nextCheckpoint: cpValid,
        expectedPrior: null,
        verification: {
          authorizedKeys,
          revokedKeyFingerprints: new Set([w1.keyFingerprint]),
          approvedIntentBinding: binding,
        },
      }),
    ).rejects.toThrow(/is revoked/i);
    expect(s3CallCount).toBe(0);

    // Wrong cluster / wrong intent binding rejected BEFORE S3 operation
    await expect(
      provider.advanceCheckpointStrict({
        nextCheckpoint: cpValid,
        expectedPrior: null,
        verification: {
          authorizedKeys,
          approvedIntentBinding: { ...binding, clusterId: "other-cluster" },
        },
      }),
    ).rejects.toThrow(/does not match approved intent boundary/i);
    await expect(
      provider.advanceCheckpointStrict({
        nextCheckpoint: cpValid,
        expectedPrior: null,
        verification: {
          authorizedKeys,
          approvedIntentBinding: { ...binding, proposedAppLogIndex: "99" },
        },
      }),
    ).rejects.toThrow(/does not match approved intent boundary/i);
    expect(s3CallCount).toBe(0);

    // Valid signed checkpoint advances conditionally via advanceCheckpointStrict
    const advRes = await provider.advanceCheckpointStrict({
      nextCheckpoint: cpValid,
      expectedPrior: null,
      verification: { authorizedKeys, approvedIntentBinding: binding },
    });
    expect(advRes).toEqual({ advanced: true, checkpoint: cpValid });
    expect(s3CallCount).toBe(2);
  });

  it("7. M1: putObjectConditional never retries ambiguous timeouts and S3ExternalCheckpointProvider reconciles all 4 ambiguous outcomes", async () => {
    const w1 = makeOp("w-m1");
    const authorizedKeys = new Map<string, AuthorizedEpochKey>([
      [
        "ep-2",
        {
          epochId: "ep-2",
          epochHeight: 2,
          witnessId: w1.operatorId,
          publicKeyHex: w1.publicKeyHex,
          keyFingerprint: w1.keyFingerprint,
          bootstrapTrustDigest: "a".repeat(64),
          activatedAtSeconds: 1700000000,
          sourceLogIndex: 1n,
        },
      ],
    ]);

    // 1. AwsS3ObjectStorageAdapter.putObjectConditional does NOT retry after timeout (no masking 412)
    let sendCalls = 0;
    const timeoutMockClient: S3ClientLike = {
      send: vi.fn(async (cmd: unknown) => {
        sendCalls += 1;
        if (cmd instanceof PutObjectCommand) {
          throw Object.assign(new Error("Socket timeout after commit"), { name: "TimeoutError" });
        }
        throw new Error("Unexpected");
      }),
    };
    const awsAdapter = new AwsS3ObjectStorageAdapter(
      { bucket: "staging-m1", region: "us-east-1", maxRetries: 2, retryBaseDelayMs: 0 },
      timeoutMockClient,
    );
    await expect(
      awsAdapter.putObjectConditional({
        key: "checkpoints/cl-m1.checkpoint.json",
        body: Buffer.from("payload"),
        ifNoneMatch: "*",
      }),
    ).rejects.toThrow(/Socket timeout after commit/i);
    expect(sendCalls).toBe(1);

    const cp1 = await signExternalCheckpointV1(
      {
        checkpointVersion: 1,
        clusterId: "cl-m1",
        minEpochId: "ep-2",
        minEpochHeight: 2,
        minAppLogIndex: "10",
        minChainHeadHash: "c".repeat(64),
        minConsensusEntryHash: "d".repeat(64),
        manifestDigest: "b".repeat(64),
        signerWitnessId: w1.operatorId,
        signerKeyFingerprint: w1.keyFingerprint,
        signingGeneration: 1,
        issuedAtSeconds: 1700000100,
      },
      w1.signer,
    );
    const cp2 = await signExternalCheckpointV1(
      { ...cp1, minAppLogIndex: "11", minChainHeadHash: "e".repeat(64), manifestDigest: "f".repeat(64) },
      w1.signer,
    );
    const cpOther = await signExternalCheckpointV1(
      { ...cp1, minAppLogIndex: "12", minChainHeadHash: "1".repeat(64), manifestDigest: "2".repeat(64) },
      w1.signer,
    );
    const binding1 = {
      clusterId: "cl-m1",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      proposedAppLogIndex: "10",
      proposedChainHeadHash: "c".repeat(64),
      recoveryManifestDigest: "b".repeat(64),
    };
    const binding2 = {
      clusterId: "cl-m1",
      targetEpochId: "ep-2",
      targetEpochHeight: 2,
      proposedAppLogIndex: "11",
      proposedChainHeadHash: "e".repeat(64),
      recoveryManifestDigest: "f".repeat(64),
    };

    // Outcome A: Write committed and matching verified checkpoint found
    const objectsA = new Map<string, { body: Buffer; eTag: string }>();
    const committedTimeoutAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag(k) {
        const o = objectsA.get(k);
        return o ? { body: Buffer.from(o.body), eTag: o.eTag } : null;
      },
      async putObjectConditional(p) {
        objectsA.set(p.key, { body: Buffer.from(p.body), eTag: '"e1"' });
        throw new SnapshotError("Timeout after S3 commit", "STORAGE_TIMEOUT");
      },
    };
    const resA = await new S3ExternalCheckpointProvider(committedTimeoutAdapter).advanceCheckpointStrict({
      nextCheckpoint: cp1,
      expectedPrior: null,
      verification: { authorizedKeys, approvedIntentBinding: binding1 },
    });
    expect(resA).toEqual({ advanced: true, checkpoint: cp1 });

    // Outcome B1: Write did not commit and object remains absent -> CHECKPOINT_WRITE_NOT_COMMITTED
    const absentTimeoutAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag() {
        return null;
      },
      async putObjectConditional() {
        throw new SnapshotError("Timeout before S3 commit", "STORAGE_TIMEOUT");
      },
    };
    await expect(
      new S3ExternalCheckpointProvider(absentTimeoutAdapter).advanceCheckpointStrict({
        nextCheckpoint: cp1,
        expectedPrior: null,
        verification: { authorizedKeys, approvedIntentBinding: binding1 },
      }),
    ).rejects.toMatchObject({ code: "CHECKPOINT_WRITE_NOT_COMMITTED" });

    // Outcome B2: Write did not commit and prior checkpoint remains -> CHECKPOINT_WRITE_NOT_COMMITTED
    const priorEnv = Buffer.from(
      JSON.stringify({ stateVersion: 1, kind: "CHECKPOINT", clusterId: "cl-m1", genesis: null, checkpoint: cp1 }),
    );
    const priorRemainsAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag() {
        return { body: priorEnv, eTag: '"e1"' };
      },
      async putObjectConditional() {
        throw new SnapshotError("Timeout before S3 commit", "STORAGE_TIMEOUT");
      },
    };
    await expect(
      new S3ExternalCheckpointProvider(priorRemainsAdapter).advanceCheckpointStrict({
        nextCheckpoint: cp2,
        expectedPrior: {
          minEpochId: cp1.minEpochId,
          minEpochHeight: cp1.minEpochHeight,
          minAppLogIndex: cp1.minAppLogIndex,
          minChainHeadHash: cp1.minChainHeadHash,
          manifestDigest: cp1.manifestDigest,
        },
        verification: { authorizedKeys, approvedIntentBinding: binding2 },
      }),
    ).rejects.toMatchObject({ code: "CHECKPOINT_WRITE_NOT_COMMITTED" });

    // Outcome C: Conflicting successor checkpoint found on reread -> CHECKPOINT_CAS_CONFLICT
    const conflictEnv = Buffer.from(
      JSON.stringify({ stateVersion: 1, kind: "CHECKPOINT", clusterId: "cl-m1", genesis: null, checkpoint: cpOther }),
    );
    let readCountC = 0;
    const conflictAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag() {
        readCountC += 1;
        return readCountC === 1 ? { body: priorEnv, eTag: '"e1"' } : { body: conflictEnv, eTag: '"e2"' };
      },
      async putObjectConditional() {
        throw new SnapshotError("Timeout while competitor wrote", "STORAGE_TIMEOUT");
      },
    };
    await expect(
      new S3ExternalCheckpointProvider(conflictAdapter).advanceCheckpointStrict({
        nextCheckpoint: cp2,
        expectedPrior: {
          minEpochId: cp1.minEpochId,
          minEpochHeight: cp1.minEpochHeight,
          minAppLogIndex: cp1.minAppLogIndex,
          minChainHeadHash: cp1.minChainHeadHash,
          manifestDigest: cp1.manifestDigest,
        },
        verification: { authorizedKeys, approvedIntentBinding: binding2 },
      }),
    ).rejects.toMatchObject({ code: "CHECKPOINT_CAS_CONFLICT" });

    // Outcome D: Reread itself ambiguous / unavailable -> CHECKPOINT_WRITE_AMBIGUOUS
    let readCountD = 0;
    const rereadFailAdapter: S3ConditionalCheckpointAdapter = {
      async getObjectWithETag() {
        readCountD += 1;
        if (readCountD === 1) return null;
        throw new SnapshotError("S3 reread unavailable", "STORAGE_REQUEST_FAILED");
      },
      async putObjectConditional() {
        throw new SnapshotError("Timeout during S3 write", "STORAGE_TIMEOUT");
      },
    };
    await expect(
      new S3ExternalCheckpointProvider(rereadFailAdapter).advanceCheckpointStrict({
        nextCheckpoint: cp1,
        expectedPrior: null,
        verification: { authorizedKeys, approvedIntentBinding: binding1 },
      }),
    ).rejects.toMatchObject({ code: "CHECKPOINT_WRITE_AMBIGUOUS" });
  });

  it("8. M2 & L1: bounded 40001 serialization retries under overlapping PG revocations and sequential fresh-provisioning through Migration 013", async () => {
    // L1: Sequential migrations (schema.sql + 004..013) is the canonical fresh-provisioning path preserving Migration 011 -> 013 FK & rollback ordering
    const freshDbName = `w3u_4d3c_seq_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    await adminPool.query(`CREATE DATABASE "${freshDbName}"`);
    createdDatabases.push(freshDbName);
    const databaseUrl = `postgresql://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${Number(process.env.PGPORT || 5432)}/${freshDbName}`;
    const pool = createManagedTestPool({ connectionString: databaseUrl, max: 12 });
    activePools.push({ dbName: freshDbName, pool });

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
      MIG_013_FILE,
    ]) {
      await pool.query(fs.readFileSync(file, "utf8"));
    }
    // Idempotent re-application of Migration 013 succeeds cleanly
    await pool.query(fs.readFileSync(MIG_013_FILE, "utf8"));

    const revStore = new PostgresOperatorKeyRevocationStore(pool);

    // M2a: Overlapping concurrent PostgreSQL revocations across 4 parallel workers all succeed with gap-free revisions 1..4
    const ops = [makeOp("conc-1"), makeOp("conc-2"), makeOp("conc-3"), makeOp("conc-4")];
    const nowSec = Math.floor(Date.now() / 1000);
    const concResults = await Promise.all(
      ops.map((op) =>
        revStore.revokeOperatorKey({
          keyFingerprint: op.keyFingerprint,
          operatorId: op.operatorId,
          reason: `concurrent-rev-${op.operatorId}`,
          revokedBy: "sec-admin",
          revokedAtSeconds: nowSec,
        }),
      ),
    );
    expect(concResults.map((r) => r.revocationRevision).sort((a, b) => Number(a - b))).toEqual([1n, 2n, 3n, 4n]);

    // M2b: Deterministic SQLSTATE 40001 retry -> forces real 40001 on first 2 attempts, succeeds on 3rd; then tests exhaustion
    const opRetry = makeOp("retry-40001");
    let txAttempt = 0;
    let rollbacks = 0;
    const realConnect = pool.connect.bind(pool);
    const wrappedPool = {
      connect: async () => {
        const client = await realConnect();
        const origQuery = client.query.bind(client);
        const attemptIdx = ++txAttempt;
        const wrappedClient = Object.create(client) as pg.PoolClient;
        wrappedClient.query = (async (sql: unknown, params?: unknown[]) => {
          const text = typeof sql === "string" ? sql : String((sql as { text?: string })?.text ?? "");
          if (text === "ROLLBACK") {
            rollbacks += 1;
          }
          if (attemptIdx <= 2 && text.includes("UPDATE witness_operator_revocation_state")) {
            throw Object.assign(new Error("could not serialize access due to concurrent update"), { code: "40001" });
          }
          return origQuery(sql as string, params as unknown[]);
        }) as pg.PoolClient["query"];
        wrappedClient.release = client.release.bind(client);
        return wrappedClient;
      },
    } as unknown as pg.Pool;

    const retryStore = new PostgresOperatorKeyRevocationStore(wrappedPool);
    const revOk = await retryStore.revokeOperatorKey({
      keyFingerprint: opRetry.keyFingerprint,
      operatorId: opRetry.operatorId,
      reason: "retry-after-40001",
      revokedBy: "sec-admin",
      revokedAtSeconds: nowSec,
      maxSerializationRetries: 3,
    });
    expect(revOk.revocationRevision).toBe(5n);
    expect(txAttempt).toBe(3);
    expect(rollbacks).toBe(2);

    // M2c: Exhausting bounded 40001 retries fails closed with REVOCATION_SERIALIZATION_EXHAUSTED
    const opExhaust = makeOp("exhaust-40001");
    let exhaustAttempts = 0;
    const always40001Pool = {
      connect: async () => ({
        query: async (sql: string) => {
          if (sql.includes("SELECT current_revision")) {
            exhaustAttempts += 1;
            throw Object.assign(new Error("could not serialize access due to concurrent update"), { code: "40001" });
          }
          if (sql === "BEGIN ISOLATION LEVEL SERIALIZABLE" || sql === "ROLLBACK") {
            return { rows: [], rowCount: 0 };
          }
          throw new Error(`Unexpected SQL: ${sql}`);
        },
        release: () => {},
      }),
    } as unknown as pg.Pool;

    await expect(
      new PostgresOperatorKeyRevocationStore(always40001Pool).revokeOperatorKey({
        keyFingerprint: opExhaust.keyFingerprint,
        operatorId: opExhaust.operatorId,
        reason: "exhaust",
        revokedBy: "sec-admin",
        revokedAtSeconds: nowSec,
        maxSerializationRetries: 2,
      }),
    ).rejects.toMatchObject({ code: "REVOCATION_SERIALIZATION_EXHAUSTED" });
    expect(exhaustAttempts).toBe(3);
  });
});
