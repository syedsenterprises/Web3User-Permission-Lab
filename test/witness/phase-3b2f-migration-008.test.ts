/**
 * Web3User Permission Lab — BLK-05 Migration 008
 * Forward SQL, Preflight Checks, CHECK Constraints, and Irreversible Rollback Guard Tests.
 *
 * Uses isolated disposable PostgreSQL 16 databases.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import pg from "pg";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PostgresConsensusStore } from "../../src/witness/consensus-store.js";
import {
  computeBootstrapTrustDigest,
  computeCanonicalPayloadHash,
  computeCanonicalWindowId,
  formatEpochAdvanceRotationMessage,
  formatEpochInitializeBootstrapMessage,
} from "../../src/witness/state-machine.js";
import { ConsensusCoordinator } from "../../src/witness/consensus-coordinator.js";
import { EtcdUnavailableError, type IEtcdClientAdapter, type IEtcdTxnBuilder } from "../../src/witness/etcd-client-adapter.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { WitnessRole } from "../../src/witness/auth.js";
import type {
  BootstrapTrustedKeyEntry,
  EpochAdvancePayload,
  EpochInitializePayload,
  PolicyUpdatePayload,
  TicketCommitPayload,
} from "../../src/witness/state-machine-types.js";
import {
  createManagedTestPool,
  closeAdminTestPool,
} from "./helpers/pg-test-teardown.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SCHEMA_FILE = path.resolve(__dirname, "../../src/witness/schema.sql");
const MIG_004_FILE = path.resolve(__dirname, "../../src/witness/migrations/004_d3_consensus_persistence.sql");
const MIG_005_FILE = path.resolve(__dirname, "../../src/witness/migrations/005_blk02_revocation_registry.sql");
const MIG_006_FILE = path.resolve(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql");
const MIG_007_FILE = path.resolve(__dirname, "../../src/witness/migrations/007_blk05_policy_and_accumulators.sql");
const MIG_008_FILE = path.resolve(__dirname, "../../src/witness/migrations/008_blk05_durable_signing_evidence.sql");
const MIG_008_ROLLBACK_FILE = path.resolve(__dirname, "../../src/witness/migrations/008_blk05_durable_signing_evidence.rollback.sql");

describe("BLK-05 Migration 008: SQL Constraints, Preflight & Rollback Guards", () => {
  let adminPool: pg.Pool;
  const createdDbs: string[] = [];

  beforeAll(() => {
    adminPool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: "postgres",
    });
  });

  afterAll(async () => {
    await closeAdminTestPool(adminPool, createdDbs);
  });

  async function createPre008Db(): Promise<pg.Pool> {
    const dbName = `web3user_test_mig008_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE "${dbName}"`);
    createdDbs.push(dbName);
    const pool = createManagedTestPool({
      host: process.env.PGHOST || "127.0.0.1",
      port: Number(process.env.PGPORT || 5432),
      user: process.env.PGUSER || "postgres",
      password: process.env.PGPASSWORD || "postgres",
      database: dbName,
    });
    for (const file of [SCHEMA_FILE, MIG_004_FILE, MIG_005_FILE, MIG_006_FILE, MIG_007_FILE]) {
      await pool.query(fs.readFileSync(file, "utf8"));
    }
    return pool;
  }

  it("1. Migration 008 forward applies cleanly, enforces all 14 partial-NULL & format/range constraints, and rolls back when pre-evidence", async () => {
    const pool = await createPre008Db();
    try {
      // Roll back to true pre-008 baseline before inserting invalid historical row
      await pool.query(fs.readFileSync(MIG_008_ROLLBACK_FILE, "utf8"));
      await pool.query(fs.readFileSync(MIG_008_FILE, "utf8"));

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ('ep-008', 1, 1700000000, '', 0)`,
      );

      // Valid unbudgeted ticket (window_id=NULL, requested_amount=0) + all-NULL legacy outbox
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, sequence_number, window_id, requested_amount, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-unbud', 'auth-unbud', 'ep-008', 'RESERVED', 'a', 1, NULL, 0, 1700001000, 1700000000, 1700000000)`,
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-unbud', 't-unbud', 'ep-008', 1, '{}', 'PENDING', NULL, 0, 1700000000, 1700000000)`,
      );

      // Unbudgeted nonzero amount rejected
      await expect(
        pool.query(
          `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, sequence_number, window_id, requested_amount, expires_at_seconds, created_at_seconds, updated_at_seconds)
           VALUES ('t-unbud-nz', 'auth-unbud-nz', 'ep-008', 'RESERVED', 'a', 2, NULL, 10, 1700001000, 1700000000, 1700000000)`,
        ),
      ).rejects.toThrow(/chk_ticket_window_amount_consistency/);

      // Budgeted zero amount rejected
      await expect(
        pool.query(
          `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, sequence_number, window_id, requested_amount, expires_at_seconds, created_at_seconds, updated_at_seconds)
           VALUES ('t-bud-z', 'auth-bud-z', 'ep-008', 'RESERVED', 'a', 3, 'w-1', 0, 1700001000, 1700000000, 1700000000)`,
        ),
      ).rejects.toThrow(/chk_ticket_window_amount_consistency/);

      // Valid budgeted ticket
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, sequence_number, window_id, requested_amount, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-bud-ok', 'auth-bud-ok', 'ep-008', 'COMMITTING_SIGNING_PENDING', 'a', 4, 'w-1', 100, 1700001000, 1700000000, 1700000000)`,
      );

      const validSig = "a".repeat(128);
      const validPub = "b".repeat(64);
      const validKeyId = "projects/p/locations/global/keyRings/kr/cryptoKeys/k/cryptoKeyVersions/1";

      // Test all 14 partial-NULL combinations (mask 1..14)
      for (let mask = 1; mask <= 14; mask++) {
        const sig = (mask & 1) ? validSig : null;
        const keyId = (mask & 2) ? validKeyId : null;
        const pub = (mask & 4) ? validPub : null;
        const gen = (mask & 8) ? 1 : null;
        await expect(
          pool.query(
            `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, signature_hex, signer_key_id, signer_public_key_hex, signing_generation, created_at_seconds, updated_at_seconds)
             VALUES ($1, 't-bud-ok', 'ep-008', $2, '{}', 'SIGNING', 'w-1', 100, $3, $4, $5, $6, 1700000000, 1700000000)`,
            [`int-mask-${mask}`, 10 + mask, sig, keyId, pub, gen],
          ),
        ).rejects.toThrow(/chk_outbox_signing_evidence_tuple/);
      }

      // Format/length/generation rejections
      await expect(
        pool.query(
          `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, signature_hex, signer_key_id, signer_public_key_hex, signing_generation, created_at_seconds, updated_at_seconds)
           VALUES ('int-ws-key', 't-bud-ok', 'ep-008', 30, '{}', 'SIGNING', 'w-1', 100, $1, '   ', $2, 1, 1700000000, 1700000000)`,
          [validSig, validPub],
        ),
      ).rejects.toThrow(/chk_outbox_signer_key_id_nonempty|chk_outbox_signing_evidence_tuple/);

      await expect(
        pool.query(
          `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, signature_hex, signer_key_id, signer_public_key_hex, signing_generation, created_at_seconds, updated_at_seconds)
           VALUES ('int-bad-sig', 't-bud-ok', 'ep-008', 31, '{}', 'SIGNING', 'w-1', 100, $1, $2, $3, 1, 1700000000, 1700000000)`,
          ["z".repeat(128), validKeyId, validPub],
        ),
      ).rejects.toThrow(/chk_outbox_signature_hex_format/);

      await expect(
        pool.query(
          `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, signature_hex, signer_key_id, signer_public_key_hex, signing_generation, created_at_seconds, updated_at_seconds)
           VALUES ('int-bad-gen', 't-bud-ok', 'ep-008', 32, '{}', 'SIGNING', 'w-1', 100, $1, $2, $3, 0, 1700000000, 1700000000)`,
          [validSig, validKeyId, validPub],
        ),
      ).rejects.toThrow(/chk_outbox_signing_generation_pos/);

      // Rollback succeeds when pre-evidence (0 trusted keys, 0 evidence rows, 0 QUARANTINED)
      await pool.query(fs.readFileSync(MIG_008_ROLLBACK_FILE, "utf8"));
      const colCheck = await pool.query(
        `SELECT 1 FROM information_schema.columns WHERE table_name = 'witness_signing_outbox' AND column_name = 'signature_hex'`,
      );
      expect(colCheck.rowCount).toBe(0);

      // Re-apply forward cleanly
      await pool.query(fs.readFileSync(MIG_008_FILE, "utf8"));

      // Insert complete 4-tuple on COMPLETED outbox row -> rollback MUST block!
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, signature_hex, signer_key_id, signer_public_key_hex, signing_generation, created_at_seconds, updated_at_seconds)
         VALUES ('int-ok', 't-bud-ok', 'ep-008', 4, '{}', 'COMPLETED', 'w-1', 100, $1, $2, $3, 1, 1700000000, 1700000000)`,
        [validSig, validKeyId, validPub],
      );
      await expect(pool.query(fs.readFileSync(MIG_008_ROLLBACK_FILE, "utf8"))).rejects.toThrow(/ROLLBACK_BLOCKED/);
    } finally {
      await pool.end();
    }
  });

  it("2. Migration 008 preflight aborts if historical witness_tickets violate window_id/requested_amount consistency", async () => {
    const pool = await createPre008Db();
    try {
      // Roll back to true pre-008 baseline before inserting invalid historical row
      await pool.query(fs.readFileSync(MIG_008_ROLLBACK_FILE, "utf8"));
      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ('ep-bad', 1, 1700000000, '', 0)`,
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, sequence_number, window_id, requested_amount, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-bad-hist', 'auth-bad-hist', 'ep-bad', 'RESERVED', 'a', 1, 'w-1', 0, 1700001000, 1700000000, 1700000000)`,
      );
      await expect(pool.query(fs.readFileSync(MIG_008_FILE, "utf8"))).rejects.toThrow(/Migration 008 preflight aborted/);
    } finally {
      await pool.end();
    }
  });

  it("3. EPOCH_INITIALIZE bootstrapSignatureHex, bootstrapTrustDigest consistency, and EPOCH_ADVANCE key rotation", async () => {
    const pool = await createPre008Db();
    try {
      const makeEdKey = () => {
        const { publicKey, privateKey } = generateKeyPairSync("ed25519");
        const der = publicKey.export({ type: "spki", format: "der" });
        const raw = der.subarray(der.length - 32);
        const pubHex = raw.toString("hex").toLowerCase();
        const fpHex = createHash("sha256").update(raw).digest("hex").toLowerCase();
        return { privateKey, pubHex, fpHex };
      };

      const k1 = makeEdKey();
      const k2 = makeEdKey();
      const rogue = makeEdKey();
      const clusterId = "cl-boot";
      const trustRoot: BootstrapTrustedKeyEntry[] = [
        { witnessId: "w-1", publicKeyHex: k1.pubHex, keyFingerprint: k1.fpHex },
      ];
      const trustDigest = computeBootstrapTrustDigest(clusterId, trustRoot);

      const store = new PostgresConsensusStore({
        pool,
        clusterId,
        bootstrapTrustedKeys: trustRoot,
      });

      const epoch1 = "ep-boot-1";
      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0)`,
        [epoch1],
      );

      // Missing bootstrap signature -> rejected
      const badInitNoSig: EpochInitializePayload = {
        epochId: epoch1,
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
        issuerWitnessId: "w-1",
        issuerPublicKey: k1.pubHex,
        issuerKeyFingerprint: k1.fpHex,
        bootstrapTrustDigest: trustDigest,
      };
      await expect(
        store.applyEntry({
          epochId: epoch1,
          appLogIndex: 1n,
          raftTerm: 1n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "p-init-bad1",
          payload: badInitNoSig,
          payloadHash: computeCanonicalPayloadHash(badInitNoSig, 2),
          canonicalizationVersion: 2,
          committedAtSeconds: 1700000000,
          physicalCursor: { etcdRevision: 1n, subIndex: 0 },
        }),
      ).rejects.toThrow(/UNAUTHORIZED_BOOTSTRAP_KEY/);

      // Forged signature from rogue key -> rejected
      const rogueMsg = formatEpochInitializeBootstrapMessage(clusterId, {
        epochId: epoch1,
        epochHeight: 1,
        sequenceFloor: 0n,
        issuerWitnessId: "w-1",
        issuerPublicKey: rogue.pubHex,
        issuerKeyFingerprint: rogue.fpHex,
        bootstrapTrustDigest: trustDigest,
      });
      const rogueInit: EpochInitializePayload = {
        epochId: epoch1,
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
        issuerWitnessId: "w-1",
        issuerPublicKey: rogue.pubHex,
        issuerKeyFingerprint: rogue.fpHex,
        bootstrapTrustDigest: trustDigest,
        bootstrapSignatureHex: sign(null, Buffer.from(rogueMsg, "utf8"), rogue.privateKey).toString("hex"),
      };
      await expect(
        store.applyEntry({
          epochId: epoch1,
          appLogIndex: 1n,
          raftTerm: 1n,
          commandType: "EPOCH_INITIALIZE",
          proposalId: "p-init-rogue",
          payload: rogueInit,
          payloadHash: computeCanonicalPayloadHash(rogueInit, 2),
          canonicalizationVersion: 2,
          committedAtSeconds: 1700000000,
          physicalCursor: { etcdRevision: 1n, subIndex: 0 },
        }),
      ).rejects.toThrow(/UNAUTHORIZED_BOOTSTRAP_KEY/);

      // Valid authorized EPOCH_INITIALIZE -> projects witness_trusted_keys
      const initMsg = formatEpochInitializeBootstrapMessage(clusterId, {
        epochId: epoch1,
        epochHeight: 1,
        sequenceFloor: 0n,
        issuerWitnessId: "w-1",
        issuerPublicKey: k1.pubHex,
        issuerKeyFingerprint: k1.fpHex,
        bootstrapTrustDigest: trustDigest,
      });
      const goodInit: EpochInitializePayload = {
        epochId: epoch1,
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
        issuerWitnessId: "w-1",
        issuerPublicKey: k1.pubHex,
        issuerKeyFingerprint: k1.fpHex,
        bootstrapTrustDigest: trustDigest,
        bootstrapSignatureHex: sign(null, Buffer.from(initMsg, "utf8"), k1.privateKey).toString("hex"),
      };
      const initRes = await store.applyEntry({
        epochId: epoch1,
        appLogIndex: 1n,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalId: "p-init-ok",
        payload: goodInit,
        payloadHash: computeCanonicalPayloadHash(goodInit, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000000,
        physicalCursor: { etcdRevision: 1n, subIndex: 0 },
      });
      expect(initRes.status).toBe("APPLIED");

      // Divergent replica trust root digest fails verifyBootstrapTrustConsistency
      const divergentStore = new PostgresConsensusStore({
        pool,
        clusterId,
        bootstrapTrustedKeys: [{ witnessId: "w-1", publicKeyHex: k2.pubHex, keyFingerprint: k2.fpHex }],
      });
      await expect(divergentStore.verifyBootstrapTrustConsistency(epoch1)).rejects.toThrow(
        /TRUST_ROOT_DIGEST_MISMATCH/,
      );

      // EPOCH_ADVANCE with invalid rotation signature -> rejected
      const epoch2 = "ep-boot-2";
      const rotMsg = formatEpochAdvanceRotationMessage(clusterId, {
        fromEpochId: epoch1,
        toEpochId: epoch2,
        newHeight: 2,
        issuerWitnessId: "w-1",
        issuerPublicKey: k2.pubHex,
        issuerKeyFingerprint: k2.fpHex,
      });
      const badRot: EpochAdvancePayload = {
        fromEpochId: epoch1,
        toEpochId: epoch2,
        newHeight: 2,
        priorChainHeadHash: initRes.chainHeadHash,
        advancedAtSeconds: 1700000100,
        issuerWitnessId: "w-1",
        issuerPublicKey: k2.pubHex,
        issuerKeyFingerprint: k2.fpHex,
        // Signed by k2 instead of prior epoch key k1!
        rotationSignatureHex: sign(null, Buffer.from(rotMsg, "utf8"), k2.privateKey).toString("hex"),
      };
      await expect(
        store.applyEntry({
          epochId: epoch1,
          appLogIndex: 2n,
          raftTerm: 1n,
          commandType: "EPOCH_ADVANCE",
          proposalId: "p-adv-bad",
          payload: badRot,
          payloadHash: computeCanonicalPayloadHash(badRot, 2),
          canonicalizationVersion: 2,
          committedAtSeconds: 1700000100,
          physicalCursor: { etcdRevision: 2n, subIndex: 0 },
        }),
      ).rejects.toThrow(/INVALID_ROTATION_SIGNATURE/);

      // Valid EPOCH_ADVANCE rotation signed by prior epoch key k1 -> activates k2 for epoch2 while preserving k1 for epoch1
      const goodRot: EpochAdvancePayload = {
        ...badRot,
        rotationSignatureHex: sign(null, Buffer.from(rotMsg, "utf8"), k1.privateKey).toString("hex"),
      };
      const advRes = await store.applyEntry({
        epochId: epoch1,
        appLogIndex: 2n,
        raftTerm: 1n,
        commandType: "EPOCH_ADVANCE",
        proposalId: "p-adv-ok",
        payload: goodRot,
        payloadHash: computeCanonicalPayloadHash(goodRot, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000100,
        physicalCursor: { etcdRevision: 2n, subIndex: 0 },
      });
      expect(advRes.status).toBe("APPLIED");

      const tkRows = await pool.query(
        `SELECT epoch_id, public_key_hex FROM witness_trusted_keys WHERE cluster_id = $1 ORDER BY epoch_id ASC`,
        [clusterId],
      );
      expect(tkRows.rows).toEqual([
        { epoch_id: epoch1, public_key_hex: k1.pubHex },
        { epoch_id: epoch2, public_key_hex: k2.pubHex },
      ]);
    } finally {
      await pool.end();
    }
  });

  it("4. 100%-capacity legacy quarantine atomic UPDATE, cumulative amount equality invariant, and rollback cursor preservation", async () => {
    const pool = await createPre008Db();
    try {
      const clusterId = "cl-100";
      const epochId = "ep-100";
      const store = new PostgresConsensusStore({ pool, clusterId });

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0)`,
        [epochId],
      );

      const initPayload: EpochInitializePayload = {
        epochId,
        epochHeight: 1,
        sequenceFloor: 0n,
        createdSeconds: 1700000000,
      };
      await store.applyEntry({
        epochId,
        appLogIndex: 1n,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalId: "p-100-init",
        payload: initPayload,
        payloadHash: computeCanonicalPayloadHash(initPayload, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000000,
        physicalCursor: { etcdRevision: 1n, subIndex: 0 },
      });

      const def = JSON.stringify({ schemaVersion: 1, policyId: "pol-100", revision: 1, windowLimits: { DAILY: "1000" } });
      const polPayload: PolicyUpdatePayload = {
        policyId: "pol-100",
        revision: 1,
        policyHash: computeCanonicalPayloadHash(JSON.parse(def), 2),
        definitionJson: def,
      };
      await store.applyEntry({
        epochId,
        appLogIndex: 2n,
        raftTerm: 1n,
        commandType: "POLICY_UPDATE",
        proposalId: "p-100-pol",
        payload: polPayload,
        payloadHash: computeCanonicalPayloadHash(polPayload, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000000,
        physicalCursor: { etcdRevision: 2n, subIndex: 0 },
      });

      const winStart = 1700000000 - (1700000000 % 86400);
      const winId = computeCanonicalWindowId(clusterId, "pol-100", "DAILY", winStart);
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, max_limit)
         VALUES ($1, $2, 'pol-100', 1, 'DAILY', $3, 0, 1000, 1000)`,
        [winId, clusterId, winStart],
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, binding_digest, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-100', 'auth-100', $1, 'pol-100', 1, $2, 1000, 'COMMITTING_SIGNING_PENDING', 'd', 1, 1700001000, 1700000000, 1700000000)`,
        [epochId, winId],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-100', 't-100', $1, 1, '{}', 'SIGNING', $2, 1000, 1700000000, 1700000000)`,
        [epochId, winId],
      );

      // Cumulative amount too large (1500 != 0 + 1000) -> rolls back, cursor stays at 2
      const badTooLarge: TicketCommitPayload = {
        ticketId: "t-100",
        epochId,
        authorizationId: "auth-100",
        bindingDigest: "d",
        policyId: "pol-100",
        policyRevision: 1,
        debitedAmount: 1000n,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, cumulativeSpentAfter: 1500n, maxLimit: 2000n }],
      };
      await expect(
        store.applyEntry({
          epochId,
          appLogIndex: 3n,
          raftTerm: 1n,
          commandType: "TICKET_COMMIT",
          proposalId: "p-100-bad-large",
          payload: badTooLarge,
          payloadHash: computeCanonicalPayloadHash(badTooLarge, 2),
          canonicalizationVersion: 2,
          committedAtSeconds: 1700000010,
          physicalCursor: { etcdRevision: 3n, subIndex: 0 },
        }),
      ).rejects.toThrow(/ACCUMULATOR_DIVERGENCE/);

      // Payload debitedAmount mismatch (500 != 1000) -> rolls back, cursor stays at 2
      const badMismatch: TicketCommitPayload = {
        ...badTooLarge,
        debitedAmount: 500n,
      };
      await expect(
        store.applyEntry({
          epochId,
          appLogIndex: 3n,
          raftTerm: 1n,
          commandType: "TICKET_COMMIT",
          proposalId: "p-100-bad-amt",
          payload: badMismatch,
          payloadHash: computeCanonicalPayloadHash(badMismatch, 2),
          canonicalizationVersion: 2,
          committedAtSeconds: 1700000010,
          physicalCursor: { etcdRevision: 3n, subIndex: 0 },
        }),
      ).rejects.toThrow(/TICKET_AMOUNT_MISMATCH/);

      // Cursor is still 2 after failed transactions
      const raftBefore = await pool.query(`SELECT last_applied_index FROM witness_raft_state WHERE cluster_id = $1 AND epoch_id = $2`, [clusterId, epochId]);
      expect(Number(raftBefore.rows[0].last_applied_index)).toBe(2);

      // Exact expected amount (1000 = 0 + 1000) at 100% capacity -> atomic single-UPDATE succeeds!
      const goodTc: TicketCommitPayload = {
        ...badTooLarge,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, cumulativeSpentAfter: 1000n, maxLimit: 1000n }],
      };
      const okRes = await store.applyEntry({
        epochId,
        appLogIndex: 3n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: "p-100-ok",
        payload: goodTc,
        payloadHash: computeCanonicalPayloadHash(goodTc, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000010,
        physicalCursor: { etcdRevision: 3n, subIndex: 0 },
      });
      expect(okRes.status).toBe("APPLIED");

      const accRow = await pool.query(`SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(accRow.rows[0]).toEqual({ current_amount: "1000", held_amount: "0", quarantined_amount: "1000" });

      const tRow = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = 't-100'`);
      expect(tRow.rows[0].state).toBe("QUARANTINED_UNCONFIRMED");

      const oRow = await pool.query(`SELECT status FROM witness_signing_outbox WHERE ticket_id = 't-100'`);
      expect(oRow.rows[0].status).toBe("QUARANTINED");

      // Duplicate replay does not debit again
      const dupRes = await store.applyEntry({
        epochId,
        appLogIndex: 3n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: "p-100-ok",
        payload: goodTc,
        payloadHash: computeCanonicalPayloadHash(goodTc, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000010,
        physicalCursor: { etcdRevision: 3n, subIndex: 0 },
      });
      expect(dupRes.status).toBe("ALREADY_APPLIED");
      const accRow2 = await pool.query(`SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(accRow2.rows[0]).toEqual({ current_amount: "1000", held_amount: "0", quarantined_amount: "1000" });
    } finally {
      await pool.end();
    }
  });

  it("5. Operator archived-receipt import (Path A), budget_windows.length > 1 rejection, and witness_trusted_keys tamper rejection", async () => {
    const pool = await createPre008Db();
    try {
      const signer = new LocalEd25519WitnessSigner("w-op");
      const rogueSigner = new LocalEd25519WitnessSigner("w-op");
      const clusterId = "cl-op";
      const epochId = "ep-op";
      const svc = new GrpcWitnessServiceImpl({ pool, signer, clusterId });
      const peer = {
        role: WitnessRole.ENGINE_POD,
        identity: "engine-1",
        fingerprintSha256: "fp-1",
        commonName: "engine-1",
        serialNumber: "1",
        sanUris: [],
      };

      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0)`,
        [epochId],
      );
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ($1, $2, 'w-op', $3, $4, $5, 1700000000, 1)`,
        [
          clusterId,
          epochId,
          signer.getPublicKeyHex(),
          createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex"),
          "c".repeat(64),
        ],
      );

      // budget_windows.length > 1 rejected with INVALID_ARGUMENT
      await expect(
        svc.reserveTicket(
          {
            request: {
              idempotency_key: "idem-multi",
              authorization_id: "auth-multi",
              binding_digest: "e".repeat(64),
              policy_id: "pol-op",
              policy_revision: 1,
              lease_ttl_seconds: 300,
              budget_windows: [
                { window_type: "DAILY", window_start_seconds: 1700000000, requested_amount: "10", max_cumulative_amount: "100" },
                { window_type: "HOURLY", window_start_seconds: 1700000000, requested_amount: "10", max_cumulative_amount: "50" },
              ],
            },
          },
          peer,
        ),
      ).rejects.toThrow(/Only one budget_window/);

      const winStart = 1700000000 - (1700000000 % 86400);
      const winId = computeCanonicalWindowId(clusterId, "pol-op", "DAILY", winStart);
      await pool.query(
        `INSERT INTO witness_accumulators (window_id, cluster_id, policy_id, policy_revision, window_type, window_start, current_amount, held_amount, quarantined_amount, max_limit)
         VALUES ($1, $2, 'pol-op', 1, 'DAILY', $3, 1000, 0, 1000, 1000)`,
        [winId, clusterId, winStart],
      );
      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, binding_digest, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-op-1', 'auth-op-1', $1, 'pol-op', 1, $2, 1000, 'QUARANTINED_UNCONFIRMED', $3, 1, 1700001000, 1700000000, 1700000000)`,
        [epochId, winId, "f".repeat(64)],
      );
      const preimage = JSON.stringify({
        version: 1,
        witness_id: "w-op",
        epoch_id: epochId,
        sequence_number: "1",
        ticket_id: "t-op-1",
        authorization_id: "auth-op-1",
        binding_digest: "f".repeat(64),
        policy_id: "pol-op",
        policy_revision: 1,
        debited_amount: "1000",
        budget_windows: [],
        committed_at_seconds: 1700000010,
      });
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ('int-op-1', 't-op-1', $1, 1, $2, 'QUARANTINED', $3, 1000, 1700000000, 1700000000)`,
        [epochId, preimage, winId],
      );

      // Rogue signature rejected against witness_trusted_keys
      const rogueSig = await rogueSigner.signReceipt(preimage, 1);
      await expect(
        svc.reconcileQuarantinedTicketWithArchivedReceipt({
          ticketId: "t-op-1",
          epochId,
          archivedReceipt: { witness_id: "w-op", signature: rogueSig.signatureHex, committed_at_seconds: 1700000010 },
          reconciliationIdempotencyKey: "op-rec-rogue",
          operatorId: "op-admin",
        }),
      ).rejects.toThrow(/INVALID_ARCHIVED_RECEIPT/);

      // Valid archived receipt succeeds -> COMMITTED, quarantined_amount=0, current_amount=1000, held_amount=0
      const validSig = await signer.signReceipt(preimage, 1);
      const recRes = await svc.reconcileQuarantinedTicketWithArchivedReceipt({
        ticketId: "t-op-1",
        epochId,
        archivedReceipt: { witness_id: "w-op", signature: validSig.signatureHex, committed_at_seconds: 1700000010 },
        reconciliationIdempotencyKey: "op-rec-1",
        operatorId: "op-admin",
      });
      expect(recRes.status).toBe("COMMITTED");
      expect(recRes.alreadyReconciled).toBe(false);

      // Duplicate Path A call is idempotent
      const recDup = await svc.reconcileQuarantinedTicketWithArchivedReceipt({
        ticketId: "t-op-1",
        epochId,
        archivedReceipt: { witness_id: "w-op", signature: validSig.signatureHex, committed_at_seconds: 1700000010 },
        reconciliationIdempotencyKey: "op-rec-1",
        operatorId: "op-admin",
      });
      expect(recDup.alreadyReconciled).toBe(true);

      const accAfter = await pool.query(`SELECT current_amount, held_amount, quarantined_amount FROM witness_accumulators WHERE window_id = $1`, [winId]);
      expect(accAfter.rows[0]).toEqual({ current_amount: "1000", held_amount: "0", quarantined_amount: "0" });
    } finally {
      await pool.end();
    }
  });

  it("6. Priority 1 & 2: empty/missing/wrong-witness/wrong-cluster/corrupt-fingerprint witness_trusted_keys fail closed in etcd-consensus mode, and multi-window TICKET_COMMIT is unconditionally rejected", async () => {
    const pool = await createPre008Db();
    try {
      const signer = new LocalEd25519WitnessSigner("w-p1");
      const clusterId = "cl-p1";
      const epochId = "ep-p1";
      const store = new PostgresConsensusStore({ pool, clusterId });

      // Unconditional multi-window TICKET_COMMIT rejection (even without onBeforePgCommit or witness_tickets row)
      const multiWinTc: TicketCommitPayload = {
        ticketId: "t-multi-uncond",
        epochId,
        authorizationId: "auth-multi-uncond",
        bindingDigest: "a".repeat(64),
        policyId: "pol-p1",
        policyRevision: 1,
        debitedAmount: 100n,
        budgetWindows: [
          { windowType: "DAILY", windowStart: 1700000000, cumulativeSpentAfter: 100n, maxLimit: 1000n },
          { windowType: "HOURLY", windowStart: 1700000000, cumulativeSpentAfter: 100n, maxLimit: 1000n },
        ],
      };
      await pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, chain_head_hash, last_sequence_number)
         VALUES ($1, 1, 1700000000, '', 0)`,
        [epochId],
      );
      const initP: EpochInitializePayload = { epochId, epochHeight: 1, sequenceFloor: 0n, createdSeconds: 1700000000 };
      await store.applyEntry({
        epochId,
        appLogIndex: 1n,
        raftTerm: 1n,
        commandType: "EPOCH_INITIALIZE",
        proposalId: "p-p1-init",
        payload: initP,
        payloadHash: computeCanonicalPayloadHash(initP, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000000,
        physicalCursor: { etcdRevision: 1n, subIndex: 0 },
      });
      await expect(
        store.applyEntry({
          epochId,
          appLogIndex: 2n,
          raftTerm: 1n,
          commandType: "TICKET_COMMIT",
          proposalId: "p-p1-multi",
          payload: multiWinTc,
          payloadHash: computeCanonicalPayloadHash(multiWinTc, 2),
          canonicalizationVersion: 2,
          committedAtSeconds: 1700000001,
          physicalCursor: { etcdRevision: 2n, subIndex: 0 },
        }),
      ).rejects.toThrow(/INVALID_BUDGET_WINDOW_CARDINALITY/);

      // Minimal mock etcd adapter for GrpcWitnessServiceImpl constructor
      const dummyEtcd: IEtcdClientAdapter = {
        connect: async () => {},
        close: async () => {},
        healthCheck: async () => ({ healthy: true, revision: 1n }),
        get: async () => null,
        getRange: async () => [],
        put: async () => ({ revision: 1n }),
        delete: async () => false,
        deleteRange: async () => 0n,
        txn: (): IEtcdTxnBuilder => {
          throw new EtcdUnavailableError("unused");
        },
        watch: async () => ({ close: async () => {}, isWatching: () => false }),
        recoverAmbiguousTxn: async () => ({ status: "INDETERMINATE" }),
      };
      const coordinator = new ConsensusCoordinator({ clusterId, etcd: dummyEtcd, consensusStore: store });
      const svc = new GrpcWitnessServiceImpl({
        pool,
        signer,
        clusterId,
        consensusMode: "etcd-consensus",
        consensusCoordinator: coordinator,
      });
      // Stub reconcileCommittedEpoch since dummyEtcd has no log entries (PG consensus_log already seeded below)
      coordinator.reconcileCommittedEpoch = async () => ({ appliedCount: 0 });

      const unbudTc: TicketCommitPayload = {
        ticketId: "t-p1-1",
        epochId,
        authorizationId: "auth-p1-1",
        bindingDigest: "b".repeat(64),
        policyId: "pol-p1",
        policyRevision: 1,
        debitedAmount: 0n,
        budgetWindows: [],
      };
      await store.applyEntry({
        epochId,
        appLogIndex: 2n,
        raftTerm: 1n,
        commandType: "TICKET_COMMIT",
        proposalId: "p-p1-tc",
        payload: unbudTc,
        payloadHash: computeCanonicalPayloadHash(unbudTc, 2),
        canonicalizationVersion: 2,
        committedAtSeconds: 1700000002,
        physicalCursor: { etcdRevision: 2n, subIndex: 0 },
      });

      const preimage = JSON.stringify({
        version: 1,
        witness_id: "w-p1",
        epoch_id: epochId,
        sequence_number: "1",
        ticket_id: "t-p1-1",
        authorization_id: "auth-p1-1",
        binding_digest: "b".repeat(64),
        policy_id: "pol-p1",
        policy_revision: 1,
        debited_amount: "0",
        budget_windows: [],
        committed_at_seconds: 1700000002,
      });
      const sig = await signer.signReceipt(preimage, 1);

      await pool.query(
        `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, policy_id, policy_revision, window_id, requested_amount, state, binding_digest, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds)
         VALUES ('t-p1-1', 'auth-p1-1', $1, 'pol-p1', 1, NULL, 0, 'COMMITTING_SIGNING_PENDING', $2, 1, 1700001000, 1700000000, 1700000000)`,
        [epochId, "b".repeat(64)],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, window_id, requested_amount, signature_hex, signer_key_id, signer_public_key_hex, signing_generation, created_at_seconds, updated_at_seconds)
         VALUES ('int-p1-1', 't-p1-1', $1, 1, $2, 'SIGNING', NULL, 0, $3, 'w-p1', $4, 1, 1700000000, 1700000000)`,
        [epochId, preimage, sig.signatureHex, signer.getPublicKeyHex()],
      );

      // 1. Empty witness_trusted_keys -> fails closed (never falls back to outbox signer_public_key_hex!)
      await expect(
        svc.finalizeCommittedTicketFromRecovery({
          epochId,
          ticketId: "t-p1-1",
          allocatedSeq: "1",
          expectedFencingGen: 1,
          peerIdentity: "recovery",
        }),
      ).rejects.toThrow(/COMMITTED_TICKET_MISSING_TRUSTED_KEY/);

      // 2. Wrong cluster / wrong witness in witness_trusted_keys -> still fails closed
      const validFp = createHash("sha256").update(Buffer.from(signer.getPublicKeyHex(), "hex")).digest("hex");
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ('wrong-cluster', $1, 'w-p1', $2, $3, $4, 1700000000, 1),
                ($5, $1, 'wrong-witness', $2, $3, $4, 1700000000, 1)`,
        [epochId, signer.getPublicKeyHex(), validFp, "c".repeat(64), clusterId],
      );
      await expect(
        svc.finalizeCommittedTicketFromRecovery({
          epochId,
          ticketId: "t-p1-1",
          allocatedSeq: "1",
          expectedFencingGen: 1,
          peerIdentity: "recovery",
        }),
      ).rejects.toThrow(/COMMITTED_TICKET_MISSING_TRUSTED_KEY/);

      // 3. Corrupted fingerprint in witness_trusted_keys -> fails closed
      await pool.query(
        `INSERT INTO witness_trusted_keys (cluster_id, epoch_id, witness_id, public_key_hex, key_fingerprint, bootstrap_trust_digest, activated_at_seconds, source_log_index)
         VALUES ($1, $2, 'w-p1', $3, $4, $5, 1700000000, 1)`,
        [clusterId, epochId, signer.getPublicKeyHex(), "0".repeat(64), "c".repeat(64)],
      );
      await expect(
        svc.finalizeCommittedTicketFromRecovery({
          epochId,
          ticketId: "t-p1-1",
          allocatedSeq: "1",
          expectedFencingGen: 1,
          peerIdentity: "recovery",
        }),
      ).rejects.toThrow(/COMMITTED_TICKET_TRUSTED_KEY_CORRUPT/);

      // 4. Valid witness_trusted_keys row -> finalizes cleanly
      await pool.query(
        `UPDATE witness_trusted_keys SET key_fingerprint = $1 WHERE cluster_id = $2 AND epoch_id = $3 AND witness_id = 'w-p1'`,
        [validFp, clusterId, epochId],
      );
      const okRec = await svc.finalizeCommittedTicketFromRecovery({
        epochId,
        ticketId: "t-p1-1",
        allocatedSeq: "1",
        expectedFencingGen: 1,
        peerIdentity: "recovery",
      });
      expect(okRec.receipt.signature).toBe(sig.signatureHex);
    } finally {
      await pool.end();
    }
  });
});
