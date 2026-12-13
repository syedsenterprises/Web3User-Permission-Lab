/**
 * Web3User Permission Lab - BLK-03 Stage 5I.12 (P1): Protocol & Schema Preparation Tests
 *
 * Covers all 12 required P1 checks in an isolated PostgreSQL schema:
 * 1. Creating and resolving multiple policy partition epochs.
 * 2. Rejecting missing/empty/invalid policy IDs on the partitioned path.
 * 3. Two policies maintaining independent monotonic sequences.
 * 4. Globally shared budget accumulator behavior across policies.
 * 5. Global duplicate authorization prevention across partitions.
 * 6. GetSyncStatus resolving the exact last_seen_epoch_id.
 * 7. Client-ahead-of-server detection.
 * 8. Unknown epoch handling.
 * 9. Frozen/quarantined epoch handling.
 * 10. Legacy epoch and historical receipt verification.
 * 11. BigInt sequence comparisons without precision loss.
 * 12. Migration 006 up/down behavior and destructive rollback guard.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer, type StartedGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates, type CertBundle } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { verifyWitnessReceipt } from "../../src/monotonic-witness.js";

const { Pool } = pg;

function getDbConfig(): pg.PoolConfig {
  return {
    host: process.env.PGHOST || "127.0.0.1",
    port: Number(process.env.PGPORT || 5432),
    user: process.env.PGUSER || "postgres",
    password: process.env.PGPASSWORD || "postgres",
    database: process.env.PGDATABASE || "web3user_witness_test",
    max: 10,
  };
}

describe("BLK-03 Stage 5I.12 (P1): Partitioned Epochs & Multi-Epoch GetSyncStatus", () => {
  const schemaName = `test_p1_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  let pool: pg.Pool;
  let store: PostgresWitnessStore;
  let signer: LocalEd25519WitnessSigner;
  let serviceImpl: GrpcWitnessServiceImpl;
  let server: StartedGrpcWitnessServer;
  let client: RemoteDurableWitnessClient;
  let certs: CertBundle;

  const legacyEpochId = "legacy-epoch-p1-baseline";
  let alphaEpochId = "";
  let betaEpochId = "";

  beforeAll(async () => {
    const baseConfig = getDbConfig();
    const adminPool = new Pool(baseConfig);
    await adminPool.query(`CREATE SCHEMA IF NOT EXISTS "${schemaName}"`);
    await adminPool.end();

    pool = new Pool({
      ...baseConfig,
      options: `-c search_path=${schemaName},public`,
    });

    store = new PostgresWitnessStore({ pool, epochId: legacyEpochId });
    await store.initializeSchema();
    await store.registerEpoch(legacyEpochId, 1);

    certs = generateTestCertificates();
    signer = new LocalEd25519WitnessSigner("p1-test-witness");
    serviceImpl = new GrpcWitnessServiceImpl({
      pool,
      signer,
      enablePolicyPartitioning: true,
    });

    server = await startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
    });

    client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
    });
  });

  afterAll(async () => {
    if (client) client.close();
    if (server) await server.stop();
    if (pool) {
      await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`);
      await pool.end();
    }
  });

  async function reserveAndCommit(policyId: string, authId: string, windowStart: number, amount: string, maxLimit: string) {
    const digest = "sha256:" + "a".repeat(64);
    const res = await client.reserveTicket({
      authorizationId: authId,
      bindingDigest: digest,
      policyId,
      policyRevision: 1,
      budgetWindows: [{ windowType: "DAILY", windowStart, requestedAmount: amount, maxCumulativeAmount: maxLimit }],
      idempotencyKey: `res-${authId}`,
    });
    if (res.decision !== "ALLOW" || !res.ticketId) {
      return { res, commit: null };
    }
    const commit = await client.commitTicket({
      ticketId: res.ticketId,
      authorizationId: authId,
      bindingDigest: digest,
      localCommittedAtSeconds: Math.floor(Date.now() / 1000),
      idempotencyKey: `com-${authId}`,
    });
    return { res, commit };
  }

  it("1 & 3. Creates distinct policy partition epochs with independent monotonic sequences", async () => {
    const winStart = 1764892800;
    const a1 = await reserveAndCommit("policy-alpha", "auth-p1-alpha-1", winStart, "100", "5000");
    const a2 = await reserveAndCommit("policy-alpha", "auth-p1-alpha-2", winStart, "100", "5000");
    const b1 = await reserveAndCommit("policy-beta", "auth-p1-beta-1", winStart, "100", "5000");

    expect(a1.commit?.decision).toBe("ALLOW");
    expect(a2.commit?.decision).toBe("ALLOW");
    expect(b1.commit?.decision).toBe("ALLOW");

    alphaEpochId = a1.commit!.receipt!.epochId;
    betaEpochId = b1.commit!.receipt!.epochId;

    expect(alphaEpochId).not.toBe(legacyEpochId);
    expect(betaEpochId).not.toBe(legacyEpochId);
    expect(alphaEpochId).not.toBe(betaEpochId);

    // Independent sequences start at 1 per partition
    expect(a1.commit!.receipt!.sequenceNumber).toBe("1");
    expect(a2.commit!.receipt!.sequenceNumber).toBe("2");
    expect(b1.commit!.receipt!.sequenceNumber).toBe("1");

    // Canonical SignedWitnessReceipt v1 signature verification remains intact
    const pubKey = (signer as any).publicKey;
    expect(verifyWitnessReceipt(pubKey, a1.commit!.receipt!)).toBe(true);
    expect(verifyWitnessReceipt(pubKey, a2.commit!.receipt!)).toBe(true);
    expect(verifyWitnessReceipt(pubKey, b1.commit!.receipt!)).toBe(true);
  });

  it("2. Rejects missing, undefined, null, empty, or invalid policy_id on partitioned path", async () => {
    const digest = "sha256:" + "b".repeat(64);
    for (const badPolicy of ["", "   ", "bad policy!", undefined as any, null as any]) {
      await expect(
        client.reserveTicket({
          authorizationId: `auth-bad-${randomUUID()}`,
          bindingDigest: digest,
          policyId: badPolicy,
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1764892800, requestedAmount: "10", maxCumulativeAmount: "5000" }],
          idempotencyKey: `res-${randomUUID()}`,
        }),
      ).rejects.toThrow();
    }
  });

  it("4. Enforces globally shared budget accumulator across distinct policy partitions", async () => {
    const sharedWinStart = 1764979200; // distinct window from test 1, maxLimit=150
    const r1 = await reserveAndCommit("policy-alpha", "auth-shared-1", sharedWinStart, "100", "150");
    expect(r1.commit?.decision).toBe("ALLOW");

    // Second policy hits the exact same DAILY_1764979200 accumulator and must be denied
    const r2 = await reserveAndCommit("policy-beta", "auth-shared-2", sharedWinStart, "100", "150");
    expect(r2.res.decision).toBe("DENY");
    expect(r2.res.reasons).toContain("BUDGET_CAPACITY_EXCEEDED");
  });

  it("5. Prevents duplicate authorization_id across different policy partitions", async () => {
    const digest = "sha256:" + "c".repeat(64);
    // "auth-p1-alpha-1" was already committed under policy-alpha; reusing under policy-beta must conflict
    await expect(
      client.reserveTicket({
        authorizationId: "auth-p1-alpha-1",
        bindingDigest: digest,
        policyId: "policy-beta",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1764892800, requestedAmount: "50", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-dup-${randomUUID()}`,
      }),
    ).rejects.toThrow();
  });

  it("6, 7, 8, 9, 10, 11. GetSyncStatus multi-epoch resolution, BigInt precision, unknown & frozen epochs, and legacy epoch compatibility", async () => {
    // 6. Exact epoch resolution (alphaEpochId is NOT flagged EPOCH_MISMATCH against higher-height betaEpochId)
    // policy-alpha committed 3 receipts across tests 1 & 4
    const statusAlpha = await client.getSyncStatus(alphaEpochId, "3");
    expect(statusAlpha.healthy).toBe(true);
    expect(statusAlpha.epochId).toBe(alphaEpochId);
    expect(statusAlpha.sequenceNumber).toBe("3");
    expect(statusAlpha.divergenceDetected).toBe(false);
    expect(statusAlpha.reason).toBe("HEALTHY");

    // 7. Client-ahead-of-server detection
    const statusAhead = await client.getSyncStatus(alphaEpochId, "99");
    expect(statusAhead.healthy).toBe(true);
    expect(statusAhead.divergenceDetected).toBe(true);
    expect(statusAhead.reason).toContain("CLIENT_AHEAD_OF_SERVER");

    // 8. Unknown epoch handling
    const statusUnknown = await client.getSyncStatus("non-existent-epoch", "1");
    expect(statusUnknown.healthy).toBe(false);
    expect(statusUnknown.divergenceDetected).toBe(true);
    expect(statusUnknown.reason).toContain("UNKNOWN_EPOCH");

    // 10. Legacy epoch compatibility
    const statusLegacy = await client.getSyncStatus(legacyEpochId, "0");
    expect(statusLegacy.healthy).toBe(true);
    expect(statusLegacy.epochId).toBe(legacyEpochId);
    expect(statusLegacy.divergenceDetected).toBe(false);

    // 11. BigInt sequence comparison above Number.MAX_SAFE_INTEGER (9007199254740991)
    await pool.query(
      `UPDATE witness_epochs SET last_sequence_number = $1 WHERE epoch_id = $2`,
      ["9007199254740993", legacyEpochId],
    );
    const bigEqual = await client.getSyncStatus(legacyEpochId, "9007199254740993");
    expect(bigEqual.divergenceDetected).toBe(false);
    const bigAhead = await client.getSyncStatus(legacyEpochId, "9007199254740994");
    expect(bigAhead.divergenceDetected).toBe(true);
    const bigBehind = await client.getSyncStatus(legacyEpochId, "9007199254740992");
    expect(bigBehind.divergenceDetected).toBe(false);

    // 9. Frozen epoch handling (both direct lookup and aggregate probe)
    await pool.query(`UPDATE witness_epochs SET state = 'FROZEN' WHERE epoch_id = $1`, [betaEpochId]);
    const statusFrozen = await client.getSyncStatus(betaEpochId, "1");
    expect(statusFrozen.healthy).toBe(false);
    expect(statusFrozen.reason).toContain("EPOCH_NOT_ACTIVE");

    const aggUnhealthy = await client.getSyncStatus();
    expect(aggUnhealthy.healthy).toBe(false);
    expect(aggUnhealthy.reason).toContain("PARTITION_UNHEALTHY");

    // Restore ACTIVE for clean post-test state
    await pool.query(`UPDATE witness_epochs SET state = 'ACTIVE' WHERE epoch_id = $1`, [betaEpochId]);
  });

  it("12. Migration 006 up/down and destructive-rollback guard in isolated schema", async () => {
    const migSchema = `test_mig006_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const __dirname = dirname(fileURLToPath(import.meta.url));
    const migUp = readFileSync(join(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.sql"), "utf8");
    const migDown = readFileSync(
      join(__dirname, "../../src/witness/migrations/006_blk03_partition_epochs.rollback.sql"),
      "utf8",
    );

    const baseConfig = getDbConfig();
    const adminPool = new Pool(baseConfig);
    await adminPool.query(`CREATE SCHEMA "${migSchema}"`);
    await adminPool.end();

    const migPool = new Pool({
      ...baseConfig,
      options: `-c search_path=${migSchema}`,
    });

    try {
      // Base witness_epochs table (pre-006)
      await migPool.query(`
        CREATE TABLE witness_epochs (
          epoch_id VARCHAR(64) PRIMARY KEY,
          epoch_height BIGINT NOT NULL UNIQUE,
          created_at_seconds BIGINT NOT NULL,
          state VARCHAR(32) NOT NULL DEFAULT 'ACTIVE'
        );
        INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds) VALUES ('legacy-1', 42, 1700000000);
      `);

      // Apply 006 up
      await migPool.query(migUp);
      const colRes = await migPool.query(
        `SELECT column_name FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'witness_epochs' AND column_name = 'partition_key'`,
        [migSchema],
      );
      expect(colRes.rows.length).toBe(1);

      const seqRes = await migPool.query(`SELECT nextval('witness_epoch_height_seq') AS next_h`);
      expect(Number(seqRes.rows[0].next_h)).toBe(43);

      // Insert a partitioned row and verify rollback guard blocks accidental drop in non-public schema
      await migPool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, partition_key)
         VALUES ('ep-p1', 43, 1700000001, 'policy-x')`,
      );
      await expect(migPool.query(migDown)).rejects.toThrow(/Rollback 006 aborted/);

      // Verify forced rollback via BEGIN + SET LOCAL works cleanly
      const migClient = await migPool.connect();
      try {
        await migClient.query("BEGIN");
        await migClient.query("SET LOCAL blk03.allow_destructive_rollback = 'true'");
        await migClient.query(migDown);
      } finally {
        migClient.release();
      }

      const colAfter = await migPool.query(
        `SELECT column_name FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'witness_epochs' AND column_name = 'partition_key'`,
        [migSchema],
      );
      expect(colAfter.rows.length).toBe(0);
    } finally {
      await migPool.query(`DROP SCHEMA IF EXISTS "${migSchema}" CASCADE`);
      await migPool.end();
    }
  });

  it("13. Epoch rotation after freeze/quarantine preserves historical receipts, unique epoch_ids, and aggregate GetSyncStatus", async () => {
    const winStart = 1765065600;
    const pol = "policy-rotate-test";

    // Initial epoch + receipt 1
    const first = await reserveAndCommit(pol, `auth-rot-1-${randomUUID()}`, winStart, "50", "5000");
    expect(first.commit?.decision).toBe("ALLOW");
    const oldEpochId = first.commit!.receipt!.epochId;
    expect(first.commit!.receipt!.sequenceNumber).toBe("1");

    // Quarantine old epoch -> new reserves fail closed & cannot rotate while ACTIVE vs can rotate once QUARANTINED
    await pool.query(`UPDATE witness_epochs SET state = 'QUARANTINED' WHERE epoch_id = $1`, [oldEpochId]);
    await expect(
      client.reserveTicket({
        authorizationId: `auth-rot-blocked-${randomUUID()}`,
        bindingDigest: "sha256:" + "d".repeat(64),
        policyId: pol,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${randomUUID()}`,
      }),
    ).rejects.toThrow();

    // Aggregate status reports unhealthy while latest epoch of pol is QUARANTINED
    const aggBeforeRotate = await client.getSyncStatus();
    expect(aggBeforeRotate.healthy).toBe(false);
    expect(aggBeforeRotate.reason).toContain("PARTITION_UNHEALTHY");

    // Explicit rotation creates replacement ACTIVE epoch with distinct epoch_id
    const rot = await serviceImpl.rotatePolicyEpoch(pol);
    expect(rot.previousEpochId).toBe(oldEpochId);
    expect(rot.newEpochId).not.toBe(oldEpochId);

    // Cannot rotate again while new epoch is ACTIVE
    await expect(serviceImpl.rotatePolicyEpoch(pol)).rejects.toThrow(/already has ACTIVE epoch/);

    // Aggregate status is now healthy again (superseded QUARANTINED epoch does not poison aggregate health)
    const aggAfterRotate = await client.getSyncStatus();
    expect(aggAfterRotate.healthy).toBe(true);
    expect(aggAfterRotate.reason).toBe("HEALTHY");

    // Old epoch lookup detects rotation to new epoch
    const oldSync = await client.getSyncStatus(oldEpochId, "1");
    expect(oldSync.healthy).toBe(false);
    expect(oldSync.divergenceDetected).toBe(true);
    expect(oldSync.reason).toContain("EPOCH_MISMATCH");

    // New epoch allocates sequences starting at 1, and old receipt still verifies
    const second = await reserveAndCommit(pol, `auth-rot-2-${randomUUID()}`, winStart, "50", "5000");
    expect(second.commit?.decision).toBe("ALLOW");
    expect(second.commit!.receipt!.epochId).toBe(rot.newEpochId);
    expect(second.commit!.receipt!.sequenceNumber).toBe("1");

    const pubKey = (signer as any).publicKey;
    expect(verifyWitnessReceipt(pubKey, first.commit!.receipt!)).toBe(true);
    expect(verifyWitnessReceipt(pubKey, second.commit!.receipt!)).toBe(true);

    // Partial unique index enforces at most 1 ACTIVE epoch per partition_key
    await expect(
      pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, partition_key, state)
         VALUES ($1, 999999, 1700000000, $2, 'ACTIVE')`,
        [`ep-dup-${randomUUID().slice(0, 8)}`, pol],
      ),
    ).rejects.toThrow();
  });

  it("14. Concurrent initial epoch creation for same policy and across different policies with unique epoch_heights", async () => {
    const samePol = `policy-conc-same-${randomUUID().slice(0, 8)}`;
    const digest = "sha256:" + "e".repeat(64);

    // 8 concurrent ReserveTicket calls for the exact same brand-new policy
    const sameResults = await Promise.all(
      Array.from({ length: 8 }, async (_, idx) => {
        const authId = `auth-conc-same-${idx}-${randomUUID()}`;
        return client.reserveTicket({
          authorizationId: authId,
          bindingDigest: digest,
          policyId: samePol,
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1765152000, requestedAmount: "10", maxCumulativeAmount: "50000" }],
          idempotencyKey: `res-${authId}`,
        });
      }),
    );
    expect(sameResults.every((r) => r.decision === "ALLOW" && r.ticketId)).toBe(true);

    const sameEpochs = await pool.query(
      `SELECT DISTINCT epoch_id FROM witness_tickets WHERE policy_id = $1`,
      [samePol],
    );
    expect(sameEpochs.rows.length).toBe(1);

    // 6 concurrent ReserveTicket calls for 6 distinct brand-new policies
    const diffPolicies = Array.from({ length: 6 }, (_, i) => `policy-conc-diff-${i}-${randomUUID().slice(0, 6)}`);
    const diffResults = await Promise.all(
      diffPolicies.map(async (pol) => {
        const authId = `auth-conc-diff-${pol}-${randomUUID()}`;
        return client.reserveTicket({
          authorizationId: authId,
          bindingDigest: digest,
          policyId: pol,
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1765152000, requestedAmount: "10", maxCumulativeAmount: "50000" }],
          idempotencyKey: `res-${authId}`,
        });
      }),
    );
    expect(diffResults.every((r) => r.decision === "ALLOW")).toBe(true);

    const heightCheck = await pool.query(
      `SELECT COUNT(*)::int AS total, COUNT(DISTINCT epoch_height)::int AS uniq_heights, COUNT(DISTINCT epoch_id)::int AS uniq_epochs
       FROM witness_epochs`,
    );
    expect(heightCheck.rows[0].uniq_heights).toBe(heightCheck.rows[0].total);
    expect(heightCheck.rows[0].uniq_epochs).toBe(heightCheck.rows[0].total);
  });
});
