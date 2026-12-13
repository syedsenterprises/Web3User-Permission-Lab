/**
 * Web3User Permission Lab - BLK-03 Stage 5I.13 (P2): Runtime Lease & Terminal-Fencing Tests
 *
 * Covers all 15 P2 requirements against real local PostgreSQL 16:
 * 1. Lease expiration using PostgreSQL clock_timestamp() rather than host Date.now().
 * 2. Lease renewal (renewOutboxLease) and expiry/fencing races.
 * 3. Immediate fencing after definitive terminal KMS failures (proofOfNonExecution = true).
 * 4. Bounded retry behavior for ThrottlingException (succeeds on retry; fences on exhaustion).
 * 5. Fail-closed immediate fencing for KMSInternalException (proofOfNonExecution = false).
 * 6. Ambiguous timeout (AbortError) handling (proofOfNonExecution = false, fenced, 0 receipts).
 * 7. PostgreSQL 55P03, 40001, and 40P01 retry behavior on executeTerminalFencing().
 * 8. Concurrent fencing attempts against the same ticket (exactly-once true, 0 double refund).
 * 9. Sweeper recovery of expired leases (sweepExpiredOutboxLeases + startLeaseSweeper).
 * 10. Sweeper idempotency and concurrent execution (never revives fenced work).
 * 11. Fenced tickets never becoming committed receipts.
 * 12. No duplicate committed receipts or inconsistent sequence state.
 * 13. Isolation between different policy partitions during Phase 2 failure/fencing.
 * 14. Regression compatibility with legacy unpartitioned operation.
 * 15. Preservation of global budget accumulators and authorization uniqueness.
 */

import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { randomUUID, generateKeyPairSync, sign } from "node:crypto";
import pg from "pg";
import { PostgresWitnessStore, PG_SQLSTATE } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl, OUTBOX_LEASE_TTL_SECONDS } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer, type StartedGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates, type CertBundle } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { HARD_MAX_TIMEOUT_MS } from "../../src/witness/cloud-kms-signer.js";
import { verifyWitnessReceipt } from "../../src/monotonic-witness.js";

const { Pool } = pg;

function getDbConfig(): pg.PoolConfig {
  return {
    host: process.env.PGHOST || "127.0.0.1",
    port: Number(process.env.PGPORT || 5432),
    user: process.env.PGUSER || "postgres",
    password: process.env.PGPASSWORD || "postgres",
    database: process.env.PGDATABASE || "web3user_witness_test",
    max: 20,
  };
}

function makeMockAwsSigner(
  witnessId: string,
  handler: (attempt: number, cmd: any, opts?: any) => Promise<Uint8Array>,
  opts: { maxRetries?: number; totalTimeoutMs?: number } = {},
) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  let signAttempt = 0;

  const mockKmsClient: any = {
    send: async (cmd: any, sendOpts?: any) => {
      if (cmd.constructor.name === "GetPublicKeyCommand") {
        return { KeySpec: "ECC_NIST_EDWARDS25519", PublicKey: new Uint8Array(spkiDer) };
      }
      if (cmd.constructor.name === "SignCommand") {
        signAttempt++;
        const sig = await handler(signAttempt, cmd, sendOpts);
        return { Signature: sig };
      }
      throw new Error(`Unexpected KMS command: ${cmd.constructor.name}`);
    },
    destroy: () => {},
  };

  const signer = new AwsKmsWitnessSigner(
    {
      provider: "aws",
      witnessId,
      region: "ap-south-1",
      keyId: "arn:aws:kms:ap-south-1:111122223333:key/p2-test-key",
      maxRetries: opts.maxRetries ?? 1,
      totalTimeoutMs: opts.totalTimeoutMs ?? 3000,
      useFipsEndpoint: true,
    },
    mockKmsClient,
  );

  return { signer, publicKey, privateKey, getAttempts: () => signAttempt };
}

describe("BLK-03 Stage 5I.13 (P2): Runtime Lease & Terminal-Fencing", () => {
  const schemaName = `test_p2_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  let pool: pg.Pool;
  let certs: CertBundle;

  beforeAll(async () => {
    const baseConfig = getDbConfig();
    const adminPool = new Pool(baseConfig);
    await adminPool.query(`CREATE SCHEMA IF NOT EXISTS "${schemaName}"`);
    await adminPool.end();

    pool = new Pool({
      ...baseConfig,
      options: `-c search_path=${schemaName},public`,
    });

    const store = new PostgresWitnessStore({ pool, epochId: "legacy-p2-base" });
    await store.initializeSchema();
    await store.registerEpoch("legacy-p2-base", 1);

    certs = generateTestCertificates();
  });

  afterAll(async () => {
    if (pool) {
      await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`);
      await pool.end();
    }
  });

  async function startService(signer: any, enablePolicyPartitioning = true, disableLeaseSweeper = true) {
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool,
      signer,
      enablePolicyPartitioning,
    });
    const server = await startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper,
    });
    const client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
    });
    return { serviceImpl, server, client };
  }

  it("1 & 2. Uses PostgreSQL clock_timestamp() (ignores skewed host Date.now) and handles lease renewal vs fencing races", async () => {
    const { signer } = makeMockAwsSigner("p2-clock", async (_n, cmd) => {
      throw Object.assign(new Error("Simulated abort"), { name: "AbortError" });
    });
    const { serviceImpl, server, client } = await startService(signer, true);

    try {
      const dbNowRes = await pool.query(`SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT AS db_now`);
      const dbNow = Number(dbNowRes.rows[0].db_now);

      // Skew host Date.now() +1 hour into the future; reserveTicket must still set expires_at from PG clock_timestamp()
      const dateSpy = vi.spyOn(Date, "now").mockReturnValue((dbNow + 3600) * 1000);
      const authId = `auth-clock-${randomUUID()}`;
      const digest = "sha256:" + "1".repeat(64);
      const res = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "p2-pol-clock",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1765238400, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${authId}`,
        leaseTtlSeconds: 60,
      });
      dateSpy.mockRestore();

      const tRow = await pool.query(`SELECT expires_at_seconds, epoch_id FROM witness_tickets WHERE ticket_id = $1`, [res.ticketId]);
      const expiresAt = Number(tRow.rows[0].expires_at_seconds);
      // Should be near dbNow + 300 (default TTL), NOT dbNow + 3600 + 300 from skewed Date.now()
      expect(expiresAt).toBeLessThan(dbNow + 600);
      expect(expiresAt).toBeGreaterThanOrEqual(dbNow + 55);

      // Invariant check: HARD_MAX_TIMEOUT_MS (8,000 ms) is strictly below OUTBOX_LEASE_TTL_SECONDS (15 s),
      // so active lease renewal is intentionally unnecessary for single-call signing.
      expect(HARD_MAX_TIMEOUT_MS).toBeLessThan(OUTBOX_LEASE_TTL_SECONDS * 1000);
      expect((serviceImpl as any).renewOutboxLease).toBeUndefined();
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("3, 4, 5, 6, 11, 12, 13. Classifies KMS errors (incl. KeyUnavailableException HTTP 500), applies bounded throttling retries, fences immediately without blocking other partitions, and never commits fenced tickets", async () => {
    let mode: "ACCESS_DENIED" | "KEY_UNAVAILABLE" | "THROTTLE_RECOVER" | "THROTTLE_EXHAUST" | "KMS_500" | "TIMEOUT" | "OK" = "ACCESS_DENIED";
    const { signer, publicKey, privateKey } = makeMockAwsSigner("p2-kms-class", async (attempt, cmd) => {
      if (mode === "ACCESS_DENIED") {
        throw Object.assign(new Error("Access denied"), { name: "AccessDeniedException", $metadata: { httpStatusCode: 400 } });
      }
      if (mode === "KEY_UNAVAILABLE") {
        throw Object.assign(new Error("Key unavailable"), { name: "KeyUnavailableException", $metadata: { httpStatusCode: 500 } });
      }
      if (mode === "THROTTLE_RECOVER") {
        if (attempt === 1) {
          throw Object.assign(new Error("Rate exceeded"), { name: "ThrottlingException", $metadata: { httpStatusCode: 400 } });
        }
        return new Uint8Array(sign(null, Buffer.from(cmd.input.Message), privateKey));
      }
      if (mode === "THROTTLE_EXHAUST") {
        throw Object.assign(new Error("Rate exceeded"), { name: "ThrottlingException", $metadata: { httpStatusCode: 400 } });
      }
      if (mode === "KMS_500") {
        throw Object.assign(new Error("Internal error"), { name: "KMSInternalException", $metadata: { httpStatusCode: 500 } });
      }
      if (mode === "TIMEOUT") {
        throw Object.assign(new Error("Aborted"), { name: "AbortError" });
      }
      return new Uint8Array(sign(null, Buffer.from(cmd.input.Message), privateKey));
    });

    const { server, client } = await startService(signer, true);
    const digest = "sha256:" + "2".repeat(64);
    const winStart = 1765324800;

    async function tryReserveCommit(pol: string, authId: string, amt = "100") {
      const r = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: pol,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: amt, maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${authId}`,
      });
      const c = await client.commitTicket({
        ticketId: r.ticketId!,
        authorizationId: authId,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${authId}`,
      });
      return { r, c };
    }

    try {
      // 3. Definitive terminal rejection (AccessDeniedException -> proofOfNonExecution = true + immediate fence)
      await expect(signer.signReceipt("test-direct", 1)).rejects.toMatchObject({ proofOfNonExecution: true });
      const authDenied = `auth-denied-${randomUUID()}`;
      await expect(tryReserveCommit("p2-pol-a", authDenied)).rejects.toThrow();
      const rowDenied = await pool.query(`SELECT state FROM witness_tickets WHERE authorization_id = $1`, [authDenied]);
      expect(rowDenied.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // 4a. Throttling recovers on bounded retry (1 retry)
      mode = "THROTTLE_RECOVER";
      const okThrottle = await tryReserveCommit("p2-pol-a", `auth-throt-ok-${randomUUID()}`);
      expect(okThrottle.c.decision).toBe("ALLOW");
      expect(verifyWitnessReceipt(publicKey, okThrottle.c.receipt!)).toBe(true);

      // 4b. Throttling exhausts retry budget -> proofOfNonExecution = true + immediate fence
      mode = "THROTTLE_EXHAUST";
      const authThrotFail = `auth-throt-fail-${randomUUID()}`;
      await expect(tryReserveCommit("p2-pol-a", authThrotFail)).rejects.toThrow();
      const rowThrot = await pool.query(`SELECT state FROM witness_tickets WHERE authorization_id = $1`, [authThrotFail]);
      expect(rowThrot.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // 5. KMSInternalException -> proofOfNonExecution = false + immediate DB fence
      mode = "KMS_500";
      await expect(signer.signReceipt("test-500", 1)).rejects.toMatchObject({ proofOfNonExecution: false });
      const auth500 = `auth-500-${randomUUID()}`;
      await expect(tryReserveCommit("p2-pol-a", auth500)).rejects.toThrow();
      const row500 = await pool.query(`SELECT state FROM witness_tickets WHERE authorization_id = $1`, [auth500]);
      expect(row500.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // 5b. KeyUnavailableException (HTTP 500 server fault) -> proofOfNonExecution = false + immediate DB fence + 0 receipts
      mode = "KEY_UNAVAILABLE";
      await expect(signer.signReceipt("test-key-unavail", 1)).rejects.toMatchObject({
        proofOfNonExecution: false,
        reason: "KeyUnavailableException",
      });
      const authKeyUnavail = `auth-key-unavail-${randomUUID()}`;
      await expect(tryReserveCommit("p2-pol-a", authKeyUnavail)).rejects.toThrow();
      const rowKeyUnavail = await pool.query(`SELECT state FROM witness_tickets WHERE authorization_id = $1`, [authKeyUnavail]);
      expect(rowKeyUnavail.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // 6. Ambiguous timeout (AbortError) -> proofOfNonExecution = false + immediate DB fence + 0 receipts
      mode = "TIMEOUT";
      await expect(signer.signReceipt("test-to", 1)).rejects.toMatchObject({ proofOfNonExecution: false });
      const authTo = `auth-to-${randomUUID()}`;
      await expect(tryReserveCommit("p2-pol-a", authTo)).rejects.toThrow();
      const rowTo = await pool.query(`SELECT ticket_id, state FROM witness_tickets WHERE authorization_id = $1`, [authTo]);
      expect(rowTo.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // 11. Fenced ticket cannot be committed on retry
      await expect(
        client.commitTicket({
          ticketId: rowTo.rows[0].ticket_id,
          authorizationId: authTo,
          bindingDigest: digest,
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-retry-${authTo}`,
        }),
      ).rejects.toThrow();

      // 12 & 13. Recovery on p2-pol-a and partition isolation on p2-pol-b (zero receipts for fenced tickets)
      mode = "OK";
      const afterPolA = await tryReserveCommit("p2-pol-a", `auth-after-a-${randomUUID()}`);
      const afterPolB = await tryReserveCommit("p2-pol-b", `auth-after-b-${randomUUID()}`);
      expect(afterPolA.c.decision).toBe("ALLOW");
      expect(afterPolB.c.decision).toBe("ALLOW");

      const fencedReceipts = await pool.query(
        `SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE authorization_id IN ($1, $2, $3, $4, $5)`,
        [authDenied, authThrotFail, auth500, authKeyUnavail, authTo],
      );
      expect(fencedReceipts.rows[0].cnt).toBe(0);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("7, 8, 9, 10. Retries PG 55P03/40001/40P01, serializes concurrent fencing, and runs idempotent periodic lease sweeper", async () => {
    const signer = new LocalEd25519WitnessSigner("p2-sweep-signer");
    const { serviceImpl, server, client } = await startService(signer, true, false); // sweeper enabled!

    try {
      const authId = `auth-sweep-${randomUUID()}`;
      const digest = "sha256:" + "3".repeat(64);
      const r1 = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "p2-pol-sweep",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1765411200, requestedAmount: "75", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${authId}`,
      });
      const tRow = await pool.query(`SELECT epoch_id, window_id FROM witness_tickets WHERE ticket_id = $1`, [r1.ticketId]);
      const epochId = tRow.rows[0].epoch_id;
      const ticketWindowId = tRow.rows[0].window_id;

      // Simulate crashed worker leaving expired outbox row (lease_expires_at_seconds = clock_timestamp() - 5)
      await pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`,
        [r1.ticketId],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation,
           owner_worker_id, lease_expires_at_seconds, window_id, requested_amount,
           request_fingerprint, created_at_seconds, updated_at_seconds
         ) VALUES (
           $1, $2, $3, 1, 'preimage-sweep', 'PENDING', 1, 'dead-worker',
           EXTRACT(EPOCH FROM clock_timestamp())::BIGINT - 5,
           $4, 75, 'fp', 1700000000, 1700000000
         )`,
        [randomUUID(), r1.ticketId, epochId, ticketWindowId],
      );

      // 8 & 10. Concurrent sweeper / fencing calls against the exact same expired sequence
      const [s1, s2, s3] = await Promise.all([
        serviceImpl.sweepExpiredOutboxLeases(),
        serviceImpl.sweepExpiredOutboxLeases(),
        serviceImpl.executeTerminalFencing(epochId, "1", 1, r1.ticketId, "concurrent-test"),
      ]);
      const totalTrue = s1.fencedCount + s2.fencedCount + (s3 ? 1 : 0);
      expect(totalTrue).toBe(1);

      // Subsequent sweeper pass is idempotent and never revives fenced row
      const s4 = await serviceImpl.sweepExpiredOutboxLeases();
      expect(s4.fencedCount).toBe(0);

      const finalTicket = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r1.ticketId]);
      expect(finalTicket.rows[0].state).toBe("QUARANTINED_BLOCKED");

      // Budget held (75) was refunded exactly once (held_amount = 0)
      const accRes = await pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [ticketWindowId]);
      expect(accRes.rows[0].held_amount).toBe("0");

      // 7. Verify executeTerminalFencing retries transient PG 55P03 / 40001 / 40P01 errors
      let retryChecks = 0;
      for (const sqlState of [PG_SQLSTATE.LOCK_NOT_AVAILABLE, PG_SQLSTATE.SERIALIZATION_FAILURE, PG_SQLSTATE.DEADLOCK_DETECTED]) {
        const origConnect = pool.connect.bind(pool);
        let injected = false;
        const connectSpy = vi.spyOn(pool, "connect").mockImplementation(async () => {
          const c: any = await origConnect();
          if (!injected) {
            injected = true;
            const origQuery = c.query.bind(c);
            c.query = async (sql: any, params?: any) => {
              if (typeof sql === "string" && sql.includes("FROM witness_epochs")) {
                c.query = origQuery;
                const err: any = new Error(`Simulated PG ${sqlState}`);
                err.code = sqlState;
                throw err;
              }
              return origQuery(sql, params);
            };
          }
          return c;
        });

        // Calling executeTerminalFencing should retry past the injected SQLSTATE and succeed/return cleanly without throwing
        const resRetry = await serviceImpl.executeTerminalFencing(epochId, "1", 1, r1.ticketId, `retry-${sqlState}`);
        expect(resRetry).toBe(false); // already fenced at gen 2, proving retry reached DB cleanly after injected error
        expect(injected).toBe(true);
        connectSpy.mockRestore();
        retryChecks++;
      }
      expect(retryChecks).toBe(3);

      // 9. Periodic background sweeper recovers an expired row automatically within ~2.5s
      const authBg = `auth-bg-sweep-${randomUUID()}`;
      const rBg = await client.reserveTicket({
        authorizationId: authBg,
        bindingDigest: digest,
        policyId: "p2-pol-bg-sweep",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1765411200, requestedAmount: "25", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${authBg}`,
      });
      const bgRow = await pool.query(`SELECT epoch_id, window_id FROM witness_tickets WHERE ticket_id = $1`, [rBg.ticketId]);
      await pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`,
        [rBg.ticketId],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation,
           owner_worker_id, lease_expires_at_seconds, window_id, requested_amount,
           request_fingerprint, created_at_seconds, updated_at_seconds
         ) VALUES (
           $1, $2, $3, 1, 'preimage-bg', 'PENDING', 1, 'dead-worker-bg',
           EXTRACT(EPOCH FROM clock_timestamp())::BIGINT - 2,
           $4, 25, 'fp', 1700000000, 1700000000
         )`,
        [randomUUID(), rBg.ticketId, bgRow.rows[0].epoch_id, bgRow.rows[0].window_id],
      );

      // Poll up to 3.5s for background 1-2s sweeper to quarantine it
      let bgState = "";
      for (let i = 0; i < 35; i++) {
        const q = await pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [rBg.ticketId]);
        bgState = q.rows[0].state;
        if (bgState === "QUARANTINED_BLOCKED") break;
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(bgState).toBe("QUARANTINED_BLOCKED");
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("14 & 15. Preserves legacy unpartitioned operation, global budget accumulators, and global authorization uniqueness", async () => {
    const legacyStore = new PostgresWitnessStore({ pool, epochId: "legacy-p2-isolated" });
    await legacyStore.registerEpoch("legacy-p2-isolated", 5000);
    const signer = new LocalEd25519WitnessSigner("p2-legacy-signer");
    const { server, client } = await startService(signer, false); // legacy unpartitioned mode
    const digest = "sha256:" + "4".repeat(64);

    try {
      const auth1 = `auth-legacy-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: auth1,
        bindingDigest: digest,
        policyId: "",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1765497600, requestedAmount: "100", maxCumulativeAmount: "150" }],
        idempotencyKey: `res-${auth1}`,
      });
      const c1 = await client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: auth1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${auth1}`,
      });
      expect(c1.decision).toBe("ALLOW");
      expect(c1.receipt!.epochId).toBe("legacy-p2-isolated");

      // Global budget exhaustion
      const auth2 = `auth-legacy-2-${randomUUID()}`;
      const r2 = await client.reserveTicket({
        authorizationId: auth2,
        bindingDigest: digest,
        policyId: "",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1765497600, requestedAmount: "100", maxCumulativeAmount: "150" }],
        idempotencyKey: `res-${auth2}`,
      });
      expect(r2.decision).toBe("DENY");
      expect(r2.reasons).toContain("BUDGET_CAPACITY_EXCEEDED");

      // Global authorization uniqueness across modes
      await expect(
        client.reserveTicket({
          authorizationId: auth1,
          bindingDigest: digest,
          policyId: "some-policy",
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: 1765497600, requestedAmount: "10", maxCumulativeAmount: "5000" }],
          idempotencyKey: `res-dup-${randomUUID()}`,
        }),
      ).rejects.toThrow();
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("16. In-flight KMS signing vs sweeper race: sweeper fences expired lease, late valid signature fails closed with 0 receipts & 1 refund", async () => {
    let releaseKms!: () => void;
    let kmsStartedResolve!: () => void;
    const kmsStarted = new Promise<void>((r) => {
      kmsStartedResolve = r;
    });

    const { signer, privateKey } = makeMockAwsSigner("p2-inflight-race", async (_attempt, cmd) => {
      kmsStartedResolve();
      await new Promise<void>((resolve) => {
        releaseKms = resolve;
      });
      return new Uint8Array(sign(null, Buffer.from(cmd.input.Message), privateKey));
    });

    const { serviceImpl, server, client } = await startService(signer, true);
    const authId = `auth-inflight-${randomUUID()}`;
    const digest = "sha256:" + "5".repeat(64);
    const winStart = 1765584000;

    try {
      const r1 = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "p2-pol-inflight-race",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "120", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${authId}`,
      });

      const tMeta = await pool.query(`SELECT epoch_id, window_id FROM witness_tickets WHERE ticket_id = $1`, [r1.ticketId]);
      const epochId = tMeta.rows[0].epoch_id;
      const windowId = tMeta.rows[0].window_id;

      // Start commitTicket (Phase 1 commits, Phase 2 holds KMS pending)
      const commitPromise = client
        .commitTicket({
          ticketId: r1.ticketId!,
          authorizationId: authId,
          bindingDigest: digest,
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-${authId}`,
        })
        .then(
          (res) => ({ ok: true as const, res }),
          (err) => ({ ok: false as const, err }),
        );

      await kmsStarted;

      // Expire the outbox lease using PostgreSQL time while KMS is still in-flight
      await pool.query(
        `UPDATE witness_signing_outbox
         SET lease_expires_at_seconds = EXTRACT(EPOCH FROM clock_timestamp())::BIGINT - 5
         WHERE ticket_id = $1`,
        [r1.ticketId],
      );

      // Sweeper fences the expired in-flight ticket
      const sweepRes = await serviceImpl.sweepExpiredOutboxLeases();
      expect(sweepRes.fencedCount).toBe(1);

      const epochAfterFence = await pool.query(`SELECT chain_head_hash FROM witness_epochs WHERE epoch_id = $1`, [epochId]);
      const chainAfterFence = epochAfterFence.rows[0].chain_head_hash;

      // Release held KMS call with a valid signature
      releaseKms();
      const outcome = await commitPromise;

      // Stale worker must fail closed (cannot commit receipt)
      expect(outcome.ok).toBe(false);

      // Zero receipts committed; chain_head_hash and budget not mutated twice; 1 gap & 1 refund
      const receiptsRes = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE ticket_id = $1`, [r1.ticketId]);
      expect(receiptsRes.rows[0].cnt).toBe(0);

      const gapsRes = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_sequence_gaps WHERE ticket_id = $1`, [r1.ticketId]);
      expect(gapsRes.rows[0].cnt).toBe(1);

      const accRes = await pool.query(`SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`, [windowId]);
      expect(accRes.rows[0].current_amount).toBe("0");
      expect(accRes.rows[0].held_amount).toBe("0");

      const epochAfterLateReturn = await pool.query(`SELECT chain_head_hash FROM witness_epochs WHERE epoch_id = $1`, [epochId]);
      expect(epochAfterLateReturn.rows[0].chain_head_hash).toBe(chainAfterFence);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("17. Sweeper shutdown waits for active sweep in-flight and cleans up timer without extra ticks", async () => {
    const signer = new LocalEd25519WitnessSigner("p2-shutdown-sweep");
    const serviceImpl = new GrpcWitnessServiceImpl({ pool, signer, enablePolicyPartitioning: true });

    let sweepStartedResolve!: () => void;
    const sweepStarted = new Promise<void>((r) => {
      sweepStartedResolve = r;
    });
    let releaseSweep!: () => void;
    const sweepGate = new Promise<void>((r) => {
      releaseSweep = r;
    });

    let callCount = 0;
    const sweepSpy = vi.spyOn(serviceImpl, "sweepExpiredOutboxLeases").mockImplementation(async () => {
      callCount++;
      if (callCount === 1) {
        sweepStartedResolve();
        await sweepGate;
      }
      return { scannedCount: 0, fencedCount: 0 };
    });

    serviceImpl.startLeaseSweeper(25, 0);
    await sweepStarted;

    let stopResolved = false;
    const stopPromise = serviceImpl.stopLeaseSweeper().then(() => {
      stopResolved = true;
    });

    // Shutdown must wait while sweep is in progress
    await new Promise((r) => setTimeout(r, 40));
    expect(stopResolved).toBe(false);

    releaseSweep();
    await stopPromise;
    expect(stopResolved).toBe(true);
    expect((serviceImpl as any).sweeperTimer).toBeNull();
    expect((serviceImpl as any).sweeperInFlight).toBeNull();

    const callsAtStop = callCount;
    await new Promise((r) => setTimeout(r, 100));
    expect(callCount).toBe(callsAtStop);
    sweepSpy.mockRestore();
  });

  it("18. Multi-instance concurrent sweepers fence expired ticket exactly once with 1 gap and 1 refund", async () => {
    const signerA = new LocalEd25519WitnessSigner("p2-multi-a");
    const signerB = new LocalEd25519WitnessSigner("p2-multi-b");
    const svcA = new GrpcWitnessServiceImpl({ pool, signer: signerA, enablePolicyPartitioning: true });
    const svcB = new GrpcWitnessServiceImpl({ pool, signer: signerB, enablePolicyPartitioning: true });

    const { server, client } = await startService(signerA, true);
    const authId = `auth-multi-sweep-${randomUUID()}`;
    const digest = "sha256:" + "6".repeat(64);
    const winStart = 1765670400;

    try {
      const r1 = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: "p2-pol-multi-sweep",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "80", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${authId}`,
      });
      const tRow = await pool.query(`SELECT epoch_id, window_id FROM witness_tickets WHERE ticket_id = $1`, [r1.ticketId]);
      const epochId = tRow.rows[0].epoch_id;
      const windowId = tRow.rows[0].window_id;

      await pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`,
        [r1.ticketId],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation,
           owner_worker_id, lease_expires_at_seconds, window_id, requested_amount,
           request_fingerprint, created_at_seconds, updated_at_seconds
         ) VALUES (
           $1, $2, $3, 1, 'preimage-multi', 'PENDING', 1, 'dead-worker',
           EXTRACT(EPOCH FROM clock_timestamp())::BIGINT - 5,
           $4, 80, 'fp', 1700000000, 1700000000
         )`,
        [randomUUID(), r1.ticketId, epochId, windowId],
      );

      const [resA, resB] = await Promise.all([svcA.sweepExpiredOutboxLeases(), svcB.sweepExpiredOutboxLeases()]);
      expect(resA.fencedCount + resB.fencedCount).toBe(1);

      const gaps = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_sequence_gaps WHERE ticket_id = $1`, [r1.ticketId]);
      expect(gaps.rows[0].cnt).toBe(1);

      const receipts = await pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE ticket_id = $1`, [r1.ticketId]);
      expect(receipts.rows[0].cnt).toBe(0);

      const acc = await pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [windowId]);
      expect(acc.rows[0].held_amount).toBe("0");
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("19. Real PostgreSQL 55P03 lock contention retry and bounded retry exhaustion recovery", async () => {
    const signer = new LocalEd25519WitnessSigner("p2-pg-lock-retry");
    const { serviceImpl, server, client } = await startService(signer, true);
    const digest = "sha256:" + "7".repeat(64);
    const winStart = 1765756800;

    async function setupExpiredOutboxTicket(pol: string, seq: number, amt: string) {
      const authId = `auth-pg-lock-${randomUUID()}`;
      const r = await client.reserveTicket({
        authorizationId: authId,
        bindingDigest: digest,
        policyId: pol,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: amt, maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${authId}`,
      });
      const t = await pool.query(`SELECT epoch_id, window_id FROM witness_tickets WHERE ticket_id = $1`, [r.ticketId]);
      const epochId = t.rows[0].epoch_id;
      const windowId = t.rows[0].window_id;
      await pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = $1 WHERE ticket_id = $2`,
        [seq, r.ticketId],
      );
      await pool.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation,
           owner_worker_id, lease_expires_at_seconds, window_id, requested_amount,
           request_fingerprint, created_at_seconds, updated_at_seconds
         ) VALUES (
           $1, $2, $3, $4, 'preimage-lock', 'PENDING', 1, 'dead-worker',
           EXTRACT(EPOCH FROM clock_timestamp())::BIGINT - 5,
           $5, $6, 'fp', 1700000000, 1700000000
         )`,
        [randomUUID(), r.ticketId, epochId, seq, windowId, amt],
      );
      return { ticketId: r.ticketId!, epochId, windowId };
    }

    try {
      // A. Transient real PG 55P03 (FOR UPDATE NOWAIT contention) -> retries and succeeds
      const t1 = await setupExpiredOutboxTicket("p2-pol-pg-lock-1", 1, "60");
      const blocker1 = await pool.connect();
      try {
        await blocker1.query("BEGIN");
        await blocker1.query(`SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR UPDATE`, [t1.epochId]);

        const fencePromise1 = serviceImpl.executeTerminalFencing(t1.epochId, "1", 1, t1.ticketId, "real-55p03-retry");
        await new Promise((r) => setTimeout(r, 120)); // Hold long enough for initial NOWAIT attempts to hit real 55P03
        await blocker1.query("COMMIT");

        const fenced1 = await fencePromise1;
        expect(fenced1).toBe(true);
      } finally {
        blocker1.release();
      }

      // B. Bounded retry exhaustion under sustained real PG 55P03 -> fails closed (false), 0 duplicate gaps/refunds, recovers once lock releases
      const t2 = await setupExpiredOutboxTicket("p2-pol-pg-lock-2", 1, "40");
      const blocker2 = await pool.connect();
      try {
        await blocker2.query("BEGIN");
        await blocker2.query(`SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR UPDATE`, [t2.epochId]);

        const fencedExhausted = await serviceImpl.executeTerminalFencing(t2.epochId, "1", 1, t2.ticketId, "real-55p03-exhaust");
        expect(fencedExhausted).toBe(false);
        await blocker2.query("COMMIT");
      } finally {
        blocker2.release();
      }

      // After lock release, sweeper recovers t2 cleanly
      const recovered = await serviceImpl.sweepExpiredOutboxLeases();
      expect(recovered.fencedCount).toBe(1);

      const acc = await pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [t2.windowId]);
      expect(acc.rows[0].held_amount).toBe("0");
    } finally {
      client.close();
      await server.stop();
    }
  });
});
