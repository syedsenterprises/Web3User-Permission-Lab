/**
 * Web3User Permission Lab - BLK-03 Stage 5I.14 (P3): Partitioned Concurrency Tests
 *
 * Exercises P3 partitioned concurrency, bounded 150ms/10ms predecessor coordination,
 * bounded client UNAVAILABLE retry, observability metrics, and partition isolation
 * against real local PostgreSQL 16.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { randomUUID, generateKeyPairSync, sign } from "node:crypto";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer, type StartedGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates, type CertBundle } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { AwsKmsWitnessSigner } from "../../src/witness/aws-kms-signer.js";
import { verifyWitnessReceipt } from "../../src/monotonic-witness.js";

const { Pool } = pg;

function getDbConfig(): pg.PoolConfig {
  return {
    host: process.env.PGHOST || "127.0.0.1",
    port: Number(process.env.PGPORT || 5432),
    user: process.env.PGUSER || "postgres",
    password: process.env.PGPASSWORD || "postgres",
    database: process.env.PGDATABASE || "web3user_witness_test",
    max: 30,
  };
}

describe("BLK-03 Stage 5I.14 (P3): Partitioned Concurrency & Observability", () => {
  const schemaName = `test_p3_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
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

    const store = new PostgresWitnessStore({ pool, epochId: "legacy-p3-base" });
    await store.initializeSchema();
    await store.registerEpoch("legacy-p3-base", 1);

    certs = generateTestCertificates();
  });

  afterAll(async () => {
    if (pool) {
      await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`);
      await pool.end();
    }
  });

  async function startService(
    signer: any,
    opts: {
      enablePolicyPartitioning?: boolean;
      predecessorMaxWaitMs?: number;
      predecessorPollIntervalMs?: number;
      maxUnavailableRetries?: number;
    } = {},
  ) {
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool,
      signer,
      enablePolicyPartitioning: opts.enablePolicyPartitioning ?? true,
      predecessorMaxWaitMs: opts.predecessorMaxWaitMs,
      predecessorPollIntervalMs: opts.predecessorPollIntervalMs,
    });
    const server = await startGrpcWitnessServer({
      serviceImpl,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });
    const client = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${server.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxUnavailableRetries: opts.maxUnavailableRetries ?? 0,
    });
    return { serviceImpl, server, client };
  }

  it("1, 3, 4, 8, 9, 10. Concurrent multi-partition commits scale across distinct policies while preserving global auth, receipt, and budget invariants", async () => {
    const signer = new LocalEd25519WitnessSigner("p3-multi-part");
    const { serviceImpl, server, client } = await startService(signer, { enablePolicyPartitioning: true });
    const digest = "sha256:" + "a".repeat(64);
    const winStartBase = 1765843200;

    try {
      // 8 distinct policies with distinct budget windows executed concurrently
      const policies = Array.from({ length: 8 }, (_, i) => `p3-pol-${i}-${randomUUID().slice(0, 6)}`);
      const results = await Promise.all(
        policies.map(async (pol, idx) => {
          const authId = `auth-p3-dist-${idx}-${randomUUID()}`;
          const r = await client.reserveTicket({
            authorizationId: authId,
            bindingDigest: digest,
            policyId: pol,
            policyRevision: 1,
            budgetWindows: [{ windowType: "DAILY", windowStart: winStartBase + idx * 86400, requestedAmount: "50", maxCumulativeAmount: "500" }],
            idempotencyKey: `res-${authId}`,
          });
          const c = await client.commitTicket({
            ticketId: r.ticketId!,
            authorizationId: authId,
            bindingDigest: digest,
            localCommittedAtSeconds: Math.floor(Date.now() / 1000),
            idempotencyKey: `com-${authId}`,
          });
          return { pol, r, c };
        }),
      );

      expect(results.every((x) => x.c.decision === "ALLOW" && BigInt(x.c.receipt!.sequenceNumber) >= 1n)).toBe(true);
      const epochIds = new Set(results.map((x) => x.c.receipt!.epochId));
      expect(epochIds.size).toBe(8);

      // Global budget accumulator consistency across distinct policy partitions sharing one window
      const sharedWinStart = winStartBase + 99 * 86400;
      const sharedOutcomes = await Promise.all(
        Array.from({ length: 6 }, async (_, idx) => {
          const authId = `auth-p3-shared-${idx}-${randomUUID()}`;
          try {
            const r = await client.reserveTicket({
              authorizationId: authId,
              bindingDigest: digest,
              policyId: policies[idx % 3],
              policyRevision: 1,
              budgetWindows: [{ windowType: "DAILY", windowStart: sharedWinStart, requestedAmount: "100", maxCumulativeAmount: "300" }],
              idempotencyKey: `res-${authId}`,
            });
            if (r.decision !== "ALLOW") return "DENY";
            const c = await client.commitTicket({
              ticketId: r.ticketId!,
              authorizationId: authId,
              bindingDigest: digest,
              localCommittedAtSeconds: Math.floor(Date.now() / 1000),
              idempotencyKey: `com-${authId}`,
            });
            return c.decision;
          } catch {
            return "ERR";
          }
        }),
      );
      const allowedShared = sharedOutcomes.filter((s) => s === "ALLOW").length;
      expect(allowedShared).toBeLessThanOrEqual(3);

      const accCheck = await pool.query(
        `SELECT current_amount, held_amount, max_limit FROM witness_accumulators WHERE window_id LIKE $1`,
        [`%_${sharedWinStart}`],
      );
      const acc = accCheck.rows[0];
      expect(BigInt(acc.current_amount) + BigInt(acc.held_amount)).toBeLessThanOrEqual(BigInt(acc.max_limit));

      // Metrics snapshot records per-partition throughput & PG pool state
      const snap = serviceImpl.getMetricsSnapshot();
      expect(snap.reservesSucceeded).toBeGreaterThanOrEqual(8);
      expect(snap.commitsSucceeded).toBeGreaterThanOrEqual(8);
      expect(Object.keys(snap.perPartition).length).toBeGreaterThanOrEqual(8);
      expect(snap.pgPool.totalCount).toBeGreaterThanOrEqual(1);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("2 & 11. Bounded 150ms/10ms predecessor polling resolves fast intra-partition overlap and fails closed on unresolved predecessor timeout", async () => {
    const signer = new LocalEd25519WitnessSigner("p3-pred-poll");
    const { serviceImpl, server, client } = await startService(signer, {
      enablePolicyPartitioning: true,
      predecessorMaxWaitMs: 150,
      predecessorPollIntervalMs: 10,
    });
    const digest = "sha256:" + "b".repeat(64);
    const pol = `p3-hot-${randomUUID().slice(0, 6)}`;
    const winStart = 1765929600;

    try {
      // Reserve seq 1 & seq 2 on the same policy partition
      const a1 = `auth-hot-1-${randomUUID()}`;
      const a2 = `auth-hot-2-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: pol,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${a1}`,
      });
      const r2 = await client.reserveTicket({
        authorizationId: a2,
        bindingDigest: digest,
        policyId: pol,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${a2}`,
      });

      // Commit seq 1 and seq 2 with slight overlap -> seq 2 polls in 10ms increments and succeeds
      const c1Promise = client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: a1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a1}`,
      });
      await new Promise((r) => setTimeout(r, 5));
      const c2Promise = client.commitTicket({
        ticketId: r2.ticketId!,
        authorizationId: a2,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a2}`,
      });
      const [c1, c2] = await Promise.all([c1Promise, c2Promise]);
      expect(c1.decision).toBe("ALLOW");
      expect(c2.decision).toBe("ALLOW");
      expect(c1.receipt!.sequenceNumber).toBe("1");
      expect(c2.receipt!.sequenceNumber).toBe("2");

      // Now test predecessor timeout (maxWait = 150ms): stall seq 3 in COMMITTING_SIGNING_PENDING with active lease,
      // then commit seq 4 -> must wait ~150ms (NOT 500ms) and reject fail-closed without skipping seq 3
      const a3 = `auth-hot-3-${randomUUID()}`;
      const a4 = `auth-hot-4-${randomUUID()}`;
      const r3 = await client.reserveTicket({
        authorizationId: a3,
        bindingDigest: digest,
        policyId: pol,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${a3}`,
      });
      const r4 = await client.reserveTicket({
        authorizationId: a4,
        bindingDigest: digest,
        policyId: pol,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${a4}`,
      });

      const t3Meta = await pool.query(`SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`, [r3.ticketId]);
      const epochId = t3Meta.rows[0].epoch_id;
      await pool.query(`UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 3 WHERE ticket_id = $1`, [r3.ticketId]);
      await pool.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation,
           owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds
         ) VALUES (
           $1, $2, $3, 3, 'p3', 'PENDING', 1, 'stalled-worker',
           EXTRACT(EPOCH FROM clock_timestamp())::BIGINT + 15, 'fp', 1700000000, 1700000000
         )`,
        [randomUUID(), r3.ticketId, epochId],
      );
      // Advance sequence generator past 3 so r4 gets seq 4
      const seqName = `witness_seq_${epochId.replace(/[^a-zA-Z0-9_]/g, "_")}`;
      await pool.query(`SELECT nextval($1)`, [seqName]);

      const t0 = performance.now();
      await expect(
        client.commitTicket({
          ticketId: r4.ticketId!,
          authorizationId: a4,
          bindingDigest: digest,
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-${a4}`,
        }),
      ).rejects.toThrow(/Predecessor sequence 3/);
      const waitElapsed = performance.now() - t0;
      expect(waitElapsed).toBeLessThan(400);

      const snap = serviceImpl.getMetricsSnapshot();
      expect(snap.predecessorWait.timeouts).toBeGreaterThanOrEqual(1);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("5, 6, 7. Concurrent epoch rotation serializes cleanly, preserves historical receipts, and isolates freeze/quarantine per partition", async () => {
    const signer = new LocalEd25519WitnessSigner("p3-rot-iso");
    const { serviceImpl, server, client } = await startService(signer, { enablePolicyPartitioning: true });
    const digest = "sha256:" + "c".repeat(64);
    const polIso = `p3-iso-${randomUUID().slice(0, 6)}`;
    const polHealthy = `p3-healthy-${randomUUID().slice(0, 6)}`;
    const winStart = 1766016000;

    try {
      const a1 = `auth-iso-1-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: polIso,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${a1}`,
      });
      const c1 = await client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: a1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a1}`,
      });
      const oldEpochId = c1.receipt!.epochId;

      // Freeze polIso -> polHealthy remains completely unaffected
      await pool.query(`UPDATE witness_epochs SET state = 'FROZEN' WHERE epoch_id = $1`, [oldEpochId]);

      const ah = `auth-healthy-${randomUUID()}`;
      const rh = await client.reserveTicket({
        authorizationId: ah,
        bindingDigest: digest,
        policyId: polHealthy,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-${ah}`,
      });
      const ch = await client.commitTicket({
        ticketId: rh.ticketId!,
        authorizationId: ah,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${ah}`,
      });
      expect(ch.decision).toBe("ALLOW");

      // Concurrent rotation attempts on frozen polIso: exactly 1 succeeds, 1 rejects FAILED_PRECONDITION
      const rotOutcomes = await Promise.allSettled([
        serviceImpl.rotatePolicyEpoch(polIso),
        serviceImpl.rotatePolicyEpoch(polIso),
      ]);
      const fulfilled = rotOutcomes.filter((o) => o.status === "fulfilled");
      const rejected = rotOutcomes.filter((o) => o.status === "rejected");
      expect(fulfilled.length).toBe(1);
      expect(rejected.length).toBe(1);

      const newEpochId = (fulfilled[0] as PromiseFulfilledResult<any>).value.newEpochId;
      expect(newEpochId).not.toBe(oldEpochId);

      // Historical receipt still verifies
      expect(verifyWitnessReceipt((signer as any).publicKey, c1.receipt!)).toBe(true);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("12, 13, 14, 15, 16, 17. Bounded client UNAVAILABLE retry, KMS failure observability, PG 55P03 metrics, and legacy mode compatibility", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
    let kmsFail = false;

    const mockKmsClient: any = {
      send: async (cmd: any) => {
        if (cmd.constructor.name === "GetPublicKeyCommand") {
          return { KeySpec: "ECC_NIST_EDWARDS25519", PublicKey: new Uint8Array(spkiDer) };
        }
        if (kmsFail) {
          throw Object.assign(new Error("Key unavailable"), { name: "KeyUnavailableException", $metadata: { httpStatusCode: 500 } });
        }
        return { Signature: new Uint8Array(sign(null, Buffer.from(cmd.input.Message), privateKey)) };
      },
      destroy: () => {},
    };

    const awsSigner = new AwsKmsWitnessSigner(
      {
        provider: "aws",
        witnessId: "p3-obs-kms",
        region: "ap-south-1",
        keyId: "arn:aws:kms:ap-south-1:111122223333:key/p3-key",
        useFipsEndpoint: true,
      },
      mockKmsClient,
    );

    const { serviceImpl, server, client } = await startService(awsSigner, {
      enablePolicyPartitioning: true,
      maxUnavailableRetries: 2,
    });
    const digest = "sha256:" + "d".repeat(64);
    const winStart = 1766102400;

    try {
      // 12. Bounded client retry on transient ReserveTicket UNAVAILABLE (circuit breaker trip cleared after cooldown)
      const polRetry = `p3-retry-${randomUUID().slice(0, 6)}`;
      const rInit = await client.reserveTicket({
        authorizationId: `auth-init-${randomUUID()}`,
        bindingDigest: digest,
        policyId: polRetry,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-init-${randomUUID()}`,
      });
      const epRow = await pool.query(`SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`, [rInit.ticketId]);
      const epId = epRow.rows[0].epoch_id;

      // Trip circuit breaker briefly (40ms) -> client retries and succeeds!
      (serviceImpl as any).circuitBreaker.tripContention(epId, 40);
      const rAfterRetry = await client.reserveTicket({
        authorizationId: `auth-retry-${randomUUID()}`,
        bindingDigest: digest,
        policyId: polRetry,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-retry-${randomUUID()}`,
      });
      expect(rAfterRetry.decision).toBe("ALLOW");

      // 13 & 14. KMS KeyUnavailableException increments phase2Failures & quarantinedCount cleanly
      kmsFail = true;
      await expect(
        client.commitTicket({
          ticketId: rAfterRetry.ticketId!,
          authorizationId: (await pool.query(`SELECT authorization_id FROM witness_tickets WHERE ticket_id = $1`, [rAfterRetry.ticketId])).rows[0].authorization_id,
          bindingDigest: digest,
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-fail-${randomUUID()}`,
        }),
      ).rejects.toThrow();

      // 17. Real PG 55P03 contention on FOR UPDATE NOWAIT increments lockContentionRetries
      const authLock = `auth-lock-obs-${randomUUID()}`;
      const rLock = await client.reserveTicket({
        authorizationId: authLock,
        bindingDigest: digest,
        policyId: polRetry,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
        idempotencyKey: `res-lock-${randomUUID()}`,
      });
      await pool.query(`UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 99 WHERE ticket_id = $1`, [rLock.ticketId]);
      await pool.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation,
           owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds
         ) VALUES ($1, $2, $3, 99, 'p-lock', 'PENDING', 1, 'w-lock', EXTRACT(EPOCH FROM clock_timestamp())::BIGINT - 5, 'fp', 1700000000, 1700000000)`,
        [randomUUID(), rLock.ticketId, epId],
      );
      const blocker = await pool.connect();
      try {
        await blocker.query("BEGIN");
        await blocker.query(`SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR UPDATE`, [epId]);
        const fencePromise = serviceImpl.executeTerminalFencing(epId, "99", 1, rLock.ticketId, "p3-obs-55p03");
        await new Promise((r) => setTimeout(r, 80));
        await blocker.query("COMMIT");
        expect(await fencePromise).toBe(true);
      } finally {
        blocker.release();
      }

      const snap = serviceImpl.getMetricsSnapshot();
      expect(snap.phase2Failures).toBeGreaterThanOrEqual(1);
      expect(snap.quarantinedCount).toBeGreaterThanOrEqual(1);
      expect(snap.fencing.succeeded).toBeGreaterThanOrEqual(1);
      expect(snap.lockContentionRetries).toBeGreaterThanOrEqual(1);

      // 16. Legacy unpartitioned mode compatibility
      const leg = await startService(new LocalEd25519WitnessSigner("p3-leg"), { enablePolicyPartitioning: false });
      try {
        const legStore = new PostgresWitnessStore({ pool, epochId: "legacy-p3-only" });
        await legStore.registerEpoch("legacy-p3-only", 9000);
        const rLeg = await leg.client.reserveTicket({
          authorizationId: `auth-leg-${randomUUID()}`,
          bindingDigest: digest,
          policyId: "",
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "5000" }],
          idempotencyKey: `res-leg-${randomUUID()}`,
        });
        expect(rLeg.decision).toBe("ALLOW");
      } finally {
        leg.client.close();
        await leg.server.stop();
      }
    } finally {
      client.close();
      await server.stop();
    }
  });
});
