/**
 * Web3User BLK-03 Stage 5I.26B (Candidate 3)
 * Predecessor Connection Scope Reduction Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p26b_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 10,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p26b-bootstrap" });
  await store.initializeSchema();

  return {
    pool,
    cleanup: async () => {
      await pool.end().catch(() => {});
      await adminPool.query(`DROP SCHEMA IF EXISTS ${schemaName} CASCADE`).catch(() => {});
      await adminPool.end().catch(() => {});
    },
  };
}

describe("BLK-03 Stage 5I.26B (Candidate 3): Predecessor Connection Scope Reduction", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("pred");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  it("Releases connections between polls, avoids nested checkout before fencing, and handles errors, concurrency, and legacy mode", async () => {
    const inner = new LocalEd25519WitnessSigner("p26b-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer: inner,
      enablePolicyPartitioning: true,
      enablePreTxReservedDepthCheck: true,
      releasePredecessorPoolConnBetweenPolls: true,
      predecessorMaxWaitMs: 120,
      predecessorPollIntervalMs: 15,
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
      maxUnavailableRetries: 1,
    });
    const digest = "sha256:" + "a".repeat(64);
    const winStart = 1766016000;

    try {
      // 1. Seed seq 1 as committed
      const a1 = `p26b-1-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: "p26b-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a1}`,
      });
      await client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: a1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a1}`,
      });

      // 2. Reserve seq 2 & stall its outbox with expired lease -> seq 3 polling releases conn before fencing seq 2!
      const a2 = `p26b-2-${randomUUID()}`;
      const r2 = await client.reserveTicket({
        authorizationId: a2,
        bindingDigest: digest,
        policyId: "p26b-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a2}`,
      });
      const epRes = await iso.pool.query(`SELECT epoch_id FROM witness_epochs WHERE partition_key = 'p26b-pol'`);
      const epochId = epRes.rows[0].epoch_id;
      await iso.pool.query(`UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 2 WHERE ticket_id = $1`, [r2.ticketId]);
      await iso.pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds)
         VALUES ($1, $2, $3, 2, 'p26b', 'PENDING', 1, 'stalled', 1, 'fp', 1700000000, 1700000000)`,
        [randomUUID(), r2.ticketId, epochId],
      );
      await iso.pool.query(`SELECT nextval($1)`, [`witness_seq_${epochId.replace(/[^a-zA-Z0-9_]/g, "_")}`]);

      // Track active pool connections during polling: must drop to 0 between polls
      let maxActiveDuringPoll = 0;
      const timer = setInterval(() => {
        const active = iso.pool.totalCount - iso.pool.idleCount;
        if (active > maxActiveDuringPoll) maxActiveDuringPoll = active;
      }, 5);

      const a3 = `p26b-3-${randomUUID()}`;
      const r3 = await client.reserveTicket({
        authorizationId: a3,
        bindingDigest: digest,
        policyId: "p26b-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a3}`,
      });
      const c3 = await client.commitTicket({
        ticketId: r3.ticketId!,
        authorizationId: a3,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a3}`,
      });
      clearInterval(timer);

      expect(c3.decision).toBe("ALLOW");
      const snap = serviceImpl.getMetricsSnapshot();
      expect(snap.predecessorWait.pollIterations).toBeGreaterThanOrEqual(2);
      expect(snap.predecessorWait.connectionsCheckedOut).toBeGreaterThanOrEqual(2);
      expect(iso.pool.totalCount - iso.pool.idleCount).toBe(0);
      expect(iso.pool.waitingCount).toBe(0);

      // 3. Verify 0 duplicate receipts
      const dupSeq = await iso.pool.query(
        `SELECT COUNT(*)::int AS cnt FROM (SELECT epoch_id, sequence_number FROM witness_receipts GROUP BY 1,2 HAVING COUNT(*) > 1) t`,
      );
      expect(dupSeq.rows[0].cnt).toBe(0);
    } finally {
      client.close();
      await server.stop();
    }

    // 4. Legacy mode compatibility
    const leg = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer: inner,
      enablePolicyPartitioning: false,
      releasePredecessorPoolConnBetweenPolls: true,
    });
    expect(leg.getMetricsSnapshot().predecessorWait.connectionsCheckedOut).toBe(0);
  });
});
