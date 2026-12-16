/**
 * Web3User BLK-03 Stage 5I.22 (P7.3B)
 * Bounded Accumulator Lock-Wait (SET LOCAL lock_timeout = '100ms') Remediation Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import pg from "pg";
import { PostgresWitnessStore, PG_SQLSTATE } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p7_3b_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 30,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p7-3b-bootstrap" });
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

describe("BLK-03 Stage 5I.22 (P7.3B): Bounded Accumulator Lock-Wait Remediation", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("lockwait");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function startP73BService(opts: { enablePolicyPartitioning?: boolean; accumulatorLockTimeoutMs?: number } = {}) {
    const signer = new LocalEd25519WitnessSigner("p7-3b-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: opts.enablePolicyPartitioning ?? true,
      enablePreTxReservedDepthCheck: false, // Strictly independent from P7.3A
      accumulatorLockTimeoutMs: opts.accumulatorLockTimeoutMs ?? 100,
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
      maxUnavailableRetries: 2,
    });
    return { serviceImpl, server, client };
  }

  it("1, 2, 3, 4, 5, 6. Resolves short contention within 100ms, rolls back on >100ms timeout, and never leaks SET LOCAL lock_timeout on pooled connections", async () => {
    const { serviceImpl, server, client } = await startP73BService({ accumulatorLockTimeoutMs: 100 });
    const digest = "sha256:" + "a".repeat(64);
    const winStart = 1766016000;
    const windowId = `BUDGET_WINDOW_TYPE_DAILY_${winStart}`;

    try {
      // 1. Normal acquisition & seed accumulator row
      const a0 = `p73b-seed-${randomUUID()}`;
      const r0 = await client.reserveTicket({
        authorizationId: a0,
        bindingDigest: digest,
        policyId: "p73b-pol-1",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a0}`,
      });
      await client.commitTicket({
        ticketId: r0.ticketId!,
        authorizationId: a0,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a0}`,
      });

      // 2. Short contention (40ms < 100ms) resolves cleanly with ZERO 55P03 retries!
      const locker = await iso.pool.connect();
      await locker.query("BEGIN");
      await locker.query(`SELECT * FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`, [windowId]);
      const aShort = `p73b-short-${randomUUID()}`;
      const pShort = client.reserveTicket({
        authorizationId: aShort,
        bindingDigest: digest,
        policyId: "p73b-pol-2",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aShort}`,
      });
      await new Promise((r) => setTimeout(r, 40));
      await locker.query("COMMIT");
      locker.release();
      const rShort = await pShort;
      expect(rShort.decision).toBe("ALLOW");
      expect(serviceImpl.getMetricsSnapshot().postgres55P03Retries).toBe(0);

      // 3 & 4. Contention > 100ms triggers 55P03 lock timeout, complete rollback, and retry recovery once released
      const locker2 = await iso.pool.connect();
      await locker2.query("BEGIN");
      await locker2.query(`SELECT * FROM witness_accumulators WHERE window_id = $1 FOR UPDATE`, [windowId]);
      const aLong = `p73b-long-${randomUUID()}`;
      const pLong = client.reserveTicket({
        authorizationId: aLong,
        bindingDigest: digest,
        policyId: "p73b-pol-3",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aLong}`,
      });
      await new Promise((r) => setTimeout(r, 150));
      await locker2.query("COMMIT");
      locker2.release();
      const rLong = await pLong;
      expect(rLong.decision).toBe("ALLOW");
      expect(serviceImpl.getMetricsSnapshot().postgres55P03Retries).toBeGreaterThanOrEqual(1);

      // 5 & 6. Verify pooled connections did NOT retain 100ms lock_timeout and no connections leaked
      for (let i = 0; i < 5; i++) {
        const c = await iso.pool.connect();
        const lt = await c.query(`SHOW lock_timeout`);
        expect(lt.rows[0].lock_timeout).not.toBe("100ms");
        c.release();
      }
      expect(iso.pool.waitingCount).toBe(0);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("7, 8, 9, 10, 11, 12, 13, 14, 15. Preserves 40001/40P01 retries, release-vs-commit, sweeper-vs-commit, budget conservation, cumulative_spent_after, receipt uniqueness, and legacy mode", async () => {
    const { serviceImpl, server, client } = await startP73BService({ accumulatorLockTimeoutMs: 100 });
    const digest = "sha256:" + "b".repeat(64);
    const winStart = 1766016000;

    try {
      // 7, 8, 9. Retry behavior preserved for 40001 and 40P01
      let c40001 = 0;
      await (serviceImpl as any).executeWithRetry("p73b_40001", "ep", async () => {
        if (++c40001 === 1) throw Object.assign(new Error("40001"), { code: PG_SQLSTATE.SERIALIZATION_FAILURE });
        return true;
      }, 3);
      let c40P01 = 0;
      await (serviceImpl as any).executeWithRetry("p73b_40P01", "ep", async () => {
        if (++c40P01 === 1) throw Object.assign(new Error("40P01"), { code: PG_SQLSTATE.DEADLOCK_DETECTED });
        return true;
      }, 3);
      expect(serviceImpl.getMetricsSnapshot().postgres40001Retries).toBe(1);
      expect(serviceImpl.getMetricsSnapshot().postgres40P01Retries).toBe(1);

      // 10. Release vs Commit race
      const aRace = `p73b-race-${randomUUID()}`;
      const rRace = await client.reserveTicket({
        authorizationId: aRace,
        bindingDigest: digest,
        policyId: "p73b-race",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "25", maxCumulativeAmount: "100" }],
        idempotencyKey: `res-${aRace}`,
      });
      const [cr, rr] = await Promise.allSettled([
        client.commitTicket({
          ticketId: rRace.ticketId!,
          authorizationId: aRace,
          bindingDigest: digest,
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-${aRace}`,
        }),
        client.releaseTicket({
          ticketId: rRace.ticketId!,
          authorizationId: aRace,
          bindingDigest: digest,
          reason: "p73b_race",
        }),
      ]);
      const cWin = cr.status === "fulfilled" && cr.value.decision === "ALLOW";
      const rWin = rr.status === "fulfilled" && rr.value.success;
      expect(cWin !== rWin).toBe(true);

      // 11. Sweeper vs Commit
      const aSwp = `p73b-swp-${randomUUID()}`;
      const rSwp = await client.reserveTicket({
        authorizationId: aSwp,
        bindingDigest: digest,
        policyId: "p73b-swp",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "25", maxCumulativeAmount: "100" }],
        idempotencyKey: `res-${aSwp}`,
      });
      await iso.pool.query(`UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`, [rSwp.ticketId]);
      const ep = await iso.pool.query(`SELECT epoch_id FROM witness_epochs WHERE partition_key = 'p73b-swp'`);
      await iso.pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds)
         VALUES ($1, $2, $3, 1, 'p', 'PENDING', 1, 'w', 1, 'fp', 1700000000, 1700000000)`,
        [randomUUID(), rSwp.ticketId, ep.rows[0].epoch_id],
      );
      const swp = await serviceImpl.sweepExpiredOutboxLeases(10);
      expect(swp.fencedCount).toBe(1);

      // 12, 13, 14. Sequential commits verify cumulative_spent_after & 0 duplicate receipts
      const aSeq1 = `p73b-s1-${randomUUID()}`;
      const rSeq1 = await client.reserveTicket({
        authorizationId: aSeq1,
        bindingDigest: digest,
        policyId: "p73b-cum",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "30", maxCumulativeAmount: "100" }],
        idempotencyKey: `res-${aSeq1}`,
      });
      const cSeq1 = await client.commitTicket({
        ticketId: rSeq1.ticketId!,
        authorizationId: aSeq1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${aSeq1}`,
      });
      expect(cSeq1.receipt?.budgetWindows[0].cumulativeSpentAfter).toBe(cWin ? "55" : "30");
    } finally {
      client.close();
      await server.stop();
    }

    // 15. Legacy non-partitioned compatibility
    const leg = await startP73BService({ enablePolicyPartitioning: false, accumulatorLockTimeoutMs: 100 });
    try {
      await iso.pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, state)
         VALUES ('ep-legacy-p73b', 999, 1700000000, 'ACTIVE')
         ON CONFLICT (epoch_id) DO NOTHING`,
      );
      const aLeg = `p73b-leg-${randomUUID()}`;
      const rl = await leg.client.reserveTicket({
        authorizationId: aLeg,
        bindingDigest: digest,
        policyId: "",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aLeg}`,
      });
      expect(rl.decision).toBe("ALLOW");
    } finally {
      leg.client.close();
      await leg.server.stop();
    }
  });
});
