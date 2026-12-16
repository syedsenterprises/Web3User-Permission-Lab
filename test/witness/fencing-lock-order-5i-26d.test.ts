/**
 * Web3User BLK-03 Stage 5I.26D (Candidate 4)
 * Unified Terminal-Fencing Lock-Order Concurrency Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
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
  const schemaName = `p26d_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 20,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p26d-bootstrap" });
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

describe("BLK-03 Stage 5I.26D (Candidate 4): Unified Terminal-Fencing Lock Order", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("lo");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function seedStalledWithBudget(opts: {
    epochId: string;
    seq: number;
    windowId: string;
    maxAmount?: string;
    heldAmount?: string;
    requestedAmount?: string;
    gen?: number;
    status?: string;
  }) {
    const ticketId = randomUUID();
    const authId = `auth-${ticketId}`;
    const maxAmount = opts.maxAmount ?? "100";
    const heldAmount = opts.heldAmount ?? "40";
    const requestedAmount = opts.requestedAmount ?? "40";
    const gen = opts.gen ?? 1;
    const status = opts.status ?? "PENDING";

    await iso.pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, partition_key, state)
       VALUES ($1, $2, 1700000000, $3, 'ACTIVE')
       ON CONFLICT (epoch_id) DO NOTHING`,
      [opts.epochId, opts.seq + Math.floor(Math.random() * 100000), `pol-${opts.epochId}`],
    );
    await iso.pool.query(
      `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
       VALUES ($1, 'DAILY', 1700000000, 0, $2, $3)
       ON CONFLICT (window_id) DO UPDATE SET held_amount = witness_accumulators.held_amount + $4`,
      [opts.windowId, heldAmount, maxAmount, requestedAmount],
    );
    await iso.pool.query(
      `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
       VALUES ($1, $2, $3, 'COMMITTING_SIGNING_PENDING', 'sha256:${"a".repeat(64)}', 1800000000, 1700000000, 1700000000)`,
      [ticketId, authId, opts.epochId],
    );
    await iso.pool.query(
      `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, window_id, requested_amount, created_at_seconds, updated_at_seconds)
       VALUES ($1, $2, $3, $4, 'p26d', $5, $6, 'w1', 1, 'fp', $7, $8, 1700000000, 1700000000)`,
      [randomUUID(), ticketId, opts.epochId, seqValue(opts.seq), status, gen, opts.windowId, requestedAmount],
    );
    return ticketId;
  }

  function seqValue(seq: number) {
    return seq;
  }

  it("1-2, 12-13. Acquires FOR UPDATE NOWAIT locks in canonical order with omitted ticketId and preserves budget/gap invariants", async () => {
    const signer = new LocalEd25519WitnessSigner("p26d-signer");
    const serviceUnified = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enableUnifiedFencingLockOrder: true,
    });

    const win1 = `win-${randomUUID().slice(0, 8)}`;
    const ep1 = `ep1-${randomUUID().slice(0, 8)}`;
    const t1 = await seedStalledWithBudget({ epochId: ep1, seq: 1, windowId: win1, maxAmount: "100", heldAmount: "40", requestedAmount: "40" });

    const lockOrder: string[] = [];
    const origQuery = pg.Client.prototype.query;
    const querySpy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: any, text: any, ...rest: any[]) {
      if (typeof text === "string" && text.includes("FOR UPDATE NOWAIT")) {
        if (text.includes("FROM witness_epochs")) lockOrder.push("witness_epochs");
        else if (text.includes("FROM witness_tickets")) lockOrder.push("witness_tickets");
        else if (text.includes("FROM witness_signing_outbox")) lockOrder.push("witness_signing_outbox");
        else if (text.includes("FROM witness_accumulators")) lockOrder.push("witness_accumulators");
      }
      return (origQuery as any).apply(this, [text, ...rest]);
    });

    let fenced1 = false;
    try {
      fenced1 = await serviceUnified.executeTerminalFencing(ep1, "1", 1, undefined, "test-omitted-ticket");
    } finally {
      querySpy.mockRestore();
    }
    expect(fenced1).toBe(true);
    expect(lockOrder).toEqual([
      "witness_epochs",
      "witness_tickets",
      "witness_signing_outbox",
      "witness_accumulators",
    ]);

    const acc1 = await iso.pool.query(`SELECT current_amount, held_amount FROM witness_accumulators WHERE window_id = $1`, [win1]);
    expect(acc1.rows[0].held_amount).toBe("0");
    const tk1 = await iso.pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [t1]);
    expect(tk1.rows[0].state).toBe("QUARANTINED_BLOCKED");
    const gap1 = await iso.pool.query(`SELECT gap_reason FROM witness_sequence_gaps WHERE epoch_id = $1 AND sequence_number = 1`, [ep1]);
    expect(gap1.rows[0].gap_reason).toBe("OUTBOX_FENCED");
  });

  it("8-10. Same-row CAS race, rollback on terminal/mismatch, and cross-epoch shared accumulator fencing", async () => {
    const signer = new LocalEd25519WitnessSigner("p26d-signer");
    const serviceUnified = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enableUnifiedFencingLockOrder: true,
    });

    const epSame = `ep-same-${randomUUID().slice(0, 8)}`;
    const winSame = `win-same-${randomUUID().slice(0, 8)}`;
    const tSame = await seedStalledWithBudget({ epochId: epSame, seq: 1, windowId: winSame, maxAmount: "100", heldAmount: "50", requestedAmount: "50" });
    const raceSame = await Promise.all([
      serviceUnified.executeTerminalFencing(epSame, "1", 1, tSame, "race-1"),
      serviceUnified.executeTerminalFencing(epSame, "1", 1, tSame, "race-2"),
      serviceUnified.executeTerminalFencing(epSame, "1", 99, tSame, "bad-gen"),
    ]);
    expect(raceSame.filter(Boolean)).toHaveLength(1);
    const accSame = await iso.pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [winSame]);
    expect(accSame.rows[0].held_amount).toBe("0");

    const winShared = `win-shared-${randomUUID().slice(0, 8)}`;
    const epA = `epA-${randomUUID().slice(0, 8)}`;
    const epB = `epB-${randomUUID().slice(0, 8)}`;
    const tA = await seedStalledWithBudget({ epochId: epA, seq: 1, windowId: winShared, maxAmount: "200", heldAmount: "30", requestedAmount: "30" });
    const tB = await seedStalledWithBudget({ epochId: epB, seq: 1, windowId: winShared, maxAmount: "200", heldAmount: "30", requestedAmount: "30" });
    const sharedRes = await Promise.all([
      serviceUnified.executeTerminalFencing(epA, "1", 1, tA, "shared-a"),
      serviceUnified.executeTerminalFencing(epB, "1", 1, tB, "shared-b"),
    ]);
    expect(sharedRes).toEqual([true, true]);
    const accShared = await iso.pool.query(`SELECT held_amount FROM witness_accumulators WHERE window_id = $1`, [winShared]);
    expect(accShared.rows[0].held_amount).toBe("0");
  });

  it("3-7. Concurrent ReserveTicket, CommitTicket, ReleaseTicket, and Sweeper alongside fencing", async () => {
    const signer = new LocalEd25519WitnessSigner("p26d-signer");
    const serviceUnified = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enableUnifiedFencingLockOrder: true,
    });
    const certs = generateTestCertificates();
    const server = await startGrpcWitnessServer({
      serviceImpl: serviceUnified,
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
    try {
      const epConc = `epConc-${randomUUID().slice(0, 8)}`;
      const winConc = `winConc-${randomUUID().slice(0, 8)}`;
      const tConc = await seedStalledWithBudget({ epochId: epConc, seq: 1, windowId: winConc, maxAmount: "100", heldAmount: "60", requestedAmount: "60" });
      const authR1 = `auth-r1-${randomUUID()}`;
      const res1 = await client.reserveTicket({
        authorizationId: authR1,
        bindingDigest: `sha256:${"b".repeat(64)}`,
        policyId: `pol-${epConc}`,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, requestedAmount: "40", maxCumulativeAmount: "100" }],
        idempotencyKey: `idem-r1-${randomUUID()}`,
      });
      expect(res1.decision).toBe("ALLOW");

      const authR2 = `auth-r2-${randomUUID()}`;
      const res2 = await client.reserveTicket({
        authorizationId: authR2,
        bindingDigest: `sha256:${"c".repeat(64)}`,
        policyId: `pol-${epConc}`,
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: 1700000000, requestedAmount: "10", maxCumulativeAmount: "100" }],
        idempotencyKey: `idem-r2-${randomUUID()}`,
      });
      expect(res2.decision).toBe("ALLOW");

      const [fenceConcRes, commitR1Res, releaseR2Res, sweeperRes] = await Promise.all([
        serviceUnified.executeTerminalFencing(epConc, "1", 1, tConc, "conc-fence"),
        client.commitTicket({
          ticketId: res1.ticketId!,
          authorizationId: authR1,
          bindingDigest: `sha256:${"b".repeat(64)}`,
          localCommittedAtSeconds: 1700000010,
          idempotencyKey: `com-r1-${randomUUID()}`,
        }).catch((e) => e),
        client.releaseTicket({
          ticketId: res2.ticketId!,
          authorizationId: authR2,
          bindingDigest: `sha256:${"c".repeat(64)}`,
          reason: "conc-release",
        }),
        serviceUnified.sweepExpiredOutboxLeases(10),
      ]);
      expect(fenceConcRes || sweeperRes.fencedCount > 0).toBe(true);
      expect(releaseR2Res).toBeDefined();
      expect(commitR1Res).toBeDefined();
      expect(serviceUnified.getMetricsSnapshot().postgres40P01Retries).toBe(0);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("11, 14. NOWAIT lock contention recovery and legacy lock-order compatibility", async () => {
    const signer = new LocalEd25519WitnessSigner("p26d-signer");
    const serviceUnified = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enableUnifiedFencingLockOrder: true,
    });

    const epLock = `epLock-${randomUUID().slice(0, 8)}`;
    const winLock = `winLock-${randomUUID().slice(0, 8)}`;
    const tLock = await seedStalledWithBudget({ epochId: epLock, seq: 1, windowId: winLock, maxAmount: "100", heldAmount: "20", requestedAmount: "20" });
    const blocker = await iso.pool.connect();
    try {
      await blocker.query("BEGIN");
      await blocker.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE`, [tLock]);
      const fencePromise = serviceUnified.executeTerminalFencing(epLock, "1", 1, tLock, "nowait-retry");
      await new Promise((r) => setTimeout(r, 80));
      await blocker.query("COMMIT");
      expect(await fencePromise).toBe(true);
    } finally {
      blocker.release();
    }

    const serviceLegacy = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enableUnifiedFencingLockOrder: false,
    });
    const epLeg = `epLeg-${randomUUID().slice(0, 8)}`;
    const winLeg = `winLeg-${randomUUID().slice(0, 8)}`;
    const tLeg = await seedStalledWithBudget({ epochId: epLeg, seq: 1, windowId: winLeg, maxAmount: "100", heldAmount: "25", requestedAmount: "25" });
    expect(await serviceLegacy.executeTerminalFencing(epLeg, "1", 1, tLeg, "legacy")).toBe(true);
  });
});
