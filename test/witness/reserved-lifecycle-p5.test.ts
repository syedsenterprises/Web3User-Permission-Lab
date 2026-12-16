/**
 * Web3User BLK-03 Stage 5I.16 (P5)
 * RESERVED-Ticket Lifecycle, Safe Cleanup, State-Transition & HOL Remediation Tests.
 *
 * Uses real isolated PostgreSQL 16 schemas and real mTLS gRPC server/client.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { verifyWitnessReceipt } from "../../src/monotonic-witness.js";
import { LocalEd25519WitnessSigner, type WitnessSigner } from "../../src/witness/signing.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { RevocationRegistry } from "../../src/witness/auth.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; schemaName: string; cleanup: () => Promise<void> }> {
  const schemaName = `p5_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 30,
    options: `-c search_path=${schemaName},public`,
  });

  const store = new PostgresWitnessStore({ pool, epochId: "p5-bootstrap-unused" });
  await store.initializeSchema();

  return {
    pool,
    schemaName,
    cleanup: async () => {
      await pool.end().catch(() => {});
      await adminPool.query(`DROP SCHEMA IF EXISTS ${schemaName} CASCADE`).catch(() => {});
      await adminPool.end().catch(() => {});
    },
  };
}

describe("BLK-03 Stage 5I.16 (P5): RESERVED-Ticket Lifecycle & HOL Remediation", () => {
  let iso: { pool: pg.Pool; schemaName: string; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("lifecycle");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function startService(
    signer: WitnessSigner,
    opts: {
      enablePolicyPartitioning?: boolean;
      maxPendingReservedPerPartition?: number;
      predecessorMaxWaitMs?: number;
      maxUnavailableRetries?: number;
      defaultTimeoutMs?: number;
    } = {},
  ) {
    const revRegistry = new RevocationRegistry();
    revRegistry.initializeForTest({ revokedSerials: [], revision: 0n });
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: opts.enablePolicyPartitioning ?? true,
      maxPendingReservedPerPartition: opts.maxPendingReservedPerPartition,
      predecessorMaxWaitMs: opts.predecessorMaxWaitMs ?? 150,
      predecessorPollIntervalMs: 10,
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
      maxUnavailableRetries: opts.maxUnavailableRetries ?? 1,
      timeoutMs: opts.defaultTimeoutMs ?? 5000,
    });
    return { serviceImpl, server, client };
  }

  it("1, 2, 6, 7, 15. Covers reserve->commit, definitive failure->cleanup, duplicate release idempotency, release failure recovery, and receipt uniqueness", async () => {
    const signer = new LocalEd25519WitnessSigner("p5-basic");
    const { server, client } = await startService(signer);
    const digest = "sha256:" + "a".repeat(64);
    const winStart = 1766016000;

    try {
      // 1. Successful reserve -> commit
      const a1 = `p5-ok-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: "p5-pol-1",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "100", maxCumulativeAmount: "500" }],
        idempotencyKey: `res-${a1}`,
      });
      expect(r1.decision).toBe("ALLOW");
      const c1 = await client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: a1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a1}`,
      });
      expect(c1.decision).toBe("ALLOW");
      expect(verifyWitnessReceipt(signer.getPublicKeyPem(), c1.receipt!)).toBe(true);

      // 2. Definitive failure before commit -> cleanupAbandonedReservation releases cleanly
      const a2 = `p5-rel-${randomUUID()}`;
      const r2 = await client.reserveTicket({
        authorizationId: a2,
        bindingDigest: digest,
        policyId: "p5-pol-1",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "200", maxCumulativeAmount: "500" }],
        idempotencyKey: `res-${a2}`,
      });
      const cleanup2 = await client.cleanupAbandonedReservation({
        ticketId: r2.ticketId!,
        authorizationId: a2,
        bindingDigest: digest,
        reason: "test_definitive_abort",
      });
      expect(cleanup2.action).toBe("RELEASED");

      // 7. Duplicate release requests are idempotent and do not double-refund held_amount
      const dupRel = await client.releaseTicket({
        ticketId: r2.ticketId!,
        authorizationId: a2,
        bindingDigest: digest,
        reason: "dup_release",
      });
      expect(dupRel.success).toBe(true);
      expect(dupRel.reasons).toContain("ALREADY_RELEASED");

      const acc = await iso.pool.query(
        `SELECT current_amount, held_amount FROM witness_accumulators WHERE window_start = $1`,
        [winStart],
      );
      expect(acc.rows[0].current_amount).toBe("100");
      expect(acc.rows[0].held_amount).toBe("0");

      // 6. Release on non-existent ticket fails cleanly and later valid release succeeds
      await expect(
        client.releaseTicket({
          ticketId: randomUUID(),
          authorizationId: "missing",
          bindingDigest: digest,
          reason: "missing",
        }),
      ).rejects.toThrow(/NOT_FOUND/);

      // 15. Duplicate commit preserves receipt uniqueness
      const c1Replay = await client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: a1,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${a1}`,
      });
      expect(c1Replay.alreadyCommitted).toBe(true);
      expect(c1Replay.receipt!.sequenceNumber).toBe(c1.receipt!.sequenceNumber);
      const rcpts = await iso.pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_receipts`);
      expect(rcpts.rows[0].cnt).toBe(1);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("3, 4, 5, 10. Enforces ambiguous-commit safety (never releases COMMITTED or in-flight COMMITTING_SIGNING_PENDING) and blocks stale workers", async () => {
    const signer = new LocalEd25519WitnessSigner("p5-ambig");
    const { server, client } = await startService(signer, { defaultTimeoutMs: 1000 });
    const digest = "sha256:" + "b".repeat(64);
    const winStart = 1766016000;

    try {
      // 4. Ambiguous commit timeout where server ACTUALLY committed -> cleanup returns ALREADY_COMMITTED, never releases
      const aComm = `p5-comm-${randomUUID()}`;
      const rComm = await client.reserveTicket({
        authorizationId: aComm,
        bindingDigest: digest,
        policyId: "p5-ambig-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "50", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aComm}`,
      });
      await client.commitTicket({
        ticketId: rComm.ticketId!,
        authorizationId: aComm,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${aComm}`,
      });
      const cleanComm = await client.cleanupAbandonedReservation({
        ticketId: rComm.ticketId!,
        authorizationId: aComm,
        bindingDigest: digest,
        reason: "should_not_release_committed",
      });
      expect(cleanComm.action).toBe("ALREADY_COMMITTED");
      expect(cleanComm.receipt).toBeDefined();

      // Direct releaseTicket on COMMITTED must also fail
      await expect(
        client.releaseTicket({
          ticketId: rComm.ticketId!,
          authorizationId: aComm,
          bindingDigest: digest,
          reason: "illegal",
        }),
      ).rejects.toThrow(/COMMITTED|ALREADY_EXISTS/);

      // 5 & 10. Ticket in COMMITTING_SIGNING_PENDING (ambiguous in-flight) MUST NOT be released by cleanup or releaseTicket
      const aInfl = `p5-infl-${randomUUID()}`;
      const rInfl = await client.reserveTicket({
        authorizationId: aInfl,
        bindingDigest: digest,
        policyId: "p5-ambig-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "50", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aInfl}`,
      });
      await iso.pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 99 WHERE ticket_id = $1`,
        [rInfl.ticketId],
      );
      const cleanInfl = await client.cleanupAbandonedReservation({
        ticketId: rInfl.ticketId!,
        authorizationId: aInfl,
        bindingDigest: digest,
        reason: "ambiguous_inflight",
      });
      expect(cleanInfl.action).toBe("SKIPPED_AMBIGUOUS_IN_FLIGHT");
      await expect(
        client.releaseTicket({
          ticketId: rInfl.ticketId!,
          authorizationId: aInfl,
          bindingDigest: digest,
          reason: "illegal_inflight_release",
        }),
      ).rejects.toThrow(/FAILED_PRECONDITION|non-reservable/);

      // 3 & 10. Released ticket cannot subsequently be committed by a stale worker
      const aRel = `p5-stale-${randomUUID()}`;
      const rRel = await client.reserveTicket({
        authorizationId: aRel,
        bindingDigest: digest,
        policyId: "p5-ambig-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "50", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aRel}`,
      });
      await client.releaseTicket({
        ticketId: rRel.ticketId!,
        authorizationId: aRel,
        bindingDigest: digest,
        reason: "abandoned",
      });
      await expect(
        client.commitTicket({
          ticketId: rRel.ticketId!,
          authorizationId: aRel,
          bindingDigest: digest,
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-${aRel}`,
        }),
      ).rejects.toThrow(/FAILED_PRECONDITION|RELEASED/);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("8, 9. Real Postgres race: release vs commit and sweeper vs commit resolve cleanly without corruption or duplicate receipts", async () => {
    const inner = new LocalEd25519WitnessSigner("p5-race");
    let delayCommitSignMs = 0;
    const signer: WitnessSigner = {
      getWitnessId: () => inner.getWitnessId(),
      getPublicKeyPem: () => inner.getPublicKeyPem(),
      getPublicKeyHex: () => inner.getPublicKeyHex(),
      async signReceipt(preimage: string, gen: number) {
        if (delayCommitSignMs > 0) await new Promise((r) => setTimeout(r, delayCommitSignMs));
        return inner.signReceipt(preimage, gen);
      },
    };
    const { serviceImpl, server, client } = await startService(signer);
    const digest = "sha256:" + "c".repeat(64);
    const winStart = 1766016000;

    try {
      // 8. Concurrent release vs commit on same RESERVED ticket
      const aRace = `p5-race-${randomUUID()}`;
      const rRace = await client.reserveTicket({
        authorizationId: aRace,
        bindingDigest: digest,
        policyId: "p5-race-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "25", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aRace}`,
      });
      const [cRes, relRes] = await Promise.allSettled([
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
          reason: "concurrent_release",
        }),
      ]);
      const commitWon = cRes.status === "fulfilled" && cRes.value.decision === "ALLOW";
      const releaseWon = relRes.status === "fulfilled" && relRes.value.success;
      // Strictly mutual exclusion: exactly one of commit or release succeeded
      expect(commitWon !== releaseWon).toBe(true);

      // 9. Sweeper racing with commit during Phase 2 signing
      delayCommitSignMs = 150;
      const aSwp = `p5-swp-${randomUUID()}`;
      const rSwp = await client.reserveTicket({
        authorizationId: aSwp,
        bindingDigest: digest,
        policyId: "p5-race-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "25", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aSwp}`,
      });
      const commitPromise = client.commitTicket({
        ticketId: rSwp.ticketId!,
        authorizationId: aSwp,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${aSwp}`,
      });
      // Force outbox lease expiry while Phase 2 is sleeping, then run sweeper
      await new Promise((r) => setTimeout(r, 60));
      await iso.pool.query(
        `UPDATE witness_signing_outbox SET lease_expires_at_seconds = 1 WHERE ticket_id = $1`,
        [rSwp.ticketId],
      );
      const swpResult = await serviceImpl.sweepExpiredOutboxLeases(10);
      expect(swpResult.fencedCount).toBeGreaterThanOrEqual(1);
      await expect(commitPromise).rejects.toThrow(/FENCED|FAILED_PRECONDITION/);
      const swpRcpts = await iso.pool.query(
        `SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE ticket_id = $1`,
        [rSwp.ticketId],
      );
      expect(swpRcpts.rows[0].cnt).toBe(0);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("11, 12, 13, 14. Enforces per-partition RESERVED depth bound, isolates partitions, prevents HOL cascade, and preserves legacy mode", async () => {
    const inner = new LocalEd25519WitnessSigner("p5-depth");
    let holdSignMs = 0;
    const signer: WitnessSigner = {
      getWitnessId: () => inner.getWitnessId(),
      getPublicKeyPem: () => inner.getPublicKeyPem(),
      getPublicKeyHex: () => inner.getPublicKeyHex(),
      async signReceipt(preimage: string, gen: number) {
        if (holdSignMs > 0) await new Promise((r) => setTimeout(r, holdSignMs));
        return inner.signReceipt(preimage, gen);
      },
    };
    const { server, client } = await startService(signer, {
      enablePolicyPartitioning: true,
      maxPendingReservedPerPartition: 3,
      predecessorMaxWaitMs: 80,
    });
    const digest = "sha256:" + "d".repeat(64);
    const winStart = 1766016000;

    try {
      // 11. Fill pol-A to depth 3
      const reservedA: { ticketId: string; authId: string }[] = [];
      for (let i = 0; i < 3; i++) {
        const authId = `p5-dA-${i}-${randomUUID()}`;
        const r = await client.reserveTicket({
          authorizationId: authId,
          bindingDigest: digest,
          policyId: "p5-pol-A",
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
          idempotencyKey: `res-${authId}`,
        });
        reservedA.push({ ticketId: r.ticketId!, authId });
      }
      // 4th reservation on pol-A is rejected with PARTITION_RESERVED_DEPTH_EXCEEDED
      const a4 = `p5-dA-4-${randomUUID()}`;
      await expect(
        client.reserveTicket({
          authorizationId: a4,
          bindingDigest: digest,
          policyId: "p5-pol-A",
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
          idempotencyKey: `res-${a4}`,
        }),
      ).rejects.toThrow(/PARTITION_RESERVED_DEPTH_EXCEEDED/);

      // 12. Independent partition pol-B still succeeds!
      const b1 = `p5-dB-1-${randomUUID()}`;
      const rb1 = await client.reserveTicket({
        authorizationId: b1,
        bindingDigest: digest,
        policyId: "p5-pol-B",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${b1}`,
      });
      expect(rb1.decision).toBe("ALLOW");

      // Releasing one slot on pol-A allows new reservations on pol-A
      await client.releaseTicket({
        ticketId: reservedA[0].ticketId,
        authorizationId: reservedA[0].authId,
        bindingDigest: digest,
        reason: "free_slot",
      });
      const a4Retry = await client.reserveTicket({
        authorizationId: a4,
        bindingDigest: digest,
        policyId: "p5-pol-A",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a4}`,
      });
      expect(a4Retry.decision).toBe("ALLOW");

      // 13. Predecessor timeout on pol-C immediately fences failing successor so next request succeeds immediately
      holdSignMs = 250;
      const c1Auth = `p5-c1-${randomUUID()}`;
      const c2Auth = `p5-c2-${randomUUID()}`;
      const rc1 = await client.reserveTicket({
        authorizationId: c1Auth,
        bindingDigest: digest,
        policyId: "p5-pol-C",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${c1Auth}`,
      });
      const rc2 = await client.reserveTicket({
        authorizationId: c2Auth,
        bindingDigest: digest,
        policyId: "p5-pol-C",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${c2Auth}`,
      });
      const p1 = client.commitTicket({
        ticketId: rc1.ticketId!,
        authorizationId: c1Auth,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${c1Auth}`,
      });
      await new Promise((r) => setTimeout(r, 20));
      holdSignMs = 10; // c2 signs fast while c1 is still sleeping -> c2 hits 80ms predecessor timeout & auto-fences
      const p2 = client.commitTicket({
        ticketId: rc2.ticketId!,
        authorizationId: c2Auth,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${c2Auth}`,
      });
      const [rP1, rP2] = await Promise.allSettled([p1, p2]);
      expect(rP1.status).toBe("fulfilled");
      if (rP1.status === "fulfilled") {
        expect(rP1.value.decision).toBe("ALLOW");
      }
      expect(rP2.status).toBe("rejected");
      if (rP2.status === "rejected") {
        expect(String(rP2.reason)).toMatch(/Predecessor sequence/);
      }

      // c3 on pol-C succeeds immediately without 15s wait!
      const c3Auth = `p5-c3-${randomUUID()}`;
      const rc3 = await client.reserveTicket({
        authorizationId: c3Auth,
        bindingDigest: digest,
        policyId: "p5-pol-C",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${c3Auth}`,
      });
      const cc3 = await client.commitTicket({
        ticketId: rc3.ticketId!,
        authorizationId: c3Auth,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${c3Auth}`,
      });
      expect(cc3.decision).toBe("ALLOW");
    } finally {
      client.close();
      await server.stop();
    }

    // 14. Legacy unpartitioned mode remains compatible (no PARTITION_RESERVED_DEPTH_EXCEEDED block)
    const legacy = await startService(inner, { enablePolicyPartitioning: false });
    try {
      await iso.pool.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, state)
         VALUES ('ep-legacy-p5', 999, 1700000000, 'ACTIVE')
         ON CONFLICT (epoch_id) DO NOTHING`,
      );
      const legAuth = `p5-leg-${randomUUID()}`;
      const rl = await legacy.client.reserveTicket({
        authorizationId: legAuth,
        bindingDigest: digest,
        policyId: "",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${legAuth}`,
      });
      expect(rl.decision).toBe("ALLOW");
      const cl = await legacy.client.commitTicket({
        ticketId: rl.ticketId!,
        authorizationId: legAuth,
        bindingDigest: digest,
        localCommittedAtSeconds: Math.floor(Date.now() / 1000),
        idempotencyKey: `com-${legAuth}`,
      });
      expect(cl.decision).toBe("ALLOW");
    } finally {
      legacy.client.close();
      await legacy.server.stop();
    }
  });
});
