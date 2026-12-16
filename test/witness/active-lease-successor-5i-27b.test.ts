/**
 * Web3User BLK-03 Stage 5I.27B
 * Candidate B (Active-Lease Predecessor Self-Fencing Correction) &
 * Candidate C (Predecessor-Timeout & Terminal-Fencing Reason Telemetry) Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner, type WitnessSigner } from "../../src/witness/signing.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p27b_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 20,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p27b-bootstrap" });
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

class ControllableSigner implements WitnessSigner {
  private inner = new LocalEd25519WitnessSigner("p27b-signer");
  public delayNextByAuth = new Map<string, number>();
  public failPreimageMatch: string | null = null;

  getWitnessId(): string {
    return this.inner.getWitnessId();
  }
  getPublicKeyPem(): string {
    return this.inner.getPublicKeyPem();
  }
  getPublicKeyHex(): string {
    return this.inner.getPublicKeyHex();
  }
  async signReceipt(preimage: string, generation: number): Promise<{ signatureHex: string; generation: number }> {
    if (this.failPreimageMatch && preimage.includes(this.failPreimageMatch)) {
      const err: any = new Error("KMS_DEFINITIVE_SIGN_FAILURE");
      err.reason = "KMS_DEFINITIVE_SIGN_FAILURE";
      throw err;
    }
    for (const [needle, delayMs] of this.delayNextByAuth.entries()) {
      if (preimage.includes(needle)) {
        this.delayNextByAuth.delete(needle);
        await new Promise((r) => setTimeout(r, delayMs));
        break;
      }
    }
    return this.inner.signReceipt(preimage, generation);
  }
}

describe("BLK-03 Stage 5I.27B: Candidate B + Candidate C", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("cb");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function startService(opts: {
    signer?: WitnessSigner;
    predecessorMaxWaitMs?: number;
    maxUnavailableRetries?: number;
  } = {}) {
    const signer = opts.signer ?? new ControllableSigner();
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxReservedDepthCheck: true,
      deferActiveLeaseSuccessorFencing: true,
      predecessorMaxWaitMs: opts.predecessorMaxWaitMs ?? 80,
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
      maxUnavailableRetries: opts.maxUnavailableRetries ?? 0,
    });
    return { signer, serviceImpl, server, client };
  }

  it("B1 & B2: Active slow predecessor does NOT cause successor self-fencing; retry resumes original sequence without duplicate receipt", async () => {
    const signer = new ControllableSigner();
    const { serviceImpl, server, client } = await startService({ signer, predecessorMaxWaitMs: 80 });
    const digest = "sha256:" + "a".repeat(64);
    const winStart = 1766016000;
    try {
      const a1 = `b1-a1-${randomUUID()}`;
      const a2 = `b1-a2-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: "pol-b1",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a1}`,
      });
      const r2 = await client.reserveTicket({
        authorizationId: a2,
        bindingDigest: digest,
        policyId: "pol-b1",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a2}`,
      });

      // Delay predecessor seq 1 in Phase 2 beyond 80ms predecessorMaxWaitMs
      signer.delayNextByAuth.set(a1, 220);
      const p1 = client.commitTicket({
        ticketId: r1.ticketId!,
        authorizationId: a1,
        bindingDigest: digest,
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: `com-${a1}`,
      });
      await new Promise((r) => setTimeout(r, 20));
      const p2 = client.commitTicket({
        ticketId: r2.ticketId!,
        authorizationId: a2,
        bindingDigest: digest,
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: `com-${a2}`,
      });

      const [res1, res2] = await Promise.allSettled([p1, p2]);
      expect(res1.status).toBe("fulfilled");
      expect(res2.status).toBe("rejected"); // active-lease UNAVAILABLE

      // Verify r2 was NOT self-fenced: stays COMMITTING_SIGNING_PENDING with seq 2
      const tk2 = await iso.pool.query(`SELECT state, sequence_number FROM witness_tickets WHERE ticket_id = $1`, [r2.ticketId]);
      expect(tk2.rows[0].state).toBe("COMMITTING_SIGNING_PENDING");
      expect(String(tk2.rows[0].sequence_number)).toBe("2");

      // Retry r2: resumes same sequence 2 and commits cleanly!
      const retry2 = await client.commitTicket({
        ticketId: r2.ticketId!,
        authorizationId: a2,
        bindingDigest: digest,
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: `com-${a2}`,
      });
      expect(retry2.decision).toBe("ALLOW");
      expect(String(retry2.receipt?.sequenceNumber)).toBe("2");

      const recCount = await iso.pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE ticket_id = $1`, [r2.ticketId]);
      expect(recCount.rows[0].cnt).toBe(1);

      const snap = serviceImpl.getMetricsSnapshot();
      expect(snap.predecessorTimeoutReasons.activeLease).toBeGreaterThanOrEqual(1);
      expect(snap.fencing.attempts).toBe(0);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("B3 & B6: Expired predecessor is fenced immediately; abandoned active-lease successor is recovered by sweeper", async () => {
    const { serviceImpl, server, client } = await startService({ predecessorMaxWaitMs: 60 });
    const digest = "sha256:" + "b".repeat(64);
    const winStart = 1766016000;
    try {
      // B3: Expired predecessor
      const a1 = `b3-a1-${randomUUID()}`;
      const a2 = `b3-a2-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: "pol-b3",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a1}`,
      });
      const epRow = await iso.pool.query(`SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`, [r1.ticketId]);
      const epochId = epRow.rows[0].epoch_id;
      await iso.pool.query(`SELECT nextval(get_or_create_epoch_sequence($1))`, [epochId]);
      await iso.pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`,
        [r1.ticketId],
      );
      await iso.pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ($1, $2, $3, 1, 'exp', 'PENDING', 1, 'w-dead', 1, 'fp', $4, '10', 1700000000, 1700000000)`,
        [randomUUID(), r1.ticketId, epochId, `DAILY_${winStart}`],
      );

      const r2 = await client.reserveTicket({
        authorizationId: a2,
        bindingDigest: digest,
        policyId: "pol-b3",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a2}`,
      });
      const c2 = await client.commitTicket({
        ticketId: r2.ticketId!,
        authorizationId: a2,
        bindingDigest: digest,
        localCommittedAtSeconds: 1766016100,
        idempotencyKey: `com-${a2}`,
      });
      expect(c2.decision).toBe("ALLOW");
      expect(String(c2.receipt?.sequenceNumber)).toBe("2");

      // B6: Abandoned successor (seq 3) recovered by sweeper once its lease expires
      const a3 = `b6-a3-${randomUUID()}`;
      const r3 = await client.reserveTicket({
        authorizationId: a3,
        bindingDigest: digest,
        policyId: "pol-b3",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "15", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a3}`,
      });
      await iso.pool.query(
        `UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 3 WHERE ticket_id = $1`,
        [r3.ticketId],
      );
      await iso.pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, window_id, requested_amount, created_at_seconds, updated_at_seconds)
         VALUES ($1, $2, $3, 3, 'abandoned', 'PENDING', 1, 'w-abandoned', 1, 'fp3', $4, '15', 1700000000, 1700000000)`,
        [randomUUID(), r3.ticketId, epochId, `DAILY_${winStart}`],
      );

      const swp = await serviceImpl.sweepExpiredOutboxLeases(10);
      expect(swp.fencedCount).toBe(1);
      const tk3 = await iso.pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [r3.ticketId]);
      expect(tk3.rows[0].state).toBe("QUARANTINED_BLOCKED");

      const snap = serviceImpl.getMetricsSnapshot();
      expect(snap.predecessorTimeoutReasons.expiredLease).toBeGreaterThanOrEqual(1);
      expect(snap.fencing.byReason.predecessorLeaseExpired.succeeded).toBe(1);
      expect(snap.fencing.byReason.periodicLeaseSweeper.succeeded).toBe(1);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("B4, B5, B7 & B8: Genuine Phase 2/3 failures fence with exact reason; concurrent successors never self-fence on active predecessor", async () => {
    const signer = new ControllableSigner();
    const { serviceImpl, server, client } = await startService({ signer, predecessorMaxWaitMs: 70 });
    const digest = "sha256:" + "c".repeat(64);
    const winStart = 1766016000;
    try {
      // B4: Genuine Phase 2 failure
      const aFail2 = `b4-p2-${randomUUID()}`;
      signer.failPreimageMatch = aFail2;
      const rFail2 = await client.reserveTicket({
        authorizationId: aFail2,
        bindingDigest: digest,
        policyId: "pol-b4",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aFail2}`,
      });
      await expect(
        client.commitTicket({
          ticketId: rFail2.ticketId!,
          authorizationId: aFail2,
          bindingDigest: digest,
          localCommittedAtSeconds: 1766016100,
          idempotencyKey: `com-${aFail2}`,
        }),
      ).rejects.toThrow();
      const tkFail2 = await iso.pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [rFail2.ticketId]);
      expect(tkFail2.rows[0].state).toBe("QUARANTINED_BLOCKED");
      signer.failPreimageMatch = null;

      // B7: Concurrent successors (seq 2, 3) waiting on slow seq 1 in pol-b7
      const s1 = `b7-s1-${randomUUID()}`;
      const s2 = `b7-s2-${randomUUID()}`;
      const s3 = `b7-s3-${randomUUID()}`;
      const rs1 = await client.reserveTicket({ authorizationId: s1, bindingDigest: digest, policyId: "pol-b7", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "5", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${s1}` });
      const rs2 = await client.reserveTicket({ authorizationId: s2, bindingDigest: digest, policyId: "pol-b7", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "5", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${s2}` });
      const rs3 = await client.reserveTicket({ authorizationId: s3, bindingDigest: digest, policyId: "pol-b7", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "5", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${s3}` });

      signer.delayNextByAuth.set(s1, 200);
      const cp1 = client.commitTicket({ ticketId: rs1.ticketId!, authorizationId: s1, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${s1}` });
      await new Promise((r) => setTimeout(r, 15));
      const cp2 = client.commitTicket({ ticketId: rs2.ticketId!, authorizationId: s2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${s2}` });
      await new Promise((r) => setTimeout(r, 15));
      const cp3 = client.commitTicket({ ticketId: rs3.ticketId!, authorizationId: s3, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${s3}` });

      const [cr1] = await Promise.allSettled([cp1, cp2, cp3]);
      expect(cr1.status).toBe("fulfilled");
      // Retry s2 then s3 -> both complete in order!
      const ret2 = await client.commitTicket({ ticketId: rs2.ticketId!, authorizationId: s2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${s2}` });
      const ret3 = await client.commitTicket({ ticketId: rs3.ticketId!, authorizationId: s3, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${s3}` });
      expect(String(ret2.receipt?.sequenceNumber)).toBe("2");
      expect(String(ret3.receipt?.sequenceNumber)).toBe("3");

      // B5: Genuine Phase 3 failure (missing outbox / DB constraint or missing predecessor outbox)
      const aMissing = `b5-miss-${randomUUID()}`;
      const rMiss = await client.reserveTicket({ authorizationId: aMissing, bindingDigest: digest, policyId: "pol-b5", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "5", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${aMissing}` });
      const epB5 = (await iso.pool.query(`SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`, [rMiss.ticketId])).rows[0].epoch_id;
      // Advance sequence so rMiss gets seq 2 while seq 1 has no outbox/receipt -> PredecessorMissingOutboxError -> Phase 3 failure fence!
      await iso.pool.query(`SELECT nextval(get_or_create_epoch_sequence($1))`, [epB5]);
      await expect(
        client.commitTicket({ ticketId: rMiss.ticketId!, authorizationId: aMissing, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${aMissing}` }),
      ).rejects.toThrow();

      // B8: Telemetry assertions
      const snap = serviceImpl.getMetricsSnapshot();
      expect(snap.fencing.byReason.phase2SigningFailure.succeeded).toBe(1);
      expect(snap.fencing.byReason.phase3TransactionFailure.succeeded).toBe(1);
      expect(snap.predecessorTimeoutReasons.activeLease).toBeGreaterThanOrEqual(2);
      expect(snap.predecessorTimeoutReasons.missingOutbox).toBeGreaterThanOrEqual(1);
      expect(snap.predecessorTimeoutReasons.receiptResolved).toBeGreaterThanOrEqual(2);
      const sumReasonAttempts =
        snap.fencing.byReason.phase2SigningFailure.attempts +
        snap.fencing.byReason.phase3TransactionFailure.attempts +
        snap.fencing.byReason.predecessorLeaseExpired.attempts +
        snap.fencing.byReason.periodicLeaseSweeper.attempts +
        snap.fencing.byReason.startupOutboxReconciliation.attempts +
        snap.fencing.byReason.other.attempts;
      expect(sumReasonAttempts).toBe(snap.fencing.attempts - snap.fencing.coalesced);
    } finally {
      client.close();
      await server.stop();
    }
  });
});
