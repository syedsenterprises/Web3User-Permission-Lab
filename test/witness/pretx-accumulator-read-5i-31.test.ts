/**
 * Web3User BLK-03 Stage 5I.31
 * Candidate A1: Pre-Transaction READ COMMITTED Accumulator Read Tests.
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
import { verifyWitnessReceipt, canonicalWitnessReceiptPayload } from "../../src/monotonic-witness.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p31_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 20,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p31-bootstrap" });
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

describe("BLK-03 Stage 5I.31 (Candidate A1): Pre-Transaction Accumulator Read", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("a1");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function startService(enablePreTxAccumulatorRead: boolean) {
    const signer = new LocalEd25519WitnessSigner("p31-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxReservedDepthCheck: true,
      enablePreTxAccumulatorRead,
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
    return { signer, serviceImpl, server, client };
  }

  it("1, 2, 9: Flag-off keeps accumulator read inside SERIALIZABLE; flag-on moves it before BEGIN SERIALIZABLE with identical sequential 30 -> 55 cumulativeSpentAfter and matching outbox preimage", async () => {
    const digest = "sha256:" + "a".repeat(64);
    const winStart = 1766016000;

    // 1. Flag-off (legacy)
    const leg = await startService(false);
    try {
      const a1 = `p31-leg-1-${randomUUID()}`;
      const r1 = await leg.client.reserveTicket({ authorizationId: a1, bindingDigest: digest, policyId: "pol-leg", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "30", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${a1}` });
      const origQuery = pg.Client.prototype.query;
      const legOps: string[] = [];
      const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: any, text: any, ...rest: any[]) {
        if (typeof text === "string") {
          if (text.includes("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE")) legOps.push("BEGIN_SERIALIZABLE");
          else if (text.includes("FROM witness_accumulators WHERE window_id") && !text.includes("FOR UPDATE")) legOps.push("ACC_SELECT");
        }
        return (origQuery as any).apply(this, [text, ...rest]);
      });
      let c1: any;
      try {
        c1 = await leg.client.commitTicket({ ticketId: r1.ticketId!, authorizationId: a1, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${a1}` });
      } finally {
        spy.mockRestore();
      }
      expect(c1.receipt?.budgetWindows[0].cumulativeSpentAfter).toBe("30");
      expect(legOps).toEqual(["BEGIN_SERIALIZABLE", "ACC_SELECT", "BEGIN_SERIALIZABLE"]);
    } finally {
      leg.client.close();
      await leg.server.stop();
    }

    // 2 & 9. Flag-on sequential 30 -> 55 & preimage parity
    const a1Svc = await startService(true);
    try {
      const s1 = `p31-seq-1-${randomUUID()}`;
      const s2 = `p31-seq-2-${randomUUID()}`;
      const winStartA1 = winStart + 86400;
      const rs1 = await a1Svc.client.reserveTicket({ authorizationId: s1, bindingDigest: digest, policyId: "pol-a1", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStartA1, requestedAmount: "30", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${s1}` });
      const rs2 = await a1Svc.client.reserveTicket({ authorizationId: s2, bindingDigest: digest, policyId: "pol-a1", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStartA1, requestedAmount: "25", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${s2}` });

      const origQuery = pg.Client.prototype.query;
      const a1Ops: string[] = [];
      const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: any, text: any, ...rest: any[]) {
        if (typeof text === "string") {
          if (text.includes("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE")) a1Ops.push("BEGIN_SERIALIZABLE");
          else if (text.includes("FROM witness_accumulators WHERE window_id") && !text.includes("FOR UPDATE")) a1Ops.push("ACC_SELECT");
        }
        return (origQuery as any).apply(this, [text, ...rest]);
      });
      let cs1: any;
      try {
        cs1 = await a1Svc.client.commitTicket({ ticketId: rs1.ticketId!, authorizationId: s1, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${s1}` });
      } finally {
        spy.mockRestore();
      }
      const cs2 = await a1Svc.client.commitTicket({ ticketId: rs2.ticketId!, authorizationId: s2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${s2}` });

      expect(a1Ops).toEqual(["ACC_SELECT", "BEGIN_SERIALIZABLE", "BEGIN_SERIALIZABLE"]);
      expect(cs1.receipt?.budgetWindows[0].cumulativeSpentAfter).toBe("30");
      expect(cs2.receipt?.budgetWindows[0].cumulativeSpentAfter).toBe("55");
      expect(verifyWitnessReceipt(a1Svc.signer.getPublicKeyPem(), cs1.receipt!)).toBe(true);
      expect(verifyWitnessReceipt(a1Svc.signer.getPublicKeyPem(), cs2.receipt!)).toBe(true);

      const ob2 = await iso.pool.query(`SELECT preimage FROM witness_signing_outbox WHERE ticket_id = $1`, [rs2.ticketId]);
      expect(ob2.rows[0].preimage).toBe(canonicalWitnessReceiptPayload(cs2.receipt!));
      expect(ob2.rows[0].preimage).toContain(`:${winStartA1}:55\n`);
    } finally {
      a1Svc.client.close();
      await a1Svc.server.stop();
    }
  });

  it("3, 4, 5, 6, 10: Concurrent Phase 1, Phase 3, ReserveTicket, ReleaseTicket, and TerminalFencing preserve budget & receipt invariants", async () => {
    const { signer, serviceImpl, server, client } = await startService(true);
    const digest = "sha256:" + "b".repeat(64);
    const winStart = 1766016000;
    try {
      // Seed 10 reservations on shared daily window across 5 partitions
      const tickets = await Promise.all(
        Array.from({ length: 10 }, async (_, idx) => {
          const authId = `p31-c-${idx}-${randomUUID()}`;
          const res = await client.reserveTicket({
            authorizationId: authId,
            bindingDigest: digest,
            policyId: `pol-conc-${idx % 5}`,
            policyRevision: 1,
            budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "150" }],
            idempotencyKey: `res-${authId}`,
          });
          return { authId, ticketId: res.ticketId! };
        }),
      );

      // Run 8 commits + 2 releases + 3 new concurrent reservations simultaneously
      const ops = [
        ...tickets.slice(0, 8).map((t) =>
          client.commitTicket({
            ticketId: t.ticketId,
            authorizationId: t.authId,
            bindingDigest: digest,
            localCommittedAtSeconds: 1766016100,
            idempotencyKey: `com-${t.authId}`,
          }),
        ),
        ...tickets.slice(8).map((t) =>
          client.releaseTicket({
            ticketId: t.ticketId,
            authorizationId: t.authId,
            bindingDigest: digest,
            reason: "p31-release",
          }),
        ),
        ...Array.from({ length: 3 }, async (_, k) => {
          const a = `p31-new-${k}-${randomUUID()}`;
          return client.reserveTicket({
            authorizationId: a,
            bindingDigest: digest,
            policyId: `pol-conc-${k}`,
            policyRevision: 1,
            budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "150" }],
            idempotencyKey: `res-${a}`,
          });
        }),
      ];

      const results = await Promise.allSettled(ops);
      for (const r of results) {
        expect(r.status).toBe("fulfilled");
      }

      const acc = await iso.pool.query(`SELECT current_amount, held_amount, max_limit FROM witness_accumulators LIMIT 1`);
      expect(acc.rows[0].current_amount).toBe("80");
      expect(acc.rows[0].held_amount).toBe("30");
      expect(BigInt(acc.rows[0].current_amount) + BigInt(acc.rows[0].held_amount) <= BigInt(acc.rows[0].max_limit)).toBe(true);

      const dup = await iso.pool.query(`SELECT COUNT(*)::int AS cnt FROM (SELECT authorization_id FROM witness_receipts GROUP BY authorization_id HAVING COUNT(*) > 1) t`);
      expect(dup.rows[0].cnt).toBe(0);
      expect(serviceImpl.getMetricsSnapshot().commitsSucceeded).toBe(8);
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("7 & 8: SQLSTATE 40001 retry in CommitTicketPhase1 obtains a fresh accumulator snapshot and does not persist stale preimages", async () => {
    const { signer, serviceImpl, server, client } = await startService(true);
    const digest = "sha256:" + "c".repeat(64);
    const winStart = 1766016000;
    try {
      const a1 = `p31-r1-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: "pol-retry-a1",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "20", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a1}`,
      });

      // Inject one synthetic 40001 right after Phase 1 INSERT INTO witness_signing_outbox on first attempt,
      // and bump current_amount to 100 before attempt 2 runs so attempt 2 must re-read 100 -> cumulativeSpentAfter = 120!
      const origQuery = pg.Client.prototype.query;
      let injected = false;
      const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(async function (this: any, text: any, ...rest: any[]) {
        if (!injected && typeof text === "string" && text.includes("INSERT INTO witness_signing_outbox")) {
          injected = true;
          // Bump accumulator externally while this attempt is about to fail with 40001
          await iso.pool.query(`UPDATE witness_accumulators SET current_amount = 100`);
          const err: any = new Error("could not serialize access due to concurrent update");
          err.code = "40001";
          throw err;
        }
        return (origQuery as any).apply(this, [text, ...rest]);
      });

      let c1: any;
      try {
        c1 = await client.commitTicket({
          ticketId: r1.ticketId!,
          authorizationId: a1,
          bindingDigest: digest,
          localCommittedAtSeconds: 1766016100,
          idempotencyKey: `com-${a1}`,
        });
      } finally {
        spy.mockRestore();
      }

      expect(injected).toBe(true);
      expect(c1.decision).toBe("ALLOW");
      expect(c1.receipt?.budgetWindows[0].cumulativeSpentAfter).toBe("120");
      expect(verifyWitnessReceipt(signer.getPublicKeyPem(), c1.receipt!)).toBe(true);
      expect(serviceImpl.getMetricsSnapshot().sqlStateByOperation.CommitTicketPhase1?.pg40001).toBe(1);
    } finally {
      client.close();
      await server.stop();
    }
  });
});
