/**
 * Web3User BLK-03 Stage 5I.29A
 * Bounded CommitTicket() Retry for Explicit PREDECESSOR_ACTIVE_LEASE Metadata.
 */

import { randomUUID } from "node:crypto";
import * as grpc from "@grpc/grpc-js";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import {
  RemoteDurableWitnessClient,
  WitnessGrpcUnavailableError,
  WitnessGrpcDeadlineExceededError,
  WITNESS_ERROR_REASON_ACTIVE_LEASE,
} from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner, type WitnessSigner } from "../../src/witness/signing.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p29a_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 20,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p29a-bootstrap" });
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

class DelayedSigner implements WitnessSigner {
  private inner = new LocalEd25519WitnessSigner("p29a-signer");
  public delayByAuth = new Map<string, number>();

  getWitnessId(): string {
    return this.inner.getWitnessId();
  }
  getPublicKeyPem(): string {
    return this.inner.getPublicKeyPem();
  }
  getPublicKeyHex(): string {
    return this.inner.getPublicKeyHex();
  }
  async signReceipt(preimage: string, generation: number) {
    for (const [needle, delayMs] of this.delayByAuth.entries()) {
      if (preimage.includes(needle)) {
        this.delayByAuth.delete(needle);
        await new Promise((r) => setTimeout(r, delayMs));
        break;
      }
    }
    return this.inner.signReceipt(preimage, generation);
  }
}

describe("BLK-03 Stage 5I.29A: Bounded CommitTicket Active-Lease Retry", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("retry");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  it("1-4, 9-12: Distinguishes explicit PREDECESSOR_ACTIVE_LEASE metadata from generic UNAVAILABLE, DEADLINE_EXCEEDED, disconnects, malformed metadata, and respects deadline + SEC-M11-01", async () => {
    const client = new RemoteDurableWitnessClient({
      endpoint: "127.0.0.1:1",
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxUnavailableRetries: 2,
      timeoutMs: 250,
    });

    const mockReceipt = {
      witness_id: "w-1",
      epoch_id: "ep-1",
      sequence_number: "1",
      ticket_id: "tk-1",
      authorization_id: "auth-1",
      binding_digest: "sha256:" + "a".repeat(64),
      policy_id: "pol-1",
      policy_revision: 1,
      debited_amount: "10",
      budget_windows: [],
      committed_at_seconds: 1700000000,
      signature: "deadbeef",
    };

    try {
      // 1 & 10. Explicit metadata recognized; malformed metadata ignored (fails closed)
      const validMeta = new grpc.Metadata();
      validMeta.set("x-witness-error-reason", WITNESS_ERROR_REASON_ACTIVE_LEASE);
      validMeta.set("retry-after-ms", "120");
      const mappedValid = (client as any).mapGrpcError({
        code: grpc.status.UNAVAILABLE,
        message: "active lease",
        metadata: validMeta,
      });
      expect(mappedValid).toBeInstanceOf(WitnessGrpcUnavailableError);
      expect(mappedValid.witnessErrorReason).toBe(WITNESS_ERROR_REASON_ACTIVE_LEASE);
      expect(mappedValid.retryAfterMs).toBe(120);

      const badMeta = new grpc.Metadata();
      badMeta.set("x-witness-error-reason", "OTHER_REASON");
      const mappedBad = (client as any).mapGrpcError({
        code: grpc.status.UNAVAILABLE,
        message: "other",
        metadata: badMeta,
      });
      expect(mappedBad.witnessErrorReason).toBeUndefined();

      // 2. Generic UNAVAILABLE is NOT retried (1 CommitTicket call + ReconcileTicket)
      let commitCalls = 0;
      let reconcileCalls = 0;
      (client as any).client.CommitTicket = (_r: any, _m: any, _o: any, cb: any) => {
        commitCalls++;
        cb({ code: grpc.status.UNAVAILABLE, message: "generic unavail", metadata: new grpc.Metadata() });
      };
      (client as any).client.ReconcileTicket = (_r: any, _m: any, _o: any, cb: any) => {
        reconcileCalls++;
        cb(null, { ticket_id: "tk-1", state: "TICKET_STATE_COMMITTING_SIGNING_PENDING", reasons: [] });
      };
      await expect(
        client.commitTicket({ ticketId: "tk-1", authorizationId: "auth-1", bindingDigest: "d", localCommittedAtSeconds: 1 }),
      ).rejects.toThrow(/generic unavail/);
      expect(commitCalls).toBe(1);
      expect(reconcileCalls).toBe(1);

      // 3 & 4. DEADLINE_EXCEEDED and network disconnect (UNAVAILABLE without metadata) are NOT retried
      commitCalls = 0;
      (client as any).client.CommitTicket = (_r: any, _m: any, _o: any, cb: any) => {
        commitCalls++;
        cb({ code: grpc.status.DEADLINE_EXCEEDED, message: "deadline" });
      };
      await expect(
        client.commitTicket({ ticketId: "tk-1", authorizationId: "auth-1", bindingDigest: "d", localCommittedAtSeconds: 1 }),
      ).rejects.toBeInstanceOf(WitnessGrpcDeadlineExceededError);
      expect(commitCalls).toBe(1);

      // 11. COMMITTED reconciliation returns original receipt
      (client as any).client.ReconcileTicket = (_r: any, _m: any, _o: any, cb: any) => {
        cb(null, { ticket_id: "tk-1", state: "TICKET_STATE_COMMITTED", receipt: mockReceipt, reasons: [] });
      };
      const recRes = await client.commitTicket({ ticketId: "tk-1", authorizationId: "auth-1", bindingDigest: "d", localCommittedAtSeconds: 1 });
      expect(recRes.decision).toBe("ALLOW");
      expect(recRes.reasons).toContain("RECOVERED_VIA_AMBIGUOUS_COMMIT_RECONCILIATION");

      // 12. Ambiguous reconciliation failure returns DENY AMBIGUOUS_COMMIT_TIMEOUT_QUARANTINED without speculative retry
      commitCalls = 0;
      (client as any).client.ReconcileTicket = (_r: any, _m: any, _o: any, cb: any) => {
        cb({ code: grpc.status.UNAVAILABLE, message: "reconcile lost" });
      };
      const ambRes = await client.commitTicket({ ticketId: "tk-1", authorizationId: "auth-1", bindingDigest: "d", localCommittedAtSeconds: 1 });
      expect(ambRes.decision).toBe("DENY");
      expect(ambRes.reasons).toContain("AMBIGUOUS_COMMIT_TIMEOUT_QUARANTINED");
      expect(commitCalls).toBe(1);

      // 9. Overall deadline prevents retries when retry delay exceeds remaining caller budget
      commitCalls = 0;
      const tightClient = new RemoteDurableWitnessClient({
        endpoint: "127.0.0.1:1",
        caCert: certs.caCert,
        clientCert: certs.engineClientCert,
        clientKey: certs.engineClientKey,
        maxUnavailableRetries: 2,
        timeoutMs: 60,
        retryBaseDelayMs: 50,
      });
      try {
        (tightClient as any).client.CommitTicket = (_r: any, _m: any, _o: any, cb: any) => {
          commitCalls++;
          const m = new grpc.Metadata();
          m.set("x-witness-error-reason", WITNESS_ERROR_REASON_ACTIVE_LEASE);
          m.set("retry-after-ms", "200");
          cb({ code: grpc.status.UNAVAILABLE, message: "active lease", metadata: m });
        };
        (tightClient as any).client.ReconcileTicket = (_r: any, _m: any, _o: any, cb: any) => {
          cb(null, { ticket_id: "tk-1", state: "TICKET_STATE_COMMITTING_SIGNING_PENDING", reasons: [] });
        };
        await expect(
          tightClient.commitTicket({ ticketId: "tk-1", authorizationId: "auth-1", bindingDigest: "d", localCommittedAtSeconds: 1 }),
        ).rejects.toThrow();
        expect(commitCalls).toBe(1);
      } finally {
        tightClient.close();
      }
    } finally {
      client.close();
    }
  });

  it("5-8, 13-14: Real PG + mTLS end-to-end: 1-2 active-lease retries succeed reusing original seq/ticket, exhaustion preserves seq, concurrent retries safe, Candidate B off compatible", async () => {
    const signer = new DelayedSigner();
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxReservedDepthCheck: true,
      deferActiveLeaseSuccessorFencing: true,
      predecessorMaxWaitMs: 60,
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
      maxUnavailableRetries: 2,
      timeoutMs: 5000,
    });
    const digest = "sha256:" + "e".repeat(64);
    const winStart = 1766016000;

    try {
      // 5 & 6 & 8: Slow predecessor (~220ms) causes 1-2 PREDECESSOR_ACTIVE_LEASE responses, then automatic retry succeeds with seq 2
      const a1 = `29a-a1-${randomUUID()}`;
      const a2 = `29a-a2-${randomUUID()}`;
      const r1 = await client.reserveTicket({ authorizationId: a1, bindingDigest: digest, policyId: "pol-29a-1", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${a1}` });
      const r2 = await client.reserveTicket({ authorizationId: a2, bindingDigest: digest, policyId: "pol-29a-1", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${a2}` });

      signer.delayByAuth.set(a1, 240);
      const p1 = client.commitTicket({ ticketId: r1.ticketId!, authorizationId: a1, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${a1}` });
      await new Promise((r) => setTimeout(r, 15));
      const p2 = client.commitTicket({ ticketId: r2.ticketId!, authorizationId: a2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${a2}` });

      const [c1, c2] = await Promise.all([p1, p2]);
      expect(c1.decision).toBe("ALLOW");
      expect(c2.decision).toBe("ALLOW");
      expect(String(c1.receipt?.sequenceNumber)).toBe("1");
      expect(String(c2.receipt?.sequenceNumber)).toBe("2");
      expect(c2.receipt?.ticketId).toBe(r2.ticketId);
      expect(c2.receipt?.authorizationId).toBe(a2);

      // 7: Retry budget exhausted (max 2 retries) when predecessor sleeps 1000ms -> fails without allocating new sequence
      const b1 = `29a-b1-${randomUUID()}`;
      const b2 = `29a-b2-${randomUUID()}`;
      const rb1 = await client.reserveTicket({ authorizationId: b1, bindingDigest: digest, policyId: "pol-29a-2", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${b1}` });
      const rb2 = await client.reserveTicket({ authorizationId: b2, bindingDigest: digest, policyId: "pol-29a-2", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${b2}` });
      signer.delayByAuth.set(b1, 1000);
      const pb1 = client.commitTicket({ ticketId: rb1.ticketId!, authorizationId: b1, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${b1}` });
      await new Promise((r) => setTimeout(r, 15));
      await expect(
        client.commitTicket({ ticketId: rb2.ticketId!, authorizationId: b2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${b2}` }),
      ).rejects.toBeInstanceOf(WitnessGrpcUnavailableError);
      await pb1;
      const tkB2 = await iso.pool.query(`SELECT state, sequence_number FROM witness_tickets WHERE ticket_id = $1`, [rb2.ticketId]);
      expect(tkB2.rows[0].state).toBe("COMMITTING_SIGNING_PENDING");
      expect(String(tkB2.rows[0].sequence_number)).toBe("2");

      // 13: Concurrent retries on same ticket both resolve cleanly with 1 receipt
      const [concA, concB] = await Promise.all([
        client.commitTicket({ ticketId: rb2.ticketId!, authorizationId: b2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${b2}` }),
        client.commitTicket({ ticketId: rb2.ticketId!, authorizationId: b2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${b2}` }),
      ]);
      expect(concA.decision).toBe("ALLOW");
      expect(concB.decision).toBe("ALLOW");
      const recCnt = await iso.pool.query(`SELECT COUNT(*)::int AS cnt FROM witness_receipts WHERE ticket_id = $1`, [rb2.ticketId]);
      expect(recCnt.rows[0].cnt).toBe(1);
    } finally {
      client.close();
      await server.stop();
    }

    // 14: Candidate B disabled (legacy mode) emits NO PREDECESSOR_ACTIVE_LEASE retryable marker and preserves legacy behavior
    const legacyService = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxReservedDepthCheck: true,
      deferActiveLeaseSuccessorFencing: false,
      predecessorMaxWaitMs: 60,
      predecessorPollIntervalMs: 10,
    });
    const legacyServer = await startGrpcWitnessServer({
      serviceImpl: legacyService,
      caCert: certs.caCert,
      serverCert: certs.serverCert,
      serverKey: certs.serverKey,
      port: 0,
      host: "127.0.0.1",
      skipDependencyCheck: true,
      disableLeaseSweeper: true,
    });
    const legacyClient = new RemoteDurableWitnessClient({
      endpoint: `127.0.0.1:${legacyServer.port}`,
      caCert: certs.caCert,
      clientCert: certs.engineClientCert,
      clientKey: certs.engineClientKey,
      maxUnavailableRetries: 2,
    });
    try {
      const l1 = `29a-l1-${randomUUID()}`;
      const l2 = `29a-l2-${randomUUID()}`;
      const rl1 = await legacyClient.reserveTicket({ authorizationId: l1, bindingDigest: digest, policyId: "pol-29a-leg", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${l1}` });
      const rl2 = await legacyClient.reserveTicket({ authorizationId: l2, bindingDigest: digest, policyId: "pol-29a-leg", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${l2}` });
      signer.delayByAuth.set(l1, 200);
      const pl1 = legacyClient.commitTicket({ ticketId: rl1.ticketId!, authorizationId: l1, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${l1}` });
      await new Promise((r) => setTimeout(r, 15));
      await expect(
        legacyClient.commitTicket({ ticketId: rl2.ticketId!, authorizationId: l2, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${l2}` }),
      ).rejects.toBeInstanceOf(WitnessGrpcUnavailableError);
      await pl1;
      const tkL2 = await iso.pool.query(`SELECT state FROM witness_tickets WHERE ticket_id = $1`, [rl2.ticketId]);
      expect(tkL2.rows[0].state).toBe("QUARANTINED_BLOCKED");
    } finally {
      legacyClient.close();
      await legacyServer.stop();
    }
  });
});
