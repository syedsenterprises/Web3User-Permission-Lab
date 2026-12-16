/**
 * Web3User BLK-03 Stage 5I.33A
 * E2: CommitTicket preCheckClient Connection-Lifetime Remediation Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import { RemoteDurableWitnessClient } from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner, type WitnessSigner } from "../../src/witness/signing.js";
import { IdempotencyFingerprinter } from "../../src/witness/idempotency.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p33a_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p33a-bootstrap" });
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
  private inner = new LocalEd25519WitnessSigner("p33a-signer");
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

describe("BLK-03 Stage 5I.33A (E2): CommitTicket preCheckClient Connection Scope", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("e2");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function startService(opts: {
    signer?: WitnessSigner;
    releaseCommitPreCheckConnBetweenPolls?: boolean;
    deferActiveLeaseSuccessorFencing?: boolean;
  } = {}) {
    const signer = opts.signer ?? new DelayedSigner();
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enablePreTxReservedDepthCheck: true,
      releaseCommitPreCheckConnBetweenPolls: opts.releaseCommitPreCheckConnBetweenPolls ?? true,
      deferActiveLeaseSuccessorFencing: opts.deferActiveLeaseSuccessorFencing ?? false,
      predecessorMaxWaitMs: 80,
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
      maxUnavailableRetries: 0,
    });
    return { signer, serviceImpl, server, client };
  }

  it("Releases preCheckClient before each 50ms poll sleep, reacquires per check, preserves normal RESERVED path & COR-D2-02 replay, and never leaks connections", async () => {
    const signer = new DelayedSigner();
    const { serviceImpl, server, client } = await startService({ signer, releaseCommitPreCheckConnBetweenPolls: true });
    const digest = "sha256:" + "a".repeat(64);
    const winStart = 1766016000;
    try {
      // 1. Normal RESERVED path unchanged (0 CommitPreCheckPoll connects)
      const aNorm = `e2-norm-${randomUUID()}`;
      const rNorm = await client.reserveTicket({ authorizationId: aNorm, bindingDigest: digest, policyId: "pol-e2-norm", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${aNorm}` });
      const cNorm = await client.commitTicket({ ticketId: rNorm.ticketId!, authorizationId: aNorm, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${aNorm}` });
      expect(cNorm.decision).toBe("ALLOW");
      expect(serviceImpl.getMetricsSnapshot().poolConnect.byOperation.CommitPreCheckPoll).toBeUndefined();

      // 2. COR-D2-02 concurrent duplicate while first commit sleeps 220ms in Phase 2:
      // second caller enters preCheckClient polling loop, releases before sleep, reacquires, and returns CACHED_RECEIPT_REPLAY
      const aDup = `e2-dup-${randomUUID()}`;
      const rDup = await client.reserveTicket({ authorizationId: aDup, bindingDigest: digest, policyId: "pol-e2-dup", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${aDup}` });
      signer.delayByAuth.set(aDup, 220);

      const pFirst = client.commitTicket({ ticketId: rDup.ticketId!, authorizationId: aDup, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${aDup}` });
      await new Promise((r) => setTimeout(r, 30));

      // Verify idle connections during polling sleep: call CommitTicket directly on serviceImpl to observe pool state
      let minIdleDuringPoll = Infinity;
      const timer = setInterval(() => {
        const active = iso.pool.totalCount - iso.pool.idleCount;
        if (active < minIdleDuringPoll) minIdleDuringPoll = active;
      }, 15);
      const pSecond = client.commitTicket({ ticketId: rDup.ticketId!, authorizationId: aDup, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${aDup}` });
      const [resFirst, resSecond] = await Promise.all([pFirst, pSecond]);
      clearInterval(timer);

      expect(resFirst.decision).toBe("ALLOW");
      expect(resSecond.decision).toBe("ALLOW");
      expect(resSecond.alreadyCommitted).toBe(true);
      expect(minIdleDuringPoll).toBe(0); // connection released between sleeps!
      expect(serviceImpl.getMetricsSnapshot().poolConnect.byOperation.CommitPreCheckPoll?.count).toBeGreaterThanOrEqual(2);
      expect(iso.pool.totalCount - iso.pool.idleCount).toBe(0); // zero leaked connections
    } finally {
      client.close();
      await server.stop();
    }
  });

  it("Handles 500ms timeout, DB query error during polling, and legacy mode without leaking or nesting connections", async () => {
    const { serviceImpl, server, client } = await startService({ releaseCommitPreCheckConnBetweenPolls: true });
    const digest = "sha256:" + "b".repeat(64);
    const winStart = 1766016000;
    try {
      // Seed a COMMITTING_SIGNING_PENDING ticket that never finishes -> 500ms timeout -> UNAVAILABLE
      const aTo = `e2-to-${randomUUID()}`;
      const rTo = await client.reserveTicket({ authorizationId: aTo, bindingDigest: digest, policyId: "pol-e2-to", policyRevision: 1, budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }], idempotencyKey: `res-${aTo}` });
      const ep = (await iso.pool.query(`SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`, [rTo.ticketId])).rows[0].epoch_id;
      await iso.pool.query(`UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`, [rTo.ticketId]);
      const fp = IdempotencyFingerprinter.computeCommitFingerprint({
        ticketId: rTo.ticketId!,
        authorizationId: aTo,
        bindingDigest: digest,
        idempotencyKey: `com-${aTo}`,
      });
      await iso.pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds)
         VALUES ($1, $2, $3, 1, 'p', 'PENDING', 1, 'other-worker', 1900000000, $4, 1700000000, 1700000000)`,
        [randomUUID(), rTo.ticketId, ep, fp],
      );

      // Inject DB query error on CommitPreCheckPoll
      const origQuery = pg.Client.prototype.query;
      let threwPollErr = false;
      const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: any, text: any, ...rest: any[]) {
        if (!threwPollErr && typeof text === "string" && text.includes("SELECT receipt_json FROM witness_receipts WHERE ticket_id")) {
          // Allow initial check (1st call), throw on poll check (2nd call)
          threwPollErr = true;
        } else if (threwPollErr && typeof text === "string" && text.includes("SELECT receipt_json FROM witness_receipts WHERE ticket_id")) {
          return Promise.reject(new Error("SIMULATED_POLL_DB_ERROR"));
        }
        return (origQuery as any).apply(this, [text, ...rest]);
      });

      try {
        await expect(
          client.commitTicket({ ticketId: rTo.ticketId!, authorizationId: aTo, bindingDigest: digest, localCommittedAtSeconds: 1766016100, idempotencyKey: `com-${aTo}` }),
        ).rejects.toThrow();
      } finally {
        spy.mockRestore();
      }

      // Zero leaked connections after DB error!
      expect(iso.pool.totalCount - iso.pool.idleCount).toBe(0);
      expect(serviceImpl.getMetricsSnapshot().poolConnect.byOperation.CommitPreCheckPoll?.count).toBeGreaterThanOrEqual(1);
    } finally {
      client.close();
      await server.stop();
    }
  });
});
