/**
 * Web3User BLK-03 Stage 5I.19 (P7.1)
 * PostgreSQL Contention Observability & Error-Code Classification Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import * as grpc from "@grpc/grpc-js";
import pg from "pg";
import {
  PostgresWitnessStore,
  PG_SQLSTATE,
  WitnessUnavailableError,
  WitnessContentionError,
  WitnessDeadlockError,
} from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { startGrpcWitnessServer } from "../../src/witness/grpc-server.js";
import {
  RemoteDurableWitnessClient,
  WitnessGrpcError,
  WitnessGrpcUnavailableError,
  WitnessGrpcDeadlineExceededError,
} from "../../src/witness/remote-witness-client.js";
import { generateTestCertificates } from "../../src/witness/mtls-certs.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";
import { LocalEpochCircuitBreaker } from "../../src/witness/circuit-breaker.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p7_1_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p7-1-bootstrap" });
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

describe("BLK-03 Stage 5I.19 (P7.1): Error Classification & Observability", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };
  const certs = generateTestCertificates();

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("obs");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  it("1, 2, 3, 8, 12. Separates PG 40001, 55P03, and 40P01 retry counters while preserving metricsLockRetries aggregate and retry behavior", async () => {
    const signer = new LocalEd25519WitnessSigner("p7-1-pg-counters");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
    });

    const runWithSimulatedSqlState = async (sqlstate: string, failuresBeforeSuccess: number) => {
      let calls = 0;
      return await (serviceImpl as any).executeWithRetry(`sim_${sqlstate}`, "ep-sim", async () => {
        calls++;
        if (calls <= failuresBeforeSuccess) {
          const err: any = new Error(`Simulated PG ${sqlstate}`);
          err.code = sqlstate;
          throw err;
        }
        return "OK";
      }, 5);
    };

    expect(await runWithSimulatedSqlState(PG_SQLSTATE.SERIALIZATION_FAILURE, 2)).toBe("OK");
    expect(await runWithSimulatedSqlState(PG_SQLSTATE.LOCK_NOT_AVAILABLE, 1)).toBe("OK");
    expect(await runWithSimulatedSqlState(PG_SQLSTATE.DEADLOCK_DETECTED, 3)).toBe("OK");

    const snap = serviceImpl.getMetricsSnapshot();
    expect(snap.postgres40001Retries).toBe(2);
    expect(snap.postgres55P03Retries).toBe(1);
    expect(snap.postgres40P01Retries).toBe(3);
    expect(snap.lockContentionRetries).toBe(6);
    expect(snap.lockContentionRetries).toBe(
      snap.postgres40001Retries + snap.postgres55P03Retries + snap.postgres40P01Retries,
    );
    expect(snap.grpcUnavailableCount).toBe(0);
    expect(snap.grpcDeadlineExceededCount).toBe(0);

    // PG storage error classes preserve exact SQLSTATE codes
    expect(new WitnessUnavailableError("pg 40001").code).toBe("40001");
    expect(new WitnessContentionError("pg 55P03").code).toBe("55P03");
    expect(new WitnessDeadlockError("pg 40P01").code).toBe("40P01");
  });

  it("4, 5, 6, 7. Preserves gRPC UNAVAILABLE, DEADLINE_EXCEEDED, RESOURCE_EXHAUSTED, FAILED_PRECONDITION, ALREADY_EXISTS and original causes without aliasing to 40001", async () => {
    const client = new RemoteDurableWitnessClient({
      endpoint: "127.0.0.1:59999",
      maxUnavailableRetries: 0,
    });

    try {
      const mapFn = (client as any).mapGrpcError.bind(client);

      const rawUnavail = Object.assign(new Error("Predecessor sequence 1 is in-flight"), {
        code: grpc.status.UNAVAILABLE,
      });
      const mappedUnavail = mapFn(rawUnavail);
      expect(mappedUnavail).toBeInstanceOf(WitnessGrpcUnavailableError);
      expect(mappedUnavail).toBeInstanceOf(WitnessGrpcError);
      expect(mappedUnavail.grpcCode).toBe(grpc.status.UNAVAILABLE);
      expect(mappedUnavail.code).toBe("GRPC_UNAVAILABLE");
      expect(mappedUnavail.code).not.toBe("40001");
      expect(mappedUnavail.originalError).toBe(rawUnavail);

      const rawDeadline = Object.assign(new Error("Deadline exceeded"), {
        code: grpc.status.DEADLINE_EXCEEDED,
      });
      const mappedDeadline = mapFn(rawDeadline);
      expect(mappedDeadline).toBeInstanceOf(WitnessGrpcDeadlineExceededError);
      expect(mappedDeadline.grpcCode).toBe(grpc.status.DEADLINE_EXCEEDED);
      expect(mappedDeadline.code).toBe("GRPC_DEADLINE_EXCEEDED");
      expect(mappedDeadline.code).not.toBe("40001");
      expect(mappedDeadline.originalError).toBe(rawDeadline);

      const rawResExh = Object.assign(new Error("PARTITION_RESERVED_DEPTH_EXCEEDED"), {
        code: grpc.status.RESOURCE_EXHAUSTED,
      });
      const mappedResExh = mapFn(rawResExh);
      expect(mappedResExh).toBeInstanceOf(WitnessGrpcError);
      expect(mappedResExh.grpcCode).toBe(grpc.status.RESOURCE_EXHAUSTED);
      expect(mappedResExh.code).toBe("GRPC_RESOURCE_EXHAUSTED");

      const rawPrecond = Object.assign(new Error("Cannot release non-reservable"), {
        code: grpc.status.FAILED_PRECONDITION,
      });
      const mappedPrecond = mapFn(rawPrecond);
      expect(mappedPrecond).toBeInstanceOf(WitnessGrpcError);
      expect(mappedPrecond.grpcCode).toBe(grpc.status.FAILED_PRECONDITION);
      expect(mappedPrecond.code).toBe("GRPC_FAILED_PRECONDITION");

      const rawAlready = Object.assign(new Error("Already committed"), {
        code: grpc.status.ALREADY_EXISTS,
      });
      const mappedAlready = mapFn(rawAlready);
      expect(mappedAlready).toBeInstanceOf(WitnessGrpcError);
      expect(mappedAlready.grpcCode).toBe(grpc.status.ALREADY_EXISTS);
      expect(mappedAlready.code).toBe("GRPC_ALREADY_EXISTS");

      const clientSnap = client.getMetricsSnapshot();
      expect(clientSnap.grpcUnavailableCount).toBe(1);
      expect(clientSnap.grpcDeadlineExceededCount).toBe(1);
    } finally {
      client.close();
    }
  });

  it("8, 9, 10, 11. End-to-end gRPC predecessor timeout, circuit breaker, bounded retry, and legacy mode preserve behavior and never label transport errors as 40001", async () => {
    const signer = new LocalEd25519WitnessSigner("p7-1-e2e");
    const cb = new LocalEpochCircuitBreaker();
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      circuitBreaker: cb,
      enablePolicyPartitioning: true,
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
      maxUnavailableRetries: 1,
    });

    const digest = "sha256:" + "e".repeat(64);
    const winStart = 1766016000;

    try {
      // 9. Predecessor timeout returns WitnessGrpcUnavailableError (GRPC_UNAVAILABLE), not 40001
      const a1 = `p7-1-pred-${randomUUID()}`;
      const r1 = await client.reserveTicket({
        authorizationId: a1,
        bindingDigest: digest,
        policyId: "p7-1-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${a1}`,
      });
      // Inject stalled seq 1 in outbox and advance sequence past 1
      const epRes = await iso.pool.query(`SELECT epoch_id FROM witness_epochs WHERE partition_key = 'p7-1-pol'`);
      const epochId = epRes.rows[0].epoch_id;
      const aStall = `p7-1-stall-${randomUUID()}`;
      const rStall = await client.reserveTicket({
        authorizationId: aStall,
        bindingDigest: digest,
        policyId: "p7-1-pol",
        policyRevision: 1,
        budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
        idempotencyKey: `res-${aStall}`,
      });
      await iso.pool.query(`UPDATE witness_tickets SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = 1 WHERE ticket_id = $1`, [rStall.ticketId]);
      await iso.pool.query(
        `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds)
         VALUES ($1, $2, $3, 1, 'p7', 'PENDING', 1, 'stalled', EXTRACT(EPOCH FROM clock_timestamp())::BIGINT + 15, 'fp', 1700000000, 1700000000)`,
        [randomUUID(), rStall.ticketId, epochId],
      );
      await iso.pool.query(`SELECT nextval($1)`, [`witness_seq_${epochId.replace(/[^a-zA-Z0-9_]/g, "_")}`]);

      let caughtPred: any;
      try {
        await client.commitTicket({
          ticketId: r1.ticketId!,
          authorizationId: a1,
          bindingDigest: digest,
          localCommittedAtSeconds: Math.floor(Date.now() / 1000),
          idempotencyKey: `com-${a1}`,
        });
      } catch (e) {
        caughtPred = e;
      }
      expect(caughtPred).toBeInstanceOf(WitnessGrpcUnavailableError);
      expect(caughtPred.code).toBe("GRPC_UNAVAILABLE");
      expect(caughtPred.code).not.toBe("40001");

      // 10. Circuit breaker trip emits GRPC_UNAVAILABLE without incrementing PG 40001 counter
      cb.tripContention(epochId, 5000);
      const aCb = `p7-1-cb-${randomUUID()}`;
      let caughtCb: any;
      try {
        await client.reserveTicket({
          authorizationId: aCb,
          bindingDigest: digest,
          policyId: "p7-1-pol",
          policyRevision: 1,
          budgetWindows: [{ windowType: "DAILY", windowStart: winStart, requestedAmount: "10", maxCumulativeAmount: "1000" }],
          idempotencyKey: `res-${aCb}`,
        });
      } catch (e) {
        caughtCb = e;
      }
      expect(caughtCb).toBeInstanceOf(WitnessGrpcUnavailableError);
      expect(caughtCb.code).toBe("GRPC_UNAVAILABLE");

      const srvSnap = serviceImpl.getMetricsSnapshot();
      expect(srvSnap.grpcUnavailableCount).toBeGreaterThanOrEqual(2);
      expect(srvSnap.postgres40001Retries).toBe(0);
    } finally {
      client.close();
      await server.stop();
    }

    // 11. Legacy unpartitioned mode compatibility
    const legSvc = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: false,
    });
    const legSnap = legSvc.getMetricsSnapshot();
    expect(legSnap.postgres40001Retries).toBe(0);
    expect(legSnap.postgres55P03Retries).toBe(0);
    expect(legSnap.postgres40P01Retries).toBe(0);
    expect(legSnap.grpcUnavailableCount).toBe(0);
    expect(legSnap.grpcDeadlineExceededCount).toBe(0);
  });
});
