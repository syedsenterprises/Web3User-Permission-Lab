/**
 * Web3User BLK-03 Stage 5I.26C (Candidate 1)
 * In-Process Terminal-Fencing Single-Flight Tests.
 */

import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import pg from "pg";
import { PostgresWitnessStore } from "../../src/witness/postgres-store.js";
import { GrpcWitnessServiceImpl } from "../../src/witness/grpc-service.js";
import { LocalEd25519WitnessSigner } from "../../src/witness/signing.js";

const PG_URL =
  process.env.DATABASE_URL ||
  `postgres://${process.env.PGUSER || "postgres"}:${process.env.PGPASSWORD || "postgres"}@${process.env.PGHOST || "127.0.0.1"}:${process.env.PGPORT || 5432}/postgres`;

async function createIsolatedSchemaPool(tag: string): Promise<{ pool: pg.Pool; cleanup: () => Promise<void> }> {
  const schemaName = `p26c_${tag}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminPool = new pg.Pool({ connectionString: PG_URL, max: 2 });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  const pool = new pg.Pool({
    connectionString: PG_URL,
    max: 15,
    options: `-c search_path=${schemaName},public`,
  });
  const store = new PostgresWitnessStore({ pool, epochId: "p26c-bootstrap" });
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

describe("BLK-03 Stage 5I.26C (Candidate 1): In-Process Fencing Single-Flight", () => {
  let iso: { pool: pg.Pool; cleanup: () => Promise<void> };

  beforeEach(async () => {
    iso = await createIsolatedSchemaPool("sf");
  });

  afterEach(async () => {
    await iso?.cleanup();
  });

  async function seedStalledOutbox(epochId: string, seq: number, gen = 1) {
    const ticketId = randomUUID();
    const authId = `auth-${ticketId}`;
    await iso.pool.query(
      `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, partition_key, state)
       VALUES ($1, $2, 1700000000, $3, 'ACTIVE')
       ON CONFLICT (epoch_id) DO NOTHING`,
      [epochId, seq + Math.floor(Math.random() * 100000), `pol-${epochId}`],
    );
    await iso.pool.query(
      `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, created_at_seconds, updated_at_seconds)
       VALUES ($1, $2, $3, 'COMMITTING_SIGNING_PENDING', 'sha256:${"a".repeat(64)}', 1800000000, 1700000000, 1700000000)`,
      [ticketId, authId, epochId],
    );
    await iso.pool.query(
      `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds)
       VALUES ($1, $2, $3, $4, 'p26c', 'PENDING', $5, 'w1', 1, 'fp', 1700000000, 1700000000)`,
      [randomUUID(), ticketId, epochId, seq, gen],
    );
    return ticketId;
  }

  it("Coalesces identical in-flight fencing requests, isolates different keys, cleans up on success & rejection, and preserves DB CAS", async () => {
    const signer = new LocalEd25519WitnessSigner("p26c-signer");
    const serviceImpl = new GrpcWitnessServiceImpl({
      pool: iso.pool,
      signer,
      enablePolicyPartitioning: true,
      enableFencingSingleFlight: true,
    });

    const epA = `ep-a-${randomUUID().slice(0, 8)}`;
    const epB = `ep-b-${randomUUID().slice(0, 8)}`;
    const tA1 = await seedStalledOutbox(epA, 1, 1);
    const tA2 = await seedStalledOutbox(epA, 2, 1);
    const tB1 = await seedStalledOutbox(epB, 1, 1);

    // 1. 4 simultaneous identical calls coalesce to 1 DB tx (3 coalesced)
    const res4 = await Promise.all([
      serviceImpl.executeTerminalFencing(epA, "1", 1, tA1, "caller-1"),
      serviceImpl.executeTerminalFencing(epA, "1", 1, tA1, "caller-2"),
      serviceImpl.executeTerminalFencing(epA, "1", 1, tA1, "caller-3"),
      serviceImpl.executeTerminalFencing(epA, "1", 1, tA1, "caller-4"),
    ]);
    expect(res4).toEqual([true, true, true, true]);
    expect((serviceImpl as any).inFlightFencing.size).toBe(0);
    let snap = serviceImpl.getMetricsSnapshot();
    expect(snap.fencing.coalesced).toBe(3);
    expect(snap.fencing.outcomes.committed).toBe(1);

    // 2. Completed result is NOT cached indefinitely: sequential repeat runs a fresh DB tx (returns false / alreadyTerminal)
    const repeat = await serviceImpl.executeTerminalFencing(epA, "1", 1, tA1, "repeat");
    expect(repeat).toBe(false);
    expect((serviceImpl as any).inFlightFencing.size).toBe(0);

    // 3. Different sequence, different epoch, different generation do NOT coalesce
    const [rA2, rB1, rGen2] = await Promise.all([
      serviceImpl.executeTerminalFencing(epA, "2", 1, tA2, "diff-seq"),
      serviceImpl.executeTerminalFencing(epB, "1", 1, tB1, "diff-ep"),
      serviceImpl.executeTerminalFencing(epA, "2", 2, tA2, "diff-gen"),
    ]);
    expect(rA2).toBe(true);
    expect(rB1).toBe(true);
    expect(rGen2).toBe(false);
    expect((serviceImpl as any).inFlightFencing.size).toBe(0);

    // 4. Deterministic rejection cleanup & retryability
    const origInternal = (serviceImpl as any).executeTerminalFencingInternal.bind(serviceImpl);
    (serviceImpl as any).executeTerminalFencingInternal = async () => {
      throw new Error("SIMULATED_INTERNAL_REJECTION");
    };
    await expect(serviceImpl.executeTerminalFencing(epB, "99", 1, "t99", "rej")).rejects.toThrow(
      "SIMULATED_INTERNAL_REJECTION",
    );
    expect((serviceImpl as any).inFlightFencing.size).toBe(0);
    (serviceImpl as any).executeTerminalFencingInternal = origInternal;
    // Retry after rejection executes normally
    const afterRej = await serviceImpl.executeTerminalFencing(epB, "99", 1, "t99", "retry-ok");
    expect(afterRej).toBe(false);
    expect((serviceImpl as any).inFlightFencing.size).toBe(0);

    // 5. Committed ticket cannot be fenced (multi-process CAS)
    const svc2 = new GrpcWitnessServiceImpl({ pool: iso.pool, signer, enablePolicyPartitioning: true, enableFencingSingleFlight: true });
    const commTicket = randomUUID();
    await iso.pool.query(
      `INSERT INTO witness_tickets (ticket_id, authorization_id, epoch_id, state, binding_digest, sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds)
       VALUES ($1, $2, $3, 'COMMITTED', 'sha256:${"b".repeat(64)}', 5, 1800000000, 1700000000, 1700000000)`,
      [commTicket, `auth-${commTicket}`, epA],
    );
    await iso.pool.query(
      `INSERT INTO witness_signing_outbox (intent_id, ticket_id, epoch_id, sequence_number, preimage, status, fencing_generation, owner_worker_id, lease_expires_at_seconds, request_fingerprint, created_at_seconds, updated_at_seconds)
       VALUES ($1, $2, $3, 5, 'p26c', 'COMPLETED', 1, 'w1', 1, 'fp', 1700000000, 1700000000)`,
      [randomUUID(), commTicket, epA],
    );
    expect(await svc2.executeTerminalFencing(epA, "5", 1, commTicket, "multi-proc")).toBe(false);
    expect(svc2.getMetricsSnapshot().fencing.outcomes.alreadyTerminal).toBe(1);
  });
});
