/**
 * Web3User Permission Lab - Milestone 13-D: PostgreSQL 16 Witness Storage Foundation
 *
 * Implements the relational persistence engine, ACID transaction management, SERIALIZABLE
 * isolation, deterministic row locking (FOR UPDATE NOWAIT), SQLSTATE exception routing,
 * and security invariants for Milestone 13-D Remote Durable Witness.
 *
 * MANDATORY SECURITY INVARIANTS:
 * 1. Global authorization ID uniqueness across all pods, all epochs, and all time.
 * 2. Per-epoch monotonic sequence uniqueness (witness_sequence_seq).
 * 3. Permanent sequence gaps; failed outbox intents retain sequences permanently.
 * 4. Non-negative budget balances (current_amount >= 0, held_amount >= 0).
 * 5. Cumulative budget ceiling enforcement (current_amount + held_amount <= max_limit).
 * 6. Zero duplicate sequence, receipt, or budget commitments during retries.
 * 7. Complete transaction rollback before retrying serialization failures or lock contention.
 * 8. Idempotency collisions verify immutable request identity and payload.
 * 9. Immutable receipts (enforced via database trigger) and append-only audit log.
 * 10. Fail-closed on ambiguous outcomes; zero automatic refunds on commit timeouts.
 *
 * GENESIS / BOOTSTRAP FRESHNESS BEACON INVARIANT (M13-D Phase 3 Interface Foundation):
 * In Phase 3, the external DynamoDB Freshness Beacon maintains:
 *   (epoch_height, epoch_certificate_hash, sequence_floor, receipt_chain_hash)
 * Genesis bootstrap invariant:
 *   - At cluster genesis (bootstrap), epoch_height = 1, sequence_floor = 1,
 *     receipt_chain_hash = SHA256("GENESIS:" || epoch_id).
 *   - Any subsequent epoch transition write requires prior-state 4-tuple fencing:
 *     evaluating (epoch_height = expected_prior_height AND epoch_certificate_hash = expected_prior_cert_hash
 *     AND sequence_floor = expected_prior_floor AND receipt_chain_hash = expected_prior_chain_hash
 *     AND new_height = expected_prior_height + 1).
 *   - D1 establishes the relational foundation ensuring that all committed sequences
 *     and receipts in PostgreSQL map directly to these 4-tuple beacon invariants.
 */

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg, { type PoolClient, type PoolConfig } from "pg";
import type { BudgetWindowType } from "../policy.js";
import type {
  WitnessTicketState,
  WitnessReservationRequest,
  WitnessReservationResult,
  WitnessCommitRequest,
  WitnessCommitResult,
  WitnessReleaseRequest,
  WitnessReleaseResult,
  WitnessReconcileRequest,
  WitnessReconcileResult,
  SignedWitnessReceipt,
  WitnessSyncStatus,
  MonotonicWitnessAdapter,
} from "../monotonic-witness.js";

import {
  ManagedPgPoolLifecycle,
  type PoolErrorCallback,
  type PoolHealthStatus,
} from "./pg-pool-lifecycle.js";

const { Pool } = pg;

// ============================================================================
// SQLSTATE Error Codes
// ============================================================================

export const PG_SQLSTATE = {
  UNIQUE_VIOLATION: "23505",
  SERIALIZATION_FAILURE: "40001",
  DEADLOCK_DETECTED: "40P01",
  LOCK_NOT_AVAILABLE: "55P03",
} as const;

export const ORDERED_BLK05_MIGRATIONS: readonly string[] = [
  "004_d3_consensus_persistence.sql",
  "005_blk02_revocation_registry.sql",
  "006_blk03_partition_epochs.sql",
  "007_blk05_policy_and_accumulators.sql",
  "008_blk05_durable_signing_evidence.sql",
  "009_blk05_recovery_fences_and_quarantine.sql",
  "010_blk05_etcd_cluster_identity.sql",
  "011_blk05_etcd_recovery_intents.sql",
  "012_blk05_recovery_execution_locks.sql",
  "013_blk05_op_auth_and_operator_revocations.sql",
  "014_blk05_gate_b_recovery_fencing.sql",
  "015_blk05_stage2_etcd_ownership_binding.sql",
];

export const BLK05_BASELINE_MIGRATION = "000_schema_baseline.sql";

export type Blk05MigrationFaultStage = "during_migration" | "before_commit" | "after_commit";

export type Blk05MigrationFaultHook = (
  stage: Blk05MigrationFaultStage,
  migrationName: string,
  client: PoolClient,
) => Promise<void> | void;

export function stripSqlComments(sql: string, options?: { readonly maskQuotedLiterals?: boolean }): string {
  const maskLiterals = options?.maskQuotedLiterals ?? false;
  let out = "";
  let i = 0;
  let inSingleQuote = false;
  let dollarTag: string | null = null;
  let blockDepth = 0;

  while (i < sql.length) {
    if (blockDepth > 0) {
      if (sql[i] === "/" && sql[i + 1] === "*") {
        blockDepth++;
        i += 2;
      } else if (sql[i] === "*" && sql[i + 1] === "/") {
        blockDepth--;
        i += 2;
        if (blockDepth === 0) out += " ";
      } else {
        if (sql[i] === "\n") out += "\n";
        i++;
      }
      continue;
    }

    if (inSingleQuote) {
      if (sql[i] === "'" && sql[i + 1] === "'") {
        if (!maskLiterals) out += "''";
        i += 2;
        continue;
      }
      if (sql[i] === "'") {
        inSingleQuote = false;
        out += maskLiterals ? "' '" : "'";
        i++;
        continue;
      }
      if (!maskLiterals) out += sql[i];
      i++;
      continue;
    }

    // Comments still apply inside $tag$...$tag$ function bodies outside '...' strings
    if (sql[i] === "-" && sql[i + 1] === "-") {
      while (i < sql.length && sql[i] !== "\n") {
        i++;
      }
      continue;
    }
    if (sql[i] === "/" && sql[i + 1] === "*") {
      blockDepth = 1;
      i += 2;
      continue;
    }

    if (dollarTag !== null) {
      if (sql.startsWith(dollarTag, i)) {
        if (!maskLiterals) out += dollarTag;
        else out += "$$";
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      if (sql[i] === "'") {
        inSingleQuote = true;
        if (!maskLiterals) out += "'";
        i++;
        continue;
      }
      if (!maskLiterals) out += sql[i];
      i++;
      continue;
    }

    if (sql[i] === "'") {
      inSingleQuote = true;
      if (!maskLiterals) out += "'";
      i++;
      continue;
    }

    if (sql[i] === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (m) {
        dollarTag = m[0];
        out += maskLiterals ? "$$ " : dollarTag;
        i += dollarTag.length;
        continue;
      }
    }

    out += sql[i];
    i++;
  }
  return out;
}

function stripDollarQuotedAndLiterals(sqlNoComments: string): string {
  let out = "";
  let i = 0;
  let inSingle = false;
  let dollarTag: string | null = null;
  while (i < sqlNoComments.length) {
    if (inSingle) {
      if (sqlNoComments[i] === "'" && sqlNoComments[i + 1] === "'") {
        i += 2;
        continue;
      }
      if (sqlNoComments[i] === "'") {
        inSingle = false;
        out += "' '";
      }
      i++;
      continue;
    }
    if (dollarTag !== null) {
      if (sqlNoComments.startsWith(dollarTag, i)) {
        out += "$$";
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      i++;
      continue;
    }
    if (sqlNoComments[i] === "'") {
      inSingle = true;
      i++;
      continue;
    }
    if (sqlNoComments[i] === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sqlNoComments.slice(i));
      if (m) {
        dollarTag = m[0];
        out += "$$";
        i += dollarTag.length;
        continue;
      }
    }
    out += sqlNoComments[i];
    i++;
  }
  return out;
}

export function analyzeMigrationSql(
  sql: string,
  migrationName: string,
): {
  readonly transactional: boolean;
  readonly innerSql: string;
} {
  const noComments = stripSqlComments(sql).trim();
  const topLevel = stripDollarQuotedAndLiterals(noComments);

  const nonTxPattern =
    /\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY|DROP\s+INDEX\s+CONCURRENTLY|REINDEX\s+(?:TABLE|INDEX|SCHEMA|DATABASE|SYSTEM)\s+CONCURRENTLY|VACUUM|CLUSTER|ALTER\s+SYSTEM)\b/i;
  if (nonTxPattern.test(topLevel)) {
    if (/^\s*BEGIN(?:\s+TRANSACTION)?\s*;/i.test(noComments) || /\bCOMMIT\s*;/i.test(topLevel)) {
      throw new WitnessStorageError(
        `Non-transactional migration '${migrationName}' must not contain BEGIN/COMMIT transaction wrappers`,
        "SCHEMA_MIGRATION_INVALID_FORMAT",
      );
    }
    return { transactional: false, innerSql: noComments };
  }

  const beginMatch = /^BEGIN(?:\s+TRANSACTION)?\s*;/i.exec(noComments);
  const commitMatch = /;\s*COMMIT\s*;\s*$/i.exec(noComments);
  if (!beginMatch || !commitMatch) {
    return { transactional: false, innerSql: noComments };
  }

  const innerSql = noComments
    .slice(beginMatch[0].length, commitMatch.index + 1)
    .trim();
  const innerTopLevel = stripDollarQuotedAndLiterals(innerSql);
  if (/\b(?:BEGIN(?:\s+TRANSACTION)?|COMMIT|ROLLBACK)\b\s*;/i.test(innerTopLevel)) {
    throw new WitnessStorageError(
      `Transactional migration '${migrationName}' contains nested transaction control statements`,
      "SCHEMA_MIGRATION_INVALID_FORMAT",
    );
  }
  return { transactional: true, innerSql };
}

export async function executeOrderedMigrationStep(
  client: PoolClient,
  params: {
    readonly name: string;
    readonly sql: string;
    readonly appliedAtSeconds: number;
    readonly faultHook?: Blk05MigrationFaultHook;
    readonly inspectCatalogAmbiguity?: () => Promise<string | null>;
  },
): Promise<void> {
  const { name, sql, appliedAtSeconds, faultHook, inspectCatalogAmbiguity } = params;
  const plan = analyzeMigrationSql(sql, name);

  if (plan.transactional) {
    await client.query("BEGIN");
    try {
      if (plan.innerSql.length > 0) {
        await client.query(plan.innerSql);
      }
      if (faultHook) {
        await faultHook("during_migration", name, client);
      }
      await client.query(
        `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds)
         VALUES ($1, $2)`,
        [name, appliedAtSeconds],
      );
      if (faultHook) {
        await faultHook("before_commit", name, client);
      }
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    }
    if (faultHook) {
      await faultHook("after_commit", name, client);
    }
    return;
  }

  // Non-transactional DDL (e.g. CREATE INDEX CONCURRENTLY):
  // Refuse blind re-execution if invalid indexes or catalog markers already exist.
  const invalidIdxRes = await client.query<{ index_name: string }>(
    `SELECT idx.relname AS index_name
     FROM pg_index i
     JOIN pg_class idx ON idx.oid = i.indexrelid
     JOIN pg_class tbl ON tbl.oid = i.indrelid
     JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
     WHERE ns.nspname = current_schema()
       AND (NOT i.indisvalid OR NOT i.indisready)`,
  );
  if (invalidIdxRes.rows.length > 0) {
    throw new WitnessStorageError(
      `Invalid/incomplete index(es) present in schema before non-transactional migration '${name}': ${invalidIdxRes.rows.map((r) => r.index_name).join(", ")}`,
      "SCHEMA_MIGRATION_AMBIGUOUS_STATE",
    );
  }
  if (inspectCatalogAmbiguity) {
    const marker = await inspectCatalogAmbiguity();
    if (marker) {
      throw new WitnessStorageError(
        `Committed catalog artifact '${marker}' already exists for unrecorded migration '${name}'; refusing blind rerun`,
        "SCHEMA_MIGRATION_AMBIGUOUS_STATE",
      );
    }
  }

  try {
    if (plan.innerSql.length > 0) {
      await client.query(plan.innerSql);
    }
    if (faultHook) {
      await faultHook("during_migration", name, client);
    }
  } catch (err) {
    throw new WitnessStorageError(
      `Non-transactional migration '${name}' failed partway leaving potentially partial DDL (${err instanceof Error ? err.message : String(err)}); inspect and repair schema manually before resuming`,
      "SCHEMA_MIGRATION_AMBIGUOUS_STATE",
      err,
    );
  }

  const postInvalidIdx = await client.query<{ index_name: string }>(
    `SELECT idx.relname AS index_name
     FROM pg_index i
     JOIN pg_class idx ON idx.oid = i.indexrelid
     JOIN pg_class tbl ON tbl.oid = i.indrelid
     JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
     WHERE ns.nspname = current_schema()
       AND (NOT i.indisvalid OR NOT i.indisready)`,
  );
  if (postInvalidIdx.rows.length > 0) {
    throw new WitnessStorageError(
      `Non-transactional migration '${name}' produced invalid index(es): ${postInvalidIdx.rows.map((r) => r.index_name).join(", ")}`,
      "SCHEMA_MIGRATION_AMBIGUOUS_STATE",
    );
  }

  await client.query(
    `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds)
     VALUES ($1, $2)`,
    [name, appliedAtSeconds],
  );
  if (faultHook) {
    await faultHook("after_commit", name, client);
  }
}

// ============================================================================
// Custom Witness Error Types
// ============================================================================

export class WitnessStorageError extends Error {
  constructor(message: string, readonly code?: string, readonly originalError?: unknown) {
    super(message);
    this.name = "WitnessStorageError";
  }
}

export class WitnessConflictError extends WitnessStorageError {
  constructor(message: string, originalError?: unknown) {
    super(message, PG_SQLSTATE.UNIQUE_VIOLATION, originalError);
    this.name = "WitnessConflictError";
  }
}

export class WitnessUnavailableError extends WitnessStorageError {
  constructor(message: string, originalError?: unknown) {
    super(message, PG_SQLSTATE.SERIALIZATION_FAILURE, originalError);
    this.name = "WitnessUnavailableError";
  }
}

export class WitnessDeadlockError extends WitnessStorageError {
  constructor(message: string, originalError?: unknown) {
    super(message, PG_SQLSTATE.DEADLOCK_DETECTED, originalError);
    this.name = "WitnessDeadlockError";
  }
}

export class WitnessContentionError extends WitnessStorageError {
  constructor(message: string, originalError?: unknown) {
    super(message, PG_SQLSTATE.LOCK_NOT_AVAILABLE, originalError);
    this.name = "WitnessContentionError";
  }
}

export class InvalidWitnessStateTransitionError extends WitnessStorageError {
  constructor(message: string) {
    super(message, "INVALID_STATE_TRANSITION");
    this.name = "InvalidWitnessStateTransitionError";
  }
}

// ============================================================================
// Record Types
// ============================================================================

export interface WitnessTicketRecord {
  readonly ticketId: string;
  readonly authorizationId: string;
  readonly epochId: string;
  readonly state: WitnessTicketState | "COMMITTING_SIGNING_PENDING" | "QUARANTINED_BLOCKED" | "RELEASED_AFTER_AUDIT";
  readonly bindingDigest: string;
  readonly sequenceNumber: string | null;
  readonly expiresAtSeconds: number;
  readonly createdAtSeconds: number;
  readonly updatedAtSeconds: number;
  readonly idempotencyKey: string | null;
}

export interface WitnessAccumulatorRecord {
  readonly windowId: string;
  readonly windowType: string;
  readonly windowStart: number;
  readonly currentAmount: string;
  readonly heldAmount: string;
  readonly maxLimit: string;
}

export interface WitnessOutboxRecord {
  readonly intentId: string;
  readonly ticketId: string;
  readonly epochId: string;
  readonly sequenceNumber: string;
  readonly preimage: string;
  readonly status: "PENDING" | "SIGNING" | "COMPLETED" | "FAILED";
  readonly retryCount: number;
  readonly lastError: string | null;
  readonly createdAtSeconds: number;
  readonly updatedAtSeconds: number;
}

export interface WitnessReceiptRecord {
  readonly ticketId: string;
  readonly authorizationId: string;
  readonly epochId: string;
  readonly sequenceNumber: string;
  readonly witnessTimestampSeconds: number;
  readonly bindingDigest: string;
  readonly signature: Uint8Array;
  readonly receiptJson: string;
  readonly receiptChainHash: string;
}

export interface WitnessSequenceGapRecord {
  readonly epochId: string;
  readonly sequenceNumber: string;
  readonly gapReason: string;
  readonly ticketId: string | null;
  readonly detectedAtSeconds: number;
  readonly details: Record<string, unknown> | null;
}

export interface SequenceGapReconciliationResult {
  readonly epochId: string;
  readonly sequenceCeiling: string;
  readonly totalReceipts: number;
  readonly totalOutbox: number;
  readonly existingAccountedGaps: number;
  readonly newlyDiscoveredGaps: string[];
}

export interface Phase1CommitResult {
  readonly success: boolean;
  readonly ticketId: string;
  readonly sequenceNumber: string;
  readonly intentId: string;
  readonly epochId: string;
  readonly preimage: string;
  readonly alreadyCommitted?: boolean;
}

export interface Phase3CommitResult {
  readonly success: boolean;
  readonly ticketId: string;
  readonly sequenceNumber: string;
  readonly receipt: SignedWitnessReceipt;
}

// ============================================================================
// Helper Utilities
// ============================================================================

function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ============================================================================
// PostgresWitnessStore Class
// ============================================================================

export interface PostgresWitnessStoreOptions {
  readonly pool?: pg.Pool;
  readonly poolConfig?: PoolConfig;
  readonly epochId?: string;
  readonly actorId?: string;
  readonly defaultLeaseTtlSeconds?: number;
  readonly onPoolError?: PoolErrorCallback;
}

export class PostgresWitnessStore implements MonotonicWitnessAdapter {
  readonly name = "PostgresWitnessStore";
  readonly isTestOnlyMock = false;

  private readonly pool: pg.Pool;
  private readonly ownPool: boolean;
  private readonly poolLifecycle: ManagedPgPoolLifecycle;
  private closePromise: Promise<void> | null = null;
  private readonly epochId: string;
  private readonly actorId: string;
  private readonly defaultLeaseTtlSeconds: number;

  constructor(options: PostgresWitnessStoreOptions = {}) {
    if (options.pool) {
      this.pool = options.pool;
      this.ownPool = false;
    } else {
      const config: PoolConfig = options.poolConfig || {
        host: process.env.PGHOST || "127.0.0.1",
        port: Number(process.env.PGPORT || 5432),
        user: process.env.PGUSER || "postgres",
        password: process.env.PGPASSWORD || "postgres",
        database: process.env.PGDATABASE || "web3user_witness_test",
        max: 20,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 5000,
      };
      this.pool = new Pool(config);
      this.ownPool = true;
    }

    this.poolLifecycle = new ManagedPgPoolLifecycle({
      component: "PostgresWitnessStore",
      pool: this.pool,
      ownPool: this.ownPool,
      onPoolError: options.onPoolError,
    });

    this.epochId = options.epochId || "epoch-001";
    this.actorId = options.actorId || `pod-${randomBytes(4).toString("hex")}`;
    this.defaultLeaseTtlSeconds = options.defaultLeaseTtlSeconds || 300;
  }

  // ==========================================================================
  // Schema Initialization & Cleanup
  // ==========================================================================

  private async acquireSchemaInitSessionLock(client: PoolClient): Promise<string> {
    // Keyspace separation: 'PR' (0x5052) + 48-bit SHA-256 of 'w3u:blk05:schema-init:v1:' || current_schema()
    // Disjoint from 'RE' (0x5245) cluster recovery lock and 2-arg compaction advisory locks.
    const lockRes = await client.query<{ k: string }>(
      `WITH lock_key AS (
         SELECT ('x5052' || encode(substr(sha256(convert_to('w3u:blk05:schema-init:v1:' || current_schema(), 'UTF8')), 1, 6), 'hex'))::bit(64)::bigint AS k
       )
       SELECT k::TEXT AS k, pg_advisory_lock(k) FROM lock_key`,
    );
    const lockKey = lockRes.rows[0]?.k;
    if (!lockKey) {
      throw new WitnessStorageError("Failed to compute schema provisioning advisory lock key", "SCHEMA_INIT_LOCK_FAILED");
    }
    return lockKey;
  }

  private async inspectMigrationCatalogMarker(
    client: PoolClient,
    migrationName: string,
  ): Promise<string | null> {
    // Only check catalog objects NOT already pre-declared in baseline schema.sql.
    const markerChecks: Readonly<
      Record<
        string,
        | { kind: "table"; name: string }
        | { kind: "column"; table: string; column: string }
        | { kind: "trigger"; table: string; trigger: string }
      >
    > = {
      "004_d3_consensus_persistence.sql": { kind: "table", name: "witness_snapshots" },
      "007_blk05_policy_and_accumulators.sql": { kind: "table", name: "witness_policies" },
      "011_blk05_etcd_recovery_intents.sql": {
        kind: "trigger",
        table: "witness_etcd_recovery_intents",
        trigger: "trg_witness_etcd_recovery_intents_transition",
      },
      "012_blk05_recovery_execution_locks.sql": {
        kind: "trigger",
        table: "witness_recovery_execution_locks",
        trigger: "trg_witness_recovery_execution_locks_monotonic",
      },
      "013_blk05_op_auth_and_operator_revocations.sql": {
        kind: "table",
        name: "witness_operator_revocation_state",
      },
      "014_blk05_gate_b_recovery_fencing.sql": {
        kind: "column",
        table: "witness_recovery_execution_locks",
        column: "lock_mode",
      },
      "015_blk05_stage2_etcd_ownership_binding.sql": {
        kind: "table",
        name: "witness_recovery_provenance_reattestations",
      },
    };
    const spec = markerChecks[migrationName];
    if (!spec) return null;
    if (spec.kind === "table") {
      const r = await client.query<{ reg: string | null }>(
        `SELECT to_regclass(format('%I.%I', current_schema(), $1::TEXT))::TEXT AS reg`,
        [spec.name],
      );
      return r.rows[0]?.reg ? `table ${spec.name}` : null;
    }
    if (spec.kind === "trigger") {
      const r = await client.query<{ present: number }>(
        `SELECT 1 AS present
         FROM pg_trigger t
         JOIN pg_class cls ON cls.oid = t.tgrelid
         JOIN pg_namespace ns ON ns.oid = cls.relnamespace
         WHERE ns.nspname = current_schema()
           AND cls.relname = $1
           AND t.tgname = $2
           AND NOT t.tgisinternal
         LIMIT 1`,
        [spec.table, spec.trigger],
      );
      return (r.rowCount ?? 0) > 0 ? `trigger ${spec.table}.${spec.trigger}` : null;
    }
    const r = await client.query<{ present: number }>(
      `SELECT 1 AS present
       FROM information_schema.columns
       WHERE table_schema = current_schema()
         AND table_name = $1
         AND column_name = $2
       LIMIT 1`,
      [spec.table, spec.column],
    );
    return (r.rowCount ?? 0) > 0 ? `column ${spec.table}.${spec.column}` : null;
  }

  private async validateBlk05MigrationHistory(
    client: PoolClient,
    options: { readonly allowPartialPrefix: boolean },
  ): Promise<{
    readonly failures: string[];
    readonly appliedSet: Set<string>;
    readonly firstMissingName: string | null;
    readonly maxTimestampSeconds: number;
  }> {
    const failures: string[] = [];
    const expectedAll = new Set<string>([BLK05_BASELINE_MIGRATION, ...ORDERED_BLK05_MIGRATIONS]);

    const migRows = await client.query<{ migration_name: string; applied_at_seconds: string }>(
      `SELECT migration_name, applied_at_seconds::TEXT FROM witness_schema_migrations`,
    );
    const migMap = new Map<string, bigint>();
    for (const mr of migRows.rows) {
      const name = String(mr.migration_name);
      if (migMap.has(name)) {
        failures.push(`witness_schema_migrations contains duplicate entry '${name}'`);
        continue;
      }
      if (!expectedAll.has(name)) {
        failures.push(`witness_schema_migrations contains unknown migration '${name}'`);
        continue;
      }
      const ts = BigInt(String(mr.applied_at_seconds));
      if (ts < 0n) {
        failures.push(`witness_schema_migrations invalid negative timestamp for '${name}'`);
      }
      migMap.set(name, ts);
    }

    const appliedSet = new Set(migMap.keys());
    const baselineTs = migMap.get(BLK05_BASELINE_MIGRATION);
    if (baselineTs === undefined) {
      failures.push(`witness_schema_migrations missing '${BLK05_BASELINE_MIGRATION}'`);
    }

    let seenMissing = false;
    let firstMissingName: string | null = null;
    let prevName = BLK05_BASELINE_MIGRATION;
    let prevTs: bigint | undefined = baselineTs;
    let maxTimestampSeconds = baselineTs !== undefined ? Number(baselineTs) : 0;

    for (const reqMig of ORDERED_BLK05_MIGRATIONS) {
      const ts = migMap.get(reqMig);
      if (ts === undefined) {
        if (!seenMissing) {
          seenMissing = true;
          firstMissingName = reqMig;
        }
        if (!options.allowPartialPrefix) {
          failures.push(`witness_schema_migrations missing '${reqMig}'`);
        }
      } else {
        if (seenMissing) {
          failures.push(
            `out-of-order migration history: '${reqMig}' is recorded while predecessor '${firstMissingName}' is missing`,
          );
        }
        if (prevTs !== undefined && ts < prevTs) {
          failures.push(
            `out-of-order migration timestamp: '${reqMig}' (${ts}) precedes '${prevName}' (${prevTs})`,
          );
        }
        prevName = reqMig;
        prevTs = ts;
        if (Number(ts) > maxTimestampSeconds) {
          maxTimestampSeconds = Number(ts);
        }
      }
    }

    return { failures, appliedSet, firstMissingName, maxTimestampSeconds };
  }

  async initializeSchema(options?: {
    readonly blk05Complete?: boolean;
    readonly allowProvisioningResume?: boolean;
    readonly requireMigrationHistory?: boolean;
    readonly _testFaultHook?: Blk05MigrationFaultHook;
  }): Promise<void> {
    const __dirname = dirname(fileURLToPath(import.meta.url));
    const schemaPath = join(__dirname, "schema.sql");
    const ddl = readFileSync(schemaPath, "utf8");
    const baselineName = BLK05_BASELINE_MIGRATION;

    const loadOrderedMigrations = () => {
      const migrationsDir = join(__dirname, "migrations");
      return ORDERED_BLK05_MIGRATIONS.map((name) => {
        const p = join(migrationsDir, name);
        if (!existsSync(p)) {
          throw new WitnessStorageError(
            `Required BLK-05 migration file missing at '${p}'`,
            "MIGRATION_FILE_MISSING",
          );
        }
        return { name, sql: readFileSync(p, "utf8") };
      });
    };

    const client = await this.pool.connect();
    let schemaInitLockKey: string | null = null;
    let releaseDestroy = false;
    try {
      schemaInitLockKey = await this.acquireSchemaInitSessionLock(client);

      const stateCheckRes = await client.query<{
        base_tbl: string | null;
        mig_tbl: string | null;
      }>(
        `SELECT
           to_regclass(format('%I.witness_epochs', current_schema())) AS base_tbl,
           to_regclass(format('%I.witness_schema_migrations', current_schema())) AS mig_tbl`,
      );
      const hasExistingBase = stateCheckRes.rows[0]?.base_tbl !== null;
      const hasMigrationsTbl = stateCheckRes.rows[0]?.mig_tbl !== null;

      if (options?.blk05Complete) {
        const requireMigrationHistory = options.requireMigrationHistory ?? true;
        if (!requireMigrationHistory) {
          throw new WitnessStorageError(
            "BLK-05 / Gate B initialization requires migration history tracking (requireMigrationHistory cannot be disabled)",
            "SCHEMA_MIGRATION_REQUIRED",
          );
        }

        if (!hasExistingBase) {
          if (hasMigrationsTbl) {
            throw new WitnessStorageError(
              `Schema '${await this.getCurrentSchemaName(client)}' has witness_schema_migrations without witness_epochs baseline; failing closed`,
              "SCHEMA_MIGRATION_REQUIRED",
            );
          }

          const migrationDdls = loadOrderedMigrations();
          let lastTs = Math.floor(Date.now() / 1000);

          await client.query("BEGIN");
          try {
            await client.query(ddl);
            await client.query(
              `CREATE TABLE IF NOT EXISTS witness_schema_migrations (
                 migration_name VARCHAR(128) PRIMARY KEY,
                 applied_at_seconds BIGINT NOT NULL CHECK (applied_at_seconds >= 0)
               )`,
            );
            await client.query(
              `INSERT INTO witness_schema_migrations (migration_name, applied_at_seconds)
               VALUES ($1, $2)`,
              [baselineName, lastTs],
            );
            if (options._testFaultHook) {
              await options._testFaultHook("before_commit", baselineName, client);
            }
            await client.query("COMMIT");
          } catch (err) {
            await client.query("ROLLBACK").catch(() => {});
            throw err;
          }
          if (options._testFaultHook) {
            await options._testFaultHook("after_commit", baselineName, client);
          }

          for (const mig of migrationDdls) {
            lastTs = Math.max(lastTs, Math.floor(Date.now() / 1000));
            await executeOrderedMigrationStep(client, {
              name: mig.name,
              sql: mig.sql,
              appliedAtSeconds: lastTs,
              faultHook: options._testFaultHook,
              inspectCatalogAmbiguity: () => this.inspectMigrationCatalogMarker(client, mig.name),
            });
          }

          await this.verifyBlk05GateBSchema(client, { requireMigrationHistory: true });
          return;
        }

        if (hasMigrationsTbl && options.allowProvisioningResume === true) {
          const hist = await this.validateBlk05MigrationHistory(client, { allowPartialPrefix: true });
          if (hist.failures.length > 0) {
            const hasOutOfOrder = hist.failures.some((f) => f.includes("out-of-order"));
            throw new WitnessStorageError(
              `Invalid migration history in '${await this.getCurrentSchemaName(client)}': ${hist.failures.join("; ")}`,
              hasOutOfOrder ? "SCHEMA_MIGRATION_OUT_OF_ORDER" : "SCHEMA_MIGRATION_REQUIRED",
            );
          }

          if (hist.firstMissingName !== null) {
            // Inspect unrecorded suffix before resuming so split-commit or manual half-applied DDL fails closed.
            for (const migName of ORDERED_BLK05_MIGRATIONS) {
              if (hist.appliedSet.has(migName)) continue;
              const marker = await this.inspectMigrationCatalogMarker(client, migName);
              if (marker) {
                throw new WitnessStorageError(
                  `Schema '${await this.getCurrentSchemaName(client)}' has committed artifact '${marker}' for unrecorded migration '${migName}'; refusing to rerun ambiguously partially initialized schema`,
                  "SCHEMA_MIGRATION_AMBIGUOUS_STATE",
                );
              }
            }

            const migrationDdls = loadOrderedMigrations();
            let lastTs = Math.max(hist.maxTimestampSeconds, Math.floor(Date.now() / 1000));
            for (const mig of migrationDdls) {
              if (hist.appliedSet.has(mig.name)) {
                continue;
              }
              lastTs = Math.max(lastTs, Math.floor(Date.now() / 1000));
              await executeOrderedMigrationStep(client, {
                name: mig.name,
                sql: mig.sql,
                appliedAtSeconds: lastTs,
                faultHook: options._testFaultHook,
                inspectCatalogAmbiguity: () => this.inspectMigrationCatalogMarker(client, mig.name),
              });
            }
          }

          await this.verifyBlk05GateBSchema(client, { requireMigrationHistory: true });
          return;
        }

        // Existing DB or non-resumable startup (e.g. daemon): never auto-migrate; strictly verify Gate B schema & history.
        await this.verifyBlk05GateBSchema(client, { requireMigrationHistory: true });
        return;
      }

      if (hasExistingBase) {
        // Avoid re-applying baseline schema.sql over an already-initialized or upgraded Gate B DB.
        return;
      }
      await client.query("BEGIN");
      try {
        await client.query(ddl);
        await client.query("COMMIT");
      } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        throw err;
      }
    } finally {
      if (schemaInitLockKey !== null) {
        try {
          await client.query(`SELECT pg_advisory_unlock($1::BIGINT)`, [schemaInitLockKey]);
        } catch {
          releaseDestroy = true;
        }
      }
      client.release(releaseDestroy);
    }
  }

  async initializeBlk05Schema(options?: {
    readonly allowProvisioningResume?: boolean;
    readonly _testFaultHook?: Blk05MigrationFaultHook;
  }): Promise<void> {
    await this.initializeSchema({
      blk05Complete: true,
      allowProvisioningResume: options?.allowProvisioningResume ?? true,
      requireMigrationHistory: true,
      _testFaultHook: options?._testFaultHook,
    });
  }

  async verifyBlk05GateBSchema(
    existingClient?: PoolClient,
    options?: { readonly requireMigrationHistory?: boolean },
  ): Promise<void> {
    if (options?.requireMigrationHistory === false) {
      throw new WitnessStorageError(
        "Gate B schema verification requires migration history validation (requireMigrationHistory cannot be disabled)",
        "SCHEMA_MIGRATION_REQUIRED",
      );
    }
    const client = existingClient ?? (await this.pool.connect());
    try {
      const schemaName = await this.getCurrentSchemaName(client);
      const failures: string[] = [];

      const requiredTables = [
        "witness_epochs",
        "witness_tickets",
        "witness_accumulators",
        "witness_signing_outbox",
        "witness_receipts",
        "witness_audit_log",
        "witness_sequence_gaps",
        "witness_consensus_log",
        "witness_raft_state",
        "witness_snapshots",
        "witness_snapshot_leases",
        "witness_revocation_state",
        "witness_revoked_certificates",
        "witness_policies",
        "witness_accumulator_migration_map",
        "witness_trusted_keys",
        "witness_quarantine_records",
        "witness_etcd_recovery_intents",
        "witness_recovery_execution_locks",
        "witness_operator_revocation_state",
        "witness_operator_key_revocations",
        "witness_recovery_op_auth_consumptions",
        "witness_recovery_lock_pg_events",
        "witness_recovery_attempt_events",
        "witness_recovery_provenance_reattestations",
        "witness_schema_migrations",
      ] as const;

      const tblRes = await client.query<{ tbl: string; reg: string | null }>(
        `SELECT t AS tbl, to_regclass(format('%I.%I', current_schema(), t))::TEXT AS reg
         FROM unnest($1::TEXT[]) AS t`,
        [[...requiredTables]],
      );
      let hasMigTable = true;
      for (const r of tblRes.rows) {
        if (!r.reg) {
          failures.push(`missing table '${r.tbl}'`);
          if (r.tbl === "witness_schema_migrations") {
            hasMigTable = false;
          }
        }
      }

      if (hasMigTable) {
        const hist = await this.validateBlk05MigrationHistory(client, { allowPartialPrefix: false });
        failures.push(...hist.failures);
      }

      // Check required columns and nullability invariants in current_schema()
      const requiredColumns: ReadonlyArray<{ table: string; column: string; expectedNullable?: "YES" | "NO" }> = [
        { table: "witness_consensus_log", column: "canonicalization_version" },
        { table: "witness_consensus_log", column: "sub_index" },
        { table: "witness_raft_state", column: "last_applied_etcd_revision" },
        { table: "witness_raft_state", column: "last_applied_sub_index" },
        { table: "witness_raft_state", column: "last_consecutive_persisted_index" },
        { table: "witness_raft_state", column: "last_snapshot_index" },
        { table: "witness_raft_state", column: "last_snapshot_hash" },
        { table: "witness_raft_state", column: "etcd_cluster_id" },
        { table: "witness_epochs", column: "partition_key" },
        { table: "witness_epochs", column: "cluster_id", expectedNullable: "YES" },
        { table: "witness_accumulators", column: "cluster_id", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "policy_id", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "policy_revision", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "quarantined_amount", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "recovery_fenced", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "recovery_hold_until_seconds", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "operator_reconciled", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "quarantine_detail_status", expectedNullable: "NO" },
        { table: "witness_accumulators", column: "recovery_fence_intent_id", expectedNullable: "YES" },
        { table: "witness_accumulators", column: "recovery_fence_hold_anchor_seconds", expectedNullable: "YES" },
        { table: "witness_signing_outbox", column: "signature_hex" },
        { table: "witness_signing_outbox", column: "signer_key_id" },
        { table: "witness_signing_outbox", column: "signer_public_key_hex" },
        { table: "witness_signing_outbox", column: "signing_generation" },
        { table: "witness_quarantine_records", column: "app_log_index", expectedNullable: "YES" },
        { table: "witness_recovery_execution_locks", column: "lock_mode", expectedNullable: "NO" },
        { table: "witness_recovery_execution_locks", column: "proposal_digest", expectedNullable: "YES" },
        { table: "witness_recovery_execution_locks", column: "etcd_generation", expectedNullable: "YES" },
        { table: "witness_recovery_execution_locks", column: "active_op_auth_digest", expectedNullable: "YES" },
        { table: "witness_recovery_execution_locks", column: "max_etcd_generation_seen", expectedNullable: "NO" },
        { table: "witness_recovery_execution_locks", column: "etcd_lease_id", expectedNullable: "YES" },
        { table: "witness_recovery_execution_locks", column: "etcd_lease_ttl_seconds", expectedNullable: "YES" },
        { table: "witness_recovery_execution_locks", column: "etcd_lease_granted_at_seconds", expectedNullable: "YES" },
        { table: "witness_recovery_execution_locks", column: "pg_lease_window_seconds", expectedNullable: "YES" },
        { table: "witness_recovery_op_auth_consumptions", column: "etcd_lease_id", expectedNullable: "YES" },
        { table: "witness_recovery_op_auth_consumptions", column: "op_auth_signature_hex", expectedNullable: "YES" },
        { table: "witness_recovery_op_auth_consumptions", column: "verifier_session_user", expectedNullable: "YES" },
        { table: "witness_recovery_op_auth_consumptions", column: "revocation_revision_checked", expectedNullable: "YES" },
        { table: "witness_recovery_op_auth_consumptions", column: "max_execution_deadline_seconds", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "approver_expires_at_seconds", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "provenance_hold_reason", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "provenance_hold_from_status", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "provenance_held_at_seconds", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "hold_entered_version", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "supersedes_intent_id", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "supersession_operator_id", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "supersession_key_fingerprint", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "supersession_signature_hex", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "supersession_reason", expectedNullable: "YES" },
        { table: "witness_etcd_recovery_intents", column: "superseded_at_seconds", expectedNullable: "YES" },
      ];
      const colRes = await client.query<{ table_name: string; column_name: string; is_nullable: string }>(
        `SELECT table_name, column_name, is_nullable
         FROM information_schema.columns
         WHERE table_schema = current_schema()
           AND table_name = ANY($1::TEXT[])`,
        [[...new Set(requiredColumns.map((c) => c.table))]],
      );
      const colMap = new Map<string, string>();
      for (const r of colRes.rows) {
        colMap.set(`${r.table_name}.${r.column_name}`, String(r.is_nullable));
      }
      for (const rc of requiredColumns) {
        const key = `${rc.table}.${rc.column}`;
        const actualNullable = colMap.get(key);
        if (actualNullable === undefined) {
          failures.push(`missing column '${key}'`);
        } else if (rc.expectedNullable && actualNullable !== rc.expectedNullable) {
          failures.push(`column '${key}' expected is_nullable='${rc.expectedNullable}', got '${actualNullable}'`);
        }
      }

      // Check required indexes, validity, columns, and partial unique predicates in current_schema()
      const idxRes = await client.query<{
        table_name: string;
        index_name: string;
        indisunique: boolean;
        indisvalid: boolean;
        indisready: boolean;
        index_def: string;
        pred_def: string | null;
      }>(
        `SELECT tbl.relname AS table_name,
                idx.relname AS index_name,
                i.indisunique,
                i.indisvalid,
                i.indisready,
                pg_get_indexdef(idx.oid) AS index_def,
                pg_get_expr(i.indpred, i.indrelid) AS pred_def
         FROM pg_index i
         JOIN pg_class idx ON idx.oid = i.indexrelid
         JOIN pg_class tbl ON tbl.oid = i.indrelid
         JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
         WHERE ns.nspname = current_schema()
           AND idx.relname IN (
             'uq_quarantine_epoch_log',
             'uq_witness_etcd_recovery_active_cluster',
             'uq_witness_intents_supersedes',
             'uq_attempt_events_idempotency'
           )`,
      );
      const idxMap = new Map(idxRes.rows.map((r) => [r.index_name, r]));
      const qIdx = idxMap.get("uq_quarantine_epoch_log");
      if (
        !qIdx ||
        qIdx.table_name !== "witness_quarantine_records" ||
        !qIdx.indisunique ||
        !qIdx.indisvalid ||
        !qIdx.indisready ||
        !/\(\s*cluster_id\s*,\s*epoch_id\s*,\s*app_log_index\s*\)/i.test(qIdx.index_def) ||
        !/^\(?\s*app_log_index\s+IS\s+NOT\s+NULL\s*\)?$/i.test((qIdx.pred_def ?? "").trim())
      ) {
        failures.push("missing or invalid partial unique index 'uq_quarantine_epoch_log'");
      }
      const actIntentIdx = idxMap.get("uq_witness_etcd_recovery_active_cluster");
      const expectedActiveStatuses = [
        "PROPOSED",
        "APPROVED",
        "ETCD_SEEDED",
        "PG_PROJECTED",
        "CHECKPOINT_ADVANCED",
        "PROVENANCE_HOLD",
      ];
      const actualPred = actIntentIdx?.pred_def ?? "";
      const extractedLiterals = [...actualPred.matchAll(/'([^']+)'/g)].map((m) => m[1]);
      const statusSetMatches =
        extractedLiterals.length === expectedActiveStatuses.length &&
        expectedActiveStatuses.every((s) => extractedLiterals.includes(s)) &&
        new Set(extractedLiterals).size === expectedActiveStatuses.length;
      if (
        !actIntentIdx ||
        actIntentIdx.table_name !== "witness_etcd_recovery_intents" ||
        !actIntentIdx.indisunique ||
        !actIntentIdx.indisvalid ||
        !actIntentIdx.indisready ||
        !/\(\s*cluster_id\s*\)/i.test(actIntentIdx.index_def) ||
        !/\bstatus\b/i.test(actualPred) ||
        !statusSetMatches
      ) {
        failures.push("missing or invalid partial unique index 'uq_witness_etcd_recovery_active_cluster'");
      }
      const supIdx = idxMap.get("uq_witness_intents_supersedes");
      if (
        !supIdx ||
        supIdx.table_name !== "witness_etcd_recovery_intents" ||
        !supIdx.indisunique ||
        !supIdx.indisvalid ||
        !supIdx.indisready ||
        !/\(\s*supersedes_intent_id\s*\)/i.test(supIdx.index_def) ||
        !/^\(?\s*supersedes_intent_id\s+IS\s+NOT\s+NULL\s*\)?$/i.test((supIdx.pred_def ?? "").trim())
      ) {
        failures.push("missing or invalid partial unique index 'uq_witness_intents_supersedes'");
      }
      const attIdemIdx = idxMap.get("uq_attempt_events_idempotency");
      if (
        !attIdemIdx ||
        attIdemIdx.table_name !== "witness_recovery_attempt_events" ||
        !attIdemIdx.indisunique ||
        !attIdemIdx.indisvalid ||
        !attIdemIdx.indisready ||
        !/\(\s*cluster_id\s*,\s*idempotency_key\s*\)/i.test(attIdemIdx.index_def) ||
        !/^\(?\s*idempotency_key\s+IS\s+NOT\s+NULL\s*\)?$/i.test((attIdemIdx.pred_def ?? "").trim())
      ) {
        failures.push("missing or invalid partial unique index 'uq_attempt_events_idempotency'");
      }

      // Check pure canonical hex64 CSV helper function in current_schema()
      const fnCsvRes = await client.query<{
        provolatile: string;
        proisstrict: boolean;
        public_exec: boolean;
      }>(
        `SELECT p.provolatile::TEXT AS provolatile,
                p.proisstrict,
                has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec
         FROM pg_proc p
         JOIN pg_namespace ns ON ns.oid = p.pronamespace
         WHERE ns.nspname = current_schema()
           AND p.proname = 'witness_is_canonical_hex64_csv'
           AND pg_get_function_identity_arguments(p.oid) = 'p_csv text'`,
      );
      if (
        fnCsvRes.rows.length !== 1 ||
        fnCsvRes.rows[0].provolatile !== "i" ||
        !fnCsvRes.rows[0].proisstrict ||
        fnCsvRes.rows[0].public_exec
      ) {
        failures.push("missing or invalid immutable helper function 'witness_is_canonical_hex64_csv(text)'");
      }

      // Check required validated constraints & key definition clauses
      const expectedConstraints: ReadonlyArray<{
        table: string;
        name: string;
        requiredTokens: readonly string[];
      }> = [
        { table: "witness_accumulators", name: "witness_accumulators_pkey", requiredTokens: ["PRIMARY KEY", "window_id"] },
        { table: "witness_accumulators", name: "chk_positive_amounts", requiredTokens: ["current_amount >=", "held_amount >=", "quarantined_amount >=", "0"] },
        { table: "witness_accumulators", name: "chk_budget_limit", requiredTokens: ["current_amount + held_amount", "max_limit"] },
        { table: "witness_accumulators", name: "uq_witness_accumulators_canonical", requiredTokens: ["cluster_id", "policy_id", "window_type", "window_start"] },
        { table: "witness_accumulators", name: "chk_quarantined_within_current", requiredTokens: ["quarantined_amount", "current_amount"] },
        { table: "witness_accumulators", name: "chk_acc_recovery_hold_nonneg", requiredTokens: ["recovery_hold_until_seconds >=", "0"] },
        { table: "witness_accumulators", name: "chk_acc_quarantine_detail_status", requiredTokens: ["COMPLETE", "PARTIAL_UNKNOWN_PRE_SNAPSHOT"] },
        { table: "witness_accumulators", name: "chk_acc_fence_intent_nonempty", requiredTokens: ["recovery_fence_intent_id"] },
        { table: "witness_accumulators", name: "chk_acc_fence_anchor_nonneg", requiredTokens: ["recovery_fence_hold_anchor_seconds"] },
        { table: "witness_policies", name: "witness_policies_pkey", requiredTokens: ["PRIMARY KEY", "cluster_id", "policy_id", "revision"] },
        { table: "witness_trusted_keys", name: "witness_trusted_keys_pkey", requiredTokens: ["PRIMARY KEY", "cluster_id", "epoch_id", "witness_id"] },
        { table: "witness_trusted_keys", name: "chk_trusted_key_pubkey_hex", requiredTokens: ["public_key_hex", "[0-9a-fA-F]{64}"] },
        { table: "witness_trusted_keys", name: "chk_trusted_key_fingerprint_hex", requiredTokens: ["key_fingerprint", "[0-9a-fA-F]{64}"] },
        { table: "witness_trusted_keys", name: "chk_trusted_key_bootstrap_digest_hex", requiredTokens: ["bootstrap_trust_digest", "[0-9a-fA-F]{64}"] },
        { table: "witness_trusted_keys", name: "chk_trusted_key_nonempty", requiredTokens: ["cluster_id", "epoch_id", "witness_id"] },
        { table: "witness_signing_outbox", name: "chk_outbox_signing_evidence_tuple", requiredTokens: ["signature_hex", "signer_key_id", "signing_generation"] },
        { table: "witness_raft_state", name: "chk_raft_state_etcd_cluster_id", requiredTokens: ["etcd_cluster_id"] },
        { table: "witness_quarantine_records", name: "witness_quarantine_records_pkey", requiredTokens: ["PRIMARY KEY", "ticket_id"] },
        { table: "witness_quarantine_records", name: "chk_quarantine_nonempty", requiredTokens: ["ticket_id", "cluster_id", "quarantine_reason"] },
        { table: "witness_quarantine_records", name: "chk_quarantine_entry_hash_hex", requiredTokens: ["consensus_entry_hash", "[0-9a-f]{64}"] },
        { table: "witness_quarantine_records", name: "chk_quarantine_chain_hash_hex", requiredTokens: ["post_application_chain_head_hash", "[0-9a-f]{64}"] },
        { table: "witness_quarantine_records", name: "chk_quarantine_evidence_status", requiredTokens: ["COMMITTED_VIA_ARCHIVE", "RELEASED_AFTER_AUDIT"] },
        { table: "witness_quarantine_records", name: "chk_quarantine_log_idx_pos", requiredTokens: ["app_log_index", "ARCHIVED_RECEIPT_RECONCILED", "COMMITTED_VIA_ARCHIVE"] },
        { table: "witness_epochs", name: "chk_epochs_cluster_id_nonempty", requiredTokens: ["cluster_id"] },
        { table: "witness_etcd_recovery_intents", name: "witness_etcd_recovery_intents_pkey", requiredTokens: ["PRIMARY KEY", "intent_id"] },
        { table: "witness_etcd_recovery_intents", name: "fk_reseed_supersedes_intent", requiredTokens: ["FOREIGN KEY", "supersedes_intent_id", "witness_etcd_recovery_intents"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_status", requiredTokens: ["PROPOSED", "APPROVED", "ETCD_SEEDED", "PG_PROJECTED", "CHECKPOINT_ADVANCED", "PROVENANCE_HOLD", "SUPERSEDED_FORWARD_RECOVERY", "COMPLETED", "ABORTED"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_two_person_operator", requiredTokens: ["approver_operator_id", "proposer_operator_id"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_two_person_fingerprint", requiredTokens: ["approver_key_fingerprint", "proposer_key_fingerprint"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_approval_state", requiredTokens: ["approval_digest", "approver_expires_at_seconds"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_etcd_seeded_evidence", requiredTokens: ["etcd_seeded_evidence", "PROVENANCE_HOLD", "SUPERSEDED_FORWARD_RECOVERY"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_pg_projected_evidence", requiredTokens: ["pg_projected_evidence", "PROVENANCE_HOLD", "SUPERSEDED_FORWARD_RECOVERY"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_checkpoint_evidence", requiredTokens: ["checkpoint_advanced_evidence", "PROVENANCE_HOLD", "SUPERSEDED_FORWARD_RECOVERY"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_provenance_hold_fields", requiredTokens: ["PROVENANCE_HOLD", "provenance_hold_from_status", "hold_entered_version"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_supersession_fields", requiredTokens: ["SUPERSEDED_FORWARD_RECOVERY", "supersession_operator_id", "supersession_key_fingerprint", "supersession_signature_hex", "supersession_reason", "superseded_at_seconds"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_supersedes_self", requiredTokens: ["supersedes_intent_id", "intent_id"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_completed_evidence", requiredTokens: ["terminal_audit_digest"] },
        { table: "witness_etcd_recovery_intents", name: "chk_reseed_aborted_evidence", requiredTokens: ["abort_signature_hex"] },
        { table: "witness_recovery_execution_locks", name: "witness_recovery_execution_locks_pkey", requiredTokens: ["PRIMARY KEY", "cluster_id"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_nonempty_ids", requiredTokens: ["cluster_id", "lock_id"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_monotonic_pos", requiredTokens: ["fencing_token", "lease_version"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_state_consistency", requiredTokens: ["owner_id", "expires_at_seconds", "released_at_seconds"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_mode", requiredTokens: ["LEGACY", "RECOVERY_V2"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_generation_range", requiredTokens: ["etcd_generation", "9223372036854775807"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_max_gen_range", requiredTokens: ["max_etcd_generation_seen", "9223372036854775807"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_v2_binding", requiredTokens: ["RECOVERY_V2", "proposal_digest", "etcd_generation", "active_op_auth_digest"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_015_lease_id_nonempty", requiredTokens: ["etcd_lease_id"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_015_lease_ttl_pos", requiredTokens: ["etcd_lease_ttl_seconds"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_015_lease_granted_nonneg", requiredTokens: ["etcd_lease_granted_at_seconds"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_015_pg_window_pos", requiredTokens: ["pg_lease_window_seconds"] },
        { table: "witness_recovery_execution_locks", name: "chk_rec_lock_015_lease_bundle", requiredTokens: ["RECOVERY_V2", "etcd_lease_id", "etcd_lease_ttl_seconds", "etcd_lease_granted_at_seconds", "pg_lease_window_seconds"] },
        { table: "witness_operator_revocation_state", name: "witness_operator_revocation_state_pkey", requiredTokens: ["PRIMARY KEY", "id"] },
        { table: "witness_operator_revocation_state", name: "chk_op_rev_state_singleton", requiredTokens: ["id = 1"] },
        { table: "witness_operator_key_revocations", name: "witness_operator_key_revocations_pkey", requiredTokens: ["PRIMARY KEY", "key_fingerprint"] },
        { table: "witness_operator_key_revocations", name: "uq_op_key_revocations_revision", requiredTokens: ["revocation_revision"] },
        { table: "witness_operator_key_revocations", name: "chk_op_key_rev_fp_hex", requiredTokens: ["key_fingerprint", "[0-9a-f]{64}"] },
        { table: "witness_recovery_op_auth_consumptions", name: "witness_recovery_op_auth_consumptions_pkey", requiredTokens: ["PRIMARY KEY", "op_auth_digest"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_schema_v2", requiredTokens: ["schema_version = 2"] },
        { table: "witness_recovery_op_auth_consumptions", name: "uq_op_auth_cons_intent_gen", requiredTokens: ["cluster_id", "intent_id", "etcd_generation"] },
        { table: "witness_recovery_op_auth_consumptions", name: "uq_op_auth_cons_intent_token", requiredTokens: ["cluster_id", "intent_id", "fencing_token"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_etcd_gen_int63", requiredTokens: ["etcd_generation", "9223372036854775807"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_015_lease_nonempty", requiredTokens: ["etcd_lease_id"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_015_sig_hex", requiredTokens: ["op_auth_signature_hex", "[0-9a-f]{128}"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_015_verifier_nonempty", requiredTokens: ["verifier_session_user"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_015_rev_nonneg", requiredTokens: ["revocation_revision_checked"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_015_exec_deadline", requiredTokens: ["max_execution_deadline_seconds", "consumed_at_seconds"] },
        { table: "witness_recovery_op_auth_consumptions", name: "chk_op_auth_cons_015_stage2_bundle", requiredTokens: ["etcd_lease_id", "op_auth_signature_hex", "verifier_session_user", "revocation_revision_checked", "max_execution_deadline_seconds"] },
        { table: "witness_recovery_lock_pg_events", name: "witness_recovery_lock_pg_events_pkey", requiredTokens: ["PRIMARY KEY", "event_id"] },
        { table: "witness_recovery_lock_pg_events", name: "chk_rec_lock_pg_events_type", requiredTokens: ["PG_LOCK_INITIALIZED_RELEASED", "PG_LOCK_ACQUIRED", "PG_LOCK_RELEASED", "PG_LOCK_SUPERSEDED", "PG_LOCK_RENEWED", "PG_AUTH_BOUND", "PG_LOCK_METADATA_UPDATED"] },
        { table: "witness_recovery_lock_pg_events", name: "chk_rec_lock_pg_events_mode", requiredTokens: ["LEGACY", "RECOVERY_V2"] },
        { table: "witness_recovery_lock_pg_events", name: "chk_rec_lock_pg_events_trust", requiredTokens: ["PG_LOCK_ROW_WITH_CALLER_CLAIMS"] },
        { table: "witness_recovery_lock_pg_events", name: "chk_rec_lock_pg_events_owner", requiredTokens: ["PG_LOCK_INITIALIZED_RELEASED", "owner_id", "intent_id"] },
        { table: "witness_recovery_lock_pg_events", name: "chk_rec_lock_pg_events_hex", requiredTokens: ["proposal_digest", "active_op_auth_digest"] },
        { table: "witness_recovery_lock_pg_events", name: "chk_rec_lock_pg_events_bounds", requiredTokens: ["fencing_token", "lease_version", "claimed_etcd_generation"] },
        { table: "witness_recovery_lock_pg_events", name: "uq_rec_lock_pg_events_ver", requiredTokens: ["UNIQUE", "cluster_id", "fencing_token", "lease_version", "event_type"] },
        { table: "witness_recovery_attempt_events", name: "witness_recovery_attempt_events_pkey", requiredTokens: ["PRIMARY KEY", "attempt_event_id"] },
        { table: "witness_recovery_attempt_events", name: "fk_attempt_events_intent", requiredTokens: ["FOREIGN KEY", "intent_id", "witness_etcd_recovery_intents"] },
        { table: "witness_recovery_attempt_events", name: "fk_attempt_events_supersedes_ambiguous", requiredTokens: ["FOREIGN KEY", "supersedes_ambiguous_event_id", "witness_recovery_attempt_events"] },
        { table: "witness_recovery_attempt_events", name: "chk_attempt_events_nonempty", requiredTokens: ["cluster_id", "intent_id", "event_type"] },
        { table: "witness_recovery_attempt_events", name: "chk_attempt_events_hex", requiredTokens: ["proposal_digest", "[0-9a-f]{64}"] },
        { table: "witness_recovery_attempt_events", name: "chk_attempt_events_bounds", requiredTokens: ["attempt_generation", "9223372036854775807"] },
        { table: "witness_recovery_attempt_events", name: "chk_attempt_events_classification", requiredTokens: ["PG_FACT", "UNVERIFIED_WORKER_REPORT", "AMBIGUOUS_EXTERNAL_OUTCOME", "INDEPENDENTLY_RECONCILED"] },
        { table: "witness_recovery_attempt_events", name: "chk_attempt_events_supersedes", requiredTokens: ["supersedes_ambiguous_event_id", "INDEPENDENTLY_RECONCILED"] },
        { table: "witness_recovery_provenance_reattestations", name: "witness_recovery_provenance_reattestations_pkey", requiredTokens: ["PRIMARY KEY", "intent_id", "hold_intent_version", "attestation_slot"] },
        { table: "witness_recovery_provenance_reattestations", name: "fk_reattest_intent", requiredTokens: ["FOREIGN KEY", "intent_id", "witness_etcd_recovery_intents"] },
        { table: "witness_recovery_provenance_reattestations", name: "uq_reattest_digest", requiredTokens: ["UNIQUE", "canonical_payload_digest"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_schema_v1", requiredTokens: ["schema_version = 1"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_slot", requiredTokens: ["attestation_slot"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_hold_version", requiredTokens: ["hold_intent_version >=", "2"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_hold_status", requiredTokens: ["ETCD_SEEDED", "PG_PROJECTED", "CHECKPOINT_ADVANCED"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_epochs", requiredTokens: ["source_epoch_height", "target_epoch_height"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_etcd_bounds", requiredTokens: ["etcd_anchor_key", "/web3user/clusters/", "/cursor-anchor"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_nonempty", requiredTokens: ["intent_id", "cluster_id", "operator_id"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_hex", requiredTokens: ["canonical_payload_digest", "signature_hex", "operator_key_fingerprint"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_revoked_fp_csv", requiredTokens: ["witness_is_canonical_hex64_csv", "revoked_fingerprints_canonical"] },
        { table: "witness_recovery_provenance_reattestations", name: "chk_reattest_timestamps", requiredTokens: ["revocation_revision_checked", "expires_at_seconds", "attested_at_seconds"] },
        { table: "witness_schema_migrations", name: "witness_schema_migrations_pkey", requiredTokens: ["PRIMARY KEY", "migration_name"] },
      ];
      const conRes = await client.query<{
        table_name: string;
        conname: string;
        convalidated: boolean;
        condef: string;
      }>(
        `SELECT cls.relname AS table_name,
                c.conname,
                c.convalidated,
                pg_get_constraintdef(c.oid) AS condef
         FROM pg_constraint c
         JOIN pg_class cls ON cls.oid = c.conrelid
         JOIN pg_namespace ns ON ns.oid = cls.relnamespace
         WHERE ns.nspname = current_schema()
           AND cls.relname = ANY($1::TEXT[])`,
        [[...new Set(expectedConstraints.map((c) => c.table))]],
      );
      const conMap = new Map(conRes.rows.map((r) => [`${r.table_name}.${r.conname}`, r]));
      for (const ec of expectedConstraints) {
        const key = `${ec.table}.${ec.name}`;
        const found = conMap.get(key);
        if (!found || !found.convalidated) {
          failures.push(`missing or unvalidated constraint '${key}'`);
          continue;
        }
        for (const token of ec.requiredTokens) {
          if (!found.condef.includes(token)) {
            failures.push(`constraint '${key}' definition missing '${token}'`);
            break;
          }
        }
      }

      // Check required triggers, enabled status, timing/events, and trigger function enforcement logic
      const expectedTriggers: ReadonlyArray<{
        table: string;
        name: string;
        requiredTriggerTokens: readonly string[];
        requiredFnTokens: readonly string[];
      }> = [
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_no_delete",
          requiredTriggerTokens: ["BEFORE DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "cannot be deleted"],
        },
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_monotonic",
          requiredTriggerTokens: ["BEFORE UPDATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "fencing_token", "lease_version"],
        },
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_insert_gate_b",
          requiredTriggerTokens: ["BEFORE INSERT"],
          requiredFnTokens: ["witness_acquire_cluster_recovery_sync_lock", "RAISE EXCEPTION", "max_etcd_generation_seen", "active_op_auth_digest"],
        },
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_z_gate_b",
          requiredTriggerTokens: ["BEFORE UPDATE"],
          requiredFnTokens: ["witness_acquire_cluster_recovery_sync_lock", "RAISE EXCEPTION", "max_etcd_generation_seen", "LEGACY"],
        },
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_insert_z_stage2_dormant",
          requiredTriggerTokens: ["BEFORE INSERT"],
          requiredFnTokens: ["RAISE EXCEPTION", "STAGE2_VERIFIER_BOUNDARY_REQUIRED", "etcd_lease_id"],
        },
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_zz_stage2_dormant",
          requiredTriggerTokens: ["BEFORE UPDATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "STAGE2_VERIFIER_BOUNDARY_REQUIRED", "etcd_lease_id"],
        },
        {
          table: "witness_recovery_execution_locks",
          name: "trg_witness_recovery_execution_locks_z_pg_events",
          requiredTriggerTokens: ["AFTER INSERT OR UPDATE"],
          requiredFnTokens: ["PG_LOCK_INITIALIZED_RELEASED", "PG_AUTH_BOUND", "PG_LOCK_METADATA_UPDATED", "witness_recovery_lock_pg_events"],
        },
        {
          table: "witness_etcd_recovery_intents",
          name: "trg_witness_etcd_recovery_intents_insert_stage2_dormant",
          requiredTriggerTokens: ["BEFORE INSERT"],
          requiredFnTokens: ["RAISE EXCEPTION", "STAGE2_VERIFIER_BOUNDARY_REQUIRED", "PROVENANCE_HOLD", "SUPERSEDED_FORWARD_RECOVERY"],
        },
        {
          table: "witness_etcd_recovery_intents",
          name: "trg_witness_etcd_recovery_intents_no_delete",
          requiredTriggerTokens: ["BEFORE DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "cannot be deleted"],
        },
        {
          table: "witness_etcd_recovery_intents",
          name: "trg_witness_etcd_recovery_intents_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_etcd_recovery_intents",
          name: "trg_witness_etcd_recovery_intents_transition",
          requiredTriggerTokens: ["BEFORE UPDATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "PG_PROJECTED", "CHECKPOINT_ADVANCED", "PROVENANCE_HOLD", "SUPERSEDED_FORWARD_RECOVERY", "STAGE2_VERIFIER_BOUNDARY_REQUIRED"],
        },
        {
          table: "witness_etcd_recovery_intents",
          name: "trg_witness_etcd_recovery_intents_z_evidence_immutable",
          requiredTriggerTokens: ["BEFORE UPDATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "etcd_seeded_evidence", "pg_projected_evidence", "checkpoint_advanced_evidence"],
        },
        {
          table: "witness_accumulators",
          name: "trg_witness_accumulators_fence_monotonic",
          requiredTriggerTokens: ["BEFORE UPDATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "operator_reconciled", "recovery_fence_intent_id", "recovery_hold_until_seconds", "PARTIAL_UNKNOWN_PRE_SNAPSHOT"],
        },
        {
          table: "witness_policies",
          name: "trg_witness_policies_immutable",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "witness_policies", "immutable"],
        },
        {
          table: "witness_policies",
          name: "trg_witness_policies_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_trusted_keys",
          name: "trg_witness_trusted_keys_immutable",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "witness_trusted_keys", "immutable"],
        },
        {
          table: "witness_trusted_keys",
          name: "trg_witness_trusted_keys_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_quarantine_records",
          name: "trg_witness_quarantine_records_monotonic",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "COMMITTED_VIA_ARCHIVE", "RELEASED_AFTER_AUDIT"],
        },
        {
          table: "witness_quarantine_records",
          name: "trg_witness_quarantine_records_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_operator_revocation_state",
          name: "trg_witness_op_rev_state_no_delete",
          requiredTriggerTokens: ["BEFORE DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "cannot be deleted"],
        },
        {
          table: "witness_operator_revocation_state",
          name: "trg_witness_op_rev_state_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_operator_key_revocations",
          name: "trg_witness_op_key_revocations_immutable",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "append-only"],
        },
        {
          table: "witness_operator_key_revocations",
          name: "trg_witness_op_key_revocations_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_recovery_op_auth_consumptions",
          name: "trg_witness_op_auth_cons_stage2_dormant",
          requiredTriggerTokens: ["BEFORE INSERT"],
          requiredFnTokens: ["RAISE EXCEPTION", "STAGE2_VERIFIER_BOUNDARY_REQUIRED", "op_auth_signature_hex"],
        },
        {
          table: "witness_recovery_op_auth_consumptions",
          name: "trg_witness_op_auth_cons_immutable",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "append-only"],
        },
        {
          table: "witness_recovery_op_auth_consumptions",
          name: "trg_witness_op_auth_cons_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_recovery_lock_pg_events",
          name: "trg_witness_recovery_lock_pg_events_guard",
          requiredTriggerTokens: ["BEFORE INSERT"],
          requiredFnTokens: ["RAISE EXCEPTION", "pg_trigger_depth", "witness_recovery_execution_locks"],
        },
        {
          table: "witness_recovery_lock_pg_events",
          name: "trg_witness_recovery_lock_pg_events_immutable",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "append-only"],
        },
        {
          table: "witness_recovery_lock_pg_events",
          name: "trg_witness_recovery_lock_pg_events_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_recovery_attempt_events",
          name: "trg_witness_attempt_events_stage2_dormant",
          requiredTriggerTokens: ["BEFORE INSERT"],
          requiredFnTokens: ["RAISE EXCEPTION", "STAGE2_VERIFIER_BOUNDARY_REQUIRED"],
        },
        {
          table: "witness_recovery_attempt_events",
          name: "trg_witness_attempt_events_immutable",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "append-only"],
        },
        {
          table: "witness_recovery_attempt_events",
          name: "trg_witness_attempt_events_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
        {
          table: "witness_recovery_provenance_reattestations",
          name: "trg_witness_prov_reattest_dormant_gate",
          requiredTriggerTokens: ["BEFORE INSERT"],
          requiredFnTokens: ["RAISE EXCEPTION", "STAGE2_VERIFIER_BOUNDARY_REQUIRED"],
        },
        {
          table: "witness_recovery_provenance_reattestations",
          name: "trg_witness_prov_reattest_immutable",
          requiredTriggerTokens: ["BEFORE", "UPDATE", "DELETE"],
          requiredFnTokens: ["RAISE EXCEPTION", "append-only"],
        },
        {
          table: "witness_recovery_provenance_reattestations",
          name: "trg_witness_prov_reattest_no_truncate",
          requiredTriggerTokens: ["BEFORE TRUNCATE"],
          requiredFnTokens: ["RAISE EXCEPTION", "TRUNCATE is strictly prohibited"],
        },
      ];
      const trigRes = await client.query<{
        table_name: string;
        tgname: string;
        tgenabled: string;
        trig_def: string;
        fn_def: string;
      }>(
        `SELECT cls.relname AS table_name,
                t.tgname,
                t.tgenabled::TEXT AS tgenabled,
                pg_get_triggerdef(t.oid) AS trig_def,
                pg_get_functiondef(p.oid) AS fn_def
         FROM pg_trigger t
         JOIN pg_class cls ON cls.oid = t.tgrelid
         JOIN pg_namespace ns ON ns.oid = cls.relnamespace
         JOIN pg_proc p ON p.oid = t.tgfoid
         WHERE ns.nspname = current_schema()
           AND NOT t.tgisinternal
           AND cls.relname = ANY($1::TEXT[])`,
        [[...new Set(expectedTriggers.map((t) => t.table))]],
      );
      const trigMap = new Map(trigRes.rows.map((r) => [`${r.table_name}.${r.tgname}`, r]));
      for (const et of expectedTriggers) {
        const key = `${et.table}.${et.name}`;
        const found = trigMap.get(key);
        if (!found) {
          failures.push(`missing trigger '${key}'`);
          continue;
        }
        if (found.tgenabled !== "O" && found.tgenabled !== "A") {
          failures.push(`trigger '${key}' has non-origin/non-always enabled state '${found.tgenabled}'`);
        }
        for (const tok of et.requiredTriggerTokens) {
          if (!found.trig_def.includes(tok)) {
            failures.push(`trigger '${key}' missing '${tok}' in trigger definition`);
          }
        }
        // Strip SQL comments so spoofed comment-only tokens in function bodies fail closed.
        const fnExecutable = stripSqlComments(found.fn_def).replace(/\s+/g, " ");
        for (const tok of et.requiredFnTokens) {
          if (!fnExecutable.includes(tok)) {
            failures.push(`trigger function for '${key}' missing executable invariant '${tok}'`);
          }
        }
      }

      if (failures.length > 0) {
        throw new WitnessStorageError(
          `Existing PostgreSQL schema in '${schemaName}' failed BLK-05 / Gate B verification (${failures.slice(0, 8).join("; ")}${failures.length > 8 ? `; +${failures.length - 8} more` : ""}). Run the ordered upgrade migration sequence (004 through 015, see docs/OPERATIONS.md Section 10) before starting in BLK-05/etcd-consensus mode.`,
          "SCHEMA_MIGRATION_REQUIRED",
        );
      }
    } finally {
      if (!existingClient) {
        client.release();
      }
    }
  }

  private async getCurrentSchemaName(client: PoolClient): Promise<string> {
    const r = await client.query(`SELECT current_schema() AS s`);
    return String(r.rows[0]?.s ?? "public");
  }

  // ==========================================================================
  // Epoch Management & Per-Epoch Sequence Model (F1)
  // ==========================================================================

  /**
   * Registers an epoch in witness_epochs and initializes its per-epoch monotonic sequence.
   * Invariant: Sequences restart at 1 under each new epoch (Strict Per-Epoch Monotonicity).
   */
  async registerEpoch(epochId: string, epochHeight: number, partitionKey?: string): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    const client = await this.pool.connect();
    try {
      await client.query(
        `INSERT INTO witness_epochs (epoch_id, epoch_height, created_at_seconds, partition_key)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (epoch_id) DO NOTHING`,
        [epochId, epochHeight, now, partitionKey ?? null],
      );
      await client.query(`SELECT get_or_create_epoch_sequence($1)`, [epochId]);
    } finally {
      client.release();
    }
  }

  getEpochSequenceName(epochId: string): string {
    return `witness_seq_${epochId.replace(/[^a-zA-Z0-9_]/g, "_")}`;
  }

  // ==========================================================================
  // Sequence Gap Accounting & Reconciliation (F2)
  // ==========================================================================

  /**
   * Records a burned sequence gap into witness_sequence_gaps.
   * Invariant: Gaps are permanently recorded and sequence numbers are NEVER reused.
   */
  async recordSequenceGap(
    epochId: string,
    sequenceNumber: string,
    gapReason: string,
    details?: Record<string, unknown>,
    ticketId?: string,
  ): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await this.pool.query(
      `INSERT INTO witness_sequence_gaps (epoch_id, sequence_number, gap_reason, ticket_id, detected_at_seconds, details)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (epoch_id, sequence_number) DO NOTHING`,
      [epochId, sequenceNumber, gapReason, ticketId || null, now, details ? JSON.stringify(details) : null],
    );
  }

  /**
   * Reconciles sequence continuity across an epoch by scanning up to the current sequence
   * generator ceiling. Identifies burned sequences resulting from transaction rollbacks or process
   * crashes and records them durable into witness_sequence_gaps.
   */
  async reconcileSequenceGaps(epochId: string): Promise<SequenceGapReconciliationResult> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED");

      // Coordinate with sequence allocations:
      // Lock the epoch row FOR UPDATE. This ensures that any in-flight commitTicket transactions
      // holding FOR SHARE on this epoch have completely committed or rolled back before reconciliation proceeds.
      // In READ COMMITTED, once the lock is acquired, all subsequent queries see committed rows from all
      // transactions that finished while waiting for the lock.
      // Furthermore, while this transaction holds FOR UPDATE, no new commitTicket can allocate a sequence
      // for this epoch, guaranteeing that an allocated sequence is never prematurely marked as a burned gap.
      await client.query(
        `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR UPDATE`,
        [epochId],
      );

      const seqNameRes = await client.query(`SELECT get_or_create_epoch_sequence($1) AS seq_name`, [epochId]);
      const seqName = seqNameRes.rows[0].seq_name;

      const seqState = await client.query(`SELECT last_value, is_called FROM ${seqName}`);
      const lastVal = BigInt(seqState.rows[0].last_value);
      const isCalled = seqState.rows[0].is_called;

      if (!isCalled) {
        await client.query("COMMIT");
        return {
          epochId,
          sequenceCeiling: "0",
          totalReceipts: 0,
          totalOutbox: 0,
          existingAccountedGaps: 0,
          newlyDiscoveredGaps: [],
        };
      }

      const receiptsRes = await client.query(
        `SELECT sequence_number FROM witness_receipts WHERE epoch_id = $1`,
        [epochId],
      );
      const receiptSeqs = new Set(receiptsRes.rows.map((r) => r.sequence_number.toString()));

      const outboxRes = await client.query(
        `SELECT sequence_number, status FROM witness_signing_outbox WHERE epoch_id = $1`,
        [epochId],
      );
      const outboxSeqs = new Set(outboxRes.rows.map((r) => r.sequence_number.toString()));

      const gapsRes = await client.query(
        `SELECT sequence_number FROM witness_sequence_gaps WHERE epoch_id = $1`,
        [epochId],
      );
      const existingGaps = new Set(gapsRes.rows.map((r) => r.sequence_number.toString()));

      const newlyDiscoveredGaps: string[] = [];
      const now = Math.floor(Date.now() / 1000);

      for (let s = 1n; s <= lastVal; s++) {
        const sStr = s.toString();
        if (!receiptSeqs.has(sStr) && !outboxSeqs.has(sStr) && !existingGaps.has(sStr)) {
          newlyDiscoveredGaps.push(sStr);
          await client.query(
            `INSERT INTO witness_sequence_gaps (epoch_id, sequence_number, gap_reason, ticket_id, detected_at_seconds, details)
             VALUES ($1, $2, 'TRANSACTION_ROLLBACK', NULL, $3, $4)
             ON CONFLICT (epoch_id, sequence_number) DO NOTHING`,
            [
              epochId,
              sStr,
              now,
              JSON.stringify({
                reconciledAt: now,
                reason: "Uncommitted sequence burned by aborted transaction or process crash",
              }),
            ],
          );

          await client.query(
            `INSERT INTO witness_audit_log (action, to_state, actor_id, details)
             VALUES ('RECONCILE_SEQUENCE_GAP', 'RECORDED', $1, $2)`,
            [
              this.actorId,
              JSON.stringify({ epochId, sequenceNumber: sStr, reason: "TRANSACTION_ROLLBACK" }),
            ],
          );
        }
      }

      await client.query("COMMIT");

      return {
        epochId,
        sequenceCeiling: lastVal.toString(),
        totalReceipts: receiptSeqs.size,
        totalOutbox: outboxSeqs.size,
        existingAccountedGaps: existingGaps.size,
        newlyDiscoveredGaps,
      };
    } catch (e) {
      try {
        await client.query("ROLLBACK");
      } catch {}
      throw e;
    } finally {
      client.release();
    }
  }

  async getSequenceGaps(epochId: string): Promise<WitnessSequenceGapRecord[]> {
    const res = await this.pool.query(
      `SELECT epoch_id, sequence_number, gap_reason, ticket_id, detected_at_seconds, details
       FROM witness_sequence_gaps WHERE epoch_id = $1 ORDER BY sequence_number ASC`,
      [epochId],
    );
    return res.rows.map((r) => ({
      epochId: r.epoch_id,
      sequenceNumber: r.sequence_number.toString(),
      gapReason: r.gap_reason,
      ticketId: r.ticket_id,
      detectedAtSeconds: Number(r.detected_at_seconds),
      details: r.details,
    }));
  }

  getPoolHealth(): PoolHealthStatus {
    return this.poolLifecycle.getHealth();
  }

  async verifyPoolHealth(): Promise<PoolHealthStatus> {
    return this.poolLifecycle.verifyConnectivity();
  }

  async close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.poolLifecycle.markClosing();
    this.closePromise = (async () => {
      if (this.ownPool) {
        try {
          await this.pool.end();
        } finally {
          this.poolLifecycle.markClosed();
        }
      } else {
        this.poolLifecycle.markClosed();
      }
    })();
    return this.closePromise;
  }

  // ==========================================================================
  // Transaction Execution & Retry Logic
  // ==========================================================================

  /**
   * Executes a callback within a SERIALIZABLE transaction with explicit SQLSTATE
   * error handling, fail-closed semantics, and bounded exponential retries.
   */
  async withSerializableTransaction<T>(
    operationName: string,
    callback: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    let contentionRetries = 0;
    const maxContentionRetries = 5;

    let serializationRetries = 0;
    const maxSerializationRetries = 5;

    let deadlockRetries = 0;
    const maxDeadlockRetries = 3;

    while (true) {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE");

        const result = await callback(client);

        await client.query("COMMIT");
        return result;
      } catch (err: unknown) {
        // ALWAYS execute clean rollback on error
        try {
          await client.query("ROLLBACK");
        } catch {
          // Ignore rollback errors if connection died
        }

        const pgErr = err as { code?: string; message?: string };
        const code = pgErr?.code;

        // 1. Lock contention: 55P03 (lock_not_available from FOR UPDATE NOWAIT)
        if (code === PG_SQLSTATE.LOCK_NOT_AVAILABLE) {
          contentionRetries++;
          if (contentionRetries > maxContentionRetries) {
            throw new WitnessContentionError(
              `[${operationName}] Contention retry budget exhausted (55P03 lock_not_available): ${pgErr.message}`,
              err,
            );
          }
          const baseDelay = 10 * Math.pow(1.8, contentionRetries - 1);
          const jitter = Math.floor(Math.random() * 20 - 10);
          const delay = Math.min(150, Math.max(5, Math.floor(baseDelay + jitter)));
          await sleep(delay);
          continue;
        }

        // 2. Serialization failure: 40001
        if (code === PG_SQLSTATE.SERIALIZATION_FAILURE) {
          serializationRetries++;
          if (serializationRetries > maxSerializationRetries) {
            throw new WitnessUnavailableError(
              `[${operationName}] Serialization retry budget exhausted (40001 serialization_failure): ${pgErr.message}`,
              err,
            );
          }
          const delay = Math.min(150, Math.floor(15 * Math.pow(1.5, serializationRetries) + Math.random() * 15));
          await sleep(delay);
          continue;
        }

        // 3. Deadlock detected: 40P01
        if (code === PG_SQLSTATE.DEADLOCK_DETECTED) {
          deadlockRetries++;
          if (deadlockRetries > maxDeadlockRetries) {
            throw new WitnessDeadlockError(
              `[${operationName}] Deadlock retry budget exhausted (40P01 deadlock_detected): ${pgErr.message}`,
              err,
            );
          }
          const delay = Math.min(200, Math.floor(20 * Math.pow(2, deadlockRetries) + Math.random() * 20));
          await sleep(delay);
          continue;
        }

        // 4. Unique violation: 23505 (Non-retryable conflict)
        if (code === PG_SQLSTATE.UNIQUE_VIOLATION) {
          // Propagate immediately for read-and-verify handling
          throw err;
        }

        // All other errors are non-retryable
        throw err;
      } finally {
        client.release();
      }
    }
  }

  // ==========================================================================
  // Adapter Core Methods: Reserve, Commit, Release, Reconcile
  // ==========================================================================

  async reserveTicket(
    request: WitnessReservationRequest,
    customActorId?: string,
  ): Promise<WitnessReservationResult> {
    const actorId = customActorId || this.actorId;
    const now = Math.floor(Date.now() / 1000);
    const ttl = request.leaseTtlSeconds || this.defaultLeaseTtlSeconds;
    const expiresAt = now + ttl;

    // Idempotency and Collision Verification
    try {
      return await this.withSerializableTransaction("reserveTicket", async (client) => {
        // Step 0: Acquire Level 1 Lock on witness_epochs FIRST (Rank 1)
        await client.query(
          `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR SHARE`,
          [this.epochId],
        );

        // Step 1: Check existing ticket for this authorization_id (global uniqueness check)
        const existingTicketRes = await client.query(
          `SELECT ticket_id, authorization_id, epoch_id, state, binding_digest, expires_at_seconds, idempotency_key
           FROM witness_tickets WHERE authorization_id = $1`,
          [request.authorizationId],
        );

        if (existingTicketRes.rows.length > 0) {
          const row = existingTicketRes.rows[0];

          // Verify immutable request payload
          if (row.binding_digest !== request.bindingDigest) {
            throw new WitnessConflictError(
              `DENY: IDEMPOTENCY_PAYLOAD_MISMATCH (authorization ${request.authorizationId} exists with different binding digest)`,
            );
          }

          if (row.state === "COMMITTED") {
            return {
              decision: "DENY",
              ticketId: row.ticket_id,
              state: "COMMITTED",
              reasons: ["DENY: AUTHORIZATION_ALREADY_COMMITTED"],
            };
          }

          if (row.state === "RESERVED") {
            // Check idempotency key
            if (row.idempotency_key && row.idempotency_key === request.idempotencyKey) {
              return {
                decision: "ALLOW",
                ticketId: row.ticket_id,
                state: "RESERVED",
                leaseExpiresAtSeconds: Number(row.expires_at_seconds),
              };
            }
            return {
              decision: "DENY",
              ticketId: row.ticket_id,
              state: "RESERVED",
              reasons: ["DENY: AUTHORIZATION_ALREADY_RESERVED"],
            };
          }

          return {
            decision: "DENY",
            ticketId: row.ticket_id,
            state: row.state as WitnessTicketState,
            reasons: [`DENY: TICKET_IN_STATE_${row.state}`],
          };
        }

        // Step 2: Lock and check budget accumulators in ascending order (canonical ordering eliminates deadlocks)
        if (request.budgetWindows && request.budgetWindows.length > 0) {
          const sortedWindows = [...request.budgetWindows].sort((a, b) => {
            const idA = `${a.windowType}:${a.windowStart}`;
            const idB = `${b.windowType}:${b.windowStart}`;
            return idA.localeCompare(idB);
          });

          for (const win of sortedWindows) {
            const windowId = `${win.windowType}:${win.windowStart}`;
            const reqAmount = BigInt(win.requestedAmount);
            const maxLimit = BigInt(win.maxCumulativeAmount);

            // Row-level lock with NOWAIT
            const accRes = await client.query(
              `SELECT window_id, current_amount, held_amount, max_limit
               FROM witness_accumulators WHERE window_id = $1 FOR UPDATE NOWAIT`,
              [windowId],
            );

            let currentAmount = 0n;
            let heldAmount = 0n;

            if (accRes.rows.length === 0) {
              // Initialize accumulator row
              await client.query(
                `INSERT INTO witness_accumulators (window_id, window_type, window_start, current_amount, held_amount, max_limit)
                 VALUES ($1, $2, $3, 0, 0, $4)`,
                [windowId, win.windowType, win.windowStart, maxLimit.toString()],
              );
            } else {
              currentAmount = BigInt(accRes.rows[0].current_amount);
              heldAmount = BigInt(accRes.rows[0].held_amount);
            }

            // Invariant: current + held + requested <= max_limit
            if (currentAmount + heldAmount + reqAmount > maxLimit) {
              await client.query(
                `INSERT INTO witness_audit_log (authorization_id, action, from_state, to_state, actor_id, details)
                 VALUES ($1, 'RESERVE_DENIED_CAPACITY', NULL, 'DENIED', $2, $3)`,
                [
                  request.authorizationId,
                  actorId,
                  JSON.stringify({
                    windowId,
                    currentAmount: currentAmount.toString(),
                    heldAmount: heldAmount.toString(),
                    requestedAmount: reqAmount.toString(),
                    maxLimit: maxLimit.toString(),
                  }),
                ],
              );
              return {
                decision: "DENY",
                reasons: [`DENY: BUDGET_EXCEEDED (window ${windowId})`],
              };
            }

            // Debit held amount
            await client.query(
              `UPDATE witness_accumulators
               SET held_amount = held_amount + $1
               WHERE window_id = $2`,
              [reqAmount.toString(), windowId],
            );
          }
        }

        // Step 3: Insert ticket into witness_tickets
        const ticketId = `tkt_${randomUUID().replace(/-/g, "")}`;
        await client.query(
          `INSERT INTO witness_tickets (
             ticket_id, authorization_id, epoch_id, state, binding_digest,
             expires_at_seconds, created_at_seconds, updated_at_seconds, idempotency_key
           ) VALUES ($1, $2, $3, 'RESERVED', $4, $5, $6, $7, $8)`,
          [
            ticketId,
            request.authorizationId,
            this.epochId,
            request.bindingDigest,
            expiresAt,
            now,
            now,
            request.idempotencyKey,
          ],
        );

        // Step 4: Record audit log entry
        await client.query(
          `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
           VALUES ($1, $2, 'RESERVE', NULL, 'RESERVED', $3, $4)`,
          [
            ticketId,
            request.authorizationId,
            actorId,
            JSON.stringify({
              expiresAt,
              budgetWindows: request.budgetWindows,
              idempotencyKey: request.idempotencyKey,
            }),
          ],
        );

        return {
          decision: "ALLOW",
          ticketId,
          state: "RESERVED",
          leaseExpiresAtSeconds: expiresAt,
        };
      });
    } catch (err: unknown) {
      const pgErr = err as { code?: string; message?: string };
      // Handle race condition where another transaction won the reservation insert
      if (pgErr?.code === PG_SQLSTATE.UNIQUE_VIOLATION) {
        // Read-and-verify existing ticket
        const existing = await this.getTicketByAuthorizationId(request.authorizationId);
        if (existing) {
          if (existing.bindingDigest !== request.bindingDigest) {
            throw new WitnessConflictError(
              `DENY: IDEMPOTENCY_PAYLOAD_MISMATCH (authorization ${request.authorizationId} payload differs from existing record)`,
              err,
            );
          }
          if (existing.state === "COMMITTED") {
            return {
              decision: "DENY",
              ticketId: existing.ticketId,
              state: "COMMITTED",
              reasons: ["DENY: AUTHORIZATION_ALREADY_COMMITTED"],
            };
          }
          if (existing.state === "RESERVED") {
            if (existing.idempotencyKey === request.idempotencyKey) {
              return {
                decision: "ALLOW",
                ticketId: existing.ticketId,
                state: "RESERVED",
                leaseExpiresAtSeconds: existing.expiresAtSeconds,
              };
            }
            return {
              decision: "DENY",
              ticketId: existing.ticketId,
              state: "RESERVED",
              reasons: ["DENY: AUTHORIZATION_ALREADY_RESERVED"],
            };
          }
          return {
            decision: "DENY",
            ticketId: existing.ticketId,
            state: existing.state as WitnessTicketState,
            reasons: [`DENY: TICKET_IN_STATE_${existing.state}`],
          };
        }
      }
      throw err;
    }
  }

  // ==========================================================================
  // Phase 1 Commit: Burn Sequence, Enqueue Outbox, Shift Budget
  // ==========================================================================

  async commitTicketPhase1(
    ticketId: string,
    authorizationId: string,
    bindingDigest: string,
    preimage: string,
    debitedAmount: string = "0",
    budgetWindows: ReadonlyArray<{ windowType: BudgetWindowType; windowStart: number; requestedAmount: string }> = [],
    customActorId?: string,
  ): Promise<Phase1CommitResult> {
    const actorId = customActorId || this.actorId;
    const now = Math.floor(Date.now() / 1000);

    return await this.withSerializableTransaction("commitTicketPhase1", async (client) => {
      // Step 0: Pre-read ticket without locks to determine epoch_id, guaranteeing that
      // Level 1 witness_epochs row lock is acquired BEFORE any row lock on witness_tickets.
      const epochCheck = await client.query(
        `SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`,
        [ticketId],
      );

      if (epochCheck.rows.length === 0) {
        throw new WitnessStorageError(`Ticket not found: ${ticketId}`);
      }

      const targetEpochId = epochCheck.rows[0].epoch_id;

      // Step 1: Acquire Level 1 Lock on witness_epochs FIRST (Rank 1)
      await client.query(
        `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR SHARE`,
        [targetEpochId],
      );

      // Step 2: Acquire Level 2 Lock on witness_tickets SECOND with NOWAIT (Rank 2)
      const ticketRes = await client.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, binding_digest, sequence_number, expires_at_seconds
         FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
        [ticketId],
      );

      const ticket = ticketRes.rows[0];

      // Verification of binding invariants
      if (ticket.authorization_id !== authorizationId || ticket.binding_digest !== bindingDigest) {
        throw new WitnessConflictError(
          `DENY: IDEMPOTENCY_PAYLOAD_MISMATCH for ticket ${ticketId}`,
        );
      }

      // Check terminal state: already committed
      if (ticket.state === "COMMITTED") {
        return {
          success: true,
          ticketId,
          sequenceNumber: ticket.sequence_number,
          intentId: "",
          epochId: ticket.epoch_id,
          preimage,
          alreadyCommitted: true,
        };
      }

      // Zero-trust lease cutoff check: must arrive before physical expiry
      if (now > Number(ticket.expires_at_seconds)) {
        await client.query(
          `UPDATE witness_tickets SET state = 'QUARANTINED_UNCONFIRMED', updated_at_seconds = $1 WHERE ticket_id = $2`,
          [now, ticketId],
        );
        await client.query(
          `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
           VALUES ($1, $2, 'QUARANTINE_EXPIRED', $3, 'QUARANTINED_UNCONFIRMED', $4, $5)`,
          [ticketId, authorizationId, ticket.state, actorId, JSON.stringify({ expiredAt: ticket.expires_at_seconds, now })],
        );
        // Explicitly commit the quarantine transition so it persists before throwing
        await client.query("COMMIT");
        throw new WitnessConflictError("DENY: LEASE_EXPIRED");
      }

      if (ticket.state !== "RESERVED" && ticket.state !== "COMMITTING_SIGNING_PENDING") {
        throw new InvalidWitnessStateTransitionError(
          `Cannot commit ticket ${ticketId} in state ${ticket.state}`,
        );
      }

      // If already in COMMITTING_SIGNING_PENDING, check outbox for existing intent
      if (ticket.state === "COMMITTING_SIGNING_PENDING" && ticket.sequence_number) {
        const outboxRes = await client.query(
          `SELECT intent_id, sequence_number FROM witness_signing_outbox WHERE ticket_id = $1`,
          [ticketId],
        );
        if (outboxRes.rows.length > 0) {
          return {
            success: true,
            ticketId,
            sequenceNumber: ticket.sequence_number,
            intentId: outboxRes.rows[0].intent_id,
            epochId: ticket.epoch_id,
            preimage,
          };
        }
      }

      // Step 3: Allocate next monotonic sequence from the per-epoch generator
      // Note: Level 1 lock on witness_epochs was already acquired at Step 1 adhering to the global lock hierarchy.
      const seqNameRes = await client.query(`SELECT get_or_create_epoch_sequence($1) AS seq_name`, [ticket.epoch_id]);
      const seqName = seqNameRes.rows[0].seq_name;
      const seqRes = await client.query(`SELECT nextval(quote_ident($1)) AS seq`, [seqName]);
      const sequenceNumber = seqRes.rows[0].seq.toString();

      // Step 3: Compute deterministic signing intent ID
      const intentId = sha256Hex(`${ticket.epoch_id}:${sequenceNumber}:${preimage}`);

      // Step 4: Update ticket to COMMITTING_SIGNING_PENDING
      await client.query(
        `UPDATE witness_tickets
         SET state = 'COMMITTING_SIGNING_PENDING', sequence_number = $1, updated_at_seconds = $2
         WHERE ticket_id = $3`,
        [sequenceNumber, now, ticketId],
      );

      // Step 5: Insert into witness_signing_outbox
      await client.query(
        `INSERT INTO witness_signing_outbox (
           intent_id, ticket_id, epoch_id, sequence_number, preimage, status, retry_count,
           created_at_seconds, updated_at_seconds
         ) VALUES ($1, $2, $3, $4, $5, 'PENDING', 0, $6, $7)`,
        [intentId, ticketId, ticket.epoch_id, sequenceNumber, preimage, now, now],
      );

      // Step 6: Shift budget from held to committed
      if (budgetWindows.length > 0) {
        const sortedWindows = [...budgetWindows].sort((a, b) => {
          const idA = `${a.windowType}:${a.windowStart}`;
          const idB = `${b.windowType}:${b.windowStart}`;
          return idA.localeCompare(idB);
        });

        for (const win of sortedWindows) {
          const windowId = `${win.windowType}:${win.windowStart}`;
          const amount = BigInt(win.requestedAmount);

          await client.query(
            `UPDATE witness_accumulators
             SET held_amount = held_amount - $1, current_amount = current_amount + $1
             WHERE window_id = $2`,
            [amount.toString(), windowId],
          );
        }
      }

      // Step 7: Audit log
      await client.query(
        `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
         VALUES ($1, $2, 'COMMIT_PHASE1', 'RESERVED', 'COMMITTING_SIGNING_PENDING', $3, $4)`,
        [
          ticketId,
          authorizationId,
          actorId,
          JSON.stringify({ sequenceNumber, intentId, debitedAmount }),
        ],
      );

      return {
        success: true,
        ticketId,
        sequenceNumber,
        intentId,
        epochId: ticket.epoch_id,
        preimage,
      };
    });
  }

  // ==========================================================================
  // Phase 3 Commit: Finalize Receipt & Mark Outbox Completed
  // ==========================================================================

  async commitTicketPhase3(
    ticketId: string,
    signature: Uint8Array,
    receiptJson: string,
    receiptChainHash: string,
    receiptObj: SignedWitnessReceipt,
    customActorId?: string,
  ): Promise<Phase3CommitResult> {
    const actorId = customActorId || this.actorId;
    const now = Math.floor(Date.now() / 1000);

    return await this.withSerializableTransaction("commitTicketPhase3", async (client) => {
      // Step 0: Pre-read ticket without locks to determine epoch_id, guaranteeing that
      // Level 1 witness_epochs row lock is acquired BEFORE any row lock on witness_tickets.
      const epochCheck = await client.query(
        `SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`,
        [ticketId],
      );

      if (epochCheck.rows.length === 0) {
        throw new WitnessStorageError(`Ticket not found: ${ticketId}`);
      }

      const targetEpochId = epochCheck.rows[0].epoch_id;

      // Step 1: Acquire Level 1 Lock on witness_epochs FIRST (Rank 1)
      await client.query(
        `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR SHARE`,
        [targetEpochId],
      );

      // Step 2: Lock ticket with NOWAIT (Rank 2)
      const ticketRes = await client.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, sequence_number, binding_digest
         FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
        [ticketId],
      );

      const ticket = ticketRes.rows[0];

      if (ticket.state === "COMMITTED") {
        return {
          success: true,
          ticketId,
          sequenceNumber: ticket.sequence_number,
          receipt: receiptObj,
        };
      }

      if (ticket.state !== "COMMITTING_SIGNING_PENDING") {
        throw new InvalidWitnessStateTransitionError(
          `Cannot finalize Phase 3 for ticket in state ${ticket.state}`,
        );
      }

      const seq = ticket.sequence_number;

      // Step 2: Persist immutable witness receipt
      await client.query(
        `INSERT INTO witness_receipts (
           ticket_id, authorization_id, epoch_id, sequence_number, witness_timestamp_seconds,
           binding_digest, signature, receipt_json, receipt_chain_hash
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          ticketId,
          ticket.authorization_id,
          ticket.epoch_id,
          seq,
          now,
          ticket.binding_digest,
          Buffer.from(signature),
          receiptJson,
          receiptChainHash,
        ],
      );

      // Step 3: Transition ticket to COMMITTED
      await client.query(
        `UPDATE witness_tickets
         SET state = 'COMMITTED', updated_at_seconds = $1
         WHERE ticket_id = $2`,
        [now, ticketId],
      );

      // Step 4: Mark outbox intent COMPLETED
      await client.query(
        `UPDATE witness_signing_outbox
         SET status = 'COMPLETED', updated_at_seconds = $1
         WHERE ticket_id = $2`,
        [now, ticketId],
      );

      // Step 5: Audit log
      await client.query(
        `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
         VALUES ($1, $2, 'COMMIT_PHASE3', 'COMMITTING_SIGNING_PENDING', 'COMMITTED', $3, $4)`,
        [ticketId, ticket.authorization_id, actorId, JSON.stringify({ sequenceNumber: seq, receiptChainHash })],
      );

      return {
        success: true,
        ticketId,
        sequenceNumber: seq,
        receipt: receiptObj,
      };
    });
  }

  // ==========================================================================
  // commitTicket (All-in-one / MonotonicWitnessAdapter interface)
  // ==========================================================================

  async commitTicket(request: WitnessCommitRequest): Promise<WitnessCommitResult> {
    const existing = await this.getReceipt(request.authorizationId);
    if (existing) {
      const parsedReceipt = JSON.parse(existing.receiptJson) as SignedWitnessReceipt;
      return {
        decision: "ALLOW",
        receipt: parsedReceipt,
        alreadyCommitted: true,
      };
    }

    const ticket = await this.getTicket(request.ticketId);
    if (!ticket) {
      return {
        decision: "DENY",
        reasons: [`DENY: TICKET_NOT_FOUND (${request.ticketId})`],
      };
    }

    if (ticket.authorizationId !== request.authorizationId) {
      throw new WitnessConflictError("DENY: IDEMPOTENCY_PAYLOAD_MISMATCH (authorization mismatch)");
    }

    if (ticket.state === "COMMITTED") {
      const receiptRec = await this.getReceipt(request.authorizationId);
      if (receiptRec) {
        return {
          decision: "ALLOW",
          receipt: JSON.parse(receiptRec.receiptJson) as SignedWitnessReceipt,
          alreadyCommitted: true,
        };
      }
    }

    // Execute Phase 1
    const preimage = `COMMIT:${this.epochId}:${request.authorizationId}:${request.bindingDigest}`;
    const p1 = await this.commitTicketPhase1(
      request.ticketId,
      request.authorizationId,
      request.bindingDigest,
      preimage,
    );

    if (p1.alreadyCommitted) {
      const receiptRec = await this.getReceipt(request.authorizationId);
      if (receiptRec) {
        return {
          decision: "ALLOW",
          receipt: JSON.parse(receiptRec.receiptJson) as SignedWitnessReceipt,
          alreadyCommitted: true,
        };
      }
    }

    // Create synthetic signature for D1 relational test verification
    // (Cryptographic HSM signing is decoupled and introduced in D3/D4)
    const mockSig = new Uint8Array(64);
    mockSig.fill(0xaa);
    const receiptChainHash = sha256Hex(`RECEIPT_HASH:${this.epochId}:${p1.sequenceNumber}`);

    const receiptObj: SignedWitnessReceipt = {
      version: 1,
      witnessId: this.actorId,
      epochId: this.epochId,
      sequenceNumber: p1.sequenceNumber,
      ticketId: request.ticketId,
      authorizationId: request.authorizationId,
      bindingDigest: request.bindingDigest,
      policyId: "default",
      policyRevision: 1,
      debitedAmount: "0",
      budgetWindows: [],
      committedAtSeconds: Math.floor(Date.now() / 1000),
      signature: Buffer.from(mockSig).toString("hex"),
    };

    const p3 = await this.commitTicketPhase3(
      request.ticketId,
      mockSig,
      JSON.stringify(receiptObj),
      receiptChainHash,
      receiptObj,
    );

    return {
      decision: "ALLOW",
      receipt: p3.receipt,
    };
  }

  // ==========================================================================
  // Release Ticket
  // ==========================================================================

  async releaseTicket(
    request: WitnessReleaseRequest,
    customActorId?: string,
  ): Promise<WitnessReleaseResult> {
    const actorId = customActorId || this.actorId;
    const now = Math.floor(Date.now() / 1000);

    return await this.withSerializableTransaction("releaseTicket", async (client) => {
      // Step 0: Pre-read ticket without locks to determine epoch_id, guaranteeing that
      // Level 1 witness_epochs row lock is acquired BEFORE any row lock on witness_tickets.
      const epochCheck = await client.query(
        `SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`,
        [request.ticketId],
      );

      if (epochCheck.rows.length === 0) {
        return {
          success: false,
          reasons: [`Ticket not found: ${request.ticketId}`],
        };
      }

      const targetEpochId = epochCheck.rows[0].epoch_id;

      // Step 1: Acquire Level 1 Lock on witness_epochs FIRST (Rank 1)
      await client.query(
        `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR SHARE`,
        [targetEpochId],
      );

      // Step 2: Lock ticket row with NOWAIT (Rank 2)
      const ticketRes = await client.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, binding_digest
         FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
        [request.ticketId],
      );

      const ticket = ticketRes.rows[0];

      // Terminality check: COMMITTED tickets can NEVER be released
      if (ticket.state === "COMMITTED") {
        throw new InvalidWitnessStateTransitionError(
          `Cannot release a COMMITTED witness ticket; state is terminal. Zero budget refund permitted.`,
        );
      }

      if (ticket.state === "RELEASED") {
        return {
          success: true,
          previousState: "RELEASED",
          reasons: ["ALREADY_RELEASED"],
        };
      }

      if (ticket.state !== "RESERVED") {
        throw new InvalidWitnessStateTransitionError(
          `Cannot release ticket in non-reservable state: ${ticket.state}`,
        );
      }

      // Transition ticket to RELEASED
      await client.query(
        `UPDATE witness_tickets SET state = 'RELEASED', updated_at_seconds = $1 WHERE ticket_id = $2`,
        [now, request.ticketId],
      );

      // Audit log
      await client.query(
        `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
         VALUES ($1, $2, 'RELEASE', 'RESERVED', 'RELEASED', $3, $4)`,
        [request.ticketId, request.authorizationId, actorId, JSON.stringify({ reason: request.reason })],
      );

      return {
        success: true,
        previousState: "RESERVED",
      };
    });
  }

  // ==========================================================================
  // Quarantine Ticket & Gap Preservation
  // ==========================================================================

  async quarantineTicket(
    ticketId: string,
    toState: "QUARANTINED_UNCONFIRMED" | "QUARANTINED_BLOCKED",
    reason: string,
    customActorId?: string,
  ): Promise<void> {
    const actorId = customActorId || this.actorId;
    const now = Math.floor(Date.now() / 1000);

    await this.withSerializableTransaction("quarantineTicket", async (client) => {
      // Step 0: Pre-read ticket without locks to determine epoch_id, guaranteeing that
      // Level 1 witness_epochs row lock is acquired BEFORE any row lock on witness_tickets.
      const epochCheck = await client.query(
        `SELECT epoch_id FROM witness_tickets WHERE ticket_id = $1`,
        [ticketId],
      );

      if (epochCheck.rows.length === 0) {
        throw new WitnessStorageError(`Ticket not found: ${ticketId}`);
      }

      const targetEpochId = epochCheck.rows[0].epoch_id;

      // Step 1: Acquire Level 1 Lock on witness_epochs FIRST (Rank 1)
      await client.query(
        `SELECT epoch_id FROM witness_epochs WHERE epoch_id = $1 FOR SHARE`,
        [targetEpochId],
      );

      // Step 2: Lock ticket row with NOWAIT (Rank 2)
      const ticketRes = await client.query(
        `SELECT ticket_id, authorization_id, epoch_id, state, sequence_number FROM witness_tickets WHERE ticket_id = $1 FOR UPDATE NOWAIT`,
        [ticketId],
      );

      const ticket = ticketRes.rows[0];

      // Mark outbox FAILED if present, but retain sequence number permanently
      await client.query(
        `UPDATE witness_signing_outbox SET status = 'FAILED', last_error = $1, updated_at_seconds = $2 WHERE ticket_id = $3`,
        [reason, now, ticketId],
      );

      // Record sequence gap if sequence was allocated
      if (ticket.sequence_number) {
        await client.query(
          `INSERT INTO witness_sequence_gaps (epoch_id, sequence_number, gap_reason, ticket_id, detected_at_seconds, details)
           VALUES ($1, $2, 'OUTBOX_FAILED', $3, $4, $5)
           ON CONFLICT (epoch_id, sequence_number) DO UPDATE
           SET gap_reason = EXCLUDED.gap_reason, details = EXCLUDED.details`,
          [ticket.epoch_id, ticket.sequence_number, ticketId, now, JSON.stringify({ reason, state: toState })],
        );
      }

      // Transition ticket
      await client.query(
        `UPDATE witness_tickets SET state = $1, updated_at_seconds = $2 WHERE ticket_id = $3`,
        [toState, now, ticketId],
      );

      // Audit log
      await client.query(
        `INSERT INTO witness_audit_log (ticket_id, authorization_id, action, from_state, to_state, actor_id, details)
         VALUES ($1, $2, 'QUARANTINE', $3, $4, $5, $6)`,
        [ticketId, ticket.authorization_id, ticket.state, toState, actorId, JSON.stringify({ reason })],
      );
    });
  }

  // ==========================================================================
  // Reconcile Ticket
  // ==========================================================================

  async reconcileTicket(request: WitnessReconcileRequest): Promise<WitnessReconcileResult> {
    const ticket = await this.getTicket(request.ticketId);
    if (!ticket) {
      return {
        ticketId: request.ticketId,
        state: "DISPUTED",
        reasons: ["TICKET_NOT_FOUND"],
      };
    }

    if (ticket.state === "COMMITTED") {
      const receiptRec = await this.getReceipt(ticket.authorizationId);
      if (receiptRec) {
        return {
          ticketId: request.ticketId,
          state: "COMMITTED",
          receipt: JSON.parse(receiptRec.receiptJson) as SignedWitnessReceipt,
        };
      }
    }

    return {
      ticketId: request.ticketId,
      state: ticket.state as WitnessTicketState,
    };
  }

  // ==========================================================================
  // Status and Inspection
  // ==========================================================================

  async getSyncStatus(
    lastSeenEpoch?: string,
    lastSeenSeq?: string,
  ): Promise<WitnessSyncStatus & { readonly poolHealth: PoolHealthStatus }> {
    const preHealth = this.poolLifecycle.getHealth();
    if (preHealth.closingOrClosed) {
      return {
        healthy: false,
        epochId: this.epochId,
        sequenceNumber: "0",
        divergenceDetected: false,
        reason: `Store pool is ${preHealth.state}`,
        poolHealth: preHealth,
      };
    }

    const epochBefore = this.poolLifecycle.getErrorEpoch();
    const client = await this.pool.connect();
    try {
      const res = await client.query(
        `SELECT COALESCE(MAX(sequence_number), 0) AS max_seq FROM witness_tickets WHERE epoch_id = $1`,
        [this.epochId],
      );
      const currentSeq = res.rows[0].max_seq.toString();
      this.poolLifecycle.markVerifiedHealthy(epochBefore);
      const poolHealth = this.poolLifecycle.getHealth();

      let divergence = false;
      let reason: string | undefined;

      if (lastSeenEpoch && lastSeenEpoch === this.epochId && lastSeenSeq) {
        if (BigInt(currentSeq) < BigInt(lastSeenSeq)) {
          divergence = true;
          reason = `Sequence regression detected: witnessSeq=${currentSeq} < lastSeenSeq=${lastSeenSeq}`;
        }
      }

      return {
        healthy: true,
        epochId: this.epochId,
        sequenceNumber: currentSeq,
        divergenceDetected: divergence,
        reason,
        poolHealth,
      };
    } finally {
      client.release();
    }
  }

  async getTicket(ticketId: string): Promise<WitnessTicketRecord | null> {
    const res = await this.pool.query(
      `SELECT ticket_id, authorization_id, epoch_id, state, binding_digest,
              sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, idempotency_key
       FROM witness_tickets WHERE ticket_id = $1`,
      [ticketId],
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      ticketId: r.ticket_id,
      authorizationId: r.authorization_id,
      epochId: r.epoch_id,
      state: r.state,
      bindingDigest: r.binding_digest,
      sequenceNumber: r.sequence_number ? r.sequence_number.toString() : null,
      expiresAtSeconds: Number(r.expires_at_seconds),
      createdAtSeconds: Number(r.created_at_seconds),
      updatedAtSeconds: Number(r.updated_at_seconds),
      idempotencyKey: r.idempotency_key,
    };
  }

  async getTicketByAuthorizationId(authorizationId: string): Promise<WitnessTicketRecord | null> {
    const res = await this.pool.query(
      `SELECT ticket_id, authorization_id, epoch_id, state, binding_digest,
              sequence_number, expires_at_seconds, created_at_seconds, updated_at_seconds, idempotency_key
       FROM witness_tickets WHERE authorization_id = $1`,
      [authorizationId],
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      ticketId: r.ticket_id,
      authorizationId: r.authorization_id,
      epochId: r.epoch_id,
      state: r.state,
      bindingDigest: r.binding_digest,
      sequenceNumber: r.sequence_number ? r.sequence_number.toString() : null,
      expiresAtSeconds: Number(r.expires_at_seconds),
      createdAtSeconds: Number(r.created_at_seconds),
      updatedAtSeconds: Number(r.updated_at_seconds),
      idempotencyKey: r.idempotency_key,
    };
  }

  async getReceipt(authorizationId: string): Promise<WitnessReceiptRecord | null> {
    const res = await this.pool.query(
      `SELECT ticket_id, authorization_id, epoch_id, sequence_number, witness_timestamp_seconds,
              binding_digest, signature, receipt_json, receipt_chain_hash
       FROM witness_receipts WHERE authorization_id = $1`,
      [authorizationId],
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      ticketId: r.ticket_id,
      authorizationId: r.authorization_id,
      epochId: r.epoch_id,
      sequenceNumber: r.sequence_number.toString(),
      witnessTimestampSeconds: Number(r.witness_timestamp_seconds),
      bindingDigest: r.binding_digest,
      signature: new Uint8Array(r.signature),
      receiptJson: r.receipt_json,
      receiptChainHash: r.receipt_chain_hash,
    };
  }

  async getAccumulator(windowId: string): Promise<WitnessAccumulatorRecord | null> {
    const res = await this.pool.query(
      `SELECT window_id, window_type, window_start, current_amount, held_amount, max_limit
       FROM witness_accumulators WHERE window_id = $1`,
      [windowId],
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      windowId: r.window_id,
      windowType: r.window_type,
      windowStart: Number(r.window_start),
      currentAmount: r.current_amount.toString(),
      heldAmount: r.held_amount.toString(),
      maxLimit: r.max_limit.toString(),
    };
  }

  async getOutbox(ticketId: string): Promise<WitnessOutboxRecord | null> {
    const res = await this.pool.query(
      `SELECT intent_id, ticket_id, epoch_id, sequence_number, preimage, status, retry_count,
              last_error, created_at_seconds, updated_at_seconds
       FROM witness_signing_outbox WHERE ticket_id = $1`,
      [ticketId],
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      intentId: r.intent_id,
      ticketId: r.ticket_id,
      epochId: r.epoch_id,
      sequenceNumber: r.sequence_number.toString(),
      preimage: r.preimage,
      status: r.status,
      retryCount: Number(r.retry_count),
      lastError: r.last_error,
      createdAtSeconds: Number(r.created_at_seconds),
      updatedAtSeconds: Number(r.updated_at_seconds),
    };
  }
}
