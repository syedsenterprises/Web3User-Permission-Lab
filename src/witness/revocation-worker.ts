/**
 * Web3User Permission Lab - BLK-02: Certificate Revocation Freshness Worker
 *
 * Implements durable, fail-closed, multi-instance certificate revocation synchronization:
 * - PostgreSQL as the mandatory authoritative source of truth (REPEATABLE READ snapshots
 *   and gap-free FOR UPDATE serialized revision allocation).
 * - Optional etcd watch acceleration for sub-second invalidation without ever acting
 *   as an independent freshness authority.
 * - Serialized syncOnce() execution with coalescing, bounded exponential backoff + jitter,
 *   clean shutdown, and sanitized observability.
 */

import type pg from "pg";
import {
  RevocationRegistry,
  RevocationRollbackError,
  normalizeCertificateSerial,
  type RevocationFreshnessStatus,
} from "./auth.js";
import { PostgresConnectionDisposalAdapter } from "./disposal-adapter.js";
import type { EtcdClientAdapter, IEtcdWatcher } from "./etcd-client-adapter.js";

export class RevocationContinuityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RevocationContinuityError";
  }
}

export interface RevocationSyncResult {
  mode: "snapshot" | "delta";
  appliedRevision: string;
  addedCount: number;
  totalRevokedCount: number;
  durationMs: number;
}

export interface RevocationWorkerTelemetryEvent {
  type: "sync_success" | "sync_error" | "freshness_breached" | "etcd_watch_error" | "etcd_watch_event";
  timestampMs: number;
  mode?: "snapshot" | "delta";
  appliedRevision?: string;
  addedCount?: number;
  durationMs?: number;
  consecutiveFailures?: number;
  errorMessage?: string;
}

export interface RevocationWorkerStatus {
  alive: boolean;
  ready: boolean;
  freshness: RevocationFreshnessStatus;
  consecutiveFailures: number;
  lastErrorSummary: string | null;
  etcdWatchActive: boolean;
}

export interface RevocationFreshnessWorkerOptions {
  pool: pg.Pool;
  registry?: RevocationRegistry;
  pollIntervalMs?: number;
  maxFreshnessSeconds?: number;
  syncTimeoutMs?: number;
  baseRetryDelayMs?: number;
  maxRetryDelayMs?: number;
  etcdAdapter?: EtcdClientAdapter;
  etcdWatchPrefix?: string;
  monoClock?: () => bigint;
  onTelemetry?: (event: RevocationWorkerTelemetryEvent) => void;
}

export interface RevokeCertificateInput {
  serialHex: string;
  reason: string;
  revokedBy: string;
  revokedAtSeconds?: number;
  expiresAtSeconds?: number | null;
  metadata?: Record<string, unknown> | null;
  etcdAdapter?: EtcdClientAdapter;
  etcdWatchPrefix?: string;
}

export interface RevokeCertificateResult {
  serialHex: string;
  revocationRevision: string;
  alreadyRevoked: boolean;
}

/**
 * Authoritatively records a certificate revocation in PostgreSQL using the
 * serialized singleton counter row (`witness_revocation_state` FOR UPDATE)
 * so revision allocation order strictly matches transaction commit order.
 */
export async function revokeCertificateInPostgres(
  pool: pg.Pool,
  input: RevokeCertificateInput,
): Promise<RevokeCertificateResult> {
  const normalizedSerial = normalizeCertificateSerial(input.serialHex);
  if (!normalizedSerial) {
    throw new Error("INVALID_ARGUMENT: Certificate serialHex must be a non-empty hex string");
  }

  const revokedAt = input.revokedAtSeconds ?? Math.floor(Date.now() / 1000);
  const client = await pool.connect();
  let committedResult: RevokeCertificateResult;

  try {
    await client.query("BEGIN");

    // Lock singleton counter row to serialize all revocation writers
    const stateRes = await client.query(
      `SELECT current_revision FROM witness_revocation_state WHERE id = 1 FOR UPDATE`,
    );
    if (stateRes.rows.length === 0) {
      throw new Error("INTERNAL: witness_revocation_state singleton row missing; run Migration 005");
    }

    // Idempotent check inside the serialized lock
    const existingRes = await client.query(
      `SELECT revocation_revision FROM witness_revoked_certificates WHERE serial_hex = $1`,
      [normalizedSerial],
    );
    if (existingRes.rows.length > 0) {
      await client.query("COMMIT");
      return {
        serialHex: normalizedSerial,
        revocationRevision: String(existingRes.rows[0].revocation_revision),
        alreadyRevoked: true,
      };
    }

    const currentRev = BigInt(stateRes.rows[0].current_revision);
    const nextRev = currentRev + 1n;

    await client.query(
      `UPDATE witness_revocation_state
       SET current_revision = $1, updated_at_seconds = $2
       WHERE id = 1`,
      [nextRev.toString(), revokedAt],
    );

    await client.query(
      `INSERT INTO witness_revoked_certificates
         (serial_hex, revocation_revision, reason, revoked_by, revoked_at_seconds, expires_at_seconds, metadata)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        normalizedSerial,
        nextRev.toString(),
        input.reason,
        input.revokedBy,
        revokedAt,
        input.expiresAtSeconds ?? null,
        input.metadata ? JSON.stringify(input.metadata) : null,
      ],
    );

    await client.query("COMMIT");
    committedResult = {
      serialHex: normalizedSerial,
      revocationRevision: nextRev.toString(),
      alreadyRevoked: false,
    };
  } catch (err: any) {
    const isTainted =
      !(client as any)._queryable ||
      Boolean((client as any)._ending) ||
      Boolean((client as any).connection?.stream?.destroyed);
    if (isTainted) {
      PostgresConnectionDisposalAdapter.emergencyEvictAndDestroy(pool, client, err);
    } else {
      try {
        await client.query("ROLLBACK");
      } catch (rbErr: any) {
        PostgresConnectionDisposalAdapter.emergencyEvictAndDestroy(pool, client, rbErr);
      }
    }
    throw err;
  } finally {
    if ((client as any)._queryable && !((client as any).connection?.stream?.destroyed)) {
      client.release();
    }
  }

  // Optional etcd push notification strictly AFTER PostgreSQL commit
  if (input.etcdAdapter && !committedResult.alreadyRevoked) {
    const prefix = input.etcdWatchPrefix ?? "/web3user/witness/revocations/";
    try {
      await input.etcdAdapter.put(
        `${prefix}${committedResult.revocationRevision}`,
        committedResult.revocationRevision,
      );
    } catch {
      // Best-effort acceleration only; PostgreSQL polling guarantees delivery
    }
  }

  return committedResult;
}

function sanitizeErrorSummary(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.slice(0, 200);
}

export class RevocationFreshnessWorker {
  private readonly pool: pg.Pool;
  private readonly registry: RevocationRegistry;
  private readonly pollIntervalMs: number;
  private readonly syncTimeoutMs: number;
  private readonly baseRetryDelayMs: number;
  private readonly maxRetryDelayMs: number;
  private readonly etcdAdapter?: EtcdClientAdapter;
  private readonly etcdWatchPrefix: string;
  private readonly monoClock: () => bigint;
  private readonly onTelemetry?: (event: RevocationWorkerTelemetryEvent) => void;

  private started = false;
  private stopped = false;
  private hasInitialSnapshot = false;
  private appliedRevision: bigint = -1n;
  private consecutiveFailures = 0;
  private lastErrorSummary: string | null = null;

  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private etcdWatcher: IEtcdWatcher | null = null;
  private etcdWatchActive = false;
  private etcdWatchTimer: ReturnType<typeof setTimeout> | null = null;
  private etcdReattachInFlight: Promise<void> | null = null;
  private etcdConsecutiveFailures = 0;
  private etcdWatchEpoch = 0;
  private inFlightSync: Promise<RevocationSyncResult> | null = null;
  private queuedSync: Promise<RevocationSyncResult> | null = null;

  constructor(options: RevocationFreshnessWorkerOptions) {
    this.pool = options.pool;
    this.monoClock = options.monoClock ?? (() => process.hrtime.bigint());
    this.registry =
      options.registry ??
      new RevocationRegistry({
        maxFreshnessSeconds: options.maxFreshnessSeconds ?? 30,
        monoClock: this.monoClock,
      });

    this.pollIntervalMs = options.pollIntervalMs ?? 5000;
    if (!Number.isFinite(this.pollIntervalMs) || this.pollIntervalMs <= 0) {
      throw new Error(`Invalid pollIntervalMs: ${this.pollIntervalMs}`);
    }

    this.syncTimeoutMs = options.syncTimeoutMs ?? 3000;
    if (!Number.isFinite(this.syncTimeoutMs) || this.syncTimeoutMs <= 0) {
      throw new Error(`Invalid syncTimeoutMs: ${this.syncTimeoutMs}`);
    }

    this.baseRetryDelayMs = options.baseRetryDelayMs ?? 500;
    this.maxRetryDelayMs = options.maxRetryDelayMs ?? 5000;
    this.etcdAdapter = options.etcdAdapter;
    this.etcdWatchPrefix = options.etcdWatchPrefix ?? "/web3user/witness/revocations/";
    this.onTelemetry = options.onTelemetry;
  }

  getRegistry(): RevocationRegistry {
    return this.registry;
  }

  getStatus(): RevocationWorkerStatus {
    return {
      alive: this.started && !this.stopped,
      ready: this.started && !this.stopped && this.registry.isFresh(),
      freshness: this.registry.getFreshnessStatus(),
      consecutiveFailures: this.consecutiveFailures,
      lastErrorSummary: this.lastErrorSummary,
      etcdWatchActive: this.etcdWatchActive,
    };
  }

  /**
   * Performs initial authoritative synchronization before starting periodic polling
   * and optional etcd watch acceleration. Fails closed if initial sync fails.
   */
  async start(): Promise<void> {
    if (this.stopped) {
      throw new Error("RevocationFreshnessWorker cannot be restarted after stop()");
    }
    if (this.started) {
      return;
    }

    // Must complete initial authoritative sync BEFORE becoming ready
    await this.syncOnce();
    if (this.stopped) {
      return;
    }

    this.started = true;
    this.scheduleNextPoll(this.pollIntervalMs);

    if (this.etcdAdapter) {
      await this.attachEtcdWatch(false);
    }
  }

  /**
   * Cleanly stops timers, etcd watch subscriptions, and waits for any in-flight sync.
   */
  async stop(): Promise<void> {
    this.stopped = true;
    this.started = false;
    this.etcdWatchEpoch++;

    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }

    if (this.etcdWatchTimer) {
      clearTimeout(this.etcdWatchTimer);
      this.etcdWatchTimer = null;
    }

    if (this.etcdReattachInFlight) {
      try {
        await this.etcdReattachInFlight;
      } catch {
        // Ignore reconnect errors during shutdown
      }
    }

    if (this.etcdWatcher) {
      const watcher = this.etcdWatcher;
      this.etcdWatcher = null;
      this.etcdWatchActive = false;
      try {
        await watcher.close();
      } catch {
        // Ignore cancellation errors during shutdown
      }
    }

    // Drain any in-flight or queued sync
    const pending = this.queuedSync ?? this.inFlightSync;
    if (pending) {
      try {
        await pending;
      } catch {
        // Errors already captured
      }
    }
  }

  /**
   * Executes an authoritative synchronization against PostgreSQL.
   * Concurrent calls are strictly serialized; if called while a sync is in-flight,
   * at most one follow-up sync is queued so no update is missed.
   */
  syncOnce(): Promise<RevocationSyncResult> {
    if (this.stopped) {
      return Promise.reject(new Error("RevocationFreshnessWorker is stopped"));
    }

    if (!this.inFlightSync) {
      this.inFlightSync = this.runSyncInternal().finally(() => {
        this.inFlightSync = null;
      });
      return this.inFlightSync;
    }

    if (!this.queuedSync) {
      this.queuedSync = this.inFlightSync
        .catch(() => undefined)
        .then(() => {
          this.queuedSync = null;
          if (this.stopped) {
            throw new Error("RevocationFreshnessWorker is stopped");
          }
          this.inFlightSync = this.runSyncInternal().finally(() => {
            this.inFlightSync = null;
          });
          return this.inFlightSync;
        });
    }

    return this.queuedSync;
  }

  private async runSyncInternal(): Promise<RevocationSyncResult> {
    const monoSyncStartNs = this.monoClock();
    const startMs = Date.now();
    const client = await this.pool.connect();

    try {
      await client.query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      const timeoutMs = Math.max(100, Math.floor(this.syncTimeoutMs));
      await client.query(`SET LOCAL statement_timeout = ${timeoutMs}`);

      const stateRes = await client.query(
        `SELECT current_revision FROM witness_revocation_state WHERE id = 1`,
      );
      if (stateRes.rows.length === 0) {
        throw new Error("witness_revocation_state singleton row missing");
      }
      const dbRevision = BigInt(stateRes.rows[0].current_revision);

      let result: RevocationSyncResult;

      if (!this.hasInitialSnapshot || this.appliedRevision < 0n) {
        const rowsRes = await client.query(
          `SELECT serial_hex, revocation_revision
           FROM witness_revoked_certificates
           ORDER BY revocation_revision ASC`,
        );

        const serials = rowsRes.rows.map((r: any) => String(r.serial_hex));
        await client.query("COMMIT");

        this.registry.applyAuthoritativeSnapshot(serials, dbRevision, monoSyncStartNs);
        this.appliedRevision = dbRevision;
        this.hasInitialSnapshot = true;

        result = {
          mode: "snapshot",
          appliedRevision: dbRevision.toString(),
          addedCount: serials.length,
          totalRevokedCount: this.registry.getFreshnessStatus().revokedCount,
          durationMs: Date.now() - startMs,
        };
      } else {
        if (dbRevision < this.appliedRevision) {
          throw new RevocationRollbackError(
            `PostgreSQL revocation revision regressed: ${dbRevision} < ${this.appliedRevision}`,
          );
        }

        if (dbRevision === this.appliedRevision) {
          await client.query("COMMIT");
          this.registry.applyAuthoritativeDelta([], dbRevision, monoSyncStartNs);
          result = {
            mode: "delta",
            appliedRevision: dbRevision.toString(),
            addedCount: 0,
            totalRevokedCount: this.registry.getFreshnessStatus().revokedCount,
            durationMs: Date.now() - startMs,
          };
        } else {
          const deltaRes = await client.query(
            `SELECT serial_hex, revocation_revision
             FROM witness_revoked_certificates
             WHERE revocation_revision > $1
             ORDER BY revocation_revision ASC`,
            [this.appliedRevision.toString()],
          );

          await client.query("COMMIT");

          // Verify strict contiguous revision sequence without gaps
          let expectedRev = this.appliedRevision + 1n;
          const addedSerials: string[] = [];
          for (const row of deltaRes.rows) {
            const rowRev = BigInt(row.revocation_revision);
            if (rowRev !== expectedRev) {
              this.hasInitialSnapshot = false;
              throw new RevocationContinuityError(
                `Revocation delta gap detected: expected revision ${expectedRev}, got ${rowRev}`,
              );
            }
            addedSerials.push(String(row.serial_hex));
            expectedRev += 1n;
          }

          if (expectedRev - 1n !== dbRevision) {
            this.hasInitialSnapshot = false;
            throw new RevocationContinuityError(
              `Revocation delta incomplete: last row revision ${expectedRev - 1n} != state revision ${dbRevision}`,
            );
          }

          this.registry.applyAuthoritativeDelta(addedSerials, dbRevision, monoSyncStartNs);
          this.appliedRevision = dbRevision;

          result = {
            mode: "delta",
            appliedRevision: dbRevision.toString(),
            addedCount: addedSerials.length,
            totalRevokedCount: this.registry.getFreshnessStatus().revokedCount,
            durationMs: Date.now() - startMs,
          };
        }
      }

      this.consecutiveFailures = 0;
      this.lastErrorSummary = null;
      this.emitTelemetry({
        type: "sync_success",
        timestampMs: Date.now(),
        mode: result.mode,
        appliedRevision: result.appliedRevision,
        addedCount: result.addedCount,
        durationMs: result.durationMs,
      });

      return result;
    } catch (err: any) {
      const isTainted =
        !(client as any)._queryable ||
        Boolean((client as any)._ending) ||
        Boolean((client as any).connection?.stream?.destroyed);
      if (isTainted) {
        PostgresConnectionDisposalAdapter.emergencyEvictAndDestroy(this.pool, client, err);
      } else {
        try {
          await client.query("ROLLBACK");
        } catch (rbErr: any) {
          PostgresConnectionDisposalAdapter.emergencyEvictAndDestroy(this.pool, client, rbErr);
        }
      }

      this.consecutiveFailures += 1;
      this.lastErrorSummary = sanitizeErrorSummary(err);

      this.emitTelemetry({
        type: "sync_error",
        timestampMs: Date.now(),
        consecutiveFailures: this.consecutiveFailures,
        errorMessage: this.lastErrorSummary,
      });

      if (!this.registry.isFresh()) {
        this.emitTelemetry({
          type: "freshness_breached",
          timestampMs: Date.now(),
          consecutiveFailures: this.consecutiveFailures,
          errorMessage: this.lastErrorSummary,
        });
      }

      throw err;
    } finally {
      if ((client as any)._queryable && !((client as any).connection?.stream?.destroyed)) {
        client.release();
      }
    }
  }

  private scheduleNextPoll(delayMs: number): void {
    if (this.stopped) return;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
    }

    this.pollTimer = setTimeout(() => {
      if (this.stopped) return;
      void this.executePollTick();
    }, delayMs);

    if (typeof (this.pollTimer as any).unref === "function") {
      (this.pollTimer as any).unref();
    }
  }

  private async executePollTick(): Promise<void> {
    if (this.stopped) return;
    try {
      await this.syncOnce();
      if (!this.stopped) {
        this.scheduleNextPoll(this.pollIntervalMs);
      }
    } catch {
      if (!this.stopped) {
        const expDelay = Math.min(
          this.maxRetryDelayMs,
          this.baseRetryDelayMs * Math.pow(2, Math.max(0, this.consecutiveFailures - 1)),
        );
        const jitter = Math.floor(Math.random() * Math.min(250, expDelay * 0.25));
        this.scheduleNextPoll(expDelay + jitter);
      }
    }

    // Detect unexpected silent watch termination without waiting for an error callback
    if (
      this.etcdAdapter &&
      !this.stopped &&
      !this.etcdReattachInFlight &&
      !this.etcdWatchTimer &&
      (!this.etcdWatcher || !this.etcdWatcher.isWatching())
    ) {
      this.etcdWatchActive = false;
      void this.attachEtcdWatch(true);
    }
  }

  private scheduleEtcdReattach(): void {
    if (this.stopped || !this.etcdAdapter || this.etcdWatchTimer || this.etcdReattachInFlight) {
      return;
    }
    const expDelay = Math.min(
      this.maxRetryDelayMs,
      this.baseRetryDelayMs * Math.pow(2, Math.max(0, this.etcdConsecutiveFailures - 1)),
    );
    const jitter = Math.floor(Math.random() * Math.min(250, expDelay * 0.25));

    this.etcdWatchTimer = setTimeout(() => {
      this.etcdWatchTimer = null;
      if (this.stopped) return;
      void this.attachEtcdWatch(true);
    }, expDelay + jitter);

    if (typeof (this.etcdWatchTimer as any).unref === "function") {
      (this.etcdWatchTimer as any).unref();
    }
  }

  private attachEtcdWatch(isReconnect: boolean): Promise<void> {
    if (!this.etcdAdapter || this.stopped) {
      return Promise.resolve();
    }
    if (this.etcdReattachInFlight) {
      return this.etcdReattachInFlight;
    }

    this.etcdReattachInFlight = this.runAttachEtcdWatch(isReconnect).finally(() => {
      if (this.etcdReattachInFlight) {
        this.etcdReattachInFlight = null;
      }
    });
    return this.etcdReattachInFlight;
  }

  private async runAttachEtcdWatch(isReconnect: boolean): Promise<void> {
    if (!this.etcdAdapter || this.stopped) return;

    // Clean up any prior watcher before creating a replacement
    const myEpoch = ++this.etcdWatchEpoch;
    if (this.etcdWatcher) {
      const oldWatcher = this.etcdWatcher;
      this.etcdWatcher = null;
      this.etcdWatchActive = false;
      try {
        await oldWatcher.close();
      } catch {
        // Ignore cleanup errors on stale watcher
      }
    }

    if (this.stopped || myEpoch !== this.etcdWatchEpoch) return;

    try {
      const watcher = await this.etcdAdapter.watch(
        { prefix: this.etcdWatchPrefix },
        { timeoutMs: this.syncTimeoutMs },
        () => {
          if (this.stopped || myEpoch !== this.etcdWatchEpoch) return;
          this.emitTelemetry({
            type: "etcd_watch_event",
            timestampMs: Date.now(),
          });
          void this.syncOnce().catch(() => {
            // Telemetry already recorded; PG poll loop continues
          });
        },
        (err) => {
          if (this.stopped || myEpoch !== this.etcdWatchEpoch) return;
          this.etcdWatchActive = false;
          this.etcdConsecutiveFailures += 1;
          this.emitTelemetry({
            type: "etcd_watch_error",
            timestampMs: Date.now(),
            consecutiveFailures: this.etcdConsecutiveFailures,
            errorMessage: sanitizeErrorSummary(err),
          });
          const staleWatcher = this.etcdWatcher;
          this.etcdWatcher = null;
          if (staleWatcher) {
            void staleWatcher.close().catch(() => undefined);
          }
          this.scheduleEtcdReattach();
        },
      );

      if (this.stopped || myEpoch !== this.etcdWatchEpoch) {
        await watcher.close().catch(() => undefined);
        return;
      }

      this.etcdWatcher = watcher;
      this.etcdWatchActive = true;
      this.etcdConsecutiveFailures = 0;

      // On reattachment after error/compaction/disconnect, catch up from PostgreSQL
      // without advancing freshness unless PostgreSQL syncOnce() itself succeeds.
      if (isReconnect && !this.stopped) {
        void this.syncOnce().catch(() => {
          // Telemetry already recorded; PG poll loop continues
        });
      }
    } catch (err) {
      if (this.stopped || myEpoch !== this.etcdWatchEpoch) return;
      // etcd watch failure must NOT block startup or disable PG polling
      this.etcdWatchActive = false;
      this.etcdConsecutiveFailures += 1;
      this.emitTelemetry({
        type: "etcd_watch_error",
        timestampMs: Date.now(),
        consecutiveFailures: this.etcdConsecutiveFailures,
        errorMessage: sanitizeErrorSummary(err),
      });
      this.etcdReattachInFlight = null;
      this.scheduleEtcdReattach();
    }
  }

  private emitTelemetry(event: RevocationWorkerTelemetryEvent): void {
    if (this.onTelemetry) {
      try {
        this.onTelemetry(event);
      } catch {
        // Never allow telemetry callback errors to break worker execution
      }
    }
  }
}
