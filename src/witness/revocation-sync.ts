/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: Revocation Sync Worker
 *
 * Background worker that keeps the in-process RevocationRegistry fresh so the
 * witness service can serve traffic for longer than the 30-second freshness
 * bound. Before this worker existed, `setLastSyncTime` / `revokeSerial` had
 * no production caller at all: `lastSyncTimestamp` was set once at process
 * start and never updated, so ~30 seconds after startup every mTLS peer
 * verification failed closed with gRPC INTERNAL (BLK-02).
 *
 * Fail-closed contract (do not weaken it):
 * - The registry is updated ONLY after a successful fetch from a real source.
 * - A failed fetch leaves the registry untouched, so verification keeps
 *   failing closed instead of silently trusting stale revocation data.
 * - The sync interval must be strictly below the 30-second freshness bound;
 *   the constructor rejects anything >= 30,000 ms.
 *
 * Sources are pluggable. `FileRevocationSource` is the built-in one: the
 * operator maintains a JSON revocation list file and the worker re-reads it
 * every tick. An etcd-backed source can implement the same interface later
 * without touching the worker or the server wiring.
 */

import { readFile } from "node:fs/promises";
import { RevocationRegistry } from "./auth.js";

/**
 * A source of truth for revoked certificate serials. Implementations MUST
 * throw on any failure (unreadable file, invalid shape, unreachable store)
 * so the worker can fail closed. They MUST NOT return an empty or guessed
 * set on failure.
 */
export interface RevocationSyncSource {
  fetchRevokedSerials(): Promise<Iterable<string>>;
}

/** Normalize one serial: lowercase hex, optional 0x prefix stripped. */
export function normalizeSerial(serial: string): string {
  return serial.toLowerCase().replace(/^0x/, "");
}

/**
 * Reads a JSON revocation list file on every tick. File shape:
 *   { "revokedSerials": ["ab12...", "0xCD34...", ...] }
 * A missing file, invalid JSON, or wrong shape throws, so the worker fails
 * closed instead of marking the registry fresh with no data.
 */
export class FileRevocationSource implements RevocationSyncSource {
  constructor(private readonly filePath: string) {}

  async fetchRevokedSerials(): Promise<string[]> {
    const raw = await readFile(this.filePath, "utf-8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err: any) {
      throw new Error(
        `Revocation list file is not valid JSON (${this.filePath}): ${err.message}`,
      );
    }
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      !Array.isArray((parsed as any).revokedSerials) ||
      !(parsed as any).revokedSerials.every((s: unknown) => typeof s === "string")
    ) {
      throw new Error(
        `Revocation list file has an invalid shape (${this.filePath}): expected { "revokedSerials": string[] }`,
      );
    }
    return (parsed as { revokedSerials: string[] }).revokedSerials.map(normalizeSerial);
  }
}

export interface RevocationSyncWorkerOptions {
  /** Milliseconds between sync ticks. Must be < 30,000. Default 10,000. */
  intervalMs?: number;
  /** Called with the error on every failed sync (logging hook). Default: no-op. */
  onError?: (err: Error) => void;
}

export interface RevocationSyncStatus {
  running: boolean;
  /** Timestamp (ms) of the last successful sync, or null if none yet. */
  lastSyncAtMs: number | null;
  /** Message of the last failed sync, or null if the last sync succeeded. */
  lastError: string | null;
}

export class RevocationSyncWorker {
  private readonly registry: RevocationRegistry;
  private readonly source: RevocationSyncSource;
  private readonly intervalMs: number;
  private readonly onError: (err: Error) => void;
  private timer: NodeJS.Timeout | null = null;
  private syncInFlight = false;
  private stopped = false;
  private lastSyncAtMs: number | null = null;
  private lastError: string | null = null;

  constructor(
    source: RevocationSyncSource,
    options: RevocationSyncWorkerOptions = {},
    registry: RevocationRegistry = RevocationRegistry.getInstance(),
  ) {
    this.source = source;
    this.registry = registry;
    this.intervalMs = options.intervalMs ?? 10_000;
    if (this.intervalMs <= 0 || this.intervalMs >= 30_000) {
      throw new Error(
        `Revocation sync interval must be between 1 and 29,999 ms (below the 30-second freshness bound); got ${this.intervalMs} ms`,
      );
    }
    this.onError = options.onError ?? (() => {});
  }

  /** Start syncing: one immediate attempt, then every intervalMs. Idempotent. */
  start(): void {
    if (this.timer !== null) {
      return;
    }
    this.stopped = false;
    void this.syncOnce();
    this.timer = setInterval(() => {
      void this.syncOnce();
    }, this.intervalMs);
    // Do not keep the process alive on this timer alone.
    if (typeof this.timer.unref === "function") {
      this.timer.unref();
    }
  }

  /** Stop syncing. An in-flight sync is allowed to finish but will not apply. */
  stop(): void {
    this.stopped = true;
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  getStatus(): RevocationSyncStatus {
    return {
      running: this.timer !== null,
      lastSyncAtMs: this.lastSyncAtMs,
      lastError: this.lastError,
    };
  }

  /**
   * One sync tick. On success the registry is replaced with the fetched set
   * and marked fresh. On failure the registry is left untouched (fail closed)
   * and the error is recorded and reported via onError.
   */
  async syncOnce(): Promise<void> {
    if (this.syncInFlight) {
      return; // Skip overlapping tick; the in-flight sync covers this interval.
    }
    this.syncInFlight = true;
    try {
      const serials = await this.source.fetchRevokedSerials();
      if (this.stopped) {
        return;
      }
      this.registry.syncRevokedSerials(serials);
      this.lastSyncAtMs = Date.now();
      this.lastError = null;
    } catch (err: any) {
      this.lastError = err instanceof Error ? err.message : String(err);
      this.onError(err instanceof Error ? err : new Error(String(err)));
      // Deliberately do NOT touch the registry: stale stays fail-closed.
    } finally {
      this.syncInFlight = false;
    }
  }
}
