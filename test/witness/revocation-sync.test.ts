/**
 * Web3User Permission Lab - Milestone 13-D Phase D2: Revocation Sync Worker Tests
 *
 * Tests (BLK-02 fix):
 * 1. RevocationRegistry.syncRevokedSerials replaces the set and marks fresh.
 * 2. FileRevocationSource reads/normalizes a JSON list; throws on bad input.
 * 3. RevocationSyncWorker syncOnce success: stale registry becomes fresh.
 * 4. RevocationSyncWorker syncOnce failure: registry untouched (fail closed).
 * 5. Worker rejects intervals >= 30,000 ms (the freshness bound).
 * 6. Worker start/stop: ticks while running, stops cleanly.
 * 7. Overlapping ticks are skipped (no concurrent fetches).
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { RevocationRegistry } from "../../src/witness/auth.js";
import {
  FileRevocationSource,
  RevocationSyncWorker,
  type RevocationSyncSource,
} from "../../src/witness/revocation-sync.js";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe("Revocation sync worker (BLK-02 fix)", () => {
  let registry: RevocationRegistry;
  let workers: RevocationSyncWorker[];

  beforeEach(() => {
    registry = RevocationRegistry.getInstance();
    registry.reset();
    workers = [];
  });

  afterEach(() => {
    for (const worker of workers) {
      worker.stop();
    }
    registry.reset();
  });

  function track(worker: RevocationSyncWorker): RevocationSyncWorker {
    workers.push(worker);
    return worker;
  }

  describe("RevocationRegistry.syncRevokedSerials", () => {
    it("replaces the revoked set instead of merging it", () => {
      registry.revokeSerial("aa11");
      expect(registry.isRevoked("aa11")).toBe(true);

      registry.syncRevokedSerials(["BB22", "0xcc33"]);
      expect(registry.isRevoked("aa11")).toBe(false);
      expect(registry.isRevoked("bb22")).toBe(true);
      expect(registry.isRevoked("cc33")).toBe(true);
    });

    it("marks the registry fresh at sync time", () => {
      registry.setLastSyncTime(Date.now() - 60_000);
      expect(() => registry.assertFreshness()).toThrow(/freshness bound exceeded/);

      registry.syncRevokedSerials([]);
      expect(() => registry.assertFreshness()).not.toThrow();
      expect(registry.getLastSyncTimestamp()).toBeGreaterThan(Date.now() - 5_000);
    });
  });

  describe("FileRevocationSource", () => {
    let dir: string;

    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), "web3user-revocation-"));
    });

    afterEach(async () => {
      await rm(dir, { recursive: true, force: true });
    });

    it("reads and normalizes serials from a JSON list file", async () => {
      const path = join(dir, "revocations.json");
      await writeFile(path, JSON.stringify({ revokedSerials: ["AB12", "0xCd34", ""] }));
      const source = new FileRevocationSource(path);
      expect(await source.fetchRevokedSerials()).toEqual(["ab12", "cd34", ""]);
    });

    it("throws on a missing file", async () => {
      const source = new FileRevocationSource(join(dir, "missing.json"));
      await expect(source.fetchRevokedSerials()).rejects.toThrow(/ENOENT/);
    });

    it("throws on invalid JSON", async () => {
      const path = join(dir, "bad.json");
      await writeFile(path, "{ not json");
      const source = new FileRevocationSource(path);
      await expect(source.fetchRevokedSerials()).rejects.toThrow(/not valid JSON/);
    });

    it("throws on a wrong shape", async () => {
      const path = join(dir, "shape.json");
      await writeFile(path, JSON.stringify({ revoked: ["aa"] }));
      const source = new FileRevocationSource(path);
      await expect(source.fetchRevokedSerials()).rejects.toThrow(/invalid shape/);
    });
  });

  describe("RevocationSyncWorker", () => {
    it("syncOnce success makes a stale registry fresh again", async () => {
      const source: RevocationSyncSource = {
        fetchRevokedSerials: async () => ["deadbeef"],
      };
      const worker = track(new RevocationSyncWorker(source, { intervalMs: 10_000 }));

      registry.setLastSyncTime(Date.now() - 35_000);
      expect(() => registry.assertFreshness()).toThrow(/freshness bound exceeded/);

      await worker.syncOnce();
      expect(() => registry.assertFreshness()).not.toThrow();
      expect(registry.isRevoked("deadbeef")).toBe(true);
      expect(worker.getStatus().lastError).toBeNull();
      expect(worker.getStatus().lastSyncAtMs).not.toBeNull();
    });

    it("syncOnce failure leaves the registry untouched (fail closed)", async () => {
      const source: RevocationSyncSource = {
        fetchRevokedSerials: async () => {
          throw new Error("source unreachable");
        },
      };
      const errors: Error[] = [];
      const worker = track(
        new RevocationSyncWorker(source, {
          intervalMs: 10_000,
          onError: (err) => errors.push(err),
        }),
      );

      registry.setLastSyncTime(Date.now() - 35_000);
      await worker.syncOnce();

      expect(() => registry.assertFreshness()).toThrow(/freshness bound exceeded/);
      expect(worker.getStatus().lastError).toMatch(/source unreachable/);
      expect(worker.getStatus().lastSyncAtMs).toBeNull();
      expect(errors).toHaveLength(1);
    });

    it("rejects an interval at or above the 30-second freshness bound", () => {
      const source: RevocationSyncSource = { fetchRevokedSerials: async () => [] };
      expect(() => new RevocationSyncWorker(source, { intervalMs: 30_000 })).toThrow(
        /below the 30-second freshness bound/,
      );
      expect(() => new RevocationSyncWorker(source, { intervalMs: 0 })).toThrow(
        /between 1 and 29,999 ms/,
      );
    });

    it("ticks while started and stops cleanly", async () => {
      let calls = 0;
      const source: RevocationSyncSource = {
        fetchRevokedSerials: async () => {
          calls += 1;
          return [];
        },
      };
      const worker = track(new RevocationSyncWorker(source, { intervalMs: 50 }));

      worker.start();
      expect(worker.getStatus().running).toBe(true);
      await sleep(170);
      expect(calls).toBeGreaterThanOrEqual(2);
      expect(() => registry.assertFreshness()).not.toThrow();

      worker.stop();
      expect(worker.getStatus().running).toBe(false);
      const callsAtStop = calls;
      await sleep(150);
      expect(calls).toBe(callsAtStop);
    });

    it("skips overlapping ticks instead of running concurrent fetches", async () => {
      let concurrent = 0;
      let maxConcurrent = 0;
      let calls = 0;
      const source: RevocationSyncSource = {
        fetchRevokedSerials: async () => {
          calls += 1;
          concurrent += 1;
          maxConcurrent = Math.max(maxConcurrent, concurrent);
          await sleep(80);
          concurrent -= 1;
          return [];
        },
      };
      const worker = track(new RevocationSyncWorker(source, { intervalMs: 20 }));
      worker.start();
      await sleep(220);
      worker.stop();
      expect(maxConcurrent).toBe(1);
      expect(calls).toBeLessThanOrEqual(5);
    });
  });
});
