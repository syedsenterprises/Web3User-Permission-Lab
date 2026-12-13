# Web3User M1 — BLK-12 Hardening & Repository Integration Plan

**Date:** 2026-12-13  
**Baseline:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Preflight Reference:** `docs/reports/M1-REPOSITORY-INTEGRATION-PREFLIGHT.md`

---

## 1. Scope Summary

M1 closes the actionable code/test/documentation items in `BLK-12` (`F-STEP5-01`, `F-STEP5-03`, `F-STEP5-04`, and runbook notes for `F-STEP5-02`/`F-STEP6-01`/`F-STEP6-02`) and verifies the working tree is clean and test-green ahead of any authorized Git commit or M2 cloud/K8s work.

*(Note: Both BLK-03 follow-ups from Dec 3 are already implemented and passing `7/7` in `test/witness/cloud-kms-live-guardrails.test.ts`, so no BLK-03 guardrail edits are needed.)*

---

## 2. Ordered Patch Plan

### Patch P1 — `src/witness/snapshot-manager.ts` (`F-STEP5-01` & `F-STEP5-03`)
1. **`F-STEP5-01` (`verifyAndDeserializeSnapshot`, lines ~315–352):**
   - Validate `m.epochState` against the allowed `EpochState` values (`"ACTIVE" | "FROZEN" | "RETIRED"` — import/reuse existing `EpochState` type/values from `state-machine-types.ts`) and validate `Number.isSafeInteger(m.epochHeight) && m.epochHeight >= 0`, throwing `SnapshotIntegrityError` on mismatch.
2. **`F-STEP5-03` (`PosixSnapshotStorageBackend.resolveSafePath`, lines ~512–521):**
   - Compute `realRoot = fs.existsSync(this.rootDir) ? fs.realpathSync(this.rootDir) : path.resolve(this.rootDir)` and `realRootWithSep`.
   - Walk up from `path.resolve(uri)` to the deepest existing ancestor, resolve `fs.realpathSync(ancestor)`, re-append the non-existent relative suffix, and verify `resolvedReal.startsWith(realRootWithSep)` (throwing `SnapshotError(..., "PATH_TRAVERSAL_REJECTED")` if a symlink escapes `rootDir`).

### Patch P2 — `test/witness/snapshot-manager.test.ts` (`F-STEP5-04` + `F-STEP5-01` + `F-STEP5-03`)
Add targeted tests:
1. `F-STEP5-01`: Rejects snapshot payload with invalid `m.epochState` or non-safe/negative `m.epochHeight` (with recomputed outer `integrityHash`/`snapshotHash`) via `SnapshotIntegrityError`.
2. `F-STEP5-03`: Rejects POSIX symlink inside `rootDir` pointing outside `rootDir` with `SnapshotError` (`PATH_TRAVERSAL_REJECTED`).
3. `F-STEP5-04a`: `cleanupSnapshots()` propagates/records non-`ENOENT` errors thrown by `storage.delete()` without deleting the DB row.
4. `F-STEP5-04b`: `loadAndVerifyStrict()` rejects a `STAGED` snapshot row with `SnapshotIntegrityError` (`SNAPSHOT_NOT_COMMITTED`).

### Patch P3 — `docs/OPERATIONS.md` (`F-STEP5-02`, `F-STEP6-01`, `F-STEP6-02`)
Add a concise subsection under Backup Consistency / Safe Disaster Recovery documenting:
- `F-STEP5-02`: `STAGED` row `23505` duplicate-index behavior until 1-hour `cleanupSnapshots()` grace expiry.
- `F-STEP6-01`: `cleanupSnapshots()` 1-hour grace period must remain `>=` max compaction cycle.
- `F-STEP6-02`: `Etcd3CompactionClient.getStatus()` leaves `compactedRevision` undefined across restarts until first compaction or idempotent `ALREADY_COMPACTED` reconciliation.

### Patch P4 — Optional EOF Whitespace & Final Verification (No Auto-Commit)
- Leave `src/witness/schema.sql:520` untouched unless user authorizes fixing the trailing blank line for repo-wide `git diff --check`.
- Preserve all pre-existing untracked files (`funding/application/`, `scripts/benchmark/`, `scratch/`, `website-preview/`, `docs/reports/`, `docs/strategy/`).

---

## 3. Verification Commands & Expected Outcomes

Run in order after Patches P1–P3:
1. `npx tsc --noEmit` → **Exit `0`** (`0` diagnostics)
2. `npm run build` → **Exit `0`** (`dist/witness/daemon.js`, `schema.sql`, `proto/` intact)
3. `$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"; npx vitest run test/witness/snapshot-manager.test.ts test/witness/cloud-kms-live-guardrails.test.ts test/witness/witness-daemon-5i-67.test.ts test/witness/observability-readiness-5i-54.test.ts test/witness/readiness-and-rpc-attempts-5i-49.test.ts` → **All passed, `0` failed**
4. `git diff --check -- src/witness/snapshot-manager.ts test/witness/snapshot-manager.test.ts docs/OPERATIONS.md` → **Exit `0`**

---

## 4. Stop Conditions

**STOP immediately and report** if:
- Any existing `snapshot-manager.test.ts` or Witness test fails after P1–P3.
- `fs.realpathSync()` behavior on Windows (`C:\Users\...` vs short paths / drive casing) breaks existing `PosixSnapshotStorageBackend` tests.
- Any edit would overwrite unrelated user work (`funding/`, `website-preview/`, `scratch/`, `scripts/benchmark/`).
- No `git add`, `git commit`, or `git push` may be executed without explicit user authorization.
