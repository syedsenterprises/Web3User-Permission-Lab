# Web3User M1 — P1–P3 Implementation & Verification Report

**Date:** 2026-12-13  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Overall Classification:** **PASS** *(Authorized P1–P3 changes implemented, compiled, and verified; `36/36` targeted + regression tests passed, `0` failed, `0` skipped)*

---

## 1. Authorized Files Changed

1. `src/witness/snapshot-manager.ts` (`P1`: `F-STEP5-01` & `F-STEP5-03`)
2. `test/witness/snapshot-manager.test.ts` (`P2`: `F-STEP5-01`, `F-STEP5-03`, `F-STEP5-04` regression tests)
3. `docs/OPERATIONS.md` (`P3`: `F-STEP5-02`, `F-STEP6-01`, `F-STEP6-02` operational notes)
4. `docs/reports/M1-P1-P3-IMPLEMENTATION-REPORT.md` (this report)

**Preservation:** `src/witness/schema.sql`, production defaults (`healthPort=undefined`, `E2=false`, `E3=false`, `maxAdmissionRetries=0`), active K8s namespace `web3user-5i66-k8s` + `postgres-5i66-pvc`, and all pre-existing modified/untracked files remain untouched. No `git add`, `git commit`, or `git push` was executed.

---

## 2. Implementation Details & Advisory Classification

| Advisory | Classification | Implementation & Verification Summary |
|---|---|---|
| **F-STEP5-01** | **PASS** | Added `VALID_EPOCH_LIFECYCLE_STATES` (`"INITIAL" \| "ACTIVE" \| "QUARANTINED" \| "TERMINATED"`) and `Number.isSafeInteger(m.epochHeight) && m.epochHeight >= 0` validation in `verifyAndDeserializeSnapshot()`, throwing `SnapshotIntegrityError` (`INVALID_EPOCH_STATE` / `INVALID_EPOCH_HEIGHT`) even when outer `integrityHash` and `snapshotHash` are recomputed. |
| **F-STEP5-02** | **PASS** *(Documented)* | Documented `witness_snapshots_pkey` (`23505`) duplicate-index behavior for crashed `STAGED` rows until `cleanupGracePeriodSeconds` (`3600s` default) expires in `docs/OPERATIONS.md` (§2.3). |
| **F-STEP5-03** | **PASS** | Hardened `PosixSnapshotStorageBackend.resolveSafePath()` with `isStrictlyInsideRoot()` (Windows case-insensitive normalization) + `fs.realpathSync()` on `rootDir` and deepest existing ancestor + dangling `lstatSync`/`readlinkSync` symlink check, rejecting symlink escapes with `SnapshotError(..., "PATH_TRAVERSAL_REJECTED")` without creating directories. |
| **F-STEP5-04** | **PASS** | Added tests in `test/witness/snapshot-manager.test.ts` verifying `cleanupSnapshots()` propagates non-`ENOENT` (`EIO`) `storage.delete()` errors without deleting the DB row (`status = 'DELETING'`), and `loadAndVerifyStrict()` rejects a `STAGED` row with `SnapshotIntegrityError` (`SNAPSHOT_NOT_COMMITTED`). |
| **F-STEP6-01** | **PASS** *(Documented)* | Documented in `docs/OPERATIONS.md` (§2.3) that `cleanupSnapshots()` does not acquire the compaction advisory lock and requires `cleanupGracePeriodSeconds >= maxCompactionCycle`. |
| **F-STEP6-02** | **PASS** *(Documented)* | Documented in `docs/OPERATIONS.md` (§2.3) that `Etcd3CompactionClient.getStatus()` leaves `compactedRevision` undefined across restarts until compaction or idempotent `ALREADY_COMPACTED` reconciliation. |

---

## 3. Windows / POSIX Symlink Behavior (`F-STEP5-03`)

- On Windows (`process.platform === "win32"`), `isStrictlyInsideRoot()` normalizes path casing (`toLowerCase()`) before prefix comparison so `fs.realpathSync()` drive-letter casing differences do not cause false positives or bypasses.
- In `test/witness/snapshot-manager.test.ts`, the `F-STEP5-03` test creates an outside temp directory linked into `tmpDir` using `"junction"` on Windows (`"dir"` on POSIX), which succeeded without elevated privileges and verified `putAndVerify()` rejects the escaped path (`PATH_TRAVERSAL_REJECTED`).

---

## 4. Verification Commands & Results

1. **`npx tsc --noEmit`** → **Exit `0`**
2. **`npm run build`** → **Exit `0`** (`dist/witness/daemon.js`, `schema.sql`, `proto/` built)
3. **`git diff --check -- src/witness/snapshot-manager.ts test/witness/snapshot-manager.test.ts docs/OPERATIONS.md`** → **Exit `0`**
4. **Targeted & Regression Vitest Suites (`NO_PROXY=127.0.0.1,localhost`):**
   ```powershell
   npx vitest run test/witness/snapshot-manager.test.ts test/witness/cloud-kms-live-guardrails.test.ts test/witness/witness-daemon-5i-67.test.ts test/witness/observability-readiness-5i-54.test.ts test/witness/readiness-and-rpc-attempts-5i-49.test.ts test/witness/forced-shutdown-safety-5i-43c.test.ts test/witness/deferred-cleanup-and-recovery-5i-43d.test.ts
   ```
   - **Exit:** `0`
   - **Result:** **7/7 test files passed, 36/36 tests passed, 0 failed, 0 skipped** (`29.52s`):
     - `snapshot-manager.test.ts`: `13/13` passed
     - `cloud-kms-live-guardrails.test.ts`: `7/7` passed
     - `witness-daemon-5i-67.test.ts`: `4/4` passed
     - `forced-shutdown-safety-5i-43c.test.ts`: `4/4` passed
     - `deferred-cleanup-and-recovery-5i-43d.test.ts`: `3/3` passed
     - `readiness-and-rpc-attempts-5i-49.test.ts`: `3/3` passed
     - `observability-readiness-5i-54.test.ts`: `2/2` passed

---

## 5. Remaining Risks & Incomplete Checks

- **Full-Repo Vitest Suite:** Not executed in this turn (targeted + KMS guardrail + daemon + observability + shutdown suites ran; `36/36` passed).
- **POSIX (`Linux`/`macOS`) Symlink Execution:** Verified via `"junction"` on Windows and `realpathSync` logic; POSIX `"dir"` symlink execution will be covered in Linux CI once committed.
- **Git Integration:** Working-tree changes remain uncommitted on `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` pending your commit authorization.
