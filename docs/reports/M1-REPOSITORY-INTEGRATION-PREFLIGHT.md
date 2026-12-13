# Web3User M1 — Repository Integration & BLK-12 Preflight Report

**Date:** 2026-12-13  
**Mode:** Read-Only Inspection (zero source, dependency, Git, Docker, Kubernetes, or cloud mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`

---

## 1. Git Working Tree Inventory

- **Staged Changes (`git diff --cached --name-status`):** None (`0` staged files).
- **Modified Tracked Files (`21` total):**
  - **Runtime / Daemon / Packaging (5I.67):** `Dockerfile`, `package.json`
  - **Witness Core & Admission / E2-E3 / Observability (5I.x–5I.54):** `src/witness/grpc-server.ts`, `src/witness/grpc-service.ts`, `src/witness/postgres-store.ts`, `src/witness/remote-witness-client.ts`, `src/witness/schema.sql`
  - **Cloud KMS Hardening (`BLK-03`):** `src/witness/aws-kms-signer.ts`, `src/witness/cloud-kms-signer.ts`, `src/witness/gcp-kms-signer.ts`, `src/witness/signer-factory.ts`
  - **Tests:** `test/witness/cloud-kms-e2e-pipeline.test.ts`, `test/witness/cloud-kms-signer.test.ts`, `test/witness/grpc-kms-integration.test.ts`, `test/witness/signer-factory.test.ts`
  - **Docs & Website Preview (Pre-existing):** `docs/OPERATIONS.md`, `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`, `docs/web3user-engineering-roadmap-2026-11-03.md`, `website-preview/index.html`, `website-preview/robots.txt`, `website-preview/sitemap.xml`
- **Untracked Files / Directories (`40` entries):**
  - **Witness Source & Migrations:** `src/witness/admission-control.ts`, `src/witness/daemon.ts`, `src/witness/migrations/006_blk03_partition_epochs.sql`, `src/witness/migrations/006_blk03_partition_epochs.rollback.sql`
  - **Witness Tests & Helpers (`27` files):** `accumulator-lock-wait-p7-3b.test.ts` through `witness-daemon-5i-67.test.ts`, plus `test/witness/helpers/kms-live-guardrails.ts`
  - **Reports & Strategy:** `docs/reports/` (Stages 5I.51–5I.67 + preflight/feasibility/consolidated reports), `docs/strategy/` (`WEB3USER-BETA-LAUNCH-300K-FUNDRAISING-EXECUTION-PLAN.md`, `WEB3USER-REMAINING-ENGINEERING-ROADMAP.md`)
  - **Preserved Pre-Existing User Work (Do NOT Delete/Modify):** `funding/application/WEB3USER-FINAL-SUBMISSION-READINESS-REVIEW.md`, `funding/application/WEB3USER-FUNDING-READINESS-AUDIT.md`, `scripts/benchmark/`, `scratch/`, `website-preview/ads.txt`, `website-preview/docs/`, `website-preview/favicon.ico`, `website-preview/llms.txt`
- **Diff Hygiene (`git diff --check`):** Exited `2` solely due to `src/witness/schema.sql:520: new blank line at EOF` (plus 3 LF→CRLF warnings on `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`, `website-preview/robots.txt`, `website-preview/sitemap.xml`).

---

## 2. Stage 5I.x–5I.67 Deliverable Mapping

| Stage Range | Source / Migration / Config Files | Tests | Reports |
|---|---|---|---|
| **BLK-03 Partitioning & E2/E3 / Admission / Shutdown (5I.26–5I.43D)** | `admission-control.ts`, `grpc-service.ts`, `grpc-server.ts`, `postgres-store.ts`, `remote-witness-client.ts`, `schema.sql`, `migrations/006_*` | `partition-epochs-p1`..`p7-3b`, `admission-control-5i-34`, `admission-retry-5i-38`, `benchmark-telemetry-5i-40`, `commit-queue-isolation-b4-5i-43a`, `operation-scope-shutdown-5i-43b`, `forced-shutdown-safety-5i-43c`, `deferred-cleanup-and-recovery-5i-43d` | Artifacts + `STAGE-5I-51-FINAL-REPORT.md` |
| **BLK-03 Cloud KMS & Guardrails (5G / 5I.63 / 5I.64)** | `aws-kms-signer.ts`, `gcp-kms-signer.ts`, `cloud-kms-signer.ts`, `signer-factory.ts` | `cloud-kms-signer.test.ts`, `cloud-kms-live-guardrails.test.ts`, `cloud-kms-live.real.test.ts`, `aws-kms-constructor-guard.test.ts`, `helpers/kms-live-guardrails.ts` | `STAGE-5I-63-*`, `STAGE-5I-64-*` |
| **Observability, Readiness & Alerting (5I.49–5I.65)** | `grpc-server.ts`, `remote-witness-client.ts` | `readiness-and-rpc-attempts-5i-49.test.ts`, `observability-readiness-5i-54.test.ts` | `STAGE-5I-53-*`..`STAGE-5I-65-*` |
| **Daemon, Runtime Container & K8s Probes (5I.66–5I.67)** | `src/witness/daemon.ts`, `package.json`, `Dockerfile` | `witness-daemon-5i-67.test.ts` | `STAGE-5I-66-*`, `STAGE-5I-67-*` |

---

## 3. Audit of Stage 2-B.2 Advisories (`F-STEP5-01`..`F-STEP6-02`)

1. **`F-STEP5-01` (`src/witness/snapshot-manager.ts:279-351`, `verifyAndDeserializeSnapshot`)**
   - **Existing:** Validates `bytes`, `byteSize`, `snapshotHash`, `formatVersion`, `canonicalizationVersion`, `integrityHash`, `clusterId`, `epochId`, `lastAppliedAppIndex`, `chainHeadHash`, `lastPhysicalCursor`, `committedTickets`. Does **not** explicitly check `m.epochState` against `EpochState` or `Number.isSafeInteger(m.epochHeight)`.
   - **Missing:** Explicit `EpochState` enum guard and `Number.isSafeInteger(m.epochHeight) && m.epochHeight >= 0` check throwing `SnapshotIntegrityError`.
   - **Existing Coverage:** `test/witness/snapshot-manager.test.ts` tests hash/version corruption, not `epochState`/`epochHeight` tampering with recomputed hash.
   - **Minimal Change:** Add 6-line validation in `verifyAndDeserializeSnapshot()`. Low regression risk.

2. **`F-STEP5-02` (`src/witness/snapshot-manager.ts:968`, `createAndPublishSnapshot`)**
   - **Existing:** Fails deterministically with `witness_snapshots_pkey` (`23505`) if retried at the exact same `(cluster_id, epoch_id, snapshot_index)` before `cleanupSnapshots()` purges the expired `STAGED` row.
   - **Disposition (`Stage 2-B.3`):** **Accept as Designed** — document in `docs/OPERATIONS.md` rather than altering primary-key uniqueness semantics.

3. **`F-STEP5-03` (`src/witness/snapshot-manager.ts:512-521`, `PosixSnapshotStorageBackend.resolveSafePath`)**
   - **Existing:** Uses lexical `path.resolve(uri)` and `resolved.startsWith(rootWithSep)` without resolving symlinks via `fs.realpathSync()`.
   - **Missing:** Symlink containment verification so a symlink inside `rootDir` pointing outside `rootDir` cannot bypass `resolveSafePath()`.
   - **Minimal Change:** Resolve `fs.realpathSync(this.rootDir)` (when `rootDir` exists) and resolve `fs.realpathSync()` on the deepest existing ancestor of `resolved` (handling non-existent leaf/parent dirs during `putAndVerify()`), verifying containment inside `realRootWithSep`. Low regression risk if tested on Windows/POSIX.

4. **`F-STEP5-04` (`test/witness/snapshot-manager.test.ts`)**
   - **Existing:** `loadAndVerifyStrict()` (`src/witness/snapshot-manager.ts:1239-1255`) throws `SnapshotIntegrityError(..., "SNAPSHOT_NOT_COMMITTED")` when row is missing or `status !== "COMMITTED"`, and `cleanupSnapshots()` handles `storage.delete()` errors. `snapshot-manager.test.ts` tests `loadAndVerifyStrict()` on corrupt bytes (line 394) and DB status constraint (line 506), but lacks dedicated tests for: (a) `storage.delete()` throwing non-`ENOENT`, and (b) `loadAndVerifyStrict()` rejecting a `STAGED` row.
   - **Minimal Change:** Add 2 targeted tests in `test/witness/snapshot-manager.test.ts`. Zero production-code risk.

5. **`F-STEP6-01` (`src/witness/snapshot-manager.ts:1261`, `cleanupSnapshots`)**
   - **Existing:** Protected by 1-hour grace period + `witness_raft_state.last_snapshot_hash` + `INV-COMP-01` safety buffer without acquiring the compaction advisory lock.
   - **Disposition (`Stage 2-B.3`):** **Accept as Mitigated** — add runbook note in `docs/OPERATIONS.md` confirming `gracePeriodSeconds >= maxCompactionCycle`.

6. **`F-STEP6-02` (`src/witness/compaction-coordinator.ts:283-299`, `Etcd3CompactionClient.getStatus`)**
   - **Existing:** `getStatus()` returns `{ currentRevision }` without `compactedRevision` (unavailable from `maintenance.status()`), so `currentCompactedRevision` starts `null` after restart until compaction or `ALREADY_COMPACTED` reconciliation.
   - **Disposition (`Stage 2-B.3`):** **Accept as Mitigated** — add runbook note in `docs/OPERATIONS.md`.

---

## 4. Audit of BLK-03 Follow-Ups

- **Finding:** Both follow-ups listed in the Dec 3 assessment (`shared live-test confirmation/fingerprint env vars` and `missing offline negative-branch unit tests for assertSandboxGuardrails()`) are **ALREADY IMPLEMENTED AND PASSING**:
  - `test/witness/helpers/kms-live-guardrails.ts` enforces strict provider-separated env vars (`WITNESS_AWS_SANDBOX_CONFIRM` / `WITNESS_AWS_EXPECTED_KEY_FINGERPRINT` vs `WITNESS_GCP_SANDBOX_CONFIRM` / `WITNESS_GCP_EXPECTED_KEY_FINGERPRINT`).
  - `test/witness/cloud-kms-live-guardrails.test.ts` (195 lines) tests negative branches offline and passed **`7/7` (`11ms`)** during this preflight.
  - **M1 Action Needed:** None (mark both BLK-03 follow-ups **CLOSED**).

---

## 5. `src/witness/schema.sql` EOF Whitespace Assessment

- `git diff --check` reports `src/witness/schema.sql:520: new blank line at EOF.`
- **Assessment:** **Not functionally necessary.** PostgreSQL ignores trailing blank lines. Removing the single trailing blank line at EOF is purely optional if a repo-wide `git diff --check` exit `0` gate is enforced prior to committing `main`; otherwise leave `schema.sql` untouched to avoid unnecessary diff churn.
