# Web3User — BLK-05 Phase 1: Cross-Store Disaster Recovery Technical Gap Analysis

**Date:** 2026-12-14  
**Mode:** Read-Only Engineering Investigation (zero restore execution, zero DB/cluster mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Status:** `BLK-05` remains **PARTIAL** and a **PRODUCTION BLOCKER**

---

## 1. Architecture & Recovery Flow (Verified From Source)

Web3User's durable state spans four stores across two subsystems:
1. **Core SDK (`Web3UserEngine`, Single-Host):** Embedded SQLite WAL (`src/authorization-store.ts`, `src/engine.ts`, `src/key-registry.ts`, `ClockGuard`).
2. **Witness Service (`src/witness/daemon.ts`, `grpc-server.ts`, `grpc-service.ts`, `postgres-store.ts`):**
   - **PostgreSQL 16 (Authoritative Witness Store):** Tickets, accumulators, `witness_signing_outbox`, `witness_epochs`, `witness_revocation_state`, `witness_revoked_certificates`, plus M13-D consensus tables (`witness_raft_state`, `witness_consensus_log`, `witness_snapshots`, `witness_snapshot_leases`).
   - **Snapshot Object Storage (`src/witness/snapshot-manager.ts`, `aws-s3-adapter.ts`):** POSIX FS, S3, or GCS holding serialized `ApplicationState` snapshots.
   - **Optional `etcd` v3.5.18 (`src/witness/etcd-client-adapter.ts`, `revocation-worker.ts`, `compaction-coordinator.ts`):** Watch acceleration for `BLK-02` revocation freshness and consensus compaction coordination.

### Actual Startup & Recovery Control Flow
- **Witness Daemon Startup (`src/witness/grpc-server.ts:330-341`):**
  1. `await options.serviceImpl.startupOutboxReconciliationSweep()` runs **before** `startupReconciliationComplete = true` and **before** `bindAsync()`.
  2. `await worker.start()` completes initial `RevocationFreshnessWorker` PostgreSQL `REPEATABLE READ READ ONLY` sync **before** binding the gRPC listener (`etcd` watch failure never blocks startup or disables the 5s PG polling fallback, `revocation-worker.ts:696`).
  3. `/readyz` stays `503` until `startupReconciliationComplete && !shuttingDown && admissionAccepting && databaseAvailable && revocationReady`.
- **Consensus State & Snapshot Recovery (`src/witness/consensus-store.ts:724-910`):**
  1. `PostgresConsensusStore.recover(epochId, { snapshotLoader })` reads `witness_raft_state` and `witness_consensus_log`.
  2. Fails closed (`UnverifiableDurableHistoryError`) if `maxLogIndex > last_consecutive_persisted_index` or if `witness_raft_state` is missing while log rows exist.
  3. Iterates `COMMITTED` rows in `witness_snapshots` (`snapshot_index <= L_c_persisted` descending), verifies via `SnapshotManager.loadAndVerify()` → `verifyAndDeserializeSnapshot()` (`epochState`, safe `epochHeight`, `byteSize`, `snapshotHash`, `integrityHash`), and falls back to an earlier snapshot or genesis (`startIndex = 1n`) if a snapshot is missing/corrupt.
  4. Replays contiguous segments `[startIndex, L_c_persisted]`, verifying `payload_hash` and `proposal_id` (failing closed on any gap or hash mismatch).

---

## 2. Existing Implementation & Test Evidence

| Capability | Verified Locally / Unit | Missing / Unverified |
|---|---|---|
| **Connection Disposal & Ambiguous PG Failures** | `PostgresConnectionDisposalAdapter` (`disposal-adapter.ts`), `disposal-and-recovery.test.ts` (3/3) | Production pool sizing under multi-AZ failover (`BLK-06`) |
| **Outbox Fencing, Lease Expiry & Process Restart** | `deferred-cleanup-and-recovery-5i-43d.test.ts` (3/3), Stage 5I.46 `SIGKILL` (6/6 simulator KMS) | Cross-store restore combined with `etcd` + SQLite |
| **Snapshot Atomic Publish, Integrity & Cleanup** | `snapshot-manager.test.ts` (13/13 incl. `F-STEP5-01/03/04`), `consensus-store.test.ts` | Live S3 (`6` skipped tests in `aws-s3-adapter.real.test.ts`) & live GCS (`BLK-07`) |
| **Compaction `ALREADY_COMPACTED` & 3-Node `etcd`** | `raft-compaction-reconciliation.real.test.ts`, `compaction-coordinator.real.test.ts` | Staging 3-node `etcd` restore aligned with PG PITR (`BLK-08`) |
| **PostgreSQL Physical PITR & K8s PVC Restart** | Stage 5I.49B PG 16.15 `pg_basebackup` + WAL PITR; Stage 5I.66 `kubeadm` PVC `503`→`200` | Automated off-host scheduled PITR + HA replica promotion (`BLK-06`) |
| **Cross-Store Cursor Alignment (`PG` ↔ `etcd`)** | **None** | **No code checks `witness_raft_state.last_applied_etcd_revision` vs live `etcd` revision on startup** |
| **Core SDK Budget Accumulator Reconciliation** | `ClockGuard` (`3600s` gap), `engine.keys.revoke()`, `engine.keys.register()`, `checkpoint("TRUNCATE")` | **No SDK API to reconcile historical budget spend or consumed auths after SQLite restore** |

---

## 3. Failure / Recovery Matrix (10 Required Scenarios)

| # | Scenario | Expected Safe Behavior | Existing Code Protection | Missing Code / Test Evidence | Fail Closed? | Required Monotonicity Invariant |
|---|---|---|---|---|---|---|
| **1** | **PG restored to earlier WAL point** | Detect PG cursor behind `etcd` / clients; fence stale epochs; revoke/rotate keys & drain TTLs before traffic | `startupOutboxReconciliationSweep()`, `ClockGuard` (SQLite only) | No PG-vs-`etcd` cursor check; no automated PG PITR + `etcd` alignment test | **Yes** | `restored.epoch_height` & `sequenceFloor` must not allow re-issuing consumed tickets |
| **2** | **`etcd` restored to older snapshot/revision** | Refuse consensus/compaction advancement until `etcd` catches up to or fences past PG `last_applied_etcd_revision` | `RevocationFreshnessWorker` falls back to PG 5s poll; `ALREADY_COMPACTED` reconciles compaction | **No startup check comparing `etcd.currentRevision` < `witness_raft_state.last_applied_etcd_revision`** | **Yes** (for consensus) | `etcd.revision >= witness_raft_state.last_applied_etcd_revision` (or fenced new epoch) |
| **3** | **SQLite client DB restored from earlier backup** | Fail closed if `startupGap > 3600s`; revoke active issuer keys; drain TTLs; reconcile on-chain & budgets | `ClockGuard` (`3600s`), `engine.keys.revoke()`, `engine.keys.register()` | **No SDK budget reconciliation API**; cross-store client+witness restore drill missing | **Yes** | Consumed auths & UTC budget spend must never decrease silently |
| **4** | **Snapshot object missing or hash mismatch** | Reject tampered snapshot; fall back to earlier `COMMITTED` snapshot + log replay, or fail closed if log compacted | `verifyAndDeserializeSnapshot()` (`F-STEP5-01/03`), `loadAndVerify()` fallback, `loadAndVerifyStrict()` | Live S3/GCS restore test (`BLK-07`) missing | **Yes** (if no valid base + log) | `snapshot.chainHeadHash` & `integrityHash` must match `witness_snapshots` |
| **5** | **PG & `etcd` disagree on consensus cursor** | Halt consensus apply & mark `/readyz` unhealthy until operator/epoch-advance reconciles divergence | None across stores (`consensus-store.ts` reads PG only) | **Missing cross-store cursor verification module & tests** | **Yes** | Single authoritative `(etcdRevision, subIndex)` ↔ `lastAppliedAppIndex` ordering |
| **6** | **Witness restarts with stale leases or outbox entries** | Sweep/fence expired outbox & leases before binding gRPC listener | `startupOutboxReconciliationSweep()`, `deferred-cleanup-and-recovery-5i-43d.test.ts`, Stage 5I.46 | Needs verification as part of post-PITR restore drill | **Yes** (for ambiguous commits) | Expired leases/outbox cannot double-commit or double-sign |
| **7** | **Revocation freshness not restored (`revocationReady=false`)** | `/readyz` returns `503`; gRPC rejects requests with `UNAVAILABLE (14)` | `RevocationRegistry` cold-start fail-closed + `RevocationFreshnessWorker` (`BLK-02`) | Verified locally (5I.66 `emptyDir` incident proved fail-closed `503`); needs DR drill inclusion | **Yes** | Monotonic `hrtime.bigint()` freshness & monotonic revocation revision |
| **8** | **Budget accumulators are rewound** | **Traffic MUST remain halted** until reviewed/tested recovery reconciles spend; never resume on receipt check alone | `docs/OPERATIONS.md` §4.1 Step 4 hard-stop policy | **No supported SDK budget-reconciliation API or reviewed recovery script exists** | **Yes** | Cumulative UTC spend `>=` true on-chain + in-flight spend |
| **9** | **Authorization replay possible after restore** | Revoke pre-restore issuer keys (`engine.keys.revoke()`), wait max TTL (`300s`), rely on on-chain nonces | `consumeSignedTransactionAuthorizationV3` checks `keyRow.status !== 'revoked'` + expiry | End-to-end replay-rejection verification inside a full DR drill | **Yes** | Revoked key IDs and expired `expiresAtSeconds` permanently rejected |
| **10** | **Recovery is interrupted and retried** | Idempotent cleanup (`DELETING` rows), idempotent `ALREADY_COMPACTED`, repeatable startup sweep | `cleanupSnapshots()` `DELETING` resume, `CompactionCoordinator`, `startupOutboxReconciliationSweep()` | Interrupted **cross-store** DR restore retry test not yet executed | **Yes** | Partial restore must never expose `STAGED` or unverified state as `READY` |

---

## 4. Dependency Analysis

- **Possible Locally Now (No Cloud/HA Needed):**
  1. Implement `CrossStoreCursorVerifier` (compares `witness_raft_state.last_applied_etcd_revision` / `compactedRevision` against live `etcd.maintenance.status()` and fails closed on divergence).
  2. Implement a local cross-store DR drill harness (host/Docker PG `pg_basebackup` + PITR + local 3-node `etcd` snapshot/restore + POSIX `SnapshotManager` + SQLite `VACUUM INTO` / `engine.keys.revoke()`), including interrupted-recovery retry tests.
  3. Implement/review a deterministic SQLite budget-reconciliation helper/script (or explicit epoch/key-rotation reset contract) for §4.1 Step 4.
- **Requires `BLK-06` (PostgreSQL HA / Automated PITR / TLS):** Automated off-host WAL archiving, multi-AZ replica promotion during/after restore, and `web3user_app` / `web3user_migrator` role verification.
- **Requires `BLK-07` (Live S3 / GCS Verification):** Restoring `SnapshotManager` snapshot objects from real AWS S3 (and/or GCS) buckets with KMS decryption and `If-None-Match` / `CRC32C` verification.
- **Requires `BLK-08` (Multi-Node `etcd` HA):** Staging 3-node `etcd` snapshot save/restore (`etcdctl snapshot save/restore`) aligned with PG PITR and live `BLK-02` watch reattachment.

### Beta Single-Store Drill vs. Full Production Cross-Store DR
- **Restricted Beta VM Drill (Stage A Gate):** Because the beta architecture uses **PG-only** (`BLK-02` PG polling fallback, no `etcd` Raft cluster required), a **single-store PostgreSQL backup + restore drill** (`pg_basebackup` + WAL restore → verify `/readyz` `200`, `GetSyncStatus`, and key/TTL drain) is sufficient and safe for the restricted non-prod beta VM (`<=25 RPS`).
- **Full Production Cross-Store DR (`BLK-05`):** Mandatory before unrestricted production; requires **both** PG HA + `etcd` Raft + S3/GCS snapshots + SQLite client reconciliation.

---

## 5. Missing Implementation Summary

1. **Cross-Store Cursor Reconciliation Guard:** Startup/recovery check verifying `etcd` revision `>=` PostgreSQL `witness_raft_state.last_applied_etcd_revision` (failing closed on `etcd` behind PG or PG behind `etcd` compacted floor).
2. **Reviewed Budget Reconciliation Mechanism:** Either a supported SDK administrative API or a separately tested, versioned recovery script for §4.1 Step 4 (so operators are not permanently blocked in a manual halt).
3. **Executable Cross-Store DR Drill Harness & Runbook Verification:** Automated script/test executing PG PITR + `etcd` snapshot restore + SnapshotManager verification + SQLite recovery + `/readyz` & `GetSyncStatus` post-restore checks.

---

## 6. Proposed RPO / RTO Measurement Methodology *(Recommendations — Not Verified Capabilities)*

> [!NOTE]
> The targets below are **recommended engineering targets**, **not** verified production capabilities. Zero cross-store RPO/RTO timings have been measured yet.

- **Recommended Staging Targets (to validate in drills):**
  - **RPO:** `<= 60 seconds` (governed by WAL archiving interval + snapshot/outbox state; `0` silent double-spend via fail-closed fencing).
  - **RTO:** `<= 15 minutes` (from fault declaration to `/readyz` HTTP `200` + `GetSyncStatus` OK).
- **Measurement Definitions:**
  - **RPO Measurement:** Record timestamp & sequence/revision (`T_last_committed`, `last_applied_etcd_revision`, `last_applied_app_index`) of the last committed transaction acknowledged before simulated failure, minus the latest transaction present after restore (`T_last_committed - T_restored_point`).
  - **RTO Measurement:** `T_traffic_resumed - T_fault_injected` (capturing timestamps for: fault injection, restore start, PG PITR complete, snapshot verify complete, `etcd` restore/re-align complete, Witness `/readyz` HTTP `200`, and `GetSyncStatus` pass).
- **Monotonicity Violation Detection:** Assert post-restore: (a) zero previously consumed `authorizationId` values return `ALLOW`, (b) cumulative UTC spend never regresses below pre-fault committed spend without an approved budget reset, (c) `witness_epochs` / `epoch_height` and `last_applied_app_index` never regress, and (d) `revocationReady: true` reflects all pre-fault revocations.
- **Failed Drill Criteria:** Any monotonicity violation, silent double-spend, `STAGED` state exposed as `COMMITTED`, unverified snapshot accepted, `/readyz` returning `200` while `revocationReady` or `databaseAvailable` is `false`, or RPO/RTO exceeding target.

---

## 7. Prioritized Implementation Plan & Staging Acceptance Criteria

1. **Task 1 (Local Now):** Implement `CrossStoreCursorVerifier` + unit/local-integration tests covering Scenarios 1, 2, 5, and 10 (against local PG 16 + local 3-node `etcd v3.5.18` + POSIX `SnapshotManager`).
2. **Task 2 (Local Now):** Implement & test a reviewed SQLite budget/consumption reconciliation procedure (or explicit key/epoch reset guard) for §4.1 Step 4.
3. **Task 3 (With `BLK-07`):** Run live AWS S3 snapshot restore verification (`test/witness/aws-s3-adapter.real.test.ts` + restore check).
4. **Task 4 (With `BLK-06` & `BLK-08` — Staging Acceptance):** Execute **two consecutive repeatable staging DR drills** meeting all criteria:
   - Restores PG PITR + `etcd` snapshot + S3/GCS snapshot objects + SQLite client state.
   - Verifies interrupted-recovery retry (`Scenario 10`), `revocationReady=true`, `/readyz` `200`, and `GetSyncStatus` gRPC pass.
   - Records all timestamps, RPO/RTO measurements, and `0` monotonicity violations in a signed drill report.
