# Web3User Permission Lab — BLK-05 Phase 2 Implementation Report

**Date:** 2026-12-14  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**Baseline HEAD:** `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Design Reference:** `docs/reports/BLK-05-ANCHOR-RECOVERY-PROTOCOL-DESIGN.md`  
**Status:** Phase 2 Implementation & Deterministic Local Verification **PASS** (Staging DR drills `BLK-06`/`07`/`08` not executed)

---

## 1. Executive Summary

BLK-05 Phase 2 implements the approved cross-store consensus anchor and recovery protocol in `src/witness/cross-store-recovery.ts`, integrates opt-in consensus recovery gating into `startGrpcWitnessServer()` in `src/witness/grpc-server.ts`, and verifies all 19 deterministic scenarios in `test/witness/cross-store-recovery-blk05.test.ts` against an in-memory `etcd` adapter and real local PostgreSQL 16.

All TypeScript checks (`npx tsc --noEmit`), production builds (`npm run build`), new BLK-05 tests (6/6 test blocks covering 19 scenarios), and 8 regression suites (95/95 tests) passed with zero failures after the final edit.

---

## 2. Files Changed

| File | Action | Purpose |
|---|---|---|
| `src/witness/cross-store-recovery.ts` | Created | Implements `EtcdConsensusLogWriter`, `CrossStoreCursorVerifier`, `CrossStoreRecoveryCoordinator`, key-path helpers, and recovery state types |
| `src/witness/grpc-server.ts` | Modified | Adds optional `consensusRecoveryCheck` hook to `GrpcServerOptions`, executed in Step 1 before `startupReconciliationComplete = true` and `bindAsync()` |
| `test/witness/cross-store-recovery-blk05.test.ts` | Created | 19 deterministic test scenarios covering atomic commits, CAS conflicts, crash recovery, PITR/rollback/anchor/compaction failure modes, and `/readyz` gating |
| `docs/reports/BLK-05-PHASE-2-IMPLEMENTATION-REPORT.md` | Created | This implementation & verification report |

Pre-existing untracked files and directories (`funding/application/`, `docs/reports/STAGE-5I-51-FINAL-REPORT.zip`, `scratch/`, and prior BLK-05 design reports) were preserved untouched.

---

## 3. Architecture & Transaction Flow

### 3.1 Atomic Event + Anchor Write (`EtcdConsensusLogWriter`)
- Uses `IEtcdClientAdapter.txn()` to atomically write:
  1. The append-only consensus log entry at `/web3user/clusters/<clusterId>/epochs/<epochId>/log/<zeroPaddedAppLogIndex>` (20-digit zero-padded `appLogIndex`, must be `>= 1n`).
  2. The cluster-level cursor anchor at `/web3user/clusters/<clusterId>/cursor-anchor`.
- **Authoritative Revision:** Uses `anchorKv.modRevision` returned from the committed etcd transaction as the authoritative `etcd` revision, avoiding self-referential revision assumptions inside the JSON payload (`priorEtcdRevision` is recorded as diagnostic metadata only).
- **Ambiguous Transaction Recovery:** Handles uncertain `txn()` outcomes via `recoverAmbiguousTxn()`.

### 3.2 Anchor Schema & CAS Semantics
`CursorAnchorPayload` stores:
- `clusterId`: `string`
- `epochId`: `string`
- `epochHeight`: `number` (safe non-negative integer)
- `lastAppliedAppIndex`: `string` (`^\d+$`)
- `lastAppliedProposalId`: `string` (non-empty)
- `lastAppliedPayloadHash`: `string` (non-empty)
- `priorEtcdRevision`: `string` (diagnostic only)

**Compare-and-Swap (CAS) Conditions:**
- Initial cluster bootstrap (`expectedPriorAnchorModRevision === undefined` or `0n`): enforces `Create == 0` on the anchor key.
- Subsequent writes: enforces `Mod == expectedPriorAnchorModRevision` on the anchor key so concurrent or stale writers fail with `EtcdTransactionConflictError`.
- `EPOCH_INITIALIZE` and `EPOCH_ADVANCE` are supported as atomic event + anchor commits.

---

## 4. Recovery-State Behavior (`CrossStoreCursorVerifier` & `CrossStoreRecoveryCoordinator`)

`CrossStoreRecoveryState` defines eight explicit states:
1. `CONSISTENT` — PostgreSQL and `etcd` anchor/log match; `ready: true`.
2. `ETCD_AHEAD_RECOVERABLE` — `etcd` has committed suffix entries (or a covering `COMMITTED` snapshot) ahead of PostgreSQL; `CrossStoreRecoveryCoordinator.recoverAndVerify()` replays missing entries idempotently via `PostgresConsensusStore.applyEntry()` and re-verifies until `CONSISTENT` (`ready: true`). Normal interrupted writes never advance the epoch.
3. `PG_AHEAD_DIVERGED` — PostgreSQL cursor is ahead of `etcd` (e.g., `etcd` rollback/stale restore) or `pitrRollbackDetected` is flagged; fail-closed (`ready: false`).
4. `ANCHOR_MISSING` — Cluster cursor anchor is absent in `etcd` when PostgreSQL expects an active cluster/epoch; fail-closed (`ready: false`).
5. `ANCHOR_MISMATCH` — Anchor payload is malformed, fails validation, or disagrees with PostgreSQL / log records (e.g., unrelated cluster/epoch/hash/proposal mismatch); fail-closed (`ready: false`).
6. `COMPACTION_BLOCKED` — Required suffix entries are missing due to `etcd` compaction (`EtcdCompactedError` or missing gap) without a covering `COMMITTED` snapshot; fail-closed (`ready: false`).
7. `ETCD_UNAVAILABLE` — `etcd` unreachable or timed out (`EtcdUnavailableError` / `EtcdTimeoutError`); fail-closed (`ready: false`).
8. `OPERATOR_RECONCILIATION_REQUIRED` — Explicit operator maintenance hold (`operatorReconciliationRequired: true`); fail-closed (`ready: false`).

### 4.1 Compaction Handling
- Distinguishes current-value `getRange()` reads of retained append-only log keys (which succeed even after historical MVCC revision compaction as long as keys were not deleted) from true historical compaction loss (`EtcdCompactedError`).
- When suffix entries are compacted away, `CrossStoreCursorVerifier` checks `ConsensusSnapshotLoader` for a verified `COMMITTED` snapshot covering the gap before classifying as `COMPACTION_BLOCKED`.

### 4.2 PITR Detection Mechanism & Limitations
- **Mechanism:** `CursorVerificationOptions.pitrRollbackDetected` provides an explicit verifiable signal when a PostgreSQL PITR rollback has occurred; `CrossStoreCursorVerifier` does not infer PITR solely from `etcd` being ahead of PostgreSQL (which is normally `ETCD_AHEAD_RECOVERABLE`). Additionally, PostgreSQL ahead of `etcd` (`etcd` rollback) or hash/proposal/epoch mismatches are detected directly and fail closed (`PG_AHEAD_DIVERGED` / `ANCHOR_MISMATCH`).
- **Limitation:** Automatic out-of-band PITR timeline detection (e.g., comparing PostgreSQL system/timeline identifiers against a stored baseline) is not wired into `WitnessDaemon` yet; callers/operators must supply `pitrRollbackDetected` when performing a PostgreSQL PITR restore, or rely on the fail-closed mismatch/divergence checks when timelines diverge.

### 4.3 Startup & `/readyz` Integration
- `GrpcServerOptions.consensusRecoveryCheck?: () => Promise<{ ready: boolean; status: string; reason?: string }>` is invoked in `startGrpcWitnessServer()` Step 1 before `startupReconciliationComplete = true` and `bindAsync()`.
- While recovery is in progress, `/readyz` returns HTTP `503`.
- If `consensusRecoveryCheck` returns `ready: false` (e.g., `ETCD_UNAVAILABLE`), startup fails closed and the gRPC listener is not bound.
- When `consensusRecoveryCheck` is omitted (`undefined`), `BLK-02` PostgreSQL-only startup remains 100% independent of `etcd` and passes `/readyz` (`200`) even when `etcd` is unavailable.

---

## 5. Verification Commands & Exact Results

All checks below were executed after the final code edit:

1. **TypeScript & Build & Diff Check:**
   ```powershell
   npx tsc --noEmit
   npm run build
   git diff --check -- src/witness/cross-store-recovery.ts src/witness/grpc-server.ts test/witness/cross-store-recovery-blk05.test.ts
   ```
   - `TSC_EXIT=0`
   - `BUILD_EXIT=0`
   - `DIFF_CHECK_EXIT=0`

2. **New BLK-05 Deterministic Test Suite (19 scenarios across 6 test blocks):**
   ```powershell
   $env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
   npx vitest run test/witness/cross-store-recovery-blk05.test.ts
   ```
   - Result: **1 passed (1)**, **6 passed (6)**, Duration `3.19s`, `VITEST_EXIT=0`.

3. **Regression Test Suites:**
   ```powershell
   $env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
   npx vitest run test/witness/consensus-store.test.ts test/witness/etcd-client-adapter.test.ts test/witness/snapshot-manager.test.ts test/witness/compaction-coordinator.test.ts test/witness/readiness-and-rpc-attempts-5i-49.test.ts test/witness/observability-readiness-5i-54.test.ts test/witness/revocation-worker.test.ts test/witness/witness-daemon-5i-67.test.ts
   ```
   - Result: **8 passed (8)**, **95 passed (95)**, Duration `35.49s`, `REGRESSION_EXIT=0`:
     - `test/witness/consensus-store.test.ts`: 25 passed
     - `test/witness/revocation-worker.test.ts`: 18 passed
     - `test/witness/etcd-client-adapter.test.ts`: 25 passed
     - `test/witness/snapshot-manager.test.ts`: 13 passed
     - `test/witness/witness-daemon-5i-67.test.ts`: 4 passed
     - `test/witness/compaction-coordinator.test.ts`: 5 passed
     - `test/witness/readiness-and-rpc-attempts-5i-49.test.ts`: 3 passed
     - `test/witness/observability-readiness-5i-54.test.ts`: 2 passed

---

## 6. Remaining Gaps & Updated BLK-05 Status

- **Remaining Gaps:**
  1. `WitnessDaemon` (`src/witness/daemon.ts`) currently does not wire `CrossStoreRecoveryCoordinator` / `etcd` consensus mode by default (left untouched to preserve production defaults and `BLK-02` PG-only startup).
  2. Live multi-node `etcd` + PostgreSQL cluster / staging DR drills (`BLK-06`/`07`/`08`) were not executed in this phase; verification used `InMemoryEtcdAdapter` paired with real local PostgreSQL 16.
  3. Automatic PG PITR timeline-ID comparison is not implemented; `pitrRollbackDetected` relies on an explicit caller/operator signal.
- **Updated BLK-05 Status:** **Phase 2 Implemented & Locally Verified (PASS)** — ready for follow-up daemon wiring / staging DR drill authorization (`BLK-06`/`07`/`08`).
