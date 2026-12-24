# Web3User Permission Lab — BLK-05 Phase 3A Implementation Report

**Date:** 2026-12-14  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Status:** Phase 3A Implementation & Local Verification **PASS** (Ready for owner review before Phase 3B/3C)

---

## 1. Exact Changed Files

| File | Action | Summary |
|---|---|---|
| `src/witness/state-machine-types.ts` | Modified | Added `BudgetAccumulatorRecord` and `ApplicationState.budgetAccumulators` |
| `src/witness/state-machine.ts` | Modified | Initialized `budgetAccumulators` in `createInitialState()`; updated `ConsensusStateMachine.applyTicketCommit()` to validate and update `budgetAccumulators` monotonically and reject cumulative spend regressions |
| `src/witness/snapshot-manager.ts` | Modified | Bumped `SNAPSHOT_FORMAT_VERSION` to `2`, serialized `budgetAccumulators` deterministically in `SerializedSnapshotManifest` (covered by `integrityHash` and `snapshotHash`), and rejected legacy `formatVersion: 1` snapshots by default with `LEGACY_SNAPSHOT_MISSING_ACCUMULATORS` |
| `src/witness/consensus-store.ts` | Modified | Updated `recoverInternal()` to accept `v1`/`v2` snapshots, added `projectAccumulatorRow()` with strict `ACCUMULATOR_DIVERGENCE` rejection (`current_amount > cumulativeSpent`), and wired it into `applyEntryInternal()` and `applySnapshotCatchUp()` |
| `src/witness/cross-store-recovery.ts` | Modified | Enforced `formatVersion === 2` in `loadPgLatestLog()` and `checkSnapshotFallbackOrBlocked()` so incomplete `v1` snapshots are never accepted for `etcd-consensus` recovery |
| `test/witness/cross-store-recovery-blk05.test.ts` | Modified | Added scenarios 30–33 covering accumulator regression rejection, `v2` snapshot round-trip + tampering rejection, `v1` snapshot rejection, and PG `ACCUMULATOR_DIVERGENCE` detection + catch-up projection |
| `docs/reports/BLK-05-PHASE-3A-IMPLEMENTATION-REPORT.md` | Created | This Phase 3A implementation report |

`GrpcWitnessServiceImpl` (`src/witness/grpc-service.ts`) and `WitnessDaemon` (`src/witness/daemon.ts`) were **not** modified; `consensusMode: "pg-only"` and all production defaults remain preserved.

---

## 2. Acceptance Criteria Verification

| Requirement | Status | Evidence |
|---|---|---|
| Snapshot v2 round-trip preserves every budget accumulator | **PASS** | Scenario 31 (`cross-store-recovery-blk05.test.ts`): `createAndPublishSnapshot` (`formatVersion: 2`) + `loadAndVerifyStrict` restores `DAILY` (`1500n`) and `MONTHLY` (`4500n`) |
| Snapshot integrity verification includes accumulator data | **PASS** | Scenario 31: tampering with `budgetAccumulators` throws `SnapshotIntegrityError` |
| Incomplete v1 snapshots fail closed | **PASS** | Scenario 32: `verifyAndDeserializeSnapshot` throws `LEGACY_SNAPSHOT_MISSING_ACCUMULATORS`; `CrossStoreCursorVerifier` ignores `v1` rows |
| Budget accumulator regression is rejected | **PASS** | Scenario 30: `applyTicketCommit()` throws `InvalidCommandPayloadError` when `cumulativeSpentAfter < prior.cumulativeSpent` |
| PostgreSQL projection detects unexplained divergence | **PASS** | Scenario 33: `witness_accumulators.current_amount > cumulativeSpent` throws `ACCUMULATOR_DIVERGENCE` (`ConsensusStoreError`) without advancing `witness_raft_state` |
| Snapshot catch-up remains atomic, monotonic, and idempotent | **PASS** | Scenarios 25–29 & 33: single PG `BEGIN ... COMMIT` tx with `FOR UPDATE`, projects `witness_accumulators`, idempotent on re-run |
| Existing BLK-02 PG-only behavior unchanged | **PASS** | Scenario 18 + all 8 regression suites passing |

---

## 3. Exact Verification Results (After Final Edit)

- `npx tsc --noEmit`: `TSC_EXIT=0`
- `npm run build`: `BUILD_EXIT=0`
- `git diff --check -- src/witness/state-machine-types.ts src/witness/state-machine.ts src/witness/snapshot-manager.ts src/witness/consensus-store.ts src/witness/cross-store-recovery.ts test/witness/cross-store-recovery-blk05.test.ts`: `DIFF_CHECK_EXIT=0`
- Vitest (`$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"`): **9 passed (9) test files, 105 passed (105) tests**, Duration `32.04s`, `ALL_TESTS_EXIT=0`:
  - `test/witness/cross-store-recovery-blk05.test.ts`: **10 passed** (33 scenarios; real local PostgreSQL 16 + `SnapshotManager` + `startGrpcWitnessServer` + `InMemoryEtcdAdapter`)
  - `test/witness/consensus-store.test.ts`: **25 passed**
  - `test/witness/snapshot-manager.test.ts`: **13 passed**
  - `test/witness/etcd-client-adapter.test.ts`: **25 passed**
  - `test/witness/compaction-coordinator.test.ts`: **5 passed**
  - `test/witness/readiness-and-rpc-attempts-5i-49.test.ts`: **3 passed**
  - `test/witness/observability-readiness-5i-54.test.ts`: **2 passed**
  - `test/witness/revocation-worker.test.ts`: **18 passed**
  - `test/witness/witness-daemon-5i-67.test.ts`: **4 passed**

---

## 4. Limitations & Remaining Risks

1. **Simulated `etcd` in Phase 3A:** `cross-store-recovery-blk05.test.ts` uses `InMemoryEtcdAdapter` paired with real local PostgreSQL 16; live `etcd` v3.5.18 tests remain unexecuted until authorized.
2. **Phase 3B/3C Pending:** `ConsensusCoordinator`, inverted startup ordering (`consensusRecoveryCheck()` before `startupOutboxReconciliationSweep()`), consensus-aware outbox lease renewal/fencing, and opt-in `WitnessDaemon` wiring are intentionally deferred to Phase 3B/3C.
3. **Pre-cutover PG Accumulator Backfill:** Existing `pg-only` installations migrating to `etcd-consensus` must still run a maintenance cutover seeding the baseline `v2` snapshot/anchor from current `witness_accumulators`.
