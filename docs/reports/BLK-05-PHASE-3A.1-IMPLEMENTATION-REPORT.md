# Web3User Permission Lab — BLK-05 Phase 3A.1 Implementation Report

**Date:** 2026-12-14  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Recommendation:** **`PASS`**

---

## 1. Files Changed & Why

| File | Change Summary |
|---|---|
| `src/witness/state-machine-types.ts` | Added optional `maxLimit?: bigint` to `BudgetWindowSpend` and `BudgetAccumulatorRecord` so authoritative policy limits can be carried and validated without inventing limits. |
| `src/witness/state-machine.ts` | Updated `ConsensusStateMachine.applyTicketCommit()` to normalize `windowType` via `normalizeBudgetWindowType()` (`HOURLY`/`DAILY`) and validate/propagate optional `maxLimit >= cumulativeSpentAfter`. |
| `src/witness/consensus-store.ts` | Corrected `projectAccumulatorRow()` (never initializes `max_limit` to `cumulativeSpent`; enforces `MISSING_AUTHORITATIVE_MAX_LIMIT`, `ACCUMULATOR_LIMIT_MISMATCH`, `ACCUMULATOR_DIVERGENCE`, `ACCUMULATOR_LIMIT_EXCEEDED`, and `ACCUMULATOR_HOLD_CONFLICT` for `chk_budget_limit` while preserving `held_amount` and `max_limit`), added `enforceStrictAccumulatorProjection` option, and added Task C absent/expired window inspection in `applySnapshotCatchUp()`. |
| `src/witness/snapshot-manager.ts` | Hardened `verifyAndDeserializeSnapshot()` (Task B) to validate `windowType === normalizeBudgetWindowType(acc.windowType)`, canonical key `${normalizedType}:${windowStart}`, duplicate canonical keys (`DUPLICATE_ACCUMULATOR_KEY`), non-negative `windowStart`/`cumulativeSpent`, and optional `maxLimit >= cumulativeSpent` **before** constructing the accumulator Map. |
| `src/witness/cross-store-recovery.ts` | Updated `hydrateEntryPayload()` to restore optional `budgetWindows[].maxLimit` as `bigint`. |
| `test/witness/cross-store-recovery-blk05.test.ts` | Added scenarios 34–41 covering all Task D requirements (non-zero `held_amount`, `chk_budget_limit` conflict, `max_limit` preservation & initialization, absent active vs expired historical windows, concurrent `applyEntry`, duplicate/non-canonical/invalid/negative snapshot accumulators). |
| `docs/reports/BLK-05-PHASE-3A.1-IMPLEMENTATION-REPORT.md` | This implementation report. |

---

## 2. P1 Projection Correction & Transaction Semantics (`Task A`)

- **Authoritative `max_limit`:** `projectAccumulatorRow()` never initializes `max_limit` to `cumulativeSpent`. New rows require `authoritativeMaxLimit` (`MISSING_AUTHORITATIVE_MAX_LIMIT` if absent in strict mode or during `applySnapshotCatchUp()`). Existing rows preserve their `max_limit` and fail closed with `ACCUMULATOR_LIMIT_MISMATCH` if an inconsistent `authoritativeMaxLimit` is supplied.
- **Hold & `chk_budget_limit` Safety:** Existing rows are locked with `SELECT window_id, current_amount, held_amount, max_limit ... FOR UPDATE`. `projectAccumulatorRow()` never silently reduces or releases `held_amount`: if `cumulativeSpent + held_amount > max_limit`, it fails closed with `ACCUMULATOR_HOLD_CONFLICT`.
- **Transaction Boundary for Phase 3B/3C:** When `GrpcWitnessServiceImpl` integrates `etcd-consensus` in Phase 3B/3C, decrementing `held_amount` for the committed reservation MUST execute inside the same PostgreSQL `BEGIN ... COMMIT` transaction as `PostgresConsensusStore.applyEntry()` so `current_amount + held_amount <= max_limit` remains satisfied atomically.

---

## 3. Canonical Snapshot Validation Behavior (`Task B`)

In `verifyAndDeserializeSnapshot()` (`src/witness/snapshot-manager.ts`), before constructing `budgetAccumulatorsMap`:
- Every entry must have `acc.windowType === normalizeBudgetWindowType(acc.windowType)` (`HOURLY` or `DAILY`; `WEEKLY`/`MONTHLY`/empty rejected with `INVALID_BUDGET_WINDOW_TYPE`).
- Every entry key must equal `${normalizedType}:${acc.windowStart}` (`NON_CANONICAL_ACCUMULATOR_KEY` otherwise).
- Duplicate canonical keys are rejected (`DUPLICATE_ACCUMULATOR_KEY`).
- `windowStart` must be a safe non-negative integer; `cumulativeSpent >= 0n`; optional `maxLimit >= cumulativeSpent`.
- `formatVersion: 1` continues to fail closed (`LEGACY_SNAPSHOT_MISSING_ACCUMULATORS`) unless explicitly opted in.

---

## 4. Absent & Expired Window Handling (`Task C`)

In `applySnapshotCatchUp()` (`src/witness/consensus-store.ts`):
- Queries all `witness_accumulators` rows `FOR UPDATE` and inspects rows whose canonical key is absent from `loadedState.budgetAccumulators`:
  - `current_amount === 0n`: preserved untouched (legitimate pre-provisioned/zero-spend row).
  - `current_amount > 0n` and **active/unexpired** at snapshot time (`window_start + windowDuration > record.createdAtSeconds`, where `HOURLY = 3600s`, `DAILY = 86400s`): fails closed with `ACCUMULATOR_UNEXPLAINED_EXTRA_ROW`.
  - `current_amount > 0n` and **expired** relative to snapshot time (`window_start + windowDuration <= record.createdAtSeconds`): preserved untouched (never auto-deleted, never falsely classified as divergence).
- **Ambiguity Note:** `schema.sql` (`witness_accumulators`) does not define an `epoch_id` column or an automated retention/pruning policy; therefore no automatic pruning is implemented.

---

## 5. Tests Added & Exact Verification Results (After Final Edit)

- `npx tsc --noEmit`: `TSC_EXIT=0`
- `npm run build`: `BUILD_EXIT=0`
- `git diff --check -- src/witness/state-machine-types.ts src/witness/state-machine.ts src/witness/snapshot-manager.ts src/witness/consensus-store.ts src/witness/cross-store-recovery.ts test/witness/cross-store-recovery-blk05.test.ts`: `DIFF_CHECK_EXIT=0`
- Vitest (`$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"`): **9 passed (9) test files, 107 passed (107) tests**, Duration `31.73s`, `ALL_TESTS_EXIT=0`:
  - `test/witness/cross-store-recovery-blk05.test.ts`: **12 passed** (41 scenarios, including Task D scenarios 34–41)
  - `test/witness/consensus-store.test.ts`: **25 passed**
  - `test/witness/snapshot-manager.test.ts`: **13 passed**
  - `test/witness/etcd-client-adapter.test.ts`: **25 passed**
  - `test/witness/compaction-coordinator.test.ts`: **5 passed**
  - `test/witness/readiness-and-rpc-attempts-5i-49.test.ts`: **3 passed**
  - `test/witness/observability-readiness-5i-54.test.ts`: **2 passed**
  - `test/witness/revocation-worker.test.ts`: **18 passed**
  - `test/witness/witness-daemon-5i-67.test.ts`: **4 passed**

---

## 6. Confirmations & Remaining Issues

- **PG-only & Production Defaults:** `GrpcWitnessServiceImpl`, `WitnessDaemon`, startup outbox ordering, lease-sweeper behavior, `consensusMode: "pg-only"`, and all production defaults remain unchanged.
- **No Infrastructure / Deployment Changes:** No Docker, `etcd`, Kubernetes, live database, migration, commit, push, or deployment changes occurred. All `etcd` tests used `InMemoryEtcdAdapter` with real local PostgreSQL 16; live `etcd` v3.5.18 and Phase 3B/3C await separate owner authorization.
