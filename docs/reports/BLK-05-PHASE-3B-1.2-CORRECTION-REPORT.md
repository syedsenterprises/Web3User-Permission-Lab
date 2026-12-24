# Web3User Permission Lab — BLK-05 Phase 3B-1.2 Correction Report

**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Mode:** Corrective Implementation — Phase 3B-1.2 (Finding B-1.1 [HIGH] and Finding A-1.1 [MEDIUM])  
**Status:** PASS (`npx tsc --noEmit`, `npm run build`, `git diff --check`, and 11/11 Vitest suites / 124/124 tests passed)

---

## 1. Exact Files Changed

- **`src/witness/grpc-service.ts`**
  - **Finding B-1.1:** In `reserveTicket()` Rank 4, after locking `witness_accumulators` by `(cluster_id, policy_id, window_type, window_start)` and incrementing `held_amount` on `lockedWindowId`, reconciles `witness_tickets.window_id` to `lockedWindowId` within the same `SERIALIZABLE` transaction whenever `lockedWindowId !== windowId` (e.g., legacy migrated accumulators retaining noncanonical `window_id`s).
  - **Finding B-1.1 (fail-closed settlement):** In `commitTicket()` Phase 3 and `releaseTicket()`, added explicit `rowCount !== 1` / `rows.length === 0` checks with `ROLLBACK` and `FAILED_PRECONDITION` errors so missing accumulator rows never silently succeed.
- **`src/witness/state-machine.ts`**
  - **Finding A-1.1:** Added `validateCanonicalIdentityInputs(clusterId, policyId, windowType, windowStart)` and invoked it in both `getCanonicalAccumulatorKey()` and `computeCanonicalWindowId()`, rejecting empty/whitespace `clusterId` or `policyId`, non-number/fractional/negative/`NaN`/`Infinity`/unsafe-integer `windowStart` (`!Number.isSafeInteger(windowStart) || windowStart < 0`), and invalid `windowType`.
- **`test/witness/phase-3b1-policy-migration.test.ts`**
  - Added Test 8 (B-1.1: reservation against legacy migrated `win-legacy-mig` accumulator, `witness_tickets.window_id` reconciliation, `CommitTicket` after rev 2 upgrade, `ReleaseTicket`, new canonical accumulator, and fail-closed `CommitTicket` / `ReleaseTicket` on missing accumulator).
  - Added Test 9 (A-1.1: deterministic valid canonical IDs + rejection of empty/whitespace `clusterId`/`policyId` and `-1`, `1.5`, `NaN`, `±Infinity`, `MAX_SAFE_INTEGER + 1`, and string `windowStart`).
- **`docs/reports/BLK-05-PHASE-3B-1.2-CORRECTION-REPORT.md`**
  - This report.

---

## 2. Root Cause, Corrections & Lock-Order Reasoning

### Finding B-1.1 [HIGH] — Legacy Accumulator `window_id` Mismatch
- **Root cause:** `ReserveTicket` Rank 2 inserted `witness_tickets.window_id = computeCanonicalWindowId(...)`, while Rank 4 locked `witness_accumulators` by `(cluster_id, policy_id, window_type, window_start)`. For legacy migrated rows retaining pre-007 `window_id`s (e.g. `'win-mig-1'`), `CommitTicket` and `ReleaseTicket` later queried `WHERE window_id = ticket.window_id` (the SHA-256 hash) and matched 0 rows.
- **Correction & lock-order safety:**
  - Rank 1 (`witness_epochs`, `witness_policies`) -> Rank 2 (`INSERT witness_tickets`) -> Rank 4 (`witness_accumulators FOR UPDATE [NOWAIT]`) -> Rank 5 (`witness_audit_log`) is strictly preserved.
  - Because `ticketId` is a newly inserted, uncommitted row in the same transaction (already exclusively owned by that transaction), updating `witness_tickets SET window_id = $1 WHERE ticket_id = $2` after Rank 4 acquires `lockedWindowId` introduces **no lock-order inversion** and **no cross-transaction wait**, and guarantees atomic synchronization between `held_amount` and `witness_tickets.window_id`.
  - Both `CommitTicket` and `ReleaseTicket` now fail closed (`ROLLBACK` + `FAILED_PRECONDITION`) if the target accumulator row is missing (`rowCount !== 1` / `rows.length === 0`).

### Finding A-1.1 [MEDIUM] — Canonical Identity Input Validation
- **Root cause:** `computeCanonicalWindowId()` did not validate `clusterId`, `policyId`, or `windowStart`, allowing `NaN` or `Infinity` to serialize as `null` in `JSON.stringify()`.
- **Correction:** `validateCanonicalIdentityInputs()` enforces non-empty trimmed `clusterId`/`policyId`, `typeof windowStart === "number" && Number.isSafeInteger(windowStart) && windowStart >= 0`, and `normalizeBudgetWindowType(windowType)` in both `computeCanonicalWindowId()` and `getCanonicalAccumulatorKey()`.

---

## 3. Newly Executed Verification Results

All checks below were executed **after the final edit** with `NO_PROXY="127.0.0.1,localhost"` against isolated disposable PostgreSQL 16.15 databases:

| Check / Suite | Exit / Result | Count | Skipped |
| --- | --- | --- | --- |
| `npx tsc --noEmit` | **PASS** (exit 0) | 0 errors | — |
| `npm run build` | **PASS** (exit 0) | Build + assets | — |
| `git diff --check -- src/witness/ test/witness/ docs/` | **PASS** (exit 0) | 0 issues | — |
| `test/witness/phase-3b1-policy-migration.test.ts` | **PASS** | 9/9 | 0 |
| `test/witness/cross-store-recovery-blk05.test.ts` | **PASS** | 12/12 | 0 |
| `test/witness/consensus-store.test.ts` | **PASS** | 25/25 | 0 |
| `test/witness/snapshot-manager.test.ts` | **PASS** | 13/13 | 0 |
| `test/witness/etcd-client-adapter.test.ts` | **PASS** | 25/25 | 0 |
| `test/witness/compaction-coordinator.test.ts` | **PASS** | 5/5 | 0 |
| `test/witness/readiness-and-rpc-attempts-5i-49.test.ts` | **PASS** | 3/3 | 0 |
| `test/witness/observability-readiness-5i-54.test.ts` | **PASS** | 2/2 | 0 |
| `test/witness/revocation-worker.test.ts` | **PASS** | 18/18 | 0 |
| `test/witness/witness-daemon-5i-67.test.ts` | **PASS** | 4/4 | 0 |
| `test/witness/partition-epochs-p1.test.ts` | **PASS** | 8/8 | 0 |
| **Total Vitest** | **PASS** | **11/11 files, 124/124 tests** | **0** |

---

## 4. Boundaries, Defaults & Remaining Risks

- **Phase 3B-2 not started:** `ConsensusCoordinator` and `etcd-consensus` activation were not implemented or enabled.
- **Production defaults & Git state preserved:** `consensusMode: "pg-only"` and `enableStrictAuthoritativePolicyInPgOnly: false` remain defaults; `healthPort=undefined`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, and `maxAdmissionRetries=0` are unchanged; no commits, pushes, or production/staging migrations were executed.
- **Remaining Phase 3B-2 prerequisite:** The legacy `definitionJson === "{}"` validation exemption (Audit Finding B-2) remains retained for existing consensus test fixtures until Phase 3B-2.
