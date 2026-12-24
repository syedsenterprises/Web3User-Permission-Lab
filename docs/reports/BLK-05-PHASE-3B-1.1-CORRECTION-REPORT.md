# Web3User Permission Lab — BLK-05 Phase 3B-1.1 Correction Report

**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Mode:** Corrective Implementation — Phase 3B-1.1 (resolving Audit Findings A-1 and B-1)  
**Status:** PASS (11/11 Vitest suites, 122/122 tests, `tsc --noEmit`, `npm run build`, `git diff --check`)

---

## 1. Files Changed and Exact Reasons

- **`src/witness/state-machine.ts`**
  - Added and exported `computeCanonicalWindowId(clusterId, policyId, windowType, windowStart)` to produce a collision-resistant 64-character SHA-256 hex `window_id` from an unambiguous JSON tuple `["w3u-window-id-v1", clusterId, policyId, normType, windowStart]`.
- **`src/witness/consensus-store.ts`**
  - Updated `PostgresConsensusStore.projectAccumulatorRow()` to use `computeCanonicalWindowId()` instead of `.slice(0, 64)` fallback truncation, and `ON CONFLICT DO NOTHING` so both `window_id` PK and `uq_witness_accumulators_canonical` are respected.
- **`src/witness/grpc-service.ts`**
  - Removed `.slice(0, 64)` truncation in `reserveTicket()` and adopted `computeCanonicalWindowId()`.
  - When canonical Migration 007 columns exist (`hasCanonicalAccumulatorCols`), accumulator identity always includes `policy_id` and `cluster_id` regardless of `enableStrictAuthoritativePolicyInPgOnly`, and Rank 4 locks/updates by `(cluster_id, policy_id, window_type, window_start)`.
  - Hardened `enableStrictAuthoritativePolicyInPgOnly: true`: requires non-empty `policy_id` and positive integer `policy_revision`, enforces `reqRev === activeRev` against `witness_policies`, validates `definition_json` and `policy_hash` via `parseAndValidatePolicyDefinition()`, and prevents client-supplied `max_cumulative_amount` from overriding the authoritative policy limit.
  - Added fail-closed multi-policy guard when `enableStrictAuthoritativePolicyInPgOnly` is `false` on a 007-migrated database (`MULTI_POLICY_REQUIRES_STRICT_AUTHORITATIVE_POLICY`).
- **`test/witness/phase-3b1-policy-migration.test.ts`**
  - Updated Test 3 to use `computeCanonicalWindowId()` and Test 5 for strict revision validation.
  - Added Test 6 (A-1: long `clusterId`/`policyId`, shared prefixes, identical canonical inputs, gRPC & consensus store consistency) and Test 7 (B-1: two policies on same `DAILY` window, reuse of same policy/window, missing policy, mismatched revision, malformed/hash-mismatched policy, client limit override prevention, and non-strict multi-policy rejection).
- **`test/witness/cross-store-recovery-blk05.test.ts`**
  - Updated line 1330 assertion to match `computeCanonicalWindowId(clusterId, "pol-3a1", "HOURLY", 1700000000)`.
- **`docs/OPERATIONS.md`**
  - Added **§9. Pre-Migration 007 Operator Procedure** covering pre/post balance verification, legacy lineage auditing, `witness_policies` & `witness_accumulator_migration_map` preparation, and the multi-policy runtime configuration contract.
- **`docs/reports/BLK-05-PHASE-3B-1.1-CORRECTION-REPORT.md`**
  - This report.

---

## 2. Shared Canonical `window_id` Algorithm (A-1)

`computeCanonicalWindowId(clusterId, policyId, windowType, windowStart)` in `src/witness/state-machine.ts`:
1. Normalizes `windowType` via `normalizeBudgetWindowType(windowType)` (`"DAILY"` or `"HOURLY"`).
2. Serializes the unambiguous tuple `JSON.stringify(["w3u-window-id-v1", clusterId, policyId, normType, windowStart])`.
3. Returns `sha256(canonicalTuple)` (64 lowercase hex characters), fitting `witness_accumulators.window_id VARCHAR(64)` without truncation or delimiter-injection collisions.
4. `(cluster_id, policy_id, window_type, window_start)` remains the authoritative unique identity (`uq_witness_accumulators_canonical`), and `getCanonicalAccumulatorKey()` remains the human-readable `ApplicationState.budgetAccumulators` / Snapshot v3 map key.

---

## 3. Multi-Policy Safety & Configuration Contract (B-1)

- `enableStrictAuthoritativePolicyInPgOnly` remains `false` by default to preserve single-policy `BLK-02` `pg-only` compatibility.
- On Migration 007 databases:
  - Accumulator identity (`window_id`, `cluster_id`, `policy_id`, `policy_revision`) always includes `policy_id`, even when `enableStrictAuthoritativePolicyInPgOnly` is `false`.
  - If `enableStrictAuthoritativePolicyInPgOnly` is `false` and a second distinct `policy_id` attempts to reserve under the same `cluster_id`, `reserveTicket()` fails closed with `FAILED_PRECONDITION: MULTI_POLICY_REQUIRES_STRICT_AUTHORITATIVE_POLICY`.
  - Multi-policy deployments **must** set `enableStrictAuthoritativePolicyInPgOnly: true`, which validates `policy_id`, `policy_revision === activeRevision`, `definition_json` + `policy_hash` via `parseAndValidatePolicyDefinition()`, and enforces `windowLimits[normType]` as the authoritative `max_limit`.

---

## 4. Migration Operator Procedure

Documented in `docs/OPERATIONS.md` (§9):
- Snapshot pre-migration `COUNT(*)`, `SUM(current_amount)`, `SUM(held_amount)`, and `SUM(max_limit)`.
- Audit zero-ticket, NULL-policy, and multi-policy/multi-cluster rows in `witness_accumulators`.
- Pre-create and seed `witness_policies` (authoritative active revisions) and `witness_accumulator_migration_map` (explicit operator mappings for zero-ticket or ambiguous rows).
- Apply `007_blk05_policy_and_accumulators.sql` and verify post-migration aggregate balances match pre-migration totals identically.

---

## 5. Verification Results

Executed after the final edit with `NO_PROXY="127.0.0.1,localhost"` against isolated disposable PostgreSQL 16.15 databases:

| Check / Suite | Result | Count |
| --- | --- | --- |
| `npx tsc --noEmit` | **PASS** (exit 0) | 0 diagnostics |
| `npm run build` | **PASS** (exit 0) | Build + assets |
| `git diff --check -- src/witness/ test/witness/ docs/` | **PASS** (exit 0) | 0 whitespace issues |
| `test/witness/phase-3b1-policy-migration.test.ts` | **PASS** | 7/7 |
| `test/witness/cross-store-recovery-blk05.test.ts` | **PASS** | 12/12 |
| `test/witness/consensus-store.test.ts` | **PASS** | 25/25 |
| `test/witness/snapshot-manager.test.ts` | **PASS** | 13/13 |
| `test/witness/etcd-client-adapter.test.ts` | **PASS** | 25/25 |
| `test/witness/compaction-coordinator.test.ts` | **PASS** | 5/5 |
| `test/witness/readiness-and-rpc-attempts-5i-49.test.ts` | **PASS** | 3/3 |
| `test/witness/observability-readiness-5i-54.test.ts` | **PASS** | 2/2 |
| `test/witness/revocation-worker.test.ts` | **PASS** | 18/18 |
| `test/witness/witness-daemon-5i-67.test.ts` | **PASS** | 4/4 |
| `test/witness/partition-epochs-p1.test.ts` | **PASS** | 8/8 |
| **Total Vitest** | **PASS** | **11/11 files, 122/122 tests (0 skipped)** |

---

## 6. Preserved Boundaries & Remaining Risks

- **Production defaults & Git history preserved:** `consensusMode: "pg-only"` and `enableStrictAuthoritativePolicyInPgOnly: false` remain defaults; `healthPort=undefined`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, and `maxAdmissionRetries=0` are unchanged; no commits, pushes, or production migrations were run; all untracked files (`STAGE-5I-51-FINAL-REPORT.zip`, `funding/application/`, `scratch/`, prior reports) were preserved.
- **Phase 3B-2 not started:** `ConsensusCoordinator` and `etcd-consensus` activation were not implemented or enabled.
- **Retained Phase 3B-2 prerequisite (Finding B-2):** Legacy `definitionJson === "{}"` validation exemption in `applyPolicyUpdate()` / `projectPolicyUpdate()` was intentionally retained for existing test fixtures and remains a Phase 3B-2 cleanup item.
