# Web3User Permission Lab — BLK-05 Phase 3B-1 Implementation Report

**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Mode:** Phase 3B-1 Implementation (Migration 007, Canonical Accumulators, Snapshot v3, Authoritative Policy Store & Option A Policy Updates, `reserveTicket()` Lock-Order Alignment)  
**Status:** PASS (all Phase 3B-1 tests, TypeScript check, build, and 10-file regression suite passed; Phase 3B-2 `ConsensusCoordinator` not started)

---

## 1. Executive Summary

Phase 3B-1 of BLK-05 Cross-Store Disaster Recovery has been implemented and verified against isolated disposable PostgreSQL 16 databases:

1. **PostgreSQL Migration 007 (`007_blk05_policy_and_accumulators.sql` & `.rollback.sql`):**
   - Added `witness_policies` (`PRIMARY KEY (cluster_id, policy_id, revision)`), `witness_accumulator_migration_map`, and canonical identity columns (`cluster_id`, `policy_id`, `policy_revision`) with `UNIQUE (cluster_id, policy_id, window_type, window_start)` on `witness_accumulators`.
   - Implemented deterministic backfill via explicit operator mapping or unambiguous `witness_tickets` -> `witness_raft_state` -> `witness_policies` lineage; aborts without inventing defaults on unmapped, zero-ticket, multi-policy, or duplicate rows.
   - Protected rollback via `blk05.allow_destructive_rollback = 'true'` guard when `witness_policies` rows or multi-policy collisions exist.
2. **Snapshot Format v3 (`SNAPSHOT_FORMAT_VERSION = 3`):**
   - Upgraded `BudgetAccumulatorRecord` and snapshot manifests to canonical keys `${clusterId}:${policyId}:${windowType}:${windowStart}` with `clusterId`, `policyId`, and `policyRevision`.
   - Rejects legacy `v1` (`LEGACY_SNAPSHOT_MISSING_ACCUMULATORS`) and `v2` (`LEGACY_V2_SNAPSHOT_MISSING_POLICY_IDENTITY`) snapshots unless `allowLegacyV2` or a validated `singlePolicyCutoverContext` (`SNAPSHOT_CLUSTER_MISMATCH`, `LEGACY_V2_SNAPSHOT_AMBIGUOUS_MAPPING`) is explicitly supplied.
3. **Authoritative Policy Validation & Option A Policy Update Semantics:**
   - Added `parseAndValidatePolicyDefinition()` (`schemaVersion: 1`, `policyId`, `revision`, `windowLimits`, canonical `policyHash` verification) and `getCanonicalAccumulatorKey()` in `src/witness/state-machine.ts`.
   - Implemented Option A mid-window `maxLimit` decrease rejection (`POLICY_LIMIT_BELOW_COMMITTED_OR_HELD`) when `newMaxLimit < current_amount + held_amount`, while allowing `newMaxLimit === current_amount + held_amount` and atomically updating `witness_accumulators.policy_revision` and `max_limit`.
   - Persisted authoritative policies in `witness_policies` via `PostgresConsensusStore.projectPolicyUpdate()`.
4. **`reserveTicket()` Lock-Order Alignment & Backward Compatibility:**
   - Reordered `GrpcWitnessServiceImpl.reserveTicket()` to Rank 1 (`witness_epochs` + `witness_policies FOR SHARE`) -> Rank 2 (`INSERT INTO witness_tickets`) -> Rank 4 (`witness_accumulators FOR UPDATE`).
   - Added `enableStrictAuthoritativePolicyInPgOnly?: boolean` (default `false`) to `GrpcWitnessServiceConfig` so existing `pg-only` (`BLK-02`) deployments continue working without `witness_policies`, while still populating Migration 007 canonical columns when present.

---

## 2. Files Created & Modified

### New Files
- `src/witness/migrations/007_blk05_policy_and_accumulators.sql`
- `src/witness/migrations/007_blk05_policy_and_accumulators.rollback.sql`
- `test/witness/phase-3b1-policy-migration.test.ts`
- `docs/reports/BLK-05-PHASE-3B-1-IMPLEMENTATION-REPORT.md`

### Modified Files (Phase 3B-1 scope)
- `src/witness/state-machine-types.ts` — `PolicyDefinitionDocument`, `BudgetAccumulatorRecord` canonical fields (`clusterId`, `policyId`, `policyRevision`).
- `src/witness/state-machine.ts` — `getCanonicalAccumulatorKey()`, `parseAndValidatePolicyDefinition()`, `applyPolicyUpdate()` (Option A), canonical accumulator keying in `applyTicketCommit()`.
- `src/witness/snapshot-manager.ts` — `SNAPSHOT_FORMAT_VERSION = 3`, `SnapshotVerificationOptions`, v3 validation & v2 explicit/cutover guards.
- `src/witness/consensus-store.ts` — `projectPolicyUpdate()`, canonical accumulator projection & catch-up in `projectAccumulatorRow()` and `applySnapshotCatchUp()`, `recoverInternal()` v1/v2/v3 compatibility.
- `src/witness/cross-store-recovery.ts` — v3 snapshot format enforcement in consensus recovery.
- `src/witness/grpc-service.ts` — `enableStrictAuthoritativePolicyInPgOnly` (default `false`), `clusterId`, Rank 1 -> 2 -> 4 `reserveTicket()` ordering, Migration 007 column-aware `witness_accumulators` insert.
- `test/witness/cross-store-recovery-blk05.test.ts` — updated two v2-specific assertions in scenarios 30–37 to expect `formatVersion === 3` and canonical `${clusterId}:${policyId}:${windowType}:${windowStart}` keys.

---

## 3. Verification Results

All checks ran after the final edit with `NO_PROXY="127.0.0.1,localhost"` against host PostgreSQL 16.15:

| Check | Result | Notes |
| --- | --- | --- |
| `npx tsc --noEmit` | **PASS** (exit 0) | 0 diagnostics |
| `npm run build` | **PASS** (exit 0) | `tsconfig.build.json` + schema/proto copy |
| `git diff --check -- src/witness/ test/witness/` | **PASS** (exit 0) | Clean whitespace |
| `test/witness/phase-3b1-policy-migration.test.ts` | **PASS** (5/5) | Migration 007, abort cases, rollback guard, Option A, v3/v2 snapshots, `reserveTicket()` default & strict |
| `test/witness/cross-store-recovery-blk05.test.ts` | **PASS** (12/12) | Cross-store recovery & anchor protocol |
| `test/witness/consensus-store.test.ts` | **PASS** (25/25) | Consensus persistence & Migration 004 gate |
| `test/witness/snapshot-manager.test.ts` | **PASS** (13/13) | Snapshot creation, verification & storage |
| `test/witness/etcd-client-adapter.test.ts` | **PASS** (25/25) | etcd client adapter & mTLS |
| `test/witness/compaction-coordinator.test.ts` | **PASS** (5/5) | Compaction coordination |
| `test/witness/readiness-and-rpc-attempts-5i-49.test.ts` | **PASS** (3/3) | Readiness & `rpcAttempts` telemetry |
| `test/witness/observability-readiness-5i-54.test.ts` | **PASS** (2/2) | Bounded `/readyz` & `/metrics` |
| `test/witness/revocation-worker.test.ts` | **PASS** (18/18) | Revocation registry & freshness worker |
| `test/witness/witness-daemon-5i-67.test.ts` | **PASS** (4/4) | Daemon startup/shutdown |

**Total Vitest Regression:** **10/10 files passed, 112/112 tests passed.**

---

## 4. Preserved Production Defaults & Out-of-Scope Boundaries

- `consensusMode: "pg-only"` remains the default; `etcd-consensus` mode and `ConsensusCoordinator` (Phase 3B-2) were **not** implemented or enabled.
- `enableStrictAuthoritativePolicyInPgOnly` defaults to `false`.
- Existing production defaults remain unchanged (`releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`, `healthPort=undefined`).
- No Git commits, pushes, merges, deployments, or production/staging migrations were executed.
