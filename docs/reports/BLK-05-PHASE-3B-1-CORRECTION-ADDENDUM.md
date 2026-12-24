# Web3User Permission Lab — BLK-05 Phase 3B-1 Correction Addendum

**Date:** 2026-12-14  
**Mode:** CORRECTION ADDENDUM ONLY — NO IMPLEMENTATION AUTHORIZED  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## 1. Confirmed Owner Decisions

1. **Decision 1 — Mid-Window Policy `maxLimit` Decrease (`APPROVED: OPTION A — REJECT`):**
   - Reject any `POLICY_UPDATE` where `newMaxLimit < current_amount + held_amount` with explicit error `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD`.
   - Evaluated transactionally inside `SERIALIZABLE` PG transaction locking `witness_policies` (`FOR UPDATE`, Rank 1) and all matching `witness_accumulators` rows sorted lexicographically (`FOR UPDATE`, Rank 4), preventing concurrent `ReserveTicket` calls from bypassing the check while preserving existing `current_amount` and `held_amount`.
2. **Decision 2 — PG-Only Policy Authority (`APPROVED: OPTION B — PRESERVE COMPATIBILITY`):**
   - `etcd-consensus` mode MUST enforce `witness_policies` and reject/ignore client-supplied `max_cumulative_amount`.
   - `pg-only` mode preserves existing `BLK-02` default behavior unchanged, with an explicit opt-in flag (`enableStrictAuthoritativePolicyInPgOnly`, default `false`) for gradual migration.

---

## 2. Migration 007 — Corrected Design (`007_blk05_policy_and_accumulators.sql`)

*(Corrected from `006` because `src/witness/migrations/006_blk03_partition_epochs.sql` already exists.)*

### 2.1 Legacy-Data Safety, Classification & Backfill Protocol
1. **No Arbitrary Defaults:** Never assign `cluster_id = 'default-cluster'`, `policy_id = 'default-policy'`, or `policy_revision = 1` to existing `witness_accumulators` rows with spending history.
2. **Row Classification (Preflight Transaction):**
   - **Class A (Unambiguous lineage):** Join `witness_accumulators.window_id` -> `witness_tickets.window_id` -> `(witness_tickets.policy_id, witness_tickets.policy_revision, witness_tickets.epoch_id)` -> `witness_raft_state.cluster_id` (if present). If all tickets for `window_id` map to a single `(cluster_id, policy_id)` -> deterministic backfill.
   - **Class B (Operator mapping table):** If `witness_accumulator_migration_map (window_id, cluster_id, policy_id, policy_revision)` is provided by the operator for legacy rows -> deterministic backfill.
   - **Class C (Unmapped / Ambiguous):** Any row with `current_amount + held_amount > 0` (or active `witness_tickets`) that has no unambiguous `(cluster_id, policy_id)` lineage and no operator mapping row -> **ABORT MIGRATION (`RAISE EXCEPTION`)** listing all unmapped `window_id`s.
3. **Duplicate Detection & Preservation:**
   - Before adding `UNIQUE (cluster_id, policy_id, window_type, window_start)`, run `SELECT cluster_id, policy_id, window_type, window_start FROM witness_accumulators GROUP BY 1,2,3,4 HAVING COUNT(*) > 1`. Any duplicate -> **ABORT (`RAISE EXCEPTION`)**; never delete or merge budget history.
   - `current_amount`, `held_amount`, `max_limit`, `window_type`, and `window_start` are preserved untouched.
4. **Irreversible Boundary & Rollback (`007_blk05_policy_and_accumulators.rollback.sql`):**
   - Rollback is permitted **only** if `witness_policies` is empty and no `(window_type, window_start)` duplicates exist across different `(cluster_id, policy_id)` pairs.
   - If post-migration `witness_policies` rows or multi-policy collisions exist -> rollback **ABORTS (`RAISE EXCEPTION`)** (irreversible migration boundary; never silently discard post-migration data).

---

## 3. Snapshot Format v3 Compatibility Design

- **Verdict:** **Bumping `SNAPSHOT_FORMAT_VERSION` from `2` to `3` is REQUIRED.**
- **Why:** Phase 3A `v2` snapshots (`src/witness/snapshot-manager.ts:167-176`) key `budgetAccumulators` as `${windowType}:${windowStart}` without `policyId` or `policyRevision`. Changing the key to `${clusterId}:${policyId}:${windowType}:${windowStart}` changes the canonical `integrityHash` schema.
- **Compatibility Rules:**
  - **`v1`:** Rejected (`LEGACY_SNAPSHOT_MISSING_ACCUMULATORS`).
  - **`v2`:** Rejected in `etcd-consensus` mode (`LEGACY_V2_SNAPSHOT_MISSING_POLICY_IDENTITY`) **unless** an explicit `singlePolicyMapping: { policyId, policyRevision }` is supplied for cutover and produces zero duplicate keys. Never silently reinterpreted.
  - **`v3`:** Requires canonical `${clusterId}:${policyId}:${normalizedWindowType}:${windowStart}` keys, `policyId`, `policyRevision >= 1`, `maxLimit >= cumulativeSpent`, and rejects duplicate keys.

---

## 4. Authoritative Policy Schema & Validation Rules (`PolicyRecord.definitionJson`)

- **Canonical JSON Schema:**
  ```json
  {
    "schemaVersion": 1,
    "policyId": "pol-1",
    "revision": 1,
    "windowLimits": { "HOURLY": "5000", "DAILY": "25000" }
  }
  ```
- **Validation Rules:**
  - `schemaVersion === 1`; `policyId` non-empty; `revision >= 1` integer; `windowLimits` keys normalized via `normalizeBudgetWindowType()` (`HOURLY` / `DAILY` only); values non-negative bigint strings.
  - `policyHash === computeCanonicalPayloadHash(parsedDef, 2)`.
  - `applyPolicyUpdate()` enforces strict monotonic `revision > existing.revision` and historical immutability in `witness_policies (cluster_id, policy_id, revision)`.
  - `ReserveTicket` locks `witness_policies` (`FOR SHARE`) and binds `witness_tickets` to `(policy_id, policy_revision)`. If a ticket later commits under an outdated/invalidated revision -> reject (`POLICY_REVISION_SUPERSEDED`).

---

## 5. Updated Implementation Phases & Dependencies

- **Phase 3B-1:** `Migration 007` (safe legacy backfill + `witness_policies`), `SNAPSHOT_FORMAT_VERSION = 3` (`v2` explicit handling), `PolicyRecord.definitionJson` validation, `reserveTicket()` Rank 1->2->4 reorder, and `pg-only` compatibility preservation.
- **Phases 3B-2 .. 3B-6 & 3C:** Unchanged in dependency order from `BLK-05-PHASE-3B-IMPLEMENTATION-PROPOSAL.md` (with `CreatedAtSeconds` Owner Decision #2 still open before snapshot cutover).

---

## 6. Test Matrix & Acceptance Gates (**ALL NOT EXECUTED — DESIGN ONLY**)

| # | Test Case | Status |
|---|---|---|
| 1 | Mid-window `maxLimit` decrease `< current_amount + held_amount` -> `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD` | **NOT EXECUTED** |
| 2 | Mid-window `maxLimit` decrease `=== current_amount + held_amount` -> succeeds | **NOT EXECUTED** |
| 3 | Concurrent `POLICY_UPDATE` racing with `ReserveTicket` (`SERIALIZABLE` + `FOR UPDATE`/`FOR SHARE`) | **NOT EXECUTED** |
| 4 | Two policies (`pol-A`, `pol-B`) sharing same `(DAILY, windowStart)` remain isolated | **NOT EXECUTED** |
| 5 | Legacy `witness_accumulators` backfill (unambiguous lineage + operator map) | **NOT EXECUTED** |
| 6 | Duplicate `(cluster_id, policy_id, window_type, window_start)` detection aborts Migration 007 | **NOT EXECUTED** |
| 7 | Unknown/ambiguous legacy policy mapping aborts Migration 007 (`RAISE EXCEPTION`) | **NOT EXECUTED** |
| 8 | Snapshot `v2` rejected in `etcd-consensus` without explicit `singlePolicyMapping`; `v3` round-trips | **NOT EXECUTED** |
| 9 | Missing policy revision / invalidated revision at `CommitTicket` -> `POLICY_REVISION_SUPERSEDED` | **NOT EXECUTED** |
| 10 | Invalid `PolicyRecord.definitionJson` / `policyHash` mismatch rejected | **NOT EXECUTED** |
| 11 | `pg-only` default preserves `BLK-02` client `max_cumulative_amount` compatibility | **NOT EXECUTED** |
| 12 | `pg-only` with `enableStrictAuthoritativePolicyInPgOnly=true` enforces `witness_policies` | **NOT EXECUTED** |
| 13 | `etcd-consensus` rejects/ignores client-controlled `max_cumulative_amount` | **NOT EXECUTED** |
| 14 | Migration 007 forward, rollback guard (aborts on post-migration multi-policy data), and re-apply gate | **NOT EXECUTED** |

---

## 7. Remaining Risks, Unresolved Questions & Required Authorization

- **Remaining Open Owner Question:** Decision #2 from the proposal (`Snapshot createdAtSeconds`: host `Date.now()` vs PostgreSQL `clock_timestamp()`).
- **Remaining Risks:** Legacy databases with unmapped `witness_accumulators` rows will require operator mapping before Migration 007 can complete; live `etcd` v3.5.18 and staging DR drills remain unexecuted.
- **Required Authorization:** Explicit owner authorization to begin **Phase 3B-1** implementation (`Migration 007`, `SNAPSHOT_FORMAT_VERSION = 3`, `PolicyRecord` validation, and `reserveTicket()` lock-order fix).
