# Web3User Permission Lab — BLK-05 Phase 3B-1: Final Migration & Policy Semantics Review

**Date:** 2026-12-14  
**Mode:** DESIGN CORRECTION ONLY — IMPLEMENTATION NOT AUTHORIZED  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## Verdict

**`PHASE 3B-1 READY FOR OWNER AUTHORIZATION`**

All legacy-backfill invariants, `v2` -> `v3` snapshot cluster+policy identity rules, policy-revision reservation semantics, and proposal consistency corrections are established. All tests remain **NOT EXECUTED** pending explicit owner authorization for Phase 3B-1 implementation.

---

## 1. Legacy Accumulator Backfill Proof (`Migration 007`)

Existing `witness_accumulators` (`src/witness/schema.sql:66-75`) stores `(window_id, window_type, window_start, current_amount, held_amount, max_limit)` with **no** `cluster_id`, `policy_id`, or `policy_revision`. Existing `witness_tickets` (`schema.sql:238-245`) stores `(ticket_id, epoch_id, policy_id, policy_revision, window_id, requested_amount)`. `witness_raft_state` (`003_d3_consensus_state.sql`) may **not** exist for `pg-only` / legacy epochs.

### Deterministic Classification of Every Existing Row
For every row `A` in `witness_accumulators`:
1. **Tickets present (`SELECT DISTINCT t.policy_id, t.epoch_id FROM witness_tickets t WHERE t.window_id = A.window_id`):**
   - **Multiple `policy_id`s (or `policy_id IS NULL` with `current_amount + held_amount > 0`):** Ambiguous -> **ABORT Migration 007** (`RAISE EXCEPTION`) unless an explicit row exists in operator-supplied `witness_accumulator_migration_map (window_id, cluster_id, policy_id, policy_revision)`.
   - **Single non-null `policy_id`:** Resolve `cluster_id` from `witness_raft_state` for `t.epoch_id` **only if** `witness_raft_state` has a unique `cluster_id` for `t.epoch_id`; otherwise require `witness_accumulator_migration_map` (never assume `witness_raft_state` has a row for every `pg-only` epoch!).
   - **Policy revision:** Use `MAX(t.policy_revision)` if consistent or `witness_accumulator_migration_map.policy_revision`; if missing/null with non-zero balance -> **ABORT**.
2. **No surviving tickets (`COUNT(t) === 0`):**
   - **If `current_amount = 0 AND held_amount = 0`:** Zero-spend pre-provisioned row; still requires operator mapping in `witness_accumulator_migration_map` (or explicit `--allow-drop-zero-unmapped` operator pre-step, never silent deletion inside Migration 007).
   - **If `current_amount + held_amount > 0`:** Historical spend without surviving tickets -> **ABORT Migration 007** unless mapped in `witness_accumulator_migration_map`.
3. **Uniqueness & Preservation:**
   - Pre-check `GROUP BY cluster_id, policy_id, window_type, window_start HAVING COUNT(*) > 1` -> **ABORT** on any collision. Never delete, merge, or alter `current_amount`, `held_amount`, or `max_limit`.

---

## 2. Snapshot `v2` -> `v3` Cluster Identity

- **Where `clusterId` comes from:** `SerializedSnapshotManifest.clusterId` (`src/witness/snapshot-manager.ts:134, 248`) **already embeds `clusterId`** inside the `v2` manifest (covered by `integrityHash` and `PersistedSnapshotRecord.clusterId`).
- **External Cutover Context Validation:** `v2` -> `v3` cutover mapping MUST accept `{ expectedClusterId, policyId, policyRevision }` from the verified external cutover context and assert:
  1. `manifest.clusterId === expectedClusterId` (else fail closed: **`SNAPSHOT_CLUSTER_MISMATCH`**; never silently infer or assign a cluster).
  2. `expectedClusterId` is non-empty and matches the single target cluster (multi-cluster `v2` snapshots are impossible per manifest, and cross-cluster cutover must supply separate per-cluster mappings).
  3. Every `v2` accumulator key `${windowType}:${windowStart}` maps to `${manifest.clusterId}:${policyId}:${windowType}:${windowStart}` with **zero duplicate `v3` keys** (else fail closed: **`LEGACY_V2_SNAPSHOT_AMBIGUOUS_MAPPING`**).
  4. If `expectedClusterId`, `policyId`, or `policyRevision` is missing or ambiguous -> fail closed (**`LEGACY_V2_SNAPSHOT_MISSING_POLICY_IDENTITY`**) and require operator reconciliation.

---

## 3. Policy Revision & Existing Ticket Semantics

- **Immutable Binding:** `ReserveTicket` locks `witness_policies` (`FOR SHARE`, Rank 1) and binds `witness_tickets` to `(policy_id, policy_revision)` at reservation time. Existing valid reservations are **not** invalidated merely because a newer `revision` (`rev 2`) is published.
- **Behavior Across All 7 Cases:**
  1. **Reserved under rev 1, rev 2 published before commit:** `CommitTicket` validates `ticket.policy_revision = 1` against `witness_policies (cluster_id, policy_id, 1)` (valid unless rev 1 was explicitly marked revoked/compromised by a security rule).
  2. **Rev 2 raises `maxLimit`:** `witness_policies` rev 2 updates `witness_accumulators.max_limit` (Rank 1 `witness_policies FOR UPDATE` -> Rank 4 `witness_accumulators FOR UPDATE`); rev 1 pending tickets remain valid and settle `held_amount` cleanly.
  3. **Rev 2 lowers `maxLimit`, still `>= current_amount + held_amount`:** `POLICY_UPDATE` succeeds; rev 1 tickets already counted in `held_amount` remain valid and settle within `newMaxLimit`.
  4. **Rev 2 attempts `maxLimit < current_amount + held_amount`:** **Rejected** (`POLICY_LIMIT_BELOW_COMMITTED_OR_HELD`) inside `SERIALIZABLE` tx locking `witness_policies` + sorted `witness_accumulators`.
  5. **Ticket remains pending across a valid policy update:** Remains valid under its bound `(policy_id, policy_revision)` until committed, released, or expired.
  6. **Retry replays an existing reservation / commit:** Idempotent `CACHED_RECEIPT_REPLAY` or resume under the originally bound `(policy_id, policy_revision)`.
  7. **Concurrent `ReserveTicket` + `POLICY_UPDATE`:** Serialized via `SERIALIZABLE` isolation + Rank 1 (`witness_policies` `FOR SHARE` vs `FOR UPDATE`) -> Rank 4 (`witness_accumulators` `FOR UPDATE`).

---

## 4. Proposal Consistency Corrections Applied
Updated stale `Migration 006` and `v2` snapshot references in `docs/reports/BLK-05-PHASE-3B-IMPLEMENTATION-PROPOSAL.md` (lines 69, 70, 75, 113, 127, 129) to **Migration 007** and **Snapshot `v3`**, and confirmed consistent alignment on:
- Mid-window `maxLimit` decrease: **Approved Option A (Reject)**.
- PG-only policy authority: **Approved Option B (Preserve Compatibility)**.
- Snapshot `createdAtSeconds` clock source: **Still Open** (PG `clock_timestamp()` recommended).

---

## 5. Stop Conditions, Risks & Required Authorization
- **Migration Stop Conditions:** Unmapped non-zero `witness_accumulators` rows, multi-policy `window_id` collisions, duplicate `v3` keys, or `witness_policies` rollback conflicts.
- **Remaining Risks:** Owner Decision #2 (`clock_timestamp()`) remains open for Phase 3B-5 cutover; live `etcd` v3.5.18 and staging DR drills remain **NOT EXECUTED**.
- **Required Authorization:** Explicit owner authorization to implement **Phase 3B-1** (`Migration 007`, `SNAPSHOT_FORMAT_VERSION = 3`, `PolicyRecord` validation, and `reserveTicket()` Rank 1->2->4 lock-order fix).
