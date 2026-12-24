# Web3User Permission Lab — BLK-05 Phase 3B-1: Final Two-Point Technical Clarifications

**Date:** 2026-12-14  
**Mode:** DESIGN-ONLY — NO IMPLEMENTATION AUTHORIZED  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## Final Verdict

**`PHASE 3B-1 READY FOR OWNER AUTHORIZATION`**

All tests remain **NOT EXECUTED**. No source code, tests, schemas, migrations, databases, infrastructure, production configuration, or Git history were modified.

---

## 1. Accumulator Policy Revision Semantics (Correction to `MAX(witness_tickets.policy_revision)`)

### 1.1 Three Distinct Revision Concepts
1. **Current active policy revision:** The latest monotonically committed revision in `witness_policies` / `ApplicationState.policies` for `(cluster_id, policy_id)`. Governs **new** `ReserveTicket` requests and the authoritative `max_limit` ceiling.
2. **Ticket-bound immutable policy revision:** `(policy_id, policy_revision)` recorded on `witness_tickets` at `ReserveTicket` time. Governs that ticket's `CommitTicket` and settlement without invalidating valid pending reservations across policy updates.
3. **Historical policy revision on `witness_accumulators`:** The governing policy revision associated with the accumulator row's `max_limit` and accumulated `current_amount` + `held_amount`.

### 1.2 Why `MAX(witness_tickets.policy_revision)` Is Rejected
`MAX(witness_tickets.policy_revision)` **cannot** prove the current active policy revision:
- A newer `POLICY_UPDATE` may exist with zero tickets reserved under it yet.
- Tickets from multiple revisions (`rev 1`, `rev 2`) may coexist in one `(cluster_id, policy_id, window_type, window_start)` window.
- A legacy `pg-only` `witness_tickets` row may have `policy_revision IS NULL` or reflect client-supplied values.

### 1.3 Corrected Migration 007 Resolution Protocol
1. Migration 007 resolves `witness_accumulators.policy_revision` **only** from:
   - Authoritative `witness_policies` / `witness_consensus_log` (`POLICY_UPDATE`) history where the governing `(policy_id, revision)` unambiguously matches the accumulator's `max_limit` and `cluster_id`, **OR**
   - An explicit operator mapping row in `witness_accumulator_migration_map (window_id, cluster_id, policy_id, policy_revision)`.
2. If neither establishes a single unambiguous `policy_revision`, Migration 007 **ABORTS (`RAISE EXCEPTION`)**.
3. Multiple ticket revisions (`rev 1`, `rev 2`) within the same `(cluster_id, policy_id, window_type, window_start)` window continue to accumulate into that single `witness_accumulators` row's `current_amount` and `held_amount` without altering historical spending or invalidating valid reservations.

---

## 2. Snapshot Cutover Context Authenticity

### 2.1 Integrity Hash vs Authenticity vs Cutover Context
1. **Snapshot integrity hash (`integrityHash` + outer SHA-256 `snapshotHash`):** Proves internal manifest consistency and resistance to accidental corruption only. It does **NOT** independently prove snapshot authenticity or origin (anyone with storage write access could recompute SHA-256).
2. **Snapshot authenticity:** Established by **trusted PostgreSQL `witness_snapshots` (`status = 'COMMITTED'`, `snapshot_id`, `snapshot_hash`, `byte_size`, `chain_head_hash`, `etcd_revision`)** (and KMS-signed checkpoints when later added), never by the raw file's `integrityHash` alone.
3. **Owner-authorized cutover context:** Supplied by the operator/CLI (`expectedClusterId`, `expectedEpochId`, `expectedSnapshotId`, `expectedSnapshotHash`, `singlePolicyMapping: { policyId, policyRevision }`) and cross-checked against authoritative cluster configuration (`WitnessDaemonConfig.clusterId`), PG `witness_snapshots` / `witness_raft_state` / `witness_policies`, and `etcd`.

### 2.2 Mandatory Cutover Rejections
- **Wrong cluster:** `manifest.clusterId !== context.expectedClusterId` OR `context.expectedClusterId !== daemonClusterId` -> **`SNAPSHOT_CLUSTER_MISMATCH`**.
- **Replayed or stale cutover context:** `context.expectedSnapshotId !== pgRow.snapshot_id`, `context.expectedSnapshotHash !== pgRow.snapshot_hash`, `pgRow.snapshot_index < pgRaftState.last_consecutive_persisted_index`, or `etcd` `cursor-anchor` already exists (`Create != 0`) -> **`STALE_OR_REPLAYED_CUTOVER_CONTEXT`**.
- **Missing policy identity:** `singlePolicyMapping` absent or `(policyId, policyRevision)` missing from authoritative `witness_policies` -> **`LEGACY_V2_SNAPSHOT_MISSING_POLICY_IDENTITY`**.
- **Duplicate accumulator mappings:** Two `v2` keys map to the same `v3` `${clusterId}:${policyId}:${windowType}:${windowStart}` -> **`LEGACY_V2_SNAPSHOT_AMBIGUOUS_MAPPING`**.
- **Context inconsistent with cluster configuration / PG:** `witness_policies` `maxLimit < cumulativeSpent` or `witness_raft_state` epoch/index disagrees -> **`CUTOVER_CONTEXT_INCONSISTENT`**.

---

## 3. Remaining Risks & Boundaries
- **Remaining Risks:** Owner Decision #2 (`Snapshot createdAtSeconds`: host `Date.now()` vs PG `clock_timestamp()`) remains open for Phase 3B-5 cutover; live `etcd` v3.5.18 and staging DR drills (`BLK-06`/`07`/`08`) remain **NOT EXECUTED**.
- **Authorization Boundary:** Implementation remains **NOT AUTHORIZED**. Waiting for explicit owner authorization to begin **Phase 3B-1**.
