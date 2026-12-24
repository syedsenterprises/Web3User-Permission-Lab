# Web3User Permission Lab — BLK-05 Phase 3B-1: Final Semantic Closure

**Date:** 2026-12-14  
**Mode:** DESIGN ONLY — NO IMPLEMENTATION AUTHORIZED  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## Final Verdict

**`PHASE 3B-1 READY FOR OWNER AUTHORIZATION`**

Phase 3B-1 (`Migration 007`, `SNAPSHOT_FORMAT_VERSION = 3`, authoritative `PolicyRecord` validation, `witness_policies`, and `reserveTicket()` Rank 1->2->4 lock-order fix) can proceed safely **without enabling `etcd` cutover or `etcd-consensus` mode**. All tests remain **NOT EXECUTED**.

---

## 1. `witness_accumulators.policy_revision` Meaning

### 1.1 Exact Definition
`witness_accumulators.policy_revision` represents **strictly the current governing active policy revision** (`witness_policies.revision`) that authorizes the accumulator row's current `max_limit` and new `ReserveTicket` capacity checks. It does **not** represent a historical per-ticket spending revision.

### 1.2 Why `maxLimit` Alone Cannot Establish Revision Identity
Suppose `pol-A` revision `1` defines `{ HOURLY: "2000", DAILY: "10000" }`, and `pol-A` revision `2` updates `HOURLY` to `"3000"` while leaving `DAILY: "10000"` unchanged. Both revisions have identical `DAILY` `maxLimit = 10000`. Matching by `maxLimit` cannot distinguish `rev 1` from `rev 2`.

### 1.3 Governing Revision Resolution, Coexistence & Updates
1. **Migration 007 resolution:** Never infer `policy_revision` from `max_limit` alone. Resolve `witness_accumulators.policy_revision` strictly from the single authoritative active revision in `witness_policies` / `POLICY_UPDATE` consensus history for `(cluster_id, policy_id)` OR from an explicit operator row in `witness_accumulator_migration_map (window_id, cluster_id, policy_id, policy_revision)`. If neither establishes a single unambiguous governing revision -> **ABORT (`RAISE EXCEPTION`)**.
2. **Multiple ticket revisions coexisting:** Tickets bound to `rev 1` and `rev 2` within the same `(cluster_id, policy_id, window_type, window_start)` settle into the same accumulator row, preserving `current_amount` and `held_amount` without altering historical spend or invalidating valid reservations.
3. **Policy updates:** When `POLICY_UPDATE` commits `rev 2` (passing Decision #1 `newMaxLimit >= current_amount + held_amount`), `witness_accumulators.policy_revision` advances atomically to `2` and `max_limit` updates to `newMaxLimit`.

---

## 2. Snapshot Authenticity Boundary

### 2.1 Four Distinct Properties
1. **Snapshot integrity:** `integrityHash` + outer `snapshotHash` (protects against accidental corruption only).
2. **Snapshot authenticity:** Cryptographic proof of origin (e.g., KMS/HSM signature or independent `etcd` anchor). PostgreSQL `witness_snapshots` metadata is **NOT** an independent trust anchor when restored or modified within the same database.
3. **Snapshot freshness:** Proof that the snapshot is not a rolled-back backup (e.g., external `etcd` anchor or monotonic checkpoint sequence).
4. **Owner-authorized cutover:** Operator-supplied cutover context matching authoritative cluster configuration.

### 2.2 Two Separate Trust Modes
- **Mode A — Controlled `pg-only` recovery:** Operates under an explicit **database trust assumption** (`witness_snapshots` + `witness_raft_state` in PG).
- **Mode B — `pg-only` -> `etcd-consensus` cutover:** Requires **independently authenticated snapshot provenance and freshness** (KMS-signed checkpoint or out-of-band operator-attested snapshot digest). Until trusted external checkpointing is implemented, a PG-only `witness_snapshots` row is **NOT** independently authenticated for `etcd` cutover.
- **Cutover Stop Condition:** If independent provenance and freshness cannot be established during Mode B cutover -> **STOP (`UNAUTHENTICATED_CUTOVER_SNAPSHOT`)** and do not initialize `etcd` `cursor-anchor`.

---

## 3. Scope Boundary Confirmation
- Migration 007 and Phase 3B-1 code changes keep `consensusMode: "pg-only"` as the default and do **not** enable `etcd` cutover.
- No source code, tests, schemas, migrations, databases, infrastructure, production configuration, or Git history were modified. Waiting for explicit owner authorization to begin Phase 3B-1.
