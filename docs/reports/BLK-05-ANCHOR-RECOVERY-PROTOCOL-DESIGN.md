# Web3User — BLK-05 Phase 1.2: Consensus Anchor & Recovery Protocol Design

**Date:** 2026-12-14  
**Mode:** Strict Read-Only Design Review (zero source, test, schema, DB, `etcd`, Docker, K8s, or Git mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Final Verdict:** **IMPLEMENTATION DESIGN APPROVED** *(for the revised atomic event+anchor `etcd.txn()` + `CrossStoreCursorVerifier` protocol; ready for implementation upon authorization)*

---

## 1. Executive Verdict

Inspection of `src/witness/etcd-client-adapter.ts`, `src/witness/consensus-store.ts`, `src/witness/compaction-coordinator.ts`, `src/witness/revocation-worker.ts`, and `src/witness/daemon.ts` confirms:
1. `EtcdClientAdapter.txn()` (`etcd-client-adapter.ts:547-550, 752-868`) supports atomic multi-key `etcd` v3 CAS transactions (`if().and().then(op1, op2).commit()`), so a consensus event and its cluster-scoped durable anchor **can be written atomically in a single `etcd` Raft transaction**.
2. Because `etcd`'s resulting MVCC `revision` is returned only **after** `txn.commit()` completes (`etcd-client-adapter.ts:837`), `lastAppliedEtcdRevision` **cannot** be embedded inside the anchor JSON during that write—instead, `etcd` atomically sets **`anchorKv.modRevision == txRevision`**, which serves as the authoritative `etcd` revision of the anchor.
3. `PostgresConsensusStore.applyEntry()` (`consensus-store.ts:503-690`) is strictly a PostgreSQL apply layer; `EPOCH_INITIALIZE` and `EPOCH_ADVANCE` use the exact same `applyEntry()` path (`537, 643-669`). Meanwhile, `src/witness/daemon.ts` (`8-19`) currently wires only the `BLK-02` PG-only witness path, **not** `PostgresConsensusStore` or `etcd` consensus writes.

---

## 2. Exact Transaction Flow (Verified From Source)

1. **`etcd` CAS Transaction (`src/witness/etcd-client-adapter.ts:752-868`):**
   - `EtcdTxnBuilderImpl` builds `client.if(key, target, op, val).and(...).then(...ops).else(...ops).commit()`.
   - `commit()` returns `{ succeeded, revision: toBigInt(resp.header.revision), responses }`.
   - `recoverAmbiguousTxn()` (`line 235`) resolves uncertain network timeouts via linearizable probe keys.
2. **PostgreSQL Consensus Apply (`src/witness/consensus-store.ts:503-690`):**
   - `applyEntry(entry)` validates `entry.proposalId` (`515`) and `entry.payloadHash` (`520-523`), acquires mutex + `witness_raft_state` row lock (`550`), evaluates `ConsensusStateMachine.apply()` (`566`), inserts into `witness_consensus_log` (`608`, protected by `uq_consensus_log_proposal_id`), updates `witness_raft_state` (`617-638`, including `EPOCH_ADVANCE` target seeding at `643-669`), commits PG tx (`673`), and publishes `this.authoritativeState` in memory (`686`).
3. **`BLK-02` Revocation Worker (`src/witness/revocation-worker.ts:646-696`):**
   - Uses PostgreSQL `REPEATABLE READ READ ONLY` polling as authoritative; `etcd` watch failure never blocks startup or disables PG polling (`696`).

---

## 3. Proposed Durable Anchor Schema & Transaction Semantics

- **Key Path (Cluster-Scoped):** `/web3user/clusters/<clusterId>/cursor-anchor`
- **Atomic `etcd.txn()` Guard & Writes:**
  - **Condition (`.if(...)`):** If bootstrapping (`lastAppliedAppIndex === 1n` and `EPOCH_INITIALIZE`), assert anchor `createRevision === 0`; otherwise assert `anchorKey.modRevision === expectedPriorModRevision` (prevents concurrent/stale writers!).
  - **Operations (`.then(...)`):**
    1. `put` consensus log key (e.g. `/web3user/clusters/<clusterId>/epochs/<epochId>/log/<appLogIndex>`)
    2. `put` anchor key `/web3user/clusters/<clusterId>/cursor-anchor` with canonical JSON:
       - `clusterId` *(authoritative)*
       - `epochId` *(authoritative)*
       - `epochHeight` *(authoritative monotonic fence)*
       - `lastAppliedAppIndex` *(authoritative decimal string)*
       - `lastAppliedProposalId` *(authoritative `proposalId`)*
       - `lastAppliedPayloadHash` *(authoritative `computedPayloadHash`)*
       - `priorEtcdRevision` *(diagnostic only; true revision of this write is `anchorKv.modRevision`)*
- **Why Reliable:** All 6 authoritative fields are known **before** `txn.commit()`. `etcd` atomically assigns `anchorKv.modRevision` to the exact transaction revision, eliminating any post-commit update race.

---

## 4. Seven-Scenario Crash & Recovery Matrix

| # | Scenario | Proven From Durable Evidence | Safe Replay? | Snapshot Recovers? | Key Revoke / TTL / Fence? | Startup Unready? | Operator Mandatory? |
|---|---|---|---|---|---|---|---|
| **A** | **`etcd` committed; crash before PG commit** *(normal interrupted write)* | `anchorKv.modRevision > PG.last_applied_etcd_revision`, `anchor.lastAppliedAppIndex > PG.lastAppliedAppIndex`, `PG_rev + 1` uncompacted | **Yes** (replay suffix into `applyEntry()`, idempotent via `proposalId`) | Yes (if suffix intact) | **No** (no lost committed PG state) | Until replay completes | **No** |
| **B** | **PG committed; crash before memory publish** | `witness_raft_state` & `witness_consensus_log` committed; `anchor` matches PG | N/A (already in PG) | Yes (`recover()`) | **No** | Until `recover()` finishes | **No** |
| **C** | **PG restored to earlier PITR point while `etcd` is newer** | `etcd` ahead of PG **AND** either PG `witness_epochs`/tickets diverged or PITR marker/operator declares rollback | **No** (may re-expose consumed tickets/budgets) | Not sufficient alone | **Yes** (key revoke + TTL drain + `EPOCH_ADVANCE` fence) | **Yes** | **Yes** |
| **D** | **`etcd` restored to older snapshot while PG is newer** | `anchorKv.modRevision < PG.last_applied_etcd_revision` OR `anchor.lastAppliedAppIndex < PG.lastAppliedAppIndex` | **No** (`etcd` lost committed future) | **No** | **Yes** (epoch fence + DR restore) | **Yes** | **Yes** |
| **E** | **`etcd` recreated with unrelated data & higher global revision** | `currentRevision > PG`, but `/web3user/clusters/<clusterId>/cursor-anchor` is **missing** (when `PG > 0`) | **No** | **No** | **Yes** | **Yes** | **Yes** |
| **F** | **`etcd` compaction removed events needed by PG** | `getRange` / `watch` from `PG_rev + 1` throws `EtcdCompactedError` | **No** (log missing) | **Yes** *only if* verified `COMMITTED` snapshot covers `>= compactedRevision` | Only if no covering snapshot | **Yes** | **Yes** (if no covering snapshot) |
| **G** | **Anchor exists but mismatches PG's latest durable entry** | `anchor.epochId`/`epochHeight`/`lastAppliedPayloadHash` conflicts with `witness_consensus_log` at same `appLogIndex` | **No** (history divergence) | **No** | **Yes** | **Yes** | **Yes** |

---

## 5. Owner Decisions: Q1 & Q2

### Q1: When should `EPOCH_INITIALIZE` and `EPOCH_ADVANCE` write the anchor?
- **Recommendation:** Write the anchor atomically in the **`etcd` consensus producer layer (`EtcdConsensusLogWriter`)** using `EtcdClientAdapter.txn()` whenever `EPOCH_INITIALIZE`, `EPOCH_ADVANCE`, or any consensus entry is committed to `etcd`—**not** inside `PostgresConsensusStore.applyEntry()`, and **without** blocking `BLK-02` PG-only `daemon.ts`.
- **Rationale & Alternative Risk:** `PostgresConsensusStore` is a PG-only apply layer (`consensus-store.ts:503`); writing to `etcd` *after* PG commit reverses Raft authority and creates a crash window where PG is ahead of `etcd`. Keeping `daemon.ts` decoupled until the consensus producer + `CrossStoreCursorVerifier` are wired preserves `BLK-02` and beta timelines cleanly.

### Q2: Should operators always advance the epoch when PG is behind `etcd`?
- **Recommendation:** **No — advance the epoch (`EPOCH_ADVANCE`) only when evidence establishes a rollback (e.g., PG PITR) or unrecoverable divergence**, **not** for normal interrupted writes (Scenario A).
- **Rationale & Alternative Risk:** In Scenario A, `etcd` committed revision `R` and crashed before PG `applyEntry()` ran; no external client received a PG-committed receipt for `R`, and `PostgresConsensusStore.applyEntry()` is idempotent via `uq_consensus_log_proposal_id`. Advancing the epoch on every crash would cause unnecessary epoch churn. Conversely, after a PITR rollback (Scenario C), advancing the epoch + revoking keys + draining TTLs is mandatory.

---

## 6. Recovery State Machine

| State | Entry Conditions | Permitted Automated Action | `/readyz` | Required Operator Action | Return to `CONSISTENT` |
|---|---|---|---|---|---|
| **`CONSISTENT`** | Anchor matches PG `clusterId`, `epochId`, `epochHeight`, `lastAppliedAppIndex`, `lastAppliedPayloadHash`, `modRevision == PG.last_applied_etcd_revision` | Normal operation | `200` (if all other checks pass) | None | Already `CONSISTENT` |
| **`ETCD_AHEAD_RECOVERABLE`** | Anchor `epochId == PG.epochId`, `lastAppliedAppIndex > PG`, `PG_rev + 1` uncompacted, and no PITR rollback flag | Replay missing `etcd` suffix into `PostgresConsensusStore.applyEntry()` | `503` until replay finishes | None (unless replay fails) | `PG` catches up to `anchor` |
| **`PG_AHEAD_DIVERGED`** | `anchorKv.modRevision < PG` or `anchor.lastAppliedAppIndex < PG` (Scenario D) | **None** (halt consensus & listener) | `503` | Inspect `etcd` backup/PG state; restore aligned `etcd` or execute DR reconciliation | Aligned `etcd` + verified cursor |
| **`ANCHOR_MISSING`** | `PG.last_consecutive_persisted_index > 0` and anchor key is `null` (Scenario E) | **None** | `503` | Verify `etcd` cluster identity; restore `etcd` or re-seed under DR protocol | Valid anchor restored & verified |
| **`ANCHOR_MISMATCH`** | Anchor `epochId`/`epochHeight`/`hash` conflicts with PG log at same index (Scenario C/G) | **None** | `503` | Revoke keys, drain TTLs, `EPOCH_ADVANCE` / DR restore | Reconciled epoch + matching anchor |
| **`COMPACTION_BLOCKED`** | Missing `etcd` suffix compacted (`EtcdCompactedError`) and no `COMMITTED` snapshot `>= compactedRevision` (Scenario F) | Try `SnapshotManager.loadAndVerify()` fallback first; if none, halt | `503` | Restore from verified snapshot or execute DR | Valid snapshot + suffix applied |
| **`ETCD_UNAVAILABLE`** | `etcd` unreachable/timeout during consensus startup | **Consensus mode:** halt (`503`). **`BLK-02`-only mode:** continue PG polling (`200`) | `503` (consensus) / `200` (`BLK-02`-only) | Restore `etcd` quorum | `etcd` reachable & cursor verified |
| **`OPERATOR_RECONCILIATION_REQUIRED`** | Any unrecoverable divergence (`PG_AHEAD_DIVERGED`, `ANCHOR_MISSING`, `ANCHOR_MISMATCH`, `COMPACTION_BLOCKED`) | Fail-closed halt | `503` | Execute §4.2 DR + monotonicity verification | Post-restore verification passes |

---

## 7. Deterministic Test Plan

- **Local (`PostgreSQL 16` + local 1/3-node `etcd v3.5.18`):**
  1. Atomic `txn()` writing consensus event + `/web3user/clusters/<id>/cursor-anchor` + verifying `anchorKv.modRevision`.
  2. Crash after `etcd` commit before PG commit (`ETCD_AHEAD_RECOVERABLE` → replay → `CONSISTENT`).
  3. Idempotent duplicate replay (`uq_consensus_log_proposal_id` + `ALREADY_APPLIED`).
  4. `etcd` rollback (`PG_AHEAD_DIVERGED` → `503` fail closed).
  5. Fresh unrelated `etcd` cluster with higher `currentRevision` (`ANCHOR_MISSING` → `503` fail closed).
  6. Anchor hash/epoch mismatch (`ANCHOR_MISMATCH` → `503` fail closed).
  7. Compaction past `PG_rev + 1` (`COMPACTION_BLOCKED` → `503` fail closed; recovers when `COMMITTED` snapshot exists).
  8. `EPOCH_INITIALIZE` and `EPOCH_ADVANCE` atomic anchor updates.
  9. `BLK-02` PG-only startup remains `200` / independent when `etcd` is disabled or unavailable.
- **Staging (`BLK-06` + `BLK-07` + `BLK-08`):**
  10. Full PG PITR rollback + S3/GCS snapshot restore + 3-node `etcd` snapshot restore & `EPOCH_ADVANCE` reconciliation drill.

---

## 8. Remaining Unknowns & Dependencies

1. **Consensus Producer Wiring:** `EtcdConsensusLogWriter` (the producer that writes entries to `etcd` before calling `PostgresConsensusStore.applyEntry()`) does not yet exist in `src/witness/`.
2. **External Rollback Flag:** Detecting Scenario C (PG PITR rollback) vs Scenario A (interrupted write) when `etcd` is ahead requires either checking a PG PITR/incident maintenance flag or verifying `witness_epochs` / `epochHeight` against `etcd` anchor history.

**Final Verdict:** **IMPLEMENTATION DESIGN APPROVED**
