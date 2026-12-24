# Web3User — BLK-05 Phase 1.1: Cross-Store Cursor Consistency Design Review

**Date:** 2026-12-14  
**Mode:** Strict Read-Only Design Review (zero source, DB, `etcd`, Docker, or K8s mutations)  
**Reference:** `docs/reports/BLK-05-CROSS-STORE-DR-GAP-ANALYSIS.md`  
**Verdict:** **DESIGN REQUIRES REVISION**

---

## 1. Executive Verdict

A naive `CrossStoreCursorVerifier` that merely compares PostgreSQL's `witness_raft_state.last_applied_etcd_revision` against `etcd`'s `currentRevision` (`currentRevision >= last_applied_etcd_revision`) is **technically insufficient** and **must be revised before implementation** for three verified reasons:

1. **Scope Mismatch (`etcd` `currentRevision` is global, `PG` cursor is per-`(cluster_id, epoch_id)`):** Unrelated writes in `etcd` (or a wiped-and-repopulated `etcd` cluster) can push `currentRevision >= last_applied_etcd_revision` even when `etcd` has diverged or lost Web3User consensus/epoch state (**false-negative risk**).
2. **`compactedRevision` Gap (`src/witness/compaction-coordinator.ts:283-299`):** `Etcd3CompactionClient.getStatus()` reads only `status.header.revision` and leaves `compactedRevision` **undefined** until a compaction runs or returns `ALREADY_COMPACTED`.
3. **Subsystem Authority Split:** For `BLK-02` (`src/witness/revocation-worker.ts:696`), PostgreSQL is the sole authority and `etcd` is optional watch acceleration (so `etcd` unavailability/lag must **not** block PG-only or `BLK-02` startup). Cross-store cursor verification applies specifically to the M13-D consensus path (`PostgresConsensusStore` + `etcd`).

---

## 2. Traced Data Model & Field Semantics

| Field | Exact Meaning & Scope | Type / Range | Writers | Readers | Monotonic? | Survives Restore? | Directly Comparable? |
|---|---|---|---|---|---|---|---|
| **`last_applied_etcd_revision`** | `etcd` MVCC revision of last applied consensus entry, **per `(cluster_id, epoch_id)`** (`004_d3_consensus_persistence.sql:81`) | `BIGINT NOT NULL DEFAULT 0` (`>= 0`) | `PostgresConsensusStore.applyEntry()` (`consensus-store.ts:623,655`) | `PostgresConsensusStore.recoverInternal()` (`748`), `CompactionCoordinator` | Yes within epoch (copied on `EPOCH_ADVANCE`) | Yes (to PG PITR point) | **Only as a lower bound** (`etcd.currentRevision < PG` proves `etcd` rollback; `>=` does **not** prove consistency) |
| **`last_applied_sub_index`** | 0-based event offset within a multi-event `etcd` tx, **per `(cluster_id, epoch_id)`** (`004_*.sql:82`) | `INT NOT NULL DEFAULT 0` (`>= 0`) | `PostgresConsensusStore.applyEntry()` (`consensus-store.ts:624,656`) | `PostgresConsensusStore.recoverInternal()` (`748`), `SnapshotManager` (`1171`) | Ordered within same `etcdRevision` | Yes (to PG PITR point) | Only meaningful paired with same `last_applied_etcd_revision` |
| **`last_applied_app_index`** | Logical application log index (`last_applied_index` / `last_consecutive_persisted_index`), **per `(cluster_id, epoch_id)`** | `BIGINT` (`>= 0n`) | `ConsensusStateMachine`, `PostgresConsensusStore.applyEntry()` (`619,625`) | `PostgresConsensusStore.recoverInternal()` (`782,796`), `SnapshotManager` (`1167`) | Strictly contiguous (`+1n`) within epoch | Yes (to PG PITR point) | **Not comparable** to `etcd` global revisions (application-domain sequence) |
| **`currentRevision`** | **Global** cluster-wide `etcd` MVCC revision across all keys (`compaction-coordinator.ts:261,297`) | `bigint` (`>= 0n`) | `etcd` Raft cluster on every KV mutation | `Etcd3CompactionClient.getStatus()` (`297`), `CompactionCoordinator` (`662`) | Monotonic per `etcd` timeline; **resets on fresh cluster / rewinds on snapshot restore** | Yes (to `etcd` snapshot) | Lower-bound check only (`currentRevision < PG` => invalid); `>=` is inconclusive alone |
| **`compactedRevision`** | Highest compacted `etcd` MVCC revision (`compaction-coordinator.ts:262,432`) | `bigint \| undefined` (`null` on coordinator init) | `CompactionCoordinator.runCompactionOnce()` (`723-724`) in memory only; **not read by `getStatus()`** | `CompactionCoordinator` (`556,663-671`) | Monotonic in `etcd`; **lost in coordinator memory on restart (`F-STEP6-02`)** | In `etcd` engine; **not persisted by `getStatus()`** | If probed via `range`/`watch` from `PG_rev + 1`, `EtcdCompactedError` proves `etcd` compacted past PG |

---

## 3. Transaction Ordering & Crash-Window Analysis

### 3.1 `BLK-02` Revocation Freshness (`src/witness/revocation-worker.ts`)
- **Authoritative Store:** PostgreSQL (`witness_revocation_state`, `witness_revoked_certificates`).
- **Role of `etcd`:** Optional sub-second watch trigger (`revocation-worker.ts:646-696`). On `etcd` error/compaction/disconnect, the worker logs telemetry and falls back seamlessly to `REPEATABLE READ READ ONLY` PostgreSQL polling (`syncOnce()`).
- **Crash/Outage Impact:** `etcd` lag, snapshot restore, or unavailability **cannot** corrupt `BLK-02` revocation state.

### 3.2 M13-D Consensus Path (`src/witness/consensus-store.ts:603-686`)
- **Ordering:** `etcd` Raft linearizes/commits entries first (producing `etcdRevision`), then `PostgresConsensusStore.applyEntry()` executes a single ACID PostgreSQL transaction inserting into `witness_consensus_log` and updating `witness_raft_state` (`last_applied_index`, `last_applied_etcd_revision`, `last_applied_sub_index`, `last_consecutive_persisted_index`), followed by in-memory publication (`this.authoritativeState = publishedState`).
- **Crash Windows:**
  1. *Crash after `etcd` commit, before PG commit:* `etcd` has revision `R` that PG lacks (`PG.last_applied_etcd_revision < R`). Safe **only** if `etcd` has not compacted `R`; otherwise PG must recover from a snapshot or fail closed.
  2. *PG restored to older PITR point while `etcd` is newer:* Same as Window 1 (`PG < etcd`), except if PG clients/tickets were already issued in the lost window, epoch fencing + key rotation are required.
  3. *`etcd` restored to older snapshot while PG is newer:* `PG.last_applied_etcd_revision > etcd.currentRevision` (or `etcd` lacks the epoch/anchor state PG already committed) → **Timeline divergence / split-brain risk; MUST fail closed.**
  4. *Retries:* `uq_consensus_log_proposal_id` (`(epoch_id, proposal_id)`) prevents duplicate log insertion in PG on retry.

---

## 4. Consistency Invariant & 8-Scenario Analysis

**Core Invariant:** Because `etcd` `currentRevision` is global, consistency requires **both**:
1. **Revision Lower Bound & Compaction Floor:** `etcd.currentRevision >= PG.last_applied_etcd_revision` **AND** `PG.last_applied_etcd_revision + 1` is still readable/watchable (not compacted away by `etcd` unless a matching/newer `COMMITTED` snapshot covers it).
2. **Durable Anchor Identity Match:** An authoritative Web3User cluster/epoch anchor key in `etcd` (keyed by `clusterId`) must match `witness_epochs` / `witness_raft_state` (`epochId`, `epochHeight` / monotonic fence) so an unrelated or freshly recreated `etcd` cluster with higher global revision cannot pass falsely.

| Scenario | Safe? | Required Action / Result |
|---|---|---|
| 1. `etcd.currentRevision > PG.last_applied_etcd_revision` | **Inconclusive alone** | Safe only if anchor key matches `clusterId`/`epochId` AND `PG_rev + 1` is not compacted (or snapshot catches up). |
| 2. `etcd.currentRevision == PG.last_applied_etcd_revision` | **Safe if anchor matches** | Verify durable anchor key in `etcd` matches PG `clusterId`/`epochId`. |
| 3. `etcd.currentRevision < PG.last_applied_etcd_revision` | **UNSAFE (Divergence)** | **Fail closed:** `/readyz` `503`, refuse listener bind; `etcd` is behind PG timeline. |
| 4. `etcd.compactedRevision > PG.last_applied_etcd_revision` | **UNSAFE unless snapshot exists** | **Fail closed** unless `SnapshotManager` restores a verified `COMMITTED` snapshot at `>= compactedRevision`. |
| 5. `etcd` restored from older snapshot | **UNSAFE** | Detected by `currentRevision < PG` or anchor `epochHeight`/`epochId` mismatch → **Fail closed**. |
| 6. PG restored from older PITR point | **Conditioned** | Detected by anchor/epoch mismatch or `PG < etcd`; requires key revocation + TTL drain + epoch advance/reconciliation. |
| 7. `etcd` unavailable during startup | **Split by mode** | **`BLK-02`-only:** Safe to start (PG polling fallback). **M13-D consensus mode:** **Fail closed** (cannot verify cursor). |
| 8. `etcd` watch fails while PG polling healthy | **Safe (`BLK-02`)** | `RevocationFreshnessWorker` continues via PG polling (`revocation-worker.ts:696`). |

---

## 5. Evaluation of Verifier Designs

| Design | Safety | Liveness | False-Positive Risk | False-Negative Risk | Complexity |
|---|---|---|---|---|---|
| **A. Numeric Revision Comparison (`currentRevision >= PG`)** | Weak | High | Low | **High** (fresh/unrelated `etcd` with higher global rev passes falsely; misses `compactedRevision` since `getStatus()` omits it) | Low |
| **B. Durable Anchor Key in `etcd` (`/web3user/<clusterId>/anchor`)** | Strong | High | Low (once initialized) | Low (detects fresh/diverged `etcd` clusters) | Medium |
| **C. Epoch / Fencing-Token Reconciliation (`epochHeight` + `clusterId`)** | Very Strong | Medium (blocks on mismatch) | Very Low | Very Low | Medium |
| **D. Fail-Closed Startup + Operator Reconciliation** | Strongest | Manual recovery gate | Low | Low | Low–Medium |

**Recommendation:** Combine **A + B + C + D**:
- Enforce `etcd.currentRevision >= PG.last_applied_etcd_revision` (A) + probe `PG_rev + 1` for `EtcdCompactedError` (compaction floor) + verify a linearizable `etcd` cluster anchor key (`/web3user/<clusterId>/cursor-anchor` storing `clusterId`, `epochId`, `epochHeight`, `lastAppliedAppIndex`, `lastAppliedEtcdRevision`) (B+C) + **fail-closed startup** with explicit operator-controlled reconciliation (D).
- Keep `BLK-02`-only / PG-only deployments (like the restricted beta `daemon.ts` config) decoupled so `etcd` is optional there.

---

## 6. Recommended Implementation Architecture & Pre-Implementation Tests

1. **Module:** `src/witness/cross-store-cursor-verifier.ts` (`CrossStoreCursorVerifier.verify(pool, etcdClient, clusterId)`).
2. **Pre-Implementation Required Tests:**
   - Reject `etcd.currentRevision < PG.last_applied_etcd_revision` (`CURSOR_ETCD_BEHIND_PG`).
   - Reject fresh/unrelated `etcd` with `currentRevision > PG.last_applied_etcd_revision` when anchor key is missing or mismatched (**proves Design A false-negative is closed**).
   - Reject `EtcdCompactedError` when `PG.last_applied_etcd_revision` is below `etcd` compaction floor without a valid covering snapshot.
   - Pass when anchor matches and `etcd` revision `>= PG` with uncompacted suffix.
   - Verify `BLK-02` PG-only startup remains unaffected when `etcd` is disabled.

### Unresolved Questions (For Owner Decision Before Coding)
1. Should `EPOCH_INITIALIZE` and `EPOCH_ADVANCE` write the `/web3user/<clusterId>/cursor-anchor` key in `etcd` atomically, or should `PostgresConsensusStore` remain PG-only until `etcd` consensus writes are wired into `daemon.ts`?
2. When `PG < etcd` is detected after a PG PITR restore, should operators always advance the epoch (`EPOCH_ADVANCE` / `witness_epochs`) before resuming traffic?
