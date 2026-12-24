# Web3User Permission Lab — BLK-05 Phase 3B Implementation Proposal

**Date:** 2026-12-14  
**Mode:** PROPOSAL ONLY — IMPLEMENTATION NOT AUTHORIZED  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## 1. Executive Summary & Readiness Assessment

- **Proposal Verdict:** **`PHASE 3B IMPLEMENTATION PLAN READY FOR OWNER AUTHORIZATION (SCOPED WITHOUT HISTORICAL RECEIPT RECONSTRUCTION)`**
- **Readiness Assessment:** Phase 3A (`formatVersion: 2` snapshots + `budgetAccumulators`) and Phase 3A.1 (PG projection & canonical validation) are complete (`107/107` local tests passing). Phase 3B.10 established that independent historical trust is **not** yet available for historical receipt reconstruction; therefore, this proposal scopes Phase 3B strictly to fail closed (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT`) when a committed receipt is absent, while delivering `ConsensusCoordinator`, atomic `etcd` fencing, authoritative policy limits, canonical accumulator identity, lock-order safety, consensus-before-outbox startup ordering, and `pg-only` -> `etcd-consensus` cutover tooling.

---

## 2. Scope & Explicit Exclusions

### Included in Scope
1. `ConsensusCoordinator` proposal, CAS retry (max 3), and `PostgresConsensusStore.applyEntry()` single-tx integration (`onBeforePgCommit`).
2. Atomic server-side `etcd` ambiguity fencing (`IEtcdTxnBuilder.else()`) for both `expectedMod > 0n` and bootstrap `expectedMod === 0n`.
3. Exact-entry replay, non-reentrant `withMutex()` + post-tx-release `recoverInternal()`, and strict duplicate receipt verification (no `ON CONFLICT DO NOTHING` concealment).
4. Conditional outbox lease renewal (`>= 30s` TTL) and `fencing_generation` checks before KMS, before `etcd`, and in PG finalization.
5. Authoritative `witness_policies` + `PolicyRecord.definitionJson` resolution (eliminating untrusted `req.budget_windows[].max_cumulative_amount`).
6. `reserveTicket()` lock-order fix (Rank 1 -> Rank 2 -> Rank 4) and canonical accumulator identity `${clusterId}:${policyId}:${windowType}:${windowStart}`.
7. Startup order inversion (`consensusRecoveryCheck()` before `startupOutboxReconciliationSweep()`) and consensus-aware lease sweeper.
8. Maintenance cutover tooling (`pg-only` -> `etcd-consensus`) with zero dual writers.

### Explicit Exclusions (Per Phase 3B.10)
- **NO historical receipt reconstruction:** Missing receipts after consensus commit fail closed (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT`).
- **NO** trusted `witness_chain_checkpoints`, `witness_sequence_gaps` consensus anchoring, or `witness_signer_keys` registry in this phase (deferred to a separate security phase).
- **NO** dual-writer mode, **NO** automatic rollback to `pg-only` after the first `etcd` commit, and **NO** changes to production defaults (`consensusMode: "pg-only"`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`, `healthPort=undefined`).

---

## 3. Current Repository Evidence

| Component | Exact Path & Lines | Current State |
|---|---|---|
| `EtcdClientAdapter.recoverAmbiguousTxn()` | `src/witness/etcd-client-adapter.ts:677-719` | Uses client-side deadline heuristic (`elapsed > originalTxnDeadlineMs`); `IEtcdTxnBuilder.else()` exists (`lines 211-217`) but is unused for fencing. |
| `EtcdConsensusLogWriter` & `CrossStoreRecoveryCoordinator` | `src/witness/cross-store-recovery.ts:285-1260` | Implemented and locally verified (41 scenarios with `InMemoryEtcdAdapter`), but zero callers in `src/`. |
| `PostgresConsensusStore` | `src/witness/consensus-store.ts:428-440, 510-705, 1334-1442` | Non-reentrant `withMutex()`, `applyEntryInternal()` lacks `onBeforePgCommit`, `projectAccumulatorRow()` lacks `cluster_id`/`policy_id`. |
| `GrpcWitnessServiceImpl.reserveTicket()` | `src/witness/grpc-service.ts:1078-1193` | Trusts `req.budget_windows[0].max_cumulative_amount` (`line 1135`, default `"1000000000"`), skips `normalizeBudgetWindowType()`, and locks Rank 4 (`witness_accumulators`) before Rank 2 (`witness_tickets` `INSERT`). |
| `GrpcWitnessServiceImpl.commitTicket()` & sweeper | `src/witness/grpc-service.ts:30, 1255-2075, 2900-2985` | `OUTBOX_LEASE_TTL_SECONDS = 15`; `startupOutboxReconciliationSweep()` and `sweepExpiredOutboxLeases()` fence expired rows unconditionally without checking `etcd`. |
| `startGrpcWitnessServer()` | `src/witness/grpc-server.ts:332-342` | Calls `startupOutboxReconciliationSweep()` (`line 333`) **before** `consensusRecoveryCheck()` (`line 335`). |
| `WitnessDaemon` | `src/witness/daemon.ts:23-238` | `BLK-02` `pg-only` only; no `etcd` config or `consensusRecoveryCheck` wiring. |
| `witness_accumulators` schema | `src/witness/schema.sql:66-75` | Lacks `cluster_id`, `policy_id`, and `policy_revision`. |

---

## 4. Dependency Graph & Ordered Implementation Phases

```text
Phase 3B-1 (Schema & Policy Authority)
   ├──▶ Phase 3B-2 (Atomic etcd Fence & ConsensusStore Hooks)
   │       └──▶ Phase 3B-3 (ConsensusCoordinator)
   │               └──▶ Phase 3B-4 (GrpcService & Startup/Sweeper Integration)
   │                       └──▶ Phase 3B-5 (WitnessDaemon Opt-In & Cutover CLI)
   │                               └──▶ Phase 3B-6 (Live etcd v3.5.18 Verification)
   │                                       └──▶ Phase 3C (Staging DR Drills BLK-06/07/08)
```

| Phase | Objective | Exact Files Likely to Change | Migration? | Dependencies | Local vs External Test |
|---|---|---|---|---|---|
| **3B-1** | Add `witness_policies` table, `cluster_id`/`policy_id`/`policy_revision` on `witness_accumulators` (safe operator-verified backfill, no arbitrary defaults), canonical identity `${clusterId}:${policyId}:${windowType}:${windowStart}`, snapshot `formatVersion: 3` (with explicit `v2` rejection/single-policy mapping), server-side `PolicyRecord.definitionJson` validation, and `reserveTicket()` Rank 1->2->4 lock-order fix | `src/witness/migrations/007_blk05_policy_and_accumulators.sql` (+ `.rollback.sql`), `src/witness/state-machine-types.ts`, `src/witness/state-machine.ts`, `src/witness/snapshot-manager.ts`, `src/witness/consensus-store.ts`, `src/witness/grpc-service.ts` | **Yes (Migration 007)** | Phase 3A.1 + Phase 3B-1 Addendum | Local PG 16 + unit tests |
| **3B-2** | Implement atomic `else()` `etcd` fencing `txn()` (`expectedMod > 0n` & `0n`), `PostgresConsensusStore` `onBeforePgCommit` hook, `withMutex()`-safe `recoverInternal()` boundary, epoch-aware `authoritativeState` monotonicity, and strict duplicate receipt check (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` / `RECEIPT_CONFLICT`) | `src/witness/cross-store-recovery.ts`, `src/witness/consensus-store.ts` | None | Phase 3B-1 | Local PG 16 + `InMemoryEtcdAdapter` |
| **3B-3** | Implement `ConsensusCoordinator` (`proposeAndCommit`, FIFO mutex, max-3 CAS refresh retries, `CONFIRMED_FAILED` vs `INDETERMINATE` fencing) | `src/witness/consensus-coordinator.ts` (new) | None | Phase 3B-2 | Unit + Local PG 16 + `InMemoryEtcdAdapter` |
| **3B-4** | Integrate `ConsensusCoordinator` into `GrpcWitnessServiceImpl.commitTicket()` (`>= 30s` lease, conditional lease renewal, guarded `held_amount` settlement, narrow `RESERVED` rule), invert `grpc-server.ts:333-335` startup order, make startup & periodic sweepers consensus-aware | `src/witness/grpc-service.ts`, `src/witness/grpc-server.ts` | None | Phase 3B-3 | Local PG 16 + `InMemoryEtcdAdapter` + child-process crash tests |
| **3B-5** | Wire opt-in `consensusMode: "etcd-consensus"` (`"pg-only"` default) in `WitnessDaemon` + build `pg-only` -> `etcd-consensus` cutover CLI (backfill `v3` snapshot + initial `cursor-anchor`) | `src/witness/daemon.ts`, `src/witness/cutover.ts` (new) | None | Phase 3B-4 + Owner Decision #2 | Local PG 16 + `InMemoryEtcdAdapter` |
| **3B-6** | Execute real `etcd` v3.5.18 integration suite (atomic `txn()`, CAS races, delayed original/bootstrap fence, `compact()` + `getRange()`, `v3` snapshot catch-up) | `test/witness/cross-store-recovery-blk05.real.test.ts` (new) | None | Phase 3B-5 + **Real `etcd` v3.5.18** | **Requires live `etcd` v3.5.18** |
| **3C** | Execute 2 consecutive staging DR drills (`BLK-06`/`07`/`08`) with measured RPO/RTO and zero monotonicity violations | Staging runbooks & reports | None | Phase 3B-6 + **Staging infra** | **Requires staging cluster** |

### Per-Phase Acceptance Criteria & Stop Conditions
- **Every phase (3B-1..3B-5) Stop Conditions:** Stop immediately if `BLK-02` `pg-only` regression tests fail, production defaults change, or any migration rollback guard fails.
- **3B-1 Acceptance:** `reserveTicket()` rejects untrusted limits in `etcd-consensus` mode, isolates two policies on the same `(DAILY, windowStart)`, and passes Migration 007 forward/rollback/re-apply gate.
- **3B-2 Acceptance:** Delayed original/bootstrap `etcd` txns fail after fence `txn()`; concurrent `applyEntry()` / `recover()` never deadlock; `RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` & `RECEIPT_CONFLICT` fail closed.
- **3B-3 Acceptance:** Max-3 CAS refresh retries without ambiguity; `INDETERMINATE` never releases `held_amount`.
- **3B-4 Acceptance:** Crash after `etcd` commit with expired outbox lease replays & finalizes `COMMITTED` on restart (never fenced); `StaleWorkerFencedError` blocks stale worker before `etcd` txn.
- **3B-5 Acceptance:** `WitnessDaemon` defaults to `pg-only` (passes all Stage 5I.67 checks); `etcd-consensus` mode holds `/readyz` at `503` until `CONSISTENT`.

---

## 5. Database & Migration Plan (`Migration 007` — see `BLK-05-PHASE-3B-1-CORRECTION-ADDENDUM.md`)
- *(Note: `006_blk03_partition_epochs.sql` already exists; this migration is numbered **007**.)*
- **New table `witness_policies`:** `(cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)` PK `(cluster_id, policy_id, revision)`.
- **Alter `witness_accumulators`:** Add `cluster_id`, `policy_id`, `policy_revision` (nullable during preflight backfill, then `NOT NULL` only after deterministic lineage verification or explicit operator mapping; **never** silent `'default-cluster'`/`'default-policy'`/`1` defaults on legacy spending rows), and `UNIQUE (cluster_id, policy_id, window_type, window_start)`.
- **Reversibility:** `007_blk05_policy_and_accumulators.rollback.sql` aborts if post-migration multi-policy collisions or `witness_policies` data exist (never silently discarding post-migration data).

---

## 6. Test & Verification Strategy
- **Local Unit + PG 16 + `InMemoryEtcdAdapter` (Phases 3B-1..3B-5):** Proves SQL lock ordering, `SERIALIZABLE` retries, `withMutex()` non-reentrancy, `RECEIPT_CONFLICT`, `RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT`, `HOLD_INSUFFICIENT_OR_ABSENT`, and `pg-only` backward compatibility. **Does NOT prove real `etcd` v3.5.18 Raft/MVCC semantics.**
- **Live `etcd` v3.5.18 (Phase 3B-6):** Proves real `txn().if().and().then().else()`, `modRevision`/`createRevision`, delayed-txn fencing, and `compact()` + `getRange()` behavior.

---

## 7. Failure-Mode & Recovery Matrix (Summary)
- **KMS failure / timeout:** No `etcd` txn -> fence outbox, release `held_amount`.
- **`etcd` `INDETERMINATE`:** Fence `txn()` runs; if `INDETERMINATE` persists -> fail closed, **never** release `held_amount`.
- **`etcd` `CONFIRMED_FAILED` (via atomic `else()` fence `txn()`):** Safe to call `executeTerminalFencing()` and release `held_amount`.
- **PG failure after `etcd` commit:** Budget debit irrevocable; retry PG `applyEntry` with identical `CommittedConsensusEntry` (never re-sign or re-propose); startup `consensusRecoveryCheck()` replays before outbox sweep.
- **Missing receipt after `etcd` commit:** Fail closed (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT`) per Phase 3B.10 exclusion.

---

## 8. Live `etcd` & Staging Acceptance Gates
- **Gate 1 (Phase 3B-6):** Real `etcd` v3.5.18 suite passing all concurrency, CAS, fencing, and compaction tests.
- **Gate 2 (Phase 3C):** Two consecutive staging DR drills (`BLK-06`/`07`/`08`) passing with measured RPO/RTO and zero monotonicity violations.

---

## 9. Rollback & Migration Safety
- **Zero dual writers:** `pg-only` replicas must be stopped and outbox drained before creating baseline `v3` snapshot + `etcd` `cursor-anchor`.
- **No automatic rollback:** Once the first `etcd` consensus entry commits, returning to `pg-only` is **prohibited** without a separate reverse-migration procedure.

---

## 10. Owner Decisions Status **[UPDATED per Phase 3B-1 Addendum]**

1. **Mid-window policy `maxLimit` decrease:** **APPROVED — OPTION A (REJECT)** with `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD` when `newMaxLimit < current_amount + held_amount`.
2. **Snapshot `createdAtSeconds` clock source:** **STILL OPEN** (`Date.now()` vs PG `clock_timestamp()` — recommended PG `clock_timestamp()`).
3. **PG-only `ReserveTicket` policy authority:** **APPROVED — OPTION B (PRESERVE COMPATIBILITY)** (`etcd-consensus` enforces `witness_policies`; `pg-only` preserves `BLK-02` default compatibility with an explicit opt-in flag for strict policy enforcement).

---

## 11. Estimated Complexity & Critical-Path Risks
- **Complexity:** Medium-High across 6 incremental phases (highest complexity in Phase 3B-1 Migration 007 + `reserveTicket()` lock reorder, and Phase 3B-4 `CommitTicket` + outbox sweeper integration).
- **Critical-Path Risks:**
  1. Unresolved Owner Decision #2 (snapshot `createdAtSeconds` clock source) before Phase 3B-5 cutover (`Migration 007` is unblocked by Decisions #1 and #3).
  2. Multi-replica CAS contention at high RPS under `EtcdConsensusLogWriter` (bounded to 3 retries).
  3. Lack of live `etcd` v3.5.18 instance in local environment until Phase 3B-6.

---

## 12. Final Recommendation & Required Authorization
- **Recommendation:** Authorize **Phase 3B-1** first (after resolving Owner Decisions #1 and #3), gating each subsequent phase (3B-2 -> 3B-6 -> 3C) on passing its acceptance tests.
- **Authorization Required:** Explicit owner approval of the 3 open decisions in Section 10 and explicit authorization to begin **Phase 3B-1** (no implementation is authorized by this proposal).
