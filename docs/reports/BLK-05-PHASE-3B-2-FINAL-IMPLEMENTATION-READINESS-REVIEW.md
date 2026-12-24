# Web3User Permission Lab — BLK-05 Phase 3B-2 Final Implementation Readiness Review

**Mode:** STRICT READ-ONLY ARCHITECTURE & READINESS REVIEW (no implementation authorized)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Date:** 2026-12-14

---

## 1. Executive Verdict

**Verdict:** **`READY WITH CONDITIONS`** *(Readiness review only; NOT implementation authorization.)*

Phase 3B-1 (`Migration 007`, canonical `witness_policies`, Snapshot `v3`, Option A policy updates) and Phases 3B-1.1 / 3B-1.2 (`computeCanonicalWindowId()`, strict multi-policy `pg-only` guards, legacy `window_id` reconciliation, and input validation) are complete and accepted. The Phase 3B-2 design is thoroughly specified, **subject to** executing Phase 3B-2 in strict dependency-ordered slices (**3B-2A -> 3B-2E**), resolving the three P0 code gaps currently present in `etcd-client-adapter.ts`, `grpc-server.ts`, and `grpc-service.ts`, and closing Owner Decision #2 before cutover.

*(Source inventory note: `docs/reports/BLK-05-PHASE-3B-1-CORRECTION-REPORT.md` does not exist; the Phase 3B-1 implementation report is `docs/reports/BLK-05-PHASE-3B-1-IMPLEMENTATION-REPORT.md`. All other named reports exist.)*

---

## 2. Actual Architecture & Code-Path Findings

| Component | Exact Location | Current State |
| --- | --- | --- |
| `EtcdConsensusLogWriter` | `src/witness/cross-store-recovery.ts:285-438` | Commits `[logKey, anchorPath]` atomically via `txn().if(anchor).and(logKey.Create==0).then(put logKey, put anchor)`, **but** has zero callers in `src/` and uses client-deadline `recoverAmbiguousTxn()`. |
| `EtcdClientAdapter.recoverAmbiguousTxn()` | `src/witness/etcd-client-adapter.ts:677-719` | Uses `elapsed > originalTxnDeadlineMs` (`lines 704-708`) to return `CONFIRMED_FAILED` without a server-side atomic `else()` fence. `IEtcdTxnBuilder.else()` (`lines 211-217`) exists but is unused. |
| `PostgresConsensusStore` | `src/witness/consensus-store.ts:428-710` | Non-reentrant `withMutex()`, `applyEntryInternal()` updates `witness_consensus_log`, `witness_raft_state`, `witness_policies`, and `witness_accumulators`, **but** has no `onBeforePgCommit` hook and does not project `witness_tickets` / `witness_receipts` / `witness_signing_outbox`. |
| `GrpcWitnessServiceImpl.commitTicket()` | `src/witness/grpc-service.ts:30, 1375-2270` | `OUTBOX_LEASE_TTL_SECONDS = 15`; executes Phase 1 -> Phase 2 (KMS) -> Phase 3 (PG) directly with no `ConsensusCoordinator`, no conditional lease renewal, and no `etcd` proposal. |
| `startGrpcWitnessServer()` | `src/witness/grpc-server.ts:332-341` | Executes `startupOutboxReconciliationSweep()` (`line 333`) **before** `consensusRecoveryCheck()` (`line 335`). |
| `WitnessDaemon` | `src/witness/daemon.ts:13-238` | `pg-only` (`BLK-02`) only; no `consensusMode` or `consensusRecoveryCheck` wiring. |

---

## 3. P0 / P1 / P2 Findings

### P0-1 — Client-Side Deadline Treated as Proof of Non-Commit (`src/witness/etcd-client-adapter.ts:699-712`, `src/witness/cross-store-recovery.ts:395-403`)
- **Evidence:** `recoverAmbiguousTxn()` returns `CONFIRMED_FAILED` when `Date.now() - originalTxnTimestamp > originalTxnDeadlineMs` without executing a server-side etcd fence transaction. `EtcdConsensusLogWriter.commitEntry()` calls it and rethrows `err` on anything other than `CONFIRMED_COMMITTED`.
- **Impact:** A delayed/retransmitted original etcd `txn()` can still commit on the etcd server after the client declares `CONFIRMED_FAILED` and releases the budget hold.
- **Required Fix (Slice 3B-2A):** Replace heuristic confirmation with an atomic server-side etcd fence `txn()` (`if(anchor.Mod == expectedMod && logKey.Create == 0)` for `expectedMod > 0n`, or `if(anchor.Create == 0 && logKey.Create == 0)` for bootstrap `0n`, writing a fence/anchor advance in `then()` and reading `logKey` + `anchorPath` in `else()`).

### P0-2 — Startup Outbox Sweep Runs Before Consensus Recovery (`src/witness/grpc-server.ts:332-341`)
- **Evidence:** `startupOutboxReconciliationSweep()` (`line 333`) runs before `consensusRecoveryCheck()` (`line 335`).
- **Impact:** If KMS signing and etcd `TICKET_COMMIT` succeeded before a crash, restarting runs `startupOutboxReconciliationSweep()` first, fencing the expired `COMMITTING_SIGNING_PENDING` outbox row and releasing `held_amount` before etcd replay can finalize PostgreSQL.
- **Required Fix (Slice 3B-2E):** In `etcd-consensus` mode, run `consensusRecoveryCheck()` (and replay/resolve committed/indeterminate proposals) **strictly before** `startupOutboxReconciliationSweep()`. Keep `pg-only` independent of etcd.

### P0-3 — Outbox Lease TTL Insufficient for KMS + etcd + PG (`src/witness/grpc-service.ts:26-30`)
- **Evidence:** `OUTBOX_LEASE_TTL_SECONDS = 15` assumes single-call KMS (`<= 8s`) with no etcd round-trip or ambiguity fence (`+5s/+5s`) and no conditional lease renewal.
- **Impact:** Periodic lease sweeper or concurrent worker can fence an active commit between KMS signing and etcd/PG completion.
- **Required Fix (Slice 3B-2D):** Increase `OUTBOX_LEASE_TTL_SECONDS` (`>= 30s`) in `etcd-consensus` mode and perform conditional lease renewal (`WHERE ... AND fencing_generation = $expected`) before etcd commit and before PG finalization.

### P1-1 — Missing `ConsensusCoordinator` & Single-TX PG Projection Hook (`src/witness/consensus-store.ts:655-710`)
- **Evidence:** `PostgresConsensusStore.applyEntry()` does not finalize `witness_tickets`, `witness_receipts`, `witness_signing_outbox`, or `held_amount` settlement (`onBeforePgCommit` / projection hook) and lacks post-tx-release `recoverInternal()` for non-reentrant `withMutex()`.
- **Required Fix (Slices 3B-2B & 3B-2C):** Add `onBeforePgCommit` hook, non-reentrant `withMutex()`-safe `recoverInternal()` after releasing `applyEntry()`'s PG tx, and strict duplicate receipt verification (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` / `RECEIPT_CONFLICT`).

### P2-1 — Legacy `definitionJson === "{}"` Validation Exemption (`src/witness/state-machine.ts:1005-1013`, `src/witness/consensus-store.ts:1433-1456`)
- **Evidence:** Retained in Phase 3B-1.1 for legacy test fixtures; must be removed in Phase 3B-2 once all consensus fixtures supply `schemaVersion: 1` `definitionJson`.

---

## 4. Ambiguous Transaction Outcome State Machine

| Outcome | Proof Required | Permitted PG / Outbox Action | Retry & Readiness Behavior |
| --- | --- | --- | --- |
| **`CONFIRMED_COMMITTED`** | Linearizable read / fence `else()` confirms `logKey` exists with matching `proposalId` & `payloadHash` and `anchor` matches | Budget debit irrevocable; apply entry via `PostgresConsensusStore.applyEntry()`, finalize `COMMITTED` + receipt; never re-sign or re-propose | Idempotent PG retry until durable; `/readyz` stays `503` if PG apply pending on startup |
| **`CONFIRMED_FAILED`** | Atomic server-side fence `txn()` succeeds (`then()` advances/fences anchor while `logKey.Create == 0`), proving delayed original `txn()` can never commit | Safe to call `executeTerminalFencing()` and release `held_amount` | Caller receives retryable/terminal failure per outbox state; `/readyz` unaffected |
| **`INDETERMINATE`** | Fence `txn()` itself times out / etcd unavailable; neither commit nor fence is proven | **PROHIBITED:** Never trigger terminal fencing, never release `held_amount`, never permit conflicting proposal for same ticket/index | Fail closed; hold `/readyz` at `503` on startup until resolved against etcd |

---

## 5. PostgreSQL Projection & Ticket Recovery Semantics

- **Single ACID TX:** `PostgresConsensusStore.applyEntry()` applies `witness_consensus_log`, `witness_raft_state`, `witness_policies`, `witness_accumulators`, and (via `onBeforePgCommit`) `witness_tickets`, `witness_receipts`, and `witness_signing_outbox` in one `SERIALIZABLE` transaction.
- **Ordering & Idempotency:** Strictly enforces `appLogIndex === lastAppliedAppIndex + 1n` and `physicalCursor.etcdRevision >= lastPhysicalCursor.etcdRevision`.
  - *Duplicate exact entry (`proposalId` & `payloadHash` match):* Verifies `witness_receipts` exists and matches immutable fields (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` or `RECEIPT_CONFLICT` on mismatch; never `ON CONFLICT DO NOTHING` concealment), then refreshes `authoritativeState` after releasing the PG tx.
  - *Out-of-order / missing gap:* Fails closed (`HISTORICAL_INDEX_CONFLICT` / gap error) until `CrossStoreRecoveryCoordinator` replays missing suffix or verified `v3` snapshot.
  - *Conflicting entry (same index, different `proposalId` or `payloadHash`):* Fails closed (`HistoricalIndexConflictError` / `PayloadHashMismatchError`).
- **In-process FIFO mutex:** Only serializes proposals within a single daemon instance; **not** a distributed leadership guarantee. Cross-replica safety relies on etcd atomic CAS (`anchor.Mod == expectedMod`) + max-3 CAS refresh retries.

---

## 6. Startup Ordering Analysis

Required `etcd-consensus` startup sequence in `startGrpcWitnessServer()` / `daemon.ts`:
1. Establish PostgreSQL pool and etcd client connectivity.
2. Validate configured `clusterId` and `epochId` against `witness_raft_state` / `witness_epochs`.
3. Run `CrossStoreRecoveryCoordinator` (`consensusRecoveryCheck()`): replay `ETCD_AHEAD_RECOVERABLE` entries or `v3` snapshot catch-up; fail closed (`ready: false`, `/readyz` = `503`) on `ANCHOR_MISSING`, `ANCHOR_MISMATCH`, `PG_AHEAD_OR_ROLLBACK`, or unresolved `INDETERMINATE`.
4. Reconcile ticket state and budget projections for any replayed `TICKET_COMMIT`s.
5. Run `startupOutboxReconciliationSweep()` (consensus-aware: skips/completes any outbox row whose `TICKET_COMMIT` is already committed in etcd/PG).
6. Start background workers (`startLeaseSweeper()`, `RevocationFreshnessWorker`).
7. Set `startupReconciliationComplete = true` (`/readyz` = `200`) and accept gRPC traffic.

In `pg-only` mode (default), steps 2–4 are skipped and startup remains 100% independent of etcd.

---

## 7. Lease & Fencing-Generation Analysis

- **KMS -> etcd -> PG:** `commitTicket()` captures `fencing_generation` when transitioning `RESERVED -> COMMITTING_SIGNING_PENDING`.
- **Conditional renewal:** Before etcd proposal (and before PG finalization if needed), `UPDATE witness_signing_outbox SET expires_at_seconds = ... WHERE epoch_id = $1 AND sequence_number = $2 AND fencing_generation = $expected AND status IN ('PENDING','SIGNING')`.
- **Stale worker proof:** If Worker A's lease expires during a slow KMS call, Worker B/sweeper increments `fencing_generation` (or fences). Worker A's subsequent conditional lease renewal updates 0 rows -> throws `StaleWorkerFencedError` **before** proposing to etcd; and even if Worker A had already proposed before lease loss, `Phase 3` checks `fencing_generation === signedGen` under `FOR UPDATE NOWAIT` on `witness_signing_outbox`, so Worker A cannot finalize or fence Worker B's newer lease.
- **No double-KMS / double-debit:** Once KMS signs, `receipt` / `preimage` is durably bound to `(epoch_id, sequence_number, fencing_generation)`; retries after timeout resolve the existing etcd proposal via `recoverAmbiguousTxn()` / atomic fence rather than re-signing or submitting a new proposal.

---

## 8. Policy & Budget Invariants

Preserves all accepted Phase 3B-1 / 3B-1.1 / 3B-1.2 invariants:
- `witness_policies` is authoritative in `etcd-consensus` (and strict `pg-only`); client `max_cumulative_amount` cannot override `witness_policies`.
- Canonical accumulator key `${clusterId}:${policyId}:${windowType}:${windowStart}` and 64-char SHA-256 `computeCanonicalWindowId()` apply consistently.
- Pending `witness_tickets` retain immutable `policy_revision` and settle cleanly after newer policy revisions publish.
- `POLICY_UPDATE` rejects `newMaxLimit < current_amount + held_amount` (`POLICY_LIMIT_BELOW_COMMITTED_OR_HELD`).
- No snapshot or recovery path silently resets or decreases `cumulativeSpent`.

---

## 9. Cutover & Rollback Protocol (`pg-only` -> `etcd-consensus`)

1. **Quiescence:** Stop all `pg-only` Witness replicas; verify zero active writers.
2. **Drain & Reconcile:** Drain or terminally fence all `COMMITTING_SIGNING_PENDING` outbox rows; reconcile `held_amount` and sequence gaps; verify `witness_policies` and `witness_accumulators` (Migration 007 completed).
3. **Baseline Snapshot `v3` & Identity Verification:** Verify `clusterId` and active `epochId`/`epochHeight`; generate and publish a `formatVersion: 3` snapshot. *(Note: Snapshot `integrityHash` proves internal byte consistency against corruption, **not** cryptographic provenance/authenticity or freshness against stale-snapshot replay.)*
4. **Initial Cursor Anchor:** Atomically create `/web3user/clusters/<clusterId>/cursor-anchor` (`Create == 0`) matching the baseline `epochId`, `epochHeight`, `appLogIndex`, and `payloadHash`.
5. **Authority Switch & Abort Conditions:** etcd becomes authoritative upon the first committed etcd consensus entry. Abort cutover if any pending outbox row remains, any accumulator lacks canonical policy lineage, or anchor creation fails.
6. **No Automatic Rollback:** Once the first etcd consensus entry commits, automatic rollback to `pg-only` is **prohibited**.

---

## 10. Failure-Injection Acceptance Matrix

| Scenario | Initial State | Injected Failure | Expected Durable / Ticket / Budget State | Expected Readiness & Recovery | Pass/Fail Invariant | Tier |
| --- | --- | --- | --- | --- | --- | --- |
| 1. Crash before etcd txn | Outbox `SIGNING`, KMS signed | Process crash pre-`txn()` | `etcd` absent, PG `held_amount` intact | Startup sweep fences outbox & releases `held_amount` | `held_amount == 0`, ticket fenced | PG + InMemEtcd |
| 2. Crash during ambiguous etcd txn | `txn()` sent | Timeout / crash mid-`txn()` | `etcd` either committed or fenced | Atomic `else()` fence resolves `CONFIRMED_COMMITTED` vs `CONFIRMED_FAILED` | Delayed original `txn()` cannot commit post-fence | Real etcd |
| 3. Crash after etcd commit, before PG apply | `etcd` committed `TICKET_COMMIT` | Crash pre-PG `applyEntry()` | `etcd` ahead, PG `COMMITTING_SIGNING_PENDING` | Startup `consensusRecoveryCheck()` replays to `COMMITTED` **before** outbox sweep | Ticket `COMMITTED`, never fenced | PG + Real etcd |
| 4. Crash during PG projection | `etcd` committed | PG `SERIALIZABLE` abort / crash | PG rolled back cleanly | Replay identical `CommittedConsensusEntry` idempotently | Zero partial projections | PG + InMemEtcd |
| 5. Crash after PG apply before receipt | PG `witness_consensus_log` updated | Receipt missing | Fails closed | `RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT`; `/readyz = 503` | No silent `ON CONFLICT DO NOTHING` | PG + Unit |
| 6. Duplicate proposal submission | Entry `k` committed | Resubmit same `(proposalId, payloadHash)` | Idempotent return | `ALREADY_APPLIED`, receipt verified | No double debit | PG + InMemEtcd |
| 7. CAS conflict between 2 replicas | Anchor `mod=M` | Replica A & B propose concurrently | Winner commits at `M+1`; loser gets CAS conflict | Loser refreshes anchor (max 3 retries) and proposes at `k+1` | Strict total order, zero lost updates | Real etcd |
| 8. Stale lease holder | Worker A lease expired | Worker B acquires gen `g+1`; A resumes | A fails conditional lease renewal (`StaleWorkerFencedError`) | A aborts before `etcd` txn; B completes | Only gen `g+1` commits | PG + InMemEtcd |
| 9. KMS success + etcd timeout | KMS signed | `etcd` `EtcdTimeoutError` | Fence `txn()` probes/fences | `CONFIRMED_COMMITTED` -> PG apply; `CONFIRMED_FAILED` -> fence | Never re-signs KMS | Real etcd |
| 10. KMS timeout uncertain | KMS hangs > 8s | Timeout | No `etcd` txn | Outbox fenced, `held_amount` released | No consensus debit | PG + Unit |
| 11. etcd partition & recovery | Normal traffic | Network partition | `etcd` unavailable; `INDETERMINATE` held | Fails closed; `/readyz = 503` until `CONSISTENT` | Zero `held_amount` release on `INDETERMINATE` | Real etcd / Staging |
| 12. etcd compaction | `etcd` compacted past PG cursor | Restart | Range returns compacted | Recovers via verified `v3` snapshot + suffix | Zero state regression | Real etcd |
| 13. PG cursor behind etcd | `anchorAppIndex > pgAppIndex` | Restart | `ETCD_AHEAD_RECOVERABLE` | Contiguous replay to `CONSISTENT` before traffic | `/readyz` `503` -> `200` | PG + Real etcd |
| 14. etcd behind PG | `pgAppIndex > anchorAppIndex` | etcd snapshot rollback | `PG_AHEAD_OR_ROLLBACK` | Fails closed; `/readyz = 503` | Operator intervention required | PG + Real etcd |
| 15. Missing / mismatched anchor | `pgAppIndex > 0`, anchor absent/wrong | Wrong cluster or wiped etcd | `ANCHOR_MISSING` / `ANCHOR_MISMATCH` | Fails closed; `/readyz = 503` | Never auto-creates anchor | PG + Real etcd |
| 16. Policy update vs concurrent reserve | `pol-A` active | `POLICY_UPDATE` + `ReserveTicket` | Serialized under `SERIALIZABLE` | Option A rejects `< current + held` | `current + held <= max_limit` | PG |
| 17. Snapshot catch-up w/ accumulators | `v3` snapshot | Catch-up | `witness_accumulators` projected & checked | `ACCUMULATOR_DIVERGENCE` fails closed | Zero silent reset | PG + InMemEtcd |
| 18. Startup w/ `INDETERMINATE` | Unresolved proposal | Restart | Held | `/readyz = 503` until resolved | No conflicting proposal | PG + Real etcd |
| 19. Shutdown during recovery | Recovering | `SIGTERM` | Clean abort, partial tx rolled back | Process exits cleanly; next start recovers | Zero corruption | PG + Child proc |
| 20. `pg-only` w/ etcd down | `consensusMode: "pg-only"` | No etcd running | `Reserve`/`Commit`/`Release` succeed | `/readyz = 200` | 100% etcd-independent | PG + Daemon |

---

## 11. Exact Implementation Slices & Boundaries

1. **Slice 3B-2A — Atomic `etcd` Fencing & Outcome Resolution**
   - *Objective:* Implement atomic `else()` server-side fence `txn()` in `EtcdConsensusLogWriter` / `EtcdClientAdapter` (removing the client-deadline `CONFIRMED_FAILED` heuristic).
   - *Files:* `src/witness/cross-store-recovery.ts`, `src/witness/etcd-client-adapter.ts`, tests.
   - *Stop condition:* Any delayed original `txn()` test commits after a fence `txn()`.
2. **Slice 3B-2B — PostgreSQL Consensus-Store Application Hooks**
   - *Objective:* Add `onBeforePgCommit` single-tx projection hook, non-reentrant `withMutex()`-safe post-tx-release `recoverInternal()`, and strict duplicate receipt checks (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` / `RECEIPT_CONFLICT`).
   - *Files:* `src/witness/consensus-store.ts`, tests.
   - *Stop condition:* Any deadlock in `withMutex()` or `ON CONFLICT DO NOTHING` receipt concealment.
3. **Slice 3B-2C — `ConsensusCoordinator` & Concurrency Controls**
   - *Objective:* Implement `ConsensusCoordinator` (`proposeAndCommit`, FIFO mutex, max-3 CAS refresh retries, `CONFIRMED_FAILED` vs `INDETERMINATE` handling).
   - *Files:* `src/witness/consensus-coordinator.ts` (new), tests.
   - *Stop condition:* CAS retry exhaustion or `INDETERMINATE` triggers terminal fencing.
4. **Slice 3B-2D — gRPC Commit-Path Integration**
   - *Objective:* Wire `ConsensusCoordinator` into `GrpcWitnessServiceImpl.commitTicket()`, increase `OUTBOX_LEASE_TTL_SECONDS >= 30` for `etcd-consensus`, add conditional lease renewal, and make lease sweeper consensus-aware. Remove `definitionJson === "{}"` exemption if fixtures updated.
   - *Files:* `src/witness/grpc-service.ts`, tests.
   - *Stop condition:* Any `BLK-02` `pg-only` regression or stale worker finalizing a newer lease.
5. **Slice 3B-2E — Startup Recovery, Daemon Wiring & Cutover CLI**
   - *Objective:* Invert `grpc-server.ts:333-335` startup order (`consensusRecoveryCheck()` before `startupOutboxReconciliationSweep()`), wire opt-in `consensusMode: "etcd-consensus"` in `daemon.ts`, and build `cutover.ts` CLI.
   - *Files:* `src/witness/grpc-server.ts`, `src/witness/daemon.ts`, `src/witness/cutover.ts` (new), tests.
   - *Stop condition:* `pg-only` default changes or `etcd` dependency leaks into `pg-only` startup.

**Files Untouched Across Phase 3B-2:** `src/witness/migrations/007_*` (already complete), `src/witness/snapshot-manager.ts` (`v3` already complete), `src/witness/signing.ts`.

---

## 12. Unresolved Owner Decisions

1. **Snapshot `createdAtSeconds` clock source (`BLK-05-PHASE-3B-IMPLEMENTATION-PROPOSAL.md:121`):** Still open (`Date.now()` vs PostgreSQL `clock_timestamp()` — recommended PostgreSQL `clock_timestamp()`). Must be decided before Slice 3B-2E cutover tooling.

---

## 13. Remaining Dependencies on BLK-06, BLK-07 & BLK-08

- **BLK-06 (HA PostgreSQL & TLS):** Multi-AZ failover, enforced PG TLS, automated WAL PITR, and least-privilege `web3user_app` / `web3user_migrator` roles remain required for staging DR drills (Phase 3C).
- **BLK-07 (Live S3 / GCS Snapshot Storage):** Live cloud object-storage verification for `v3` snapshots remains external to local Phase 3B-2 slices.
- **BLK-08 (Live Multi-Node `etcd` Raft):** Local `InMemoryEtcdAdapter` cannot prove real `etcd` v3.5.18 Raft/MVCC fencing or `compact()` semantics; live `etcd` v3.5.18 verification (Phase 3B-6) is required before staging.

---

## 14. Production-Readiness Implications

Phase 3B-2 closes the core `BLK-05` cross-store consensus integration gap, **but** unrestricted production remains **NO-GO** until Phase 3B-2A–E, live `etcd` v3.5.18 verification, two staging DR drills (`BLK-06`/`07`/`08`), `BLK-04` key ceremony, `BLK-09` 24h soak, and `BLK-10` external security audit are completed.

---

## 15. Explicit Confirmation of Read-Only Scope Compliance

- **No source code, tests, migrations, databases, or Git history were modified.**
- **No Docker, etcd, Kubernetes, or deployments were started.**
- **All production defaults (`consensusMode: "pg-only"`, `enableStrictAuthoritativePolicyInPgOnly: false`, `healthPort=undefined`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`) remain unchanged.**
- **Phase 3B-2 implementation was NOT started.**
