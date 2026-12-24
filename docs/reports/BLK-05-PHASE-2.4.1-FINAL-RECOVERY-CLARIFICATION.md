# Web3User Permission Lab — BLK-05 Phase 2.4.1: Final Recovery and Fencing Clarification

**Date:** 2026-12-14  
**Mode:** STRICTLY READ-ONLY CLARIFICATION (no source, test, schema, config, database, infrastructure, or Git mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## 1. Executive Verdict

**Verdict: `PHASE 3A READY FOR OWNER AUTHORIZATION`**

This clarification resolves all three remaining correctness questions before Phase 3A implementation:
1. **P0 — Consensus-Aware Outbox Recovery:** Confirmed from `src/witness/grpc-server.ts:333-341` and `src/witness/grpc-service.ts:2900-2941` that `startupOutboxReconciliationSweep()` currently runs **before** `consensusRecoveryCheck()` and unconditionally fences expired `PENDING`/`SIGNING` outbox rows. In `etcd-consensus` mode, `consensusRecoveryCheck()` **MUST** run **before** `startupOutboxReconciliationSweep()`, and both startup and periodic sweepers MUST verify against consensus state (`witness_consensus_log` / `etcd`) before fencing any expired outbox row.
2. **P1 — Budget Projection Correctness:** Blind `GREATEST(current_amount, cumulativeSpent)` in `applySnapshotCatchUp()` is unsafe because it masks divergence. In `etcd-consensus` mode, `witness_accumulators` must match authoritative consensus state (`current_amount === cumulativeSpent` after catch-up), rejecting unexplained `current_amount > cumulativeSpent` as `ACCUMULATOR_DIVERGENCE`.
3. **P1 — Outbox Lease & Fencing Safety:** `OUTBOX_LEASE_TTL_SECONDS = 15` (`src/witness/grpc-service.ts:30`) is shorter than worst-case KMS (`8000ms`) + `etcd` txn (`5000ms`) + `recoverAmbiguousTxn()` (`5000ms`) + PG commit (`18s+`). Workers must renew/extend the lease before `etcd` proposal, validate `fencing_generation` before signing, before proposing, and at PG finalization, and never fence during `INDETERMINATE` ambiguous `etcd` resolution.

Phase 3A (snapshot `formatVersion: 2` + `budgetAccumulators` in `ApplicationState`, `SnapshotManager`, and `PostgresConsensusStore` using strict accumulator consistency) is ready for owner authorization; consensus-aware outbox recovery and lease/fencing changes are specified for Phase 3B/3C before `etcd-consensus` mode can be enabled.

---

## 2. Source-Code Evidence

| Component | File & Lines | Observed Behavior |
|---|---|---|
| Startup ordering | `src/witness/grpc-server.ts:332-342` | `await options.serviceImpl.startupOutboxReconciliationSweep()` (line 333) executes **before** `await options.consensusRecoveryCheck()` (line 335). |
| Startup outbox sweep | `src/witness/grpc-service.ts:2900-2941` | Queries `witness_signing_outbox WHERE status IN ('PENDING', 'SIGNING')`; if `db_now > lease_expires_at_seconds`, unconditionally calls `executeTerminalFencing(...)` (lines 2925-2934). |
| Periodic lease sweeper | `src/witness/grpc-service.ts:2943-2985` | Queries expired `PENDING`/`SIGNING` rows and unconditionally calls `executeTerminalFencing(...)` (lines 2971-2978). |
| Outbox lease TTL | `src/witness/grpc-service.ts:30` | `OUTBOX_LEASE_TTL_SECONDS = 15` (sized for `CloudKmsWitnessSigner` `8000ms` only, not `8000ms + 5000ms etcd txn + 5000ms ambiguous recovery`). |
| `witness_signing_outbox` | `src/witness/schema.sql:81-94` | `intent_id`, `ticket_id`, `epoch_id`, `sequence_number`, `preimage`, `status` (`PENDING`, `SIGNING`, `COMPLETED`, `FAILED`). |
| `witness_accumulators` | `src/witness/schema.sql:66-75` | `window_id`, `window_type`, `window_start`, `current_amount`, `held_amount`, `max_limit`. |

---

## 3. P0 — Consensus-Aware Outbox Recovery

### 3.1 Defect in Current Ordering
If KMS signing succeeds, `etcd` commits `TICKET_COMMIT`, the process crashes before PG finalization, and restart occurs after the 15s outbox lease expires:
- Under the current `grpc-server.ts:333-335` order, `startupOutboxReconciliationSweep()` runs first, sees `db_now > lease_expires_at_seconds`, and calls `executeTerminalFencing()` — **terminally fencing a consensus-committed ticket**!

### 3.2 Required Startup & Recovery Protocol (`etcd-consensus` mode)
1. **Invert Startup Order in `startGrpcWitnessServer()` (`grpc-server.ts:333-341`):**
   - Run `await options.consensusRecoveryCheck()` **FIRST** (replaying any `ETCD_AHEAD_RECOVERABLE` entries from `etcd` into PostgreSQL and persisting committed tickets + receipts/projections).
   - Run `await options.serviceImpl.startupOutboxReconciliationSweep()` **SECOND**.
   - (`BLK-02` `pg-only` mode has `consensusRecoveryCheck === undefined`, so its behavior is 100% unchanged.)
2. **Deterministic Proposal ID Matching:**
   - Every `CommitTicket` outbox row stores `proposal_id = "commit:" + sha256(epochId + ":" + ticketId + ":" + requestFingerprint)` (or derives it deterministically from `ticket_id` + `request_fingerprint`).
3. **Replay & Finalize Committed Proposals:**
   - During `consensusRecoveryCheck()`, any `TICKET_COMMIT` committed in `etcd` is applied via `PostgresConsensusStore.applyEntry()`, which atomically transitions the matching `witness_tickets` row to `COMMITTED`, `witness_signing_outbox` to `COMPLETED`, `witness_accumulators.current_amount` updated, and `witness_receipts` persisted (using the signature carried in `TICKET_COMMIT` or `witness_signing_outbox`).
   - When `startupOutboxReconciliationSweep()` runs afterward, that outbox row is already `COMPLETED` and is never fenced.
4. **Fencing Uncommitted Proposals & Ambiguous `etcd` Outcomes:**
   - Before `startupOutboxReconciliationSweep()` or `sweepExpiredOutboxLeases()` fences any expired `PENDING`/`SIGNING` row in `etcd-consensus` mode, it **must** check `witness_consensus_log` (by `proposal_id`) AND probe `etcd` (`recoverAmbiguousTxn`):
     - `CONFIRMED_COMMITTED` -> replay and finalize (`COMMITTED`), **never** fence.
     - `INDETERMINATE` -> **do not fence**; leave `PENDING`/`SIGNING` and retry/fail-closed until `originalTxnDeadlineMs` expires.
     - `CONFIRMED_FAILED` (and not in `witness_consensus_log`) -> safe to call `executeTerminalFencing()`.
5. **Duplicate Client Retries:**
   - Retries with the same `idempotency_key` hit `witness_receipts` (`CACHED_RECEIPT_REPLAY`) if finalized, or receive retryable `UNAVAILABLE` (`retryAfterMs: 250`) while `INDETERMINATE` / in recovery.

---

## 4. P1 — Budget Projection Correctness

### 4.1 Why Blind `GREATEST(current_amount, cumulativeSpent)` Is Rejected
Using `GREATEST` silently preserves a higher PostgreSQL `current_amount` even when it contradicts authoritative consensus history (e.g., from an accidental dual-writer, partial PITR rollback, or un-reconciled corruption).

### 4.2 Authoritative Consistency Rules (`etcd-consensus` mode)
1. **No Independent PG-Only Writes:** When `consensusMode === "etcd-consensus"`, `GrpcWitnessServiceImpl` MUST NOT mutate `witness_accumulators.current_amount` outside `PostgresConsensusStore.applyEntry()` / `applySnapshotCatchUp()`.
2. **Legitimate Higher PG Values:** A PostgreSQL `current_amount` higher than a *snapshot* is legitimate **only** when PostgreSQL has already applied consensus log entries *after* `snapshotIndex` (`pgAppIndex > snapshotIndex`), in which case `applySnapshotCatchUp()` already skips overwrite (`applied: false`).
3. **Divergence Detection:** During `applySnapshotCatchUp()` (where `pgAppIndex < snapshotIndex`), if an existing `witness_accumulators` row for `(window_type, window_start)` has `current_amount > acc.cumulativeSpent`, **reject catch-up with `ACCUMULATOR_DIVERGENCE`** (`ready: false`, fail-closed) instead of masking it with `GREATEST`. When `current_amount <= acc.cumulativeSpent`, set `current_amount = acc.cumulativeSpent`.
4. **Rolling & Expired Windows:** Windows are keyed by `(window_type, window_start)`. Expired windows (`window_start + windowDuration <= now`) remain immutable in `witness_accumulators` for auditability; `ApplicationState.budgetAccumulators` retains all active windows plus a bounded retention horizon, pruning only windows older than `retentionFloorSeconds` that have zero active `held_amount`.

---

## 5. P1 — Outbox Lease & Fencing Safety

### 5.1 Lease Duration & Renewal
- `OUTBOX_LEASE_TTL_SECONDS = 15` is **insufficient** for worst-case KMS (`8s`) + `etcd` txn (`5s`) + `recoverAmbiguousTxn` (`5s`) + PG commit (`2-5s`).
- **Required:** In `etcd-consensus` mode, use `OUTBOX_LEASE_TTL_SECONDS >= 30` (or `kmsTimeout + etcdTxnTimeout + recoveryTimeout + pgCommitGrace + 5s`) AND perform an atomic conditional lease renewal (`UPDATE witness_signing_outbox SET lease_expires_at_seconds = $newLease WHERE intent_id = $1 AND fencing_generation = $2 AND status = 'SIGNING'`) immediately after KMS signing succeeds and before `EtcdConsensusLogWriter.commitEntry()`.

### 5.2 Fencing-Generation Validation & Stale Worker Prevention
1. **Before KMS signing:** Verify `fencing_generation` matches `witness_signing_outbox`.
2. **After KMS signing / before `etcd` proposal:** Renew lease conditioned on `fencing_generation = $expectedGen`. If 0 rows updated (worker was fenced while signing), abort immediately with `StaleWorkerFencedError` — **never** propose to `etcd`.
3. **During ambiguous `etcd` txn:** If the lease expires while `recoverAmbiguousTxn()` returns `INDETERMINATE`, the periodic sweeper MUST NOT fence until `INDETERMINATE` resolves to `CONFIRMED_FAILED`.
4. **At PG finalization:** `finalizePhase3` / `applyEntry` checks `fencing_generation` and `proposal_id` idempotency.

---

## 6. Crash Matrix

| Crash / Failure Scenario | `etcd` State | PG Outbox / Ticket | Required Recovery Action |
|---|---|---|---|
| Crash after KMS sign, before `etcd` txn | Not committed | `PENDING`/`SIGNING` (lease expires) | `recoverAmbiguousTxn` -> `CONFIRMED_FAILED` -> `executeTerminalFencing()` |
| Crash after `etcd` `TICKET_COMMIT`, before PG `applyEntry` | Committed | `COMMITTING_SIGNING_PENDING` (lease may expire) | `consensusRecoveryCheck()` runs **before** outbox sweep -> replays `TICKET_COMMIT` -> `COMMITTED` + receipt |
| `etcd` txn timeout (`INDETERMINATE`), lease expires | Uncertain | `SIGNING` | Both worker & sweeper wait/re-probe until `originalTxnDeadlineMs` expires; replay if committed, fence only if `CONFIRMED_FAILED` |
| Worker stalled in KMS; sweeper fences `gen=1->2` | Not proposed | `FAILED` / fenced | Stale worker's pre-`etcd` lease renewal fails (`StaleWorkerFencedError`); never proposes to `etcd` |
| PG `witness_accumulators.current_amount > snapshot.cumulativeSpent` during catch-up | At `snapshotIndex` | Diverged accumulator | `applySnapshotCatchUp()` aborts with `ACCUMULATOR_DIVERGENCE`; `/readyz` stays `503` |

---

## 7. Required Code-Path Changes & Acceptance Tests

- **Phase 3A (Ready for Authorization):**
  1. `src/witness/state-machine-types.ts` & `src/witness/state-machine.ts`: Add `budgetAccumulators` to `ApplicationState` and `applyTicketCommit()`.
  2. `src/witness/snapshot-manager.ts`: Bump `SNAPSHOT_FORMAT_VERSION` to `2` with `budgetAccumulators`; reject `v1` snapshots when `requireCompleteAccumulators` is true.
  3. `src/witness/consensus-store.ts`: Project `budgetAccumulators` into `witness_accumulators` in `applySnapshotCatchUp()` with **strict divergence rejection** (`current_amount > cumulativeSpent` -> `ACCUMULATOR_DIVERGENCE`), and in `applyEntryInternal()`.
  4. `src/witness/cross-store-recovery.ts` & tests: Enforce `v2` snapshots and test `v1` rejection, accumulator projection, and `ACCUMULATOR_DIVERGENCE` fail-closed behavior.
- **Phase 3B/3C (Separate Authorization After Phase 3A):**
  1. `src/witness/grpc-server.ts`: Run `consensusRecoveryCheck()` **before** `startupOutboxReconciliationSweep()`.
  2. `src/witness/grpc-service.ts`: Make `startupOutboxReconciliationSweep()` and `sweepExpiredOutboxLeases()` consensus-aware; implement lease renewal + `fencing_generation` check before `etcd` proposal.
  3. **Acceptance Tests:**
     - Crash after `etcd` `TICKET_COMMIT` with expired PG outbox lease -> restart replays & finalizes `COMMITTED` (never fenced).
     - Stale worker fenced during KMS -> `StaleWorkerFencedError` before `etcd` proposal.
     - `INDETERMINATE` `etcd` txn with expired lease -> not fenced until `CONFIRMED_FAILED`.
     - `ACCUMULATOR_DIVERGENCE` on unexpected higher PG `current_amount` -> `ready: false`.
