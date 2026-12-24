# Web3User Permission Lab — BLK-05 Phase 3B-2B Implementation Report

**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Mode:** Phase 3B-2B Only (PostgreSQL Consensus-Store Application Hooks)  
**Status:** PASS (`npx tsc --noEmit`, `npm run build`, `git diff --check`, and 6/6 Vitest suites / 80/80 tests passed)

---

## 1. Exact Files Changed

- **`src/witness/consensus-store.ts`**
  - Upgraded `applyEntryInternal()` transaction isolation from `READ COMMITTED` to `SERIALIZABLE`.
  - Added `ConsensusBeforeCommitContext`, `ConsensusExpectedReceipt`, `onBeforePgCommit`, `expectedReceipt`, `requireReceiptOnDuplicateCommit`, and `refreshAuthoritativeStateOnDuplicate` to `ConsensusStoreApplyOptions`.
  - Executed `options.onBeforePgCommit(client, context)` inside the same PostgreSQL `SERIALIZABLE` transaction immediately before `COMMIT`.
  - Added `verifyDuplicateReceiptInTx()` for `HISTORICAL_RECORD_PRUNED` (Tier-2) and `ALREADY_APPLIED` (Tier-1) `TICKET_COMMIT` entries, failing closed with `RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` or `RECEIPT_CONFLICT` without `ON CONFLICT DO NOTHING` concealment.
  - Updated `applyEntry()` / `applyEntryInternal()` so `refreshAuthoritativeStateOnDuplicate: true` runs `this.recoverInternal(entry.epochId, {})` **after** `applyEntryInternal()` commits and releases the PostgreSQL client/transaction, while still holding the outer non-reentrant `withMutex()`.
- **`test/witness/phase-3b2b-consensus-hooks.test.ts`**
  - Added comprehensive Phase 3B-2B integration & failure-injection suite against isolated disposable PostgreSQL 16 databases.
- **`docs/reports/BLK-05-PHASE-3B-2B-IMPLEMENTATION-REPORT.md`**
  - This report.

---

## 2. Transaction Boundaries, Projection Ordering & Idempotency

- **Single `SERIALIZABLE` ACID Transaction:** Each `applyEntry()` call executes within `BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE`:
  1. `witness_raft_state` single-writer row lock (`FOR UPDATE`).
  2. `ConsensusStateMachine.apply()` pure state transition into `candidateState`.
  3. `witness_consensus_log` insert + `witness_raft_state` cursor advancement.
  4. `witness_policies` / `witness_accumulators` projections (`projectPolicyUpdate()`, `projectAccumulatorRow()`).
  5. `options.onBeforePgCommit(client, context)` (`witness_tickets`, `witness_receipts`, `witness_signing_outbox`, `held_amount` settlement).
  6. `COMMIT` -> `this.authoritativeState` publication.
- **Rollback Guarantee:** Any failure in steps 1–5 (including `onBeforePgCommit`, accumulator limit/hold checks, or `40001` serialization failures) executes `ROLLBACK`, releases the PostgreSQL client, and leaves `this.authoritativeState` and all 7 PostgreSQL tables untouched.

---

## 3. Receipt Verification Semantics

`verifyDuplicateReceiptInTx()` runs inside the `SERIALIZABLE` transaction on duplicate `TICKET_COMMIT` entries when `expectedReceipt` or `requireReceiptOnDuplicateCommit: true` is supplied:
- Queries `witness_receipts` by `ticket_id`.
- Missing row -> throws `ConsensusStoreError` with code **`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT`**.
- Mismatched `ticket_id`, `authorization_id`, `binding_digest`, `epoch_id`, `sequence_number`, or `receipt_chain_hash` -> throws `ConsensusStoreError` with code **`RECEIPT_CONFLICT`**.

---

## 4. Mutex & Post-TX Recovery Refresh Design

- `applyEntry()` acquires the non-reentrant `withMutex()` once.
- When `refreshAuthoritativeStateOnDuplicate: true` is set on an `ALREADY_APPLIED` or `HISTORICAL_RECORD_PRUNED` path, `applyEntryInternal()` commits and releases the PostgreSQL `client` (`finally { client.release(); }`) and returns `{ needsRefresh: true, result }`.
- `applyEntry()` then invokes `this.recoverInternal(entry.epochId, {})` **while still holding the outer `withMutex()`** (no recursive `withMutex()` acquisition, no open PostgreSQL transaction during unrelated recovery, and no concurrent `applyEntry()`/`recover()` interleaving).

---

## 5. Newly Executed Verification Results

Executed after the final edit with `NO_PROXY="127.0.0.1,localhost"` against isolated disposable PostgreSQL 16.15 databases:

| Check / Suite | Result | Count | Skipped |
| --- | --- | --- | --- |
| `npx tsc --noEmit` | **PASS** (exit 0) | 0 errors | — |
| `npm run build` | **PASS** (exit 0) | Build + assets | — |
| `git diff --check -- src/witness/ test/witness/` | **PASS** (exit 0) | 0 issues | — |
| `test/witness/phase-3b2b-consensus-hooks.test.ts` | **PASS** | 2/2 | 0 |
| `test/witness/consensus-store.test.ts` | **PASS** | 25/25 | 0 |
| `test/witness/cross-store-recovery-blk05.test.ts` | **PASS** | 13/13 | 0 |
| `test/witness/snapshot-manager.test.ts` | **PASS** | 13/13 | 0 |
| `test/witness/phase-3b1-policy-migration.test.ts` | **PASS** | 9/9 | 0 |
| `test/witness/revocation-worker.test.ts` | **PASS** | 18/18 | 0 |
| **Total Vitest** | **PASS** | **6/6 files, 80/80 tests** | **0** |

---

## 6. Remaining Risks & Scope Confirmation

- **Phases 3B-2C through 3B-2E not started:** `ConsensusCoordinator` (3B-2C), `grpc-service.ts` `commitTicket()` wiring (3B-2D), and `grpc-server.ts`/`daemon.ts` startup ordering (3B-2E) were **not** implemented or modified.
- **Production defaults & Git state preserved:** `consensusMode: "pg-only"`, `enableStrictAuthoritativePolicyInPgOnly: false`, `healthPort=undefined`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, and `maxAdmissionRetries=0` remain unchanged; no commits, pushes, or production migrations were executed.
