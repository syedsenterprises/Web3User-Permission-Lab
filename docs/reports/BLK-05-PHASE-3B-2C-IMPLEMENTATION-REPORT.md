# Web3User Permission Lab — BLK-05 Phase 3B-2C Implementation Report

**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Mode:** Phase 3B-2C Only (`ConsensusCoordinator` Implementation)  
**Status:** PASS (`npx tsc --noEmit`, `npm run build`, `git diff --check`, and 7/7 Vitest suites / 89/89 tests passed)

---

## 1. Exact Files Changed

- **`src/witness/consensus-coordinator.ts`** *(new)*
  - Implemented `ConsensusCoordinator`, `ConsensusCasExhaustedError`, `ConsensusProposalFailedError`, `ConsensusProposalIndeterminateError`, `MAX_COORDINATOR_CAS_RETRIES = 3`, `ProposeAndCommitInput`, `ProposeAndCommitResult`, and `AdvisoryCursorCache`.
- **`test/witness/consensus-coordinator.test.ts`** *(new)*
  - Added 15-scenario integration & failure-injection suite against isolated disposable PostgreSQL 16 databases and in-memory etcd v3 simulation.
- **`docs/reports/BLK-05-PHASE-3B-2C-IMPLEMENTATION-REPORT.md`** *(new)*
  - This report.

*(Zero modifications to `grpc-service.ts`, `grpc-server.ts`, `daemon.ts`, `migrations/`, `snapshot-manager.ts`, or production defaults.)*

---

## 2. Coordinator Architecture & Method Contracts

- **`proposeAndCommit(input)`:**
  1. Resolves or deterministically derives `proposalId` (`ConsensusCoordinator.deriveDeterministicProposalId(clusterId, epochId, commandType, identityKey)`) and validates `computeCanonicalPayloadHash(payload, canonVersion)`.
  2. Acquires the in-process FIFO mutex (`withMutex`).
  3. Initializes cursor from advisory cache if `(epochId, expectedAnchorModRevision, nextAppLogIndex)` is populated; otherwise refreshes from etcd anchor + PostgreSQL `recover(epochId)` (`refreshAuthoritativeCursor()`).
  4. Commits to etcd via `EtcdConsensusLogWriter.commitEntry()`.
  5. Applies the committed entry to PostgreSQL via `applyToPostgresWithRetry()`.
  6. Updates the advisory cache **only after both etcd commit and PostgreSQL apply succeed**. Any failure invalidates the advisory cache.
- **`reconcileCommittedEntry(entry, options)`:**
  - Acquires `withMutex` and applies/reconciles an already-committed `CommittedConsensusEntry` into PostgreSQL with `40001` retries and strict duplicate receipt verification.

---

## 3. Proposal Identity, CAS Retry & Ambiguous Outcome Semantics

- **CAS conflicts (`EtcdTransactionConflictError`):** Invalidates the advisory cache, refreshes authoritative anchor & catches up PostgreSQL from any etcd suffix entries committed by another replica, and retries with the **exact same `proposalId` and immutable `payload`** up to `maxCasRetries = 3` (4 total attempts). Exhaustion throws `ConsensusCasExhaustedError`.
- **Ambiguous outcomes (`AmbiguousConsensusOutcomeError`):**
  - `CONFIRMED_COMMITTED`: Handled by `EtcdConsensusLogWriter.commitEntry()`, returning `recoveredFromAmbiguousTxn: true`; coordinator proceeds to PostgreSQL `applyEntry()`.
  - `CONFIRMED_FAILED`: Atomic server fence (`fenceKey`) proved non-commit; throws `ConsensusProposalFailedError` (`CONFIRMED_FAILED`).
  - `INDETERMINATE`: Throws `ConsensusProposalIndeterminateError` (`INDETERMINATE`) without fencing, without releasing holds, and without submitting a conflicting proposal.

---

## 4. PostgreSQL Serialization Retry & Receipt Enforcement

- `applyToPostgresWithRetry()` retries **only** PostgreSQL `SQLSTATE === "40001"` (`PG_SQLSTATE.SERIALIZATION_FAILURE`) up to `maxPgSerializationRetries` (default `5`), re-applying the exact committed entry without re-proposing to etcd.
- Every `TICKET_COMMIT` passes `requireReceiptOnDuplicateCommit: true`, `expectedReceipt` (when supplied), `refreshAuthoritativeStateOnDuplicate: true`, and SQL-only `onBeforePgCommit`. Missing or conflicting receipts fail closed immediately (`RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` / `RECEIPT_CONFLICT`) without retry.

---

## 5. Mutex & Cross-Replica Concurrency Analysis

- `withMutex()` serializes operations **within one coordinator instance only**; it does **not** protect across separate daemon replicas.
- Cross-replica safety relies on etcd's atomic CAS (`anchor.Mod == expectedMod && logKey.Create == 0 && fenceKey.Create == 0`) followed by `refreshAuthoritativeCursor()` suffix catch-up into PostgreSQL.

---

## 6. Verification Evidence & Limitations

Executed after the final edit with `NO_PROXY="127.0.0.1,localhost"` against isolated disposable PostgreSQL 16.15 databases and `InMemoryEtcdAdapter` (**no live `etcd` v3.5.18 cluster was used**):

| Check / Suite | Result | Count | Skipped |
| --- | --- | --- | --- |
| `npx tsc --noEmit` | **PASS** (exit 0) | 0 errors | — |
| `npm run build` | **PASS** (exit 0) | Build + assets | — |
| `git diff --check -- src/witness/ test/witness/` | **PASS** (exit 0) | 0 issues | — |
| `test/witness/consensus-coordinator.test.ts` | **PASS** | 2/2 (15 scenarios) | 0 |
| `test/witness/phase-3b2b-consensus-hooks.test.ts` | **PASS** | 2/2 | 0 |
| `test/witness/consensus-store.test.ts` | **PASS** | 25/25 | 0 |
| `test/witness/cross-store-recovery-blk05.test.ts` | **PASS** | 13/13 | 0 |
| `test/witness/snapshot-manager.test.ts` | **PASS** | 13/13 | 0 |
| `test/witness/phase-3b1-policy-migration.test.ts` | **PASS** | 9/9 | 0 |
| `test/witness/etcd-client-adapter.test.ts` | **PASS** | 25/25 | 0 |
| **Total Vitest** | **PASS** | **7/7 files, 89/89 tests** | **0** |

---

## 7. Scope Confirmation & Stop Condition

- **Phases 3B-2D and 3B-2E were NOT started:** `grpc-service.ts`, `grpc-server.ts`, and `daemon.ts` remain untouched.
- **Production defaults & Git state preserved:** `consensusMode: "pg-only"` and `enableStrictAuthoritativePolicyInPgOnly: false` remain defaults; no commits, pushes, or production migrations were executed.
- **Limitation:** Real `etcd` v3.5.18 Raft/CAS wire verification remains gated on Phase 3B-6.
