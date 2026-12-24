# Web3User Permission Lab — BLK-05 Phase 2.2: Correctness Remediation Report

**Date:** 2026-12-14  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Status:** Phase 2.2 Correctness Remediation **PASS** (Producer redesign & `etcd` v3.5.18 live DR drills stopped for owner review per Phase 4/5 boundaries)

---

## 1. Files Changed

| File | Change Type | Summary |
|---|---|---|
| `src/witness/cross-store-recovery.ts` | Modified | Fixed `hydrateEntryPayload()` `TICKET_COMMIT` hydration (`parseStrictBigInt`, `budgetWindows[].cumulativeSpentAfter`, removed invalid `sequenceNumber`), cross-epoch cursor verification in `CrossStoreCursorVerifier.verify()`, snapshot-verified `pgLatestLog` fallback, and snapshot catch-up wiring in `CrossStoreRecoveryCoordinator.recoverAndVerify()` |
| `src/witness/consensus-store.ts` | Modified | Added `PostgresConsensusStore.applySnapshotCatchUp()` to persist verified `COMMITTED` snapshot state and cursor into PostgreSQL (`witness_epochs` + `witness_raft_state`) monotonically and idempotently |
| `test/witness/cross-store-recovery-blk05.test.ts` | Modified | Added scenarios 20–29 covering `TICKET_COMMIT` round-trip/malformed rejection, cross-epoch `EPOCH_ADVANCE` & restarted-index transitions, and `COMMITTED` snapshot catch-up/monotonicity/rejection |
| `docs/reports/BLK-05-CONSENSUS-PRODUCER-DESIGN.md` | Created | Phase 4 design report documenting the consensus producer call graph, interfaces, failure handling, and migration implications |
| `docs/reports/BLK-05-PHASE-2.2-CORRECTION-REPORT.md` | Created | This Phase 2.2 remediation report |

`src/witness/daemon.ts` and `src/witness/grpc-service.ts` were intentionally left unmodified per Phase 4/5 boundaries; `src/witness/grpc-server.ts` remains unchanged from Phase 2. Pre-existing modified/untracked files were preserved.

---

## 2. Defects & Corrections

### 2.1 P0: `TICKET_COMMIT` Hydration (`src/witness/cross-store-recovery.ts`)
- **Defect:** `hydrateEntryPayload()` attempted `BigInt(String(raw.sequenceNumber))` on `TicketCommitPayload` (which has no `sequenceNumber` field in `src/witness/state-machine-types.ts:82-91`) and did not restore `budgetWindows[].cumulativeSpentAfter` as `bigint`.
- **Correction:** Added `parseStrictBigInt()`, removed `sequenceNumber` conversion, hydrated `debitedAmount` and `budgetWindows[].cumulativeSpentAfter` as `bigint`, and failed closed on malformed `TICKET_COMMIT` payloads (`ANCHOR_MISMATCH`, `ready: false`).
- **Verification:** Scenarios 20–21 in `test/witness/cross-store-recovery-blk05.test.ts`.

### 2.2 P1: Cross-Epoch Cursor Verification (`src/witness/cross-store-recovery.ts`)
- **Defect:** `CrossStoreCursorVerifier.verify()` compared per-epoch `anchorAppIndex` directly against `pgAppIndex` without handling `anchor.epochId !== epochId` across an `EPOCH_ADVANCE` or restarted epoch indices, and could switch backward from a newer PG epoch to an older PG epoch.
- **Correction:**
  - Never compares application indices from different epochs as one sequence.
  - Resolves `pgEpochHeight` from `witness_epochs` with fallback to `witness_consensus_log` (`EPOCH_INITIALIZE` / `EPOCH_ADVANCE`).
  - Only switches `effectiveEpochId` to `anchor.epochId` when `pgCursor.appIdx === 0n` or `anchorPgCursor.height > pgCursor.height`.
  - Rejects `anchor.epochHeight < pgEpochHeight` as `PG_AHEAD_DIVERGED` and conflicting `epochId` at the same height as `ANCHOR_MISMATCH`.
  - Collects remaining entries in the old epoch (including `EPOCH_ADVANCE`, validating `newHeight`) and all entries in `anchor.epochId` (supporting both monotonic continuation and restarted `1n..anchorAppIndex`), ensuring zero skipped entries.
- **Verification:** Scenarios 22–24 in `test/witness/cross-store-recovery-blk05.test.ts`.

### 2.3 P1: Snapshot Catch-Up (`src/witness/consensus-store.ts`, `src/witness/cross-store-recovery.ts`)
- **Defect:** When `checkSnapshotFallbackOrBlocked()` returned `ETCD_AHEAD_RECOVERABLE` with a covering `COMMITTED` snapshot (`missingEntries === undefined`), `CrossStoreRecoveryCoordinator.recoverAndVerify()` did not persist the snapshot cursor into PostgreSQL (`witness_raft_state`), leaving `ready: false`.
- **Correction:**
  - Added `PostgresConsensusStore.applySnapshotCatchUp(record, loadedState)` inside an ACID transaction (`FOR UPDATE` lock on `witness_raft_state`, `COMMITTED` check in `witness_snapshots`, monotonicity guard preventing older/equal snapshots from overwriting newer PG state, and atomic update of `witness_epochs` + `witness_raft_state`).
  - Updated `CrossStoreCursorVerifier` (`loadPgLatestLog`) to verify `witness_raft_state.last_snapshot_index` / `last_snapshot_hash` against `COMMITTED` snapshots' `appliedIndices` when `witness_consensus_log` lacks the compacted row.
  - Updated `CrossStoreRecoveryCoordinator.recoverAndVerify()` to invoke `applySnapshotCatchUp()` and re-verify both stores until `CONSISTENT` (`ready: true`), remaining idempotent across retries/interruptions and failing closed if the snapshot is `STAGED`, older, or corrupt.
- **Verification:** Scenarios 25–29 in `test/witness/cross-store-recovery-blk05.test.ts`.

---

## 3. Exact Verification Commands & Results

All checks below ran after the final edit:

1. **Typecheck, Build, Diff Check:**
   - `npx tsc --noEmit` -> `TSC_EXIT=0`
   - `npm run build` -> `BUILD_EXIT=0`
   - `git diff --check -- src/witness/cross-store-recovery.ts src/witness/consensus-store.ts src/witness/grpc-server.ts test/witness/cross-store-recovery-blk05.test.ts` -> `DIFF_CHECK_EXIT=0`

2. **Vitest Suites (`$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"`):**
   - **Total:** **9 passed (9)** test files, **104 passed (104)** tests, Duration `43.92s`, `ALL_TESTS_EXIT=0`:
     - `test/witness/cross-store-recovery-blk05.test.ts`: **9 passed** (29 scenarios: real local PostgreSQL 16 + `SnapshotManager` + `startGrpcWitnessServer` `/readyz` + `InMemoryEtcdAdapter`)
     - `test/witness/consensus-store.test.ts`: **25 passed** (real local PostgreSQL 16)
     - `test/witness/snapshot-manager.test.ts`: **13 passed** (real local PostgreSQL 16 + POSIX storage)
     - `test/witness/etcd-client-adapter.test.ts`: **25 passed** (mocked/unit `etcd3` client)
     - `test/witness/compaction-coordinator.test.ts`: **5 passed** (real local PostgreSQL 16 + unit/mocked etcd)
     - `test/witness/readiness-and-rpc-attempts-5i-49.test.ts`: **3 passed** (real local PostgreSQL 16 + gRPC/HTTP)
     - `test/witness/observability-readiness-5i-54.test.ts`: **2 passed** (real local PostgreSQL 16 + HTTP)
     - `test/witness/revocation-worker.test.ts`: **18 passed** (real local PostgreSQL 16 + unit/mocked etcd)
     - `test/witness/witness-daemon-5i-67.test.ts`: **4 passed** (real local PostgreSQL 16 + child-process `dist/witness/daemon.js`)

3. **Live `etcd` v3.5.18 Availability:**
   - Checked `Get-Process -Name etcd` and port `2379`: no local `etcd` v3.5.18 instance was running, and Docker infrastructure was not started per Phase 6 rules. Real `etcd` v3.5.18 tests remain unexecuted in this phase.

---

## 4. Snapshot & Cross-Epoch Recovery Semantics Summary

- **Snapshot Recovery:** Only `COMMITTED` snapshots passing `SnapshotManager.loadAndVerify()` and `record.snapshotIndex >= anchorAppIndex` are eligible. `applySnapshotCatchUp()` enforces `raftState.lastConsecutivePersistedIndex < record.snapshotIndex` and `raftState.lastAppliedEtcdRevision <= record.etcdRevision` under `FOR UPDATE`, ensuring monotonicity and idempotency. Readiness stays `false` until post-catch-up re-verification returns `CONSISTENT`.
- **Cross-Epoch Recovery:** Epochs are never compared by raw application index across epoch boundaries. `anchor.epochHeight` vs `pgEpochHeight` detects stale `etcd` (`PG_AHEAD_DIVERGED`) or conflicting same-height epochs (`ANCHOR_MISMATCH`), while forward epoch transitions collect all unapplied entries from both old and new epoch logs without skipping restarted `1n..N` indices.

---

## 5. Consensus Producer Call Graph & Daemon Boundary

- As documented in `docs/reports/BLK-05-CONSENSUS-PRODUCER-DESIGN.md`, `GrpcWitnessServiceImpl.commitTicket()` currently uses a 3-phase PostgreSQL outbox + KMS signing flow rather than `PostgresConsensusStore.applyEntry()`.
- Integrating `EtcdConsensusLogWriter` requires a dedicated `ConsensusCoordinator` so `etcd` atomic event+anchor commit (`EtcdConsensusLogWriter.commitEntry`) precedes `PostgresConsensusStore.applyEntry()`, and client acknowledgement never occurs before PostgreSQL durable commit.
- Per Phase 4 & Phase 5 stop boundaries, `WitnessDaemon` (`src/witness/daemon.ts`) remains in `BLK-02` PG-only mode, preserving all production defaults and readiness semantics. Its future integration point is `WitnessDaemonConfig` (opt-in `consensusMode: "etcd-consensus"`) passing `consensusRecoveryCheck` to `startGrpcWitnessServer()`.

---

## 6. Remaining Blockers & Updated BLK-05 Status

- **Remaining Blockers:**
  1. Owner review & authorization of `docs/reports/BLK-05-CONSENSUS-PRODUCER-DESIGN.md` (`ConsensusCoordinator` + `WitnessDaemon` opt-in wiring).
  2. Live `etcd` v3.5.18 integration verification (atomic `txn()`, CAS, `modRevision`, `compact()` + `getRange()`) and staging DR drills (`BLK-06`/`07`/`08`).
- **Updated BLK-05 Status:** **Phase 2.2 Core Recovery & Verification Logic CORRECTED & LOCALLY VERIFIED (PASS)**; runtime producer/daemon integration and live `etcd` v3.5.18 verification pending owner review.
