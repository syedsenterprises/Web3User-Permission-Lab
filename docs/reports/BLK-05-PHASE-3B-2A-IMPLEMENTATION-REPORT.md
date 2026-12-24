# Web3User Permission Lab — BLK-05 Phase 3B-2A Implementation Report

**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Mode:** Phase 3B-2A Only (Atomic etcd Fencing & Ambiguous Outcome Resolution)  
**Status:** PASS (`npx tsc --noEmit`, `npm run build`, `git diff --check`, and 5/5 focused Vitest suites / 85/85 tests passed)

---

## 1. Files Changed

- **`src/witness/etcd-client-adapter.ts`**
  - Removed the unsafe client-side deadline heuristic (`elapsed > options.originalTxnDeadlineMs` returning `CONFIRMED_FAILED`) from `EtcdClientAdapter.recoverAmbiguousTxn()`. Missing probe keys now return `INDETERMINATE` unless `allowImmediateFailureConfirmation === true` is explicitly set by a caller.
- **`src/witness/cross-store-recovery.ts`**
  - Added `getProposalFenceKey(clusterId, epochId, proposalId)` (`/web3user/clusters/${clusterId}/fences/${epochId}/${proposalId}`), `AmbiguousConsensusOutcomeError`, `FenceAmbiguousProposalInput`, and `FenceAmbiguousProposalResult`.
  - Updated `EtcdConsensusLogWriter.commitEntry()` to include `{ key: fenceKey, target: "Create", operator: "==", value: 0n }` in the proposal transaction's `and(...)` conditions, and on `EtcdTimeoutError | EtcdUnavailableError`, invoke `this.fenceAmbiguousProposal(...)` instead of `recoverAmbiguousTxn()`.
  - Implemented `EtcdConsensusLogWriter.fenceAmbiguousProposal()` using an atomic `txn().if(logKey.Create == 0).and(fenceKey.Create == 0).then(put fenceKey).else(get logKey, get anchorPath, get fenceKey)`.
- **`test/witness/etcd-client-adapter.test.ts`**
  - Updated the expired-deadline unit test to assert `INDETERMINATE` (no deadline heuristic).
- **`test/witness/cross-store-recovery-blk05.test.ts`**
  - Updated `InMemoryEtcdAdapter.txn().commit()` to execute `else(...)` operations (`get`, `put`, `delete`) and return `responses` matching etcd v3 `Txn` semantics.
  - Added Test 42 covering all 11 Phase 3B-2A failure-injection scenarios.
- **`docs/reports/BLK-05-PHASE-3B-2A-IMPLEMENTATION-REPORT.md`**
  - This report.

---

## 2. Transaction Comparison & Atomic Fencing Semantics

### Proposal Transaction (`EtcdConsensusLogWriter.commitEntry()`)
- Bootstrap (`expectedMod === 0n`): `if(anchorPath.Create == 0).and(logKey.Create == 0).and(fenceKey.Create == 0).then(put logKey, put anchorPath)`.
- Steady-state (`expectedMod > 0n`): `if(anchorPath.Mod == expectedMod).and(logKey.Create == 0).and(fenceKey.Create == 0).then(put logKey, put anchorPath)`.

### Atomic Fence Transaction (`EtcdConsensusLogWriter.fenceAmbiguousProposal()`)
- Condition: `if(logKey.Create == 0).and(fenceKey.Create == 0)`.
- **`then()` branch (original did not commit):** Atomically writes a durable tombstone at `fenceKey` (`/web3user/clusters/${clusterId}/fences/${epochId}/${proposalId}`). Because `commitEntry()` requires `fenceKey.Create == 0`, any delayed original transaction is permanently unable to commit. Bootstrap `anchorPath` remains untouched (`Create == 0`) so a fresh bootstrap proposal with a new `proposalId` can proceed, and unrelated clusters/epochs are unaffected. Returns `CONFIRMED_FAILED`.
- **`else()` branch (linearizable inspection):** Reads `logKey`, `anchorPath`, and `fenceKey` in the same atomic `txn()` response:
  - **`CONFIRMED_COMMITTED`:** Returned only when `logKey` exists with matching `proposalId`, `payloadHash`, `epochId`, and `appLogIndex`, **and** `anchorPath` exists with matching `clusterId`, `epochId`, `lastAppliedAppIndex >= appLogIndex` (and matching `lastAppliedProposalId` / `lastAppliedPayloadHash` when equal).
  - **`CONFIRMED_FAILED`:** Returned when `logKey` was won by a different `proposalId` or different `payloadHash`, or when `fenceKey` already exists (idempotent repeated/concurrent fence).
  - **`INDETERMINATE`:** Returned when `fenceAmbiguousProposal()` itself times out / encounters `EtcdUnavailableError`, or when `logKey` / `anchorPath` state is inconsistent.

---

## 3. Failure-Injection Coverage & Test Results

Executed after the final edit with `NO_PROXY="127.0.0.1,localhost"`:

- `npx tsc --noEmit`: **PASS** (exit 0)
- `npm run build`: **PASS** (exit 0)
- `git diff --check -- src/witness/ test/witness/`: **PASS** (exit 0)
- Vitest (5 focused suites, **85/85 tests passed, 0 skipped**):
  - `test/witness/cross-store-recovery-blk05.test.ts`: **13/13** (Test 42 covers: original commits before fence, fence commits before delayed original txn, delayed beyond client deadline, fence timeout -> `INDETERMINATE`, etcd unavailable -> `INDETERMINATE`, repeated & concurrent fences, same proposalId with different payloadHash, different proposalId at same index, bootstrap anchor isolation, unrelated cluster/epoch isolation)
  - `test/witness/etcd-client-adapter.test.ts`: **25/25**
  - `test/witness/phase-3b1-policy-migration.test.ts`: **9/9**
  - `test/witness/consensus-store.test.ts`: **25/25**
  - `test/witness/snapshot-manager.test.ts`: **13/13**

---

## 4. Remaining Limitations & Scope Confirmation

- **Whether real etcd was used:** **No** — Phase 3B-2A tests used `InMemoryEtcdAdapter` (with etcd v3 `else()` semantics added) and mock/local `EtcdClientAdapter` unit tests; live `etcd` v3.5.18 cluster verification remains gated on Phase 3B-6.
- **Later Phase 3B-2 slices not started:** `src/witness/consensus-store.ts`, `src/witness/grpc-service.ts`, `src/witness/grpc-server.ts`, and `src/witness/daemon.ts` were **not** modified; `ConsensusCoordinator` (3B-2C), `commitTicket()` wiring (3B-2D), and startup inversion (3B-2E) were **not** started.
- **Production defaults & Git state preserved:** `consensusMode: "pg-only"` and `enableStrictAuthoritativePolicyInPgOnly: false` remain defaults; no commits, pushes, or production migrations were executed.
