# BLK-05 Phase 3B-2A — Independent Atomic Fencing Audit

**Audit Mode:** STRICT READ-ONLY (no code, test, migration, database, or Git modifications; no tests executed during this audit)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Audited Scope:** `src/witness/etcd-client-adapter.ts`, `src/witness/cross-store-recovery.ts`, `test/witness/etcd-client-adapter.test.ts`, `test/witness/cross-store-recovery-blk05.test.ts`, `docs/reports/BLK-05-PHASE-3B-2A-IMPLEMENTATION-REPORT.md`

---

## Final Verdict: **ACCEPTED**

Phase 3B-2A eliminates the unsafe client-side deadline heuristic in `EtcdClientAdapter.recoverAmbiguousTxn()` and implements an atomic server-side etcd fencing protocol (`EtcdConsensusLogWriter.fenceAmbiguousProposal()`) that permanently invalidates any delayed original proposal once `CONFIRMED_FAILED` is returned. Three minor **LOW** observations are noted below; none block acceptance or progression to Phase 3B-2B upon owner authorization.

---

## 1. P0 — Bypass & Outcome Correctness

Inspected every occurrence of `recoverAmbiguousTxn` and `allowImmediateFailureConfirmation` across `src/`:
- `EtcdClientAdapter.recoverAmbiguousTxn()` (`src/witness/etcd-client-adapter.ts:677-735`): No longer checks `originalTxnTimestamp` / `originalTxnDeadlineMs`. Missing keys return `INDETERMINATE` unless `allowImmediateFailureConfirmation === true`.
- **Callers in `src/`:** Zero `src/` callers invoke `recoverAmbiguousTxn()` or pass `allowImmediateFailureConfirmation: true`. `EtcdConsensusLogWriter.commitEntry()` (`src/witness/cross-store-recovery.ts:415-433`) calls `this.fenceAmbiguousProposal()` directly on `EtcdTimeoutError | EtcdUnavailableError`.
- **Exception & outcome handling (`lines 422-428`):** Any non-`CONFIRMED_COMMITTED` fence result throws `AmbiguousConsensusOutcomeError(fenceResult.status, fenceResult.details)` (`"CONFIRMED_FAILED" | "INDETERMINATE"`). `INDETERMINATE` never converts to `CONFIRMED_FAILED`, never releases a budget hold, never submits a conflicting proposal, and never triggers KMS re-signing.

---

## 2. P0 — Atomic Transaction Race Analysis

- **Proposal `commitEntry()` (`src/witness/cross-store-recovery.ts:390-405`):**
  - Bootstrap (`0n`): `if(anchorPath.Create == 0).and(logKey.Create == 0).and(fenceKey.Create == 0).then(put logKey, put anchorPath)`.
  - Steady-state (`expectedMod > 0n`): `if(anchorPath.Mod == expectedMod).and(logKey.Create == 0).and(fenceKey.Create == 0).then(put logKey, put anchorPath)`.
- **Fence `fenceAmbiguousProposal()` (`lines 505-515`):**
  - `if(logKey.Create == 0).and(fenceKey.Create == 0).then(put fenceKey).else(get logKey, get anchorPath, get fenceKey)`.

| Race Case | Authoritative etcd State | Returned Outcome & Invariant |
| --- | --- | --- |
| **A. Proposal commits first; fence afterward** | `logKey` & `anchorPath` committed (`logKey.Create > 0`) | Fence enters `else()`, validates `logKey` + `anchorPath`, returns `CONFIRMED_COMMITTED`. |
| **B. Fence commits first; delayed proposal afterward** | `fenceKey` committed (`fenceKey.Create > 0`); `logKey` absent | Fence returns `CONFIRMED_FAILED`. Delayed original `txn()` fails `fenceKey.Create == 0` permanently. |
| **C. Concurrent proposal & fence** | Raft linearizes one before the other | Reduces strictly to Case A or Case B. |
| **D. Two concurrent fence attempts** | First writes `fenceKey`; second sees `fenceKey` in `else()` | Both return `CONFIRMED_FAILED` idempotently. |
| **E. Proposal commits; client times out** | `logKey` & `anchorPath` committed | `fenceAmbiguousProposal()` enters `else()`, verifies `logKey` + `anchorPath`, returns `CONFIRMED_COMMITTED`. |
| **F. Fence commits; fence client times out** | `fenceKey` committed; client catches `EtcdTimeoutError` | Returns `INDETERMINATE` (fail-closed); retry enters `else()`, sees `fenceKey`, returns `CONFIRMED_FAILED`. |

---

## 3. P0 — `CONFIRMED_COMMITTED` Proof

Inspected `src/witness/cross-store-recovery.ts:538-624`:
- Verifies `logKv` parses for `this.clusterId`, `parsedLog.proposalId === input.proposalId`, `parsedLog.payloadHash === input.expectedPayloadHash`, `parsedLog.epochId === input.epochId`, and `parsedLog.appLogIndex === input.appLogIndex`.
- Verifies `anchorKv` exists, `parsedAnchor.clusterId === this.clusterId`, `parsedAnchor.epochId === input.epochId`, and `BigInt(parsedAnchor.lastAppliedAppIndex) >= input.appLogIndex` (and when equal, `lastAppliedProposalId` and `lastAppliedPayloadHash` match).
- When the anchor has advanced (`anchorIndex > input.appLogIndex`), `logKey` is immutable (`logKey.Create == 0` in `commitEntry()`), so `logKey` itself still uniquely proves the proposal's commitment without misattributing a later proposal.

### Finding 3.1 [LOW] — Cross-epoch anchor advancement returns `INDETERMINATE` for prior-epoch proposals
- **Location:** `src/witness/cross-store-recovery.ts:586` (`parsedAnchor.epochId !== input.epochId`).
- **Evidence:** If an `EPOCH_ADVANCE` commits into `ep-2` after an `ep-1` entry committed, `fenceAmbiguousProposal()` for the `ep-1` entry sees `parsedAnchor.epochId === "ep-2"` and returns `INDETERMINATE` rather than `CONFIRMED_COMMITTED`.
- **Impact:** Safe/fail-closed (never returns `CONFIRMED_FAILED`), only relevant if an `EPOCH_ADVANCE` races with `ep-1` ambiguity recovery.

---

## 4. P1 — Fence Tombstone Correctness

- **Key format (`src/witness/cross-store-recovery.ts:165-171`):** `/web3user/clusters/${clusterId}/fences/${epochId}/${proposalId}` — isolated per cluster, epoch, and proposal.
- **Bootstrap:** `anchorPath` is untouched (`Create == 0`) when `fenceKey` is written, allowing a fresh bootstrap proposal with a new `proposalId` to succeed while permanently blocking the fenced `proposalId`.
- **Compaction & cleanup:** `deleteRange` is never called on `/fences/` anywhere in `src/witness/`. `etcd.compact()` only compacts historical MVCC revisions and never removes live `fenceKey` entries.
- **Proposal ID reuse:** Permanently blocked per `(clusterId, epochId, proposalId)` once fenced (by design; retries after `CONFIRMED_FAILED` must use a new `proposalId`).

### Finding 4.1 [LOW] — `else()` branch trusts `fenceKey` existence without validating `fenceKv.value`
- **Location:** `src/witness/cross-store-recovery.ts:627-634`.
- **Evidence:** When `logKv` is absent and `fenceKv` is present, `CONFIRMED_FAILED` is returned without parsing `fenceKv.value` (`clusterId`, `epochId`, `proposalId`, `expectedPayloadHash`).
- **Impact:** Minimal because `fenceKey` is uniquely scoped to `(clusterId, epochId, proposalId)` and `commitEntry()` checks `fenceKey.Create == 0`; parsing `fenceKv.value` would add defense-in-depth against corrupted tombstones.

---

## 5. P1 — Adapter Semantics & Live etcd Boundary

- `EtcdClientAdapter.txn()` (`src/witness/etcd-client-adapter.ts:806-852`) maps `elseOps` (`put`, `delete`, `get`) and extracts `resp.responses` (`response_put`, `response_delete_range`, `response_range`) into `EtcdTxnResponseOp[]` in order.
- `InMemoryEtcdAdapter` (`test/witness/cross-store-recovery-blk05.test.ts:160-208`) accurately models condition evaluation and `then()`/`else()` `responses` for deterministic single-process tests.
- **Live etcd boundary [INFO]:** As accurately stated in `BLK-05-PHASE-3B-2A-IMPLEMENTATION-REPORT.md`, **no live `etcd` v3.5.18 cluster was used** in Phase 3B-2A. Real `etcd3` wire behavior for `txn().else()` and Raft network partitions remains to be verified in Phase 3B-6.

### Finding 5.1 [LOW] — `allowImmediateFailureConfirmation` option retained on `EtcdClientAdapter.recoverAmbiguousTxn()`
- **Location:** `src/witness/etcd-client-adapter.ts:208, 694-699`.
- **Evidence:** Unused in `src/`; retained for existing `etcd-client-adapter.test.ts` unit test compatibility. Should remain unused by all consensus code.

---

## 6. Regression & Scope Compliance

- `BLK-05-PHASE-3B-2A-IMPLEMENTATION-REPORT.md` matches the observed implementation and test files (`85/85` across 5 focused suites, `0` skipped, `tsc --noEmit` exit 0, `npm run build` exit 0, `git diff --check` exit 0). *(Not re-executed during this read-only audit.)*
- `pg-only` (`consensusMode: "pg-only"`, `enableStrictAuthoritativePolicyInPgOnly: false`), production defaults, and all untracked files remain untouched; Phases `3B-2B`–`3B-2E` have not started.
