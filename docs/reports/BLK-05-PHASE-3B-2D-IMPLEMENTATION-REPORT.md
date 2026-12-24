# Web3User Permission Lab — BLK-05 Phase 3B-2D Implementation Report

**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Mode:** Phase 3B-2D Only (`GrpcWitnessServiceImpl.commitTicket()` Consensus Integration + Phase 3B-2C Audit Corrections)  
**Status:** PASS (`npx tsc --noEmit`, `npm run build`, `git diff --check`, and 11/11 Vitest suites / 93/93 tests passed)

---

## 1. Exact Files Changed

- **`src/witness/consensus-coordinator.ts`** *(Phase 3B-2C audit corrections)*
  - `deriveDeterministicProposalId()`: validates non-empty trimmed `clusterId`, `epochId`, and `identityKey`.
  - `refreshAuthoritativeCursor(epochId, commandType?)`: fails closed when `anchor.epochId !== epochId` (unless `commandType === "EPOCH_ADVANCE"`).
  - `reconcileCommittedEntry()`: invalidates `advisoryCursorCache` on any error.
- **`src/witness/consensus-store.ts`** *(minimal 1-block ordering fix)*
  - Executed `options.onBeforePgCommit` immediately before `projectPolicyUpdate()` / `projectAccumulatorRow()` inside `applyEntryInternal()`'s `SERIALIZABLE` transaction so `held_amount` settlement precedes `chk_budget_limit` / `ACCUMULATOR_HOLD_CONFLICT` validation on 100%-capacity commits.
- **`src/witness/grpc-service.ts`** *(Phase 3B-2D integration)*
  - Added `consensusMode?: "pg-only" | "etcd-consensus"` (default `"pg-only"`), `consensusCoordinator?: ConsensusCoordinator`, and `etcdConsensusLeaseTtlSeconds?: number` (`>= 30s`, default `30s`) to `GrpcWitnessServiceConfig`.
  - Enforced authoritative `witness_policies` in `reserveTicket()` whenever `consensusMode === "etcd-consensus"` or `enableStrictAuthoritativePolicyInPgOnly === true`.
  - Used `>= 30s` outbox lease TTL in Phase 1 when `consensusMode === "etcd-consensus"`.
  - Integrated `commitViaEtcdConsensus()` and `renewOutboxLeaseConditionally()` into `commitTicket()`.
- **`test/witness/consensus-coordinator.test.ts`**
  - Added Test 16 covering the 3 Phase 3B-2C audit corrections.
- **`test/witness/phase-3b2d-grpc-consensus.test.ts`** *(new)*
  - Added end-to-end `GrpcWitnessServiceImpl` `pg-only` vs `etcd-consensus` tests against isolated disposable PostgreSQL 16 databases and `InMemoryEtcdAdapter`.
- **`docs/reports/BLK-05-PHASE-3B-2D-IMPLEMENTATION-REPORT.md`** *(this report)*

*(Zero modifications to `grpc-server.ts`, `daemon.ts`, migrations, snapshot formats, or production defaults.)*

---

## 2. Original vs Integrated `commitTicket()` Flow

- **`pg-only` (default, unchanged):**
  `Validate & Auth` -> `Phase 1 (outbox 15s TTL)` -> `Phase 2 (KMS signing)` -> `Phase 3 (finalizePhase3 PG SERIALIZABLE)` -> `Client Ack`.
- **`etcd-consensus` (opt-in):**
  `Validate & Auth` -> `Authoritative witness_policies & budget hold` -> `Phase 1 (outbox >= 30s TTL)` -> `Phase 2 (KMS signing)` -> `renewOutboxLeaseConditionally (fencing_generation == signedGen)` -> `ConsensusCoordinator.proposeAndCommit (etcd atomic txn + fence)` -> `PostgresConsensusStore.applyEntry (SERIALIZABLE + onBeforePgCommit SQL finalization of witness_receipts, witness_epochs, witness_accumulators held_amount, witness_tickets, witness_signing_outbox, witness_audit_log)` -> `Client Ack`.

---

## 3. KMS, Outbox Lease, Proposal Identity & Ambiguous Outcomes

- **KMS-before-etcd:** KMS signing completes in Phase 2 before any etcd proposal. KMS failure triggers `executeTerminalFencing()` with zero etcd writes and zero budget debit.
- **Conditional lease renewal:** `renewOutboxLeaseConditionally()` updates `lease_expires_at_seconds` only when `fencing_generation === signedGen` and `status IN ('PENDING', 'SIGNING')`, throwing `StaleWorkerFencedError` on mismatch before any etcd proposal.
- **Proposal identity:** `proposalIdentityKey = "${ticketId}:${epochId}:${allocatedSeq}"` binds `proposalId` deterministically to immutable ticket and sequence identity.
- **Ambiguous outcomes:**
  - `CONFIRMED_COMMITTED`: Reconciles exact entry into PostgreSQL.
  - `CONFIRMED_FAILED` (`ConsensusProposalFailedError`): Calls `executeTerminalFencing()` and releases `held_amount`.
  - `INDETERMINATE` (`ConsensusProposalIndeterminateError`) or `StaleWorkerFencedError` or post-etcd PG failure: **Never** calls `executeTerminalFencing()` and **never** releases `held_amount`.

---

## 4. Verification Evidence & Limitations

Executed after the final edit with `NO_PROXY="127.0.0.1,localhost"` against isolated disposable PostgreSQL 16.15 databases and `InMemoryEtcdAdapter` (**no live `etcd` v3.5.18 cluster was used**):

| Check / Suite | Result | Count | Skipped |
| --- | --- | --- | --- |
| `npx tsc --noEmit` | **PASS** (exit 0) | 0 errors | — |
| `npm run build` | **PASS** (exit 0) | Build + assets | — |
| `git diff --check -- src/witness/ test/witness/` | **PASS** (exit 0) | 0 issues | — |
| `test/witness/phase-3b2d-grpc-consensus.test.ts` | **PASS** | 2/2 | 0 |
| `test/witness/consensus-coordinator.test.ts` | **PASS** | 2/2 | 0 |
| `test/witness/phase-3b2b-consensus-hooks.test.ts` | **PASS** | 2/2 | 0 |
| `test/witness/consensus-store.test.ts` | **PASS** | 25/25 | 0 |
| `test/witness/cross-store-recovery-blk05.test.ts` | **PASS** | 13/13 | 0 |
| `test/witness/snapshot-manager.test.ts` | **PASS** | 13/13 | 0 |
| `test/witness/phase-3b1-policy-migration.test.ts` | **PASS** | 9/9 | 0 |
| `test/witness/readiness-and-rpc-attempts-5i-49.test.ts` | **PASS** | 3/3 | 0 |
| `test/witness/observability-readiness-5i-54.test.ts` | **PASS** | 2/2 | 0 |
| `test/witness/revocation-worker.test.ts` | **PASS** | 18/18 | 0 |
| `test/witness/witness-daemon-5i-67.test.ts` | **PASS** | 4/4 | 0 |
| **Total Vitest** | **PASS** | **11/11 files, 93/93 tests** | **0** |

---

## 5. Scope Confirmation & Stop Condition

- **Phase 3B-2E was NOT started:** `grpc-server.ts` startup ordering (`startupOutboxReconciliationSweep()` vs `consensusRecoveryCheck()`) and `daemon.ts` wiring remain untouched.
- **Production defaults & Git state preserved:** `consensusMode: "pg-only"` and `enableStrictAuthoritativePolicyInPgOnly: false` remain defaults; `healthPort=undefined`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, and `maxAdmissionRetries=0` are unchanged; no commits, pushes, or production migrations were executed.
- **Remaining risks:** Live `etcd` v3.5.18 cluster testing (Phase 3B-6) and Phase 3B-2E startup recovery inversion / daemon wiring remain pending.
