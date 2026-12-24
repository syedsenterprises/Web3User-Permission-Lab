# Web3User Permission Lab — BLK-05 Phase 2.4: Owner Decisions & Phase 3A Implementation Specification

**Date:** 2026-12-14  
**Mode:** STRICTLY READ-ONLY SPECIFICATION (no source, test, schema, config, database, snapshot, or Git mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## 1. Executive Verdict

**Verdict: `PHASE 3A SPECIFICATION APPROVED`**

This specification resolves all architectural gaps identified in `docs/reports/BLK-05-PHASE-2.3-ARCHITECTURE-REVIEW.md`:
1. **Snapshot Completeness:** Adds `budgetAccumulators` to `ApplicationState`, `ConsensusStateMachine.applyTicketCommit()`, and `SerializedSnapshotManifest` (`formatVersion: 2`), rejecting legacy `formatVersion: 1` snapshots during `etcd-consensus` catch-up so incomplete budget state can never be silently restored.
2. **Operational PG State Recovery:** Establishes independent recovery & readiness rules for `RESERVED` tickets, `COMMITTING_SIGNING_PENDING` tickets, `witness_signing_outbox`, `witness_receipts`, and `witness_revocations` without polluting consensus snapshots.
3. **KMS-Before-`etcd` Ordering:** Defines fencing-generation validation, outbox lease expiry/renewal, deterministic proposal IDs, ambiguous `etcd` txn resolution, duplicate retries, KMS failures, and the exact irrevocability boundary of a budget debit.
4. **Multi-Replica Write Serialization:** Specifies bounded CAS-refresh retry on `/web3user/clusters/<clusterId>/cursor-anchor`, proposal deduplication, PG `FOR UPDATE` locking, and explicit clarification that anchor CAS provides optimistic concurrency control (not leader election).
5. **Migration & Compatibility:** Preserves `consensusMode: "pg-only"` as the default and defines a zero-dual-writer maintenance cutover and rollback procedure.

---

## 2. Source-Code Evidence & Exact Line References

| Component | Exact File & Lines | Observed Behavior / Gap |
|---|---|---|
| `ApplicationState` | `src/witness/state-machine-types.ts:190-214` | Contains `policies`, `committedTickets`, `revokedAuthorizations`, `appliedProposals`, `appliedIndices`, `chainHeadHash`, `lastSequenceNumber`; **lacks** `budgetAccumulators`. |
| `BudgetWindowSpend` / `TicketCommitPayload` | `src/witness/state-machine-types.ts:76-91` | `TicketCommitPayload.budgetWindows` already carries `{ windowType, windowStart, cumulativeSpentAfter: bigint }`. |
| `ConsensusStateMachine.applyTicketCommit` | `src/witness/state-machine.ts:949-1040` | Checks `revokedAuthorizations` and `committedTickets`, allocates `lastSequenceNumber + 1n`, updates `chainHeadHash`; **ignores** `p.budgetWindows`. |
| `SerializedSnapshotManifest` | `src/witness/snapshot-manager.ts:131-168` | `formatVersion: 1`; serializes `committedTickets`, `revokedAuthorizations`, `policies`, `appliedProposals`, `appliedIndices`; **omits** budget accumulators. |
| `verifyAndDeserializeSnapshot` | `src/witness/snapshot-manager.ts:286-380+` | Verifies `byteSize`, outer SHA-256 (`snapshotHash`), `formatVersion === 1`, `canonicalizationVersion`, canonical `integrityHash`, `clusterId`, `epochId`, `epochState`, `epochHeight`. |
| `PostgresConsensusStore.applySnapshotCatchUp` | `src/witness/consensus-store.ts:1205-1315` | Atomically updates `witness_epochs` and `witness_raft_state` (`FOR UPDATE`, monotonic `lastConsecutivePersistedIndex < snapshotIndex`), **does not** project `witness_accumulators`. |
| `GrpcWitnessServiceImpl.commitTicket` | `src/witness/grpc-service.ts:1255-1800+` | `SERIALIZABLE` Phase 1 (`witness_tickets` -> `COMMITTING_SIGNING_PENDING`, `witness_signing_outbox` -> `PENDING`), Phase 2 KMS `signReceipt()` + `executeTerminalFencing()`, Phase 3 `finalizePhase3()`. |
| Operational PG Tables | `src/witness/schema.sql:34-120` | `witness_tickets`, `witness_accumulators`, `witness_signing_outbox`, `witness_receipts` (immutable triggers). |
| `CrossStoreCursorVerifier` & `Coordinator` | `src/witness/cross-store-recovery.ts:447-1247` | Cross-epoch verification, `applySnapshotCatchUp()`, fail-closed 8-state verification. |

---

## 3. State Ownership & Recovery Matrix

| Record / State | Authoritative Store | In Consensus Snapshot? | Recovery / Reconciliation Procedure | Readiness Condition Before Traffic |
|---|---|---|---|---|
| Consensus log & anchor (`epochId`, `epochHeight`, `appLogIndex`, `chainHeadHash`) | `etcd` (`/web3user/clusters/<c>/cursor-anchor` + log) -> replicated to PG `witness_consensus_log` / `witness_raft_state` | **Yes** | `CrossStoreRecoveryCoordinator.recoverAndVerify()` replays suffix or applies `COMMITTED` snapshot (`formatVersion: 2`) | `CrossStoreCursorVerifier` returns `CONSISTENT` (`ready: true`) |
| `policies` | Consensus log (`POLICY_UPDATE`) | **Yes** | Restored from `formatVersion: 2` snapshot + suffix replay | `CONSISTENT` |
| `committedTickets`, `appliedProposals`, `appliedIndices` | Consensus log (`TICKET_COMMIT`) | **Yes** | Restored from `formatVersion: 2` snapshot + suffix replay | `CONSISTENT` |
| `revokedAuthorizations` | Consensus log (`DELEGATION_REVOKE`) | **Yes** | Restored from `formatVersion: 2` snapshot + suffix replay | `CONSISTENT` |
| `budgetAccumulators` (committed cumulative spend) | Consensus log (`TICKET_COMMIT.budgetWindows`) -> projected to PG `witness_accumulators` | **Yes (in `formatVersion: 2`)** | Restored from `formatVersion: 2` snapshot + projected into `witness_accumulators` (`current_amount`) during `applySnapshotCatchUp()` & `applyEntry()` | `CONSISTENT` and `witness_accumulators.current_amount >= snapshot.cumulativeSpent` |
| `RESERVED` tickets (`witness_tickets`) | PG `witness_tickets` (ephemeral pre-commit lease) | **No** (operational) | Expired reservations (`now > expires_at_seconds`) swept/released lazily or by lease sweeper; active non-expired reservations remain valid in PG | PG reachable (`databaseAvailable: true`) |
| `COMMITTING_SIGNING_PENDING` tickets & `witness_signing_outbox` | PG `witness_tickets` + `witness_signing_outbox` | **No** (operational) | `startupOutboxReconciliationSweep()` (`grpc-server.ts:333`) fences expired/orphaned `PENDING`/`SIGNING` outbox intents before binding | `startupReconciliationComplete: true` |
| `witness_receipts` | PG `witness_receipts` | **No** (operational) | Immutable signed receipts in PG; if missing after consensus commit, re-signable or replayable from `witness_consensus_log` / outbox | PG reachable |
| `witness_revocations` (mTLS CRL) | PG `witness_revocations` + optional `etcd` watch | **No** (operational) | `RevocationFreshnessWorker.start()` (`grpc-server.ts:348-351`) completes initial authoritative sync before gRPC bind | `revocationReady: true` |

---

## 4. Proposed Data Model & Snapshot Versioning

### 4.1 `ApplicationState` Extension (`src/witness/state-machine-types.ts`)
- Add:
  ```ts
  export interface BudgetAccumulatorRecord {
    readonly windowType: string;
    readonly windowStart: number;
    readonly cumulativeSpent: bigint;
  }
  ```
- Key format: `${normalizeBudgetWindowType(windowType)}:${windowStart}`.
- Add `readonly budgetAccumulators: ReadonlyMap<string, BudgetAccumulatorRecord>` to `ApplicationState`.
- Initialize as `new ReadonlyFrozenMap()` in `createInitialState()`.
- In `ConsensusStateMachine.applyTicketCommit()`: for each `bw` in `p.budgetWindows ?? []`, validate `bw.cumulativeSpentAfter >= (existing?.cumulativeSpent ?? 0n)` (fail-closed on regression), and update `nextAccumulators`.

### 4.2 Snapshot Versioning (`src/witness/snapshot-manager.ts`)
- Bump `SNAPSHOT_FORMAT_VERSION` from `1` to `2` (`readonly formatVersion: 2`).
- Add `readonly budgetAccumulators: ReadonlyArray<readonly [string, { windowType: string; windowStart: number; cumulativeSpent: string }]>` to `SerializedSnapshotManifest`, sorted lexicographically by key for deterministic canonicalization.
- **Canonical Integrity & Outer Hash:** `integrityHash = computeCanonicalPayloadHash(manifest, canonicalizationVersion)` includes `budgetAccumulators`; `snapshotHash = sha256Hex(bytes)` covers the entire envelope.
- **Legacy `formatVersion: 1` Handling:**
  - `verifyAndDeserializeSnapshot()` MUST **reject** `formatVersion !== 2` when `requireCompleteAccumulators` (default `true` in `etcd-consensus` / `applySnapshotCatchUp`) is set, throwing `SnapshotIntegrityError("Legacy v1 snapshot lacks budgetAccumulators; cannot restore incomplete budget state", "LEGACY_SNAPSHOT_MISSING_ACCUMULATORS")`.
  - `PostgresConsensusStore.recover()` in `BLK-02` / legacy unit tests may only accept `v1` if explicitly opted in via `allowLegacyV1Snapshot: true` (never in `CrossStoreRecoveryCoordinator`).

### 4.3 PostgreSQL Relational Projections (`src/witness/consensus-store.ts`)
- Inside `PostgresConsensusStore.applySnapshotCatchUp()` (same `BEGIN ... COMMIT` tx as `witness_raft_state` update):
  - For each `acc` in `loadedState.budgetAccumulators.values()`, upsert/update `witness_accumulators` where `(window_type, window_start)` matches: `SET current_amount = GREATEST(current_amount, $cumulativeSpent)` (monotonic, never reducing higher PG spend).
- Inside `PostgresConsensusStore.applyEntryInternal()`:
  - When `entry.commandType === "TICKET_COMMIT"`, project `budgetWindows` into `witness_accumulators` (`GREATEST(current_amount, cumulativeSpentAfter)`), and project committed ticket metadata if `consensusMode === "etcd-consensus"`.

---

## 5. Transaction & Crash-Recovery Sequences (KMS-Before-`etcd` Ordering)

### 5.1 Sequence Diagram (`CommitTicket` in `etcd-consensus` mode)
```text
Client        GrpcService (PG Phase 1)       KMS Signer         ConsensusCoordinator        etcd (Log+Anchor)       PG (applyEntry + Phase 3)
  │                    │                         │                        │                        │                         │
  │──CommitTicket─────▶│                         │                        │                        │                         │
  │                    │──BEGIN SERIALIZABLE     │                        │                        │                         │
  │                    │  lock epoch, ticket,    │                        │                        │                         │
  │                    │  outbox(PENDING, gen=1) │                        │                        │                         │
  │                    │  COMMIT────────────────▶│                        │                        │                         │
  │                    │                         │                        │                        │                         │
  │                    │──signReceipt(preimage, gen=1)───────────────────▶│ (KMS)                  │                         │
  │                    │◀─sigHex─────────────────│                        │                        │                         │
  │                    │  [if KMS fails -> executeTerminalFencing(); throw]                        │                         │
  │                    │                         │                        │                        │                         │
  │                    │──proposeAndCommit(TICKET_COMMIT, proposalId, sig)▶│                       │                         │
  │                    │                         │                        │──txn(CAS anchor + log)▶│                         │
  │                    │                         │                        │◀─committed(modRev)─────│                         │
  │                    │                         │                        │                        │                         │
  │                    │                         │                        │──applyEntry(entry) +   │                         │
  │                    │                         │                        │  finalizePhase3()───────────────────────────────▶│
  │                    │                         │                        │◀─PG COMMITTED────────────────────────────────────│
  │◀──ACK (receipt)────│◀────────────────────────┴────────────────────────┘                        │                         │
```

### 5.2 Key Ordering & Irrevocability Rules
1. **Fencing-Generation Validation:** `witness_signing_outbox.fencing_generation` is checked before KMS signing and again in PG Phase 3 (`WHERE fencing_generation = $signedGen`); stale workers throw `StaleWorkerFencedError`.
2. **Outbox Lease Expiry & Renewal:** `OUTBOX_LEASE_TTL_SECONDS = 15` (`src/witness/grpc-service.ts:30`) exceeds `CloudKmsWitnessSigner` `HARD_MAX_TIMEOUT_MS` (`8000ms`) + `etcd` proposal timeout (`5000ms`). If a worker stalls past `lease_expires_at_seconds`, a successor fences it via `executeTerminalFencing()`.
3. **Deterministic Proposal IDs:** `proposalId = "commit:" + sha256(epochId + ":" + ticketId + ":" + fingerprint)`. Same retry -> same `proposalId`; conflicting params -> `ALREADY_EXISTS` before `etcd` txn.
4. **Ambiguous `etcd` Outcomes:** `EtcdConsensusLogWriter.commitEntry()` calls `recoverAmbiguousTxn(logKey, logValue, ...)`. `INDETERMINATE` fails closed (returns `UNAVAILABLE`); PG is not mutated.
5. **KMS Signing Failures:** Occur *before* `EtcdConsensusLogWriter.commitEntry()`, so `executeTerminalFencing()` fences the ticket in PG without ever committing an unsigned `TICKET_COMMIT` to `etcd`.
6. **Irrevocability Boundary:** A budget debit becomes **irrevocable** at the exact moment `EtcdConsensusLogWriter.commitEntry()` commits `TICKET_COMMIT` + `cursor-anchor` to `etcd` Raft quorum. Once committed in `etcd`, `CrossStoreRecoveryCoordinator` will replay it into PG even if the node crashes before PG `COMMIT`. Client ACK is strictly gated *after* PG `COMMIT`.

---

## 6. Security & Concurrency Invariants

| Invariant | Enforcing Code Path | Proving Test |
|---|---|---|
| No legacy v1 snapshot silently restores incomplete budget accumulators | `verifyAndDeserializeSnapshot()` (`snapshot-manager.ts`) + `CrossStoreCursorVerifier` | Unit/integration test: `formatVersion: 1` rejected with `LEGACY_SNAPSHOT_MISSING_ACCUMULATORS` |
| Budget accumulators are monotonic and never regress on replay/catch-up | `ConsensusStateMachine.applyTicketCommit()` + `PostgresConsensusStore.applySnapshotCatchUp()` | Integration test: older/smaller `cumulativeSpent` rejected; PG `current_amount` uses `GREATEST` |
| Client ACK never precedes PG durable commit | `GrpcWitnessServiceImpl.commitTicket()` + `ConsensusCoordinator.proposeAndCommit()` | Crash-injection test: crash after `etcd` commit before PG `COMMIT` -> no ACK; startup replays to `CONSISTENT` |
| Single-writer serialization & stale-writer rejection | `ConsensusCoordinator` FIFO mutex + `EtcdConsensusLogWriter` CAS (`Mod == expectedPriorAnchorModRevision`) + PG `FOR UPDATE` | Concurrent writer test: bounded CAS-refresh retry (max 3 attempts) or `ABORTED` on exhaustion |
| No dual writers (`pg-only` vs `etcd-consensus`) | `WitnessDaemonConfig.consensusMode` (`"pg-only"` default) + startup mode check | Daemon test: `pg-only` ignores `etcd`; `etcd-consensus` requires `CrossStoreRecoveryCoordinator` |

**Multi-Replica Write Serialization & Leadership Clarification:**
- Anchor CAS on `/web3user/clusters/<clusterId>/cursor-anchor` provides **optimistic concurrency control (linearizable compare-and-swap)**, **NOT** leader election or lease-based leadership.
- Under low/moderate multi-replica contention, `ConsensusCoordinator` performs bounded CAS-refresh retries (e.g., max 3 retries with jittered backoff, refreshing `anchorModRevision` and `nextAppLogIndex` only if the proposal has not already been committed by `proposalId`). On retry exhaustion, it returns retryable `UNAVAILABLE` (`retryAfterMs: 100`) without mutating PG. High-throughput multi-replica deployments should pair this with partition-affinity routing (one active writer per cluster/epoch) or explicit `etcd` leader election in a later phase.

---

## 7. Backward-Compatibility & Migration Plan

1. **Default Preserved:** `WitnessDaemonConfig.consensusMode` defaults to `"pg-only"`, preserving 100% of `BLK-02` behavior and production defaults.
2. **PG-Only to `etcd-consensus` Maintenance Cutover (Zero Dual Writers):**
   - Stop all `pg-only` witness replicas (drain in-flight `COMMITTING_SIGNING_PENDING` outbox rows; verify zero active leases).
   - Run `EpochBootstrap` / baseline anchor initializer: read PG `witness_raft_state` + `witness_accumulators` and commit `EPOCH_INITIALIZE` (or baseline anchor at current PG index) into `etcd` with `Create == 0`.
   - Start witness replicas with `consensusMode: "etcd-consensus"` and `etcd` endpoints configured; `/readyz` stays `503` until `CrossStoreRecoveryCoordinator` verifies `CONSISTENT`.
3. **Rollback Plan (`etcd-consensus` -> `pg-only`):**
   - Drain all `etcd-consensus` replicas and run `CrossStoreCursorVerifier.verify()` to confirm `CONSISTENT` (100% of `etcd` entries applied to PG).
   - Switch `consensusMode` back to `"pg-only"` and restart. (Never run both modes simultaneously against the same `clusterId`/`epochId`.)

---

## 8. Detailed Phase 3A Implementation Tasks

1. **Task 3A.1 (`state-machine-types.ts` & `state-machine.ts`):** Add `BudgetAccumulatorRecord` and `budgetAccumulators` to `ApplicationState`, `createInitialState()`, and `applyTicketCommit()` (monotonic validation).
2. **Task 3A.2 (`snapshot-manager.ts`):** Bump `SNAPSHOT_FORMAT_VERSION` to `2`, serialize/deserialize `budgetAccumulators`, and reject `formatVersion: 1` when `requireCompleteAccumulators` is true.
3. **Task 3A.3 (`consensus-store.ts`):** Project `budgetAccumulators` into `witness_accumulators` in `applySnapshotCatchUp()` and `applyEntryInternal()`.
4. **Task 3A.4 (`cross-store-recovery.ts` & tests):** Enforce `formatVersion: 2` in `CrossStoreCursorVerifier` / `CrossStoreRecoveryCoordinator` and add unit/integration tests for all invariants above.

---

## 9. Acceptance Criteria (Unit, Integration, Live-`etcd`, Staging)

- **Unit & Local PG Integration:** `npx tsc --noEmit`, `npm run build`, `formatVersion: 2` snapshot round-trip + `v1` rejection, `witness_accumulators` projection & monotonicity tests, and full `BLK-02`/`BLK-03`/`BLK-05` regression suites passing.
- **Live `etcd` v3.5.18 (not yet run):** Real `txn()` CAS, `anchorKv.modRevision`, `recoverAmbiguousTxn()`, and `compact()` + `getRange()` tests against a live `etcd` v3.5.18 cluster.
- **Staging DR (`BLK-06`/`07`/`08`, not yet run):** End-to-end crash-after-`etcd`-commit, snapshot catch-up, and cutover/rollback drills.

---

## 10. Explicit Unresolved Questions & Risks

1. **Pre-cutover `witness_accumulators` backfill:** Existing `BLK-02` deployments have `witness_accumulators` populated without prior `witness_consensus_log` entries; the maintenance cutover tool must seed the baseline `formatVersion: 2` snapshot or initial `budgetAccumulators` from PG.
2. **Outbox-to-consensus bridge (`witness_tickets`):** `GrpcWitnessServiceImpl` currently updates `witness_tickets` and `witness_receipts` directly; Phase 3B/3C must decide whether `PostgresConsensusStore.applyEntry()` updates those tables directly or via a shared transaction callback passed from `GrpcWitnessServiceImpl`.
3. **Live `etcd` v3.5.18 availability:** Local `etcd` v3.5.18 testing remains unexecuted until `etcd` is started in an authorized environment.
