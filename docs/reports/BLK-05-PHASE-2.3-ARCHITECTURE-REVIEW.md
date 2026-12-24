# Web3User Permission Lab — BLK-05 Phase 2.3: Snapshot Integrity and Consensus Migration Architecture Review

**Date:** 2026-12-14  
**Mode:** STRICTLY READ-ONLY ARCHITECTURE REVIEW (no source, test, schema, config, database, etcd, Docker, Kubernetes, or Git mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## 1. Executive Verdict

- **Part A (Snapshot Recovery Integrity):** **`SNAPSHOT RECOVERY REQUIRES CORRECTION`**  
  `PostgresConsensusStore.applySnapshotCatchUp()` + `SnapshotManager.loadAndVerify()` safely restore `ConsensusStateMachine.ApplicationState` (`policies`, `committedTickets`, `revokedAuthorizations`, `appliedProposals`, `appliedIndices`, `chainHeadHash`, `epochId`, `epochHeight`, `lastAppliedAppIndex`) and durably persist the cursor into `witness_epochs` + `witness_raft_state` monotonically and idempotently. **However**, **budget accumulators/budget windows (`witness_accumulators`)**, active ticket reservations (`witness_tickets` in `RESERVED` / `COMMITTING_SIGNING_PENDING`), `witness_signing_outbox`, `witness_receipts`, and mTLS `witness_revocations` are stored **outside** `ApplicationState` and **outside** `SerializedSnapshotManifest`, so snapshot catch-up alone does not restore them.
- **Part B & C (Ticket & Consensus Migration Architecture):** **`DESIGN REQUIRES REVISION`**  
  `GrpcWitnessServiceImpl.commitTicket()` (`src/witness/grpc-service.ts:1255-1800+`) implements a 3-phase PostgreSQL outbox + KMS signing protocol (`SERIALIZABLE` Phase 1 -> KMS Phase 2 -> `finalizePhase3` + `executeTerminalFencing`). Before implementing `ConsensusCoordinator`, the architecture must explicitly unify or bridge `ApplicationState` budget/ticket state with `witness_accumulators` / `witness_tickets` / `witness_receipts` / `witness_signing_outbox` and define KMS-after-consensus vs KMS-before-consensus failure semantics.

---

## 2. Part A — Snapshot State Completeness Matrix

Inspected:
- `PostgresConsensusStore.applySnapshotCatchUp()` (`src/witness/consensus-store.ts:1205-1315`)
- `SnapshotManager.loadAndVerify()` & `verifyAndDeserializeSnapshot()` (`src/witness/snapshot-manager.ts:131-380, 1288-1316`)
- `ApplicationState` (`src/witness/state-machine-types.ts:190-214`)

| # | State / Invariant | In `ApplicationState` / Snapshot? | Restored by `applySnapshotCatchUp()`? | Status / Gap |
|---|---|---|---|---|
| 1 | Policy revisions & policy state | Yes (`policies`) | Restored into `this.authoritativeState` & via `recover()` | **Complete** (in `ApplicationState`) |
| 2 | Committed tickets & replay protection | Yes (`committedTickets`, `appliedProposals`, `appliedIndices`) | Restored into `this.authoritativeState` & via `recover()` | **Partial:** `RESERVED`, `COMMITTING_SIGNING_PENDING`, `witness_signing_outbox`, and `witness_receipts` are **outside** snapshot |
| 3 | **Budget accumulators & budget windows** | **No** (`TicketCommitPayload.budgetWindows` is hashed in log, but `ApplicationState` has no accumulator map) | **No** (`witness_accumulators` is not touched) | **GAP — Stored outside snapshot** |
| 4 | Revocation state | Partial (`revokedAuthorizations` is in snapshot; mTLS `witness_revocations` is outside) | `revokedAuthorizations` restored; mTLS revocations synced by `RevocationFreshnessWorker` | **Split:** authz revocations in snapshot; cert revocations external |
| 5 | Epoch identity & monotonic height | Yes (`clusterId`, `epochId`, `epochHeight`, `epochState`) | Persisted to `witness_epochs` + `witness_raft_state` | **Complete** |
| 6 | Last applied application index | Yes (`lastAppliedAppIndex`, `lastConsecutivePersistedAppIndex`) | Persisted to `witness_raft_state` (`last_applied_index`, `last_consecutive_persisted_index`, `last_snapshot_index`) | **Complete** |
| 7 | Hash-chain continuity | Yes (`chainHeadHash`) | Verified against `record.chainHeadHash`, persisted to `witness_raft_state.last_applied_hash` | **Complete** |
| 8 | Snapshot `COMMITTED` status & integrity | Verified (`status === 'COMMITTED'`, `byteSize`, `snapshotHash` SHA-256, canonical `integrityHash`) | Re-checked `status === 'COMMITTED'` inside PG tx | **Complete** |
| 9 | Idempotency after interrupted catch-up | N/A | Single PG `BEGIN ... COMMIT` tx with `FOR UPDATE`; rollback on crash, no-op on retry after commit | **Complete** |
| 10 | Protection against older snapshot overwriting newer PG state | N/A | Enforces `lastConsecutivePersistedIndex < snapshotIndex` and `lastAppliedEtcdRevision <= etcdRevision` | **Complete** |

**External State Stored Outside Consensus Snapshot (must be restored or hydrated separately):**
1. `witness_accumulators` (budget window spend / caps)
2. `witness_tickets` (non-committed lifecycle states: `RESERVED`, `COMMITTING_SIGNING_PENDING`, `RELEASED`)
3. `witness_signing_outbox` (in-flight KMS signing leases, preimages, signatures)
4. `witness_receipts` (cached signed receipts for `CACHED_RECEIPT_REPLAY`)
5. `witness_revocations` (mTLS CRL/revocation registry, synced by `RevocationFreshnessWorker`)

---

## 3. Part B — Ticket & Consensus Migration Invariant Mapping

### 3.1 Existing `GrpcWitnessServiceImpl.commitTicket()` Flow (`src/witness/grpc-service.ts:1255-1800+`)
1. **Auth & Ownership:** `PeerAuthorizer.assertRolePermission(peer, "CommitTicket")`, `PeerAuthorizer.assertTicketOwnership(peer, preTicket.owner_identity)` (`lines 1257, 1328, 1593`).
2. **Idempotency & Binding Digest:** Mandatory `req.idempotency_key` -> `IdempotencyFingerprinter.computeCommitFingerprint(...)`; checks `witness_receipts` for `CACHED_RECEIPT_REPLAY` and conflicting `(authorization_id, binding_digest)` -> `ALREADY_EXISTS` (`lines 1260-1310`).
3. **Pre-check & In-Progress Resume:** If `COMMITTING_SIGNING_PENDING`, checks `witness_signing_outbox` (`lines 1341-1483`) for `SIGNED` receipt resume (`resolvePredecessorSequence` + `finalizePhase3`) or polls up to `500ms` before returning retryable `UNAVAILABLE` (`retryAfterMs: 250`).
4. **Phase 1 (`SERIALIZABLE` + `lock_timeout=2500ms`):** Locks `witness_epochs` (`FOR SHARE`) then `witness_tickets` (`FOR UPDATE NOWAIT`), checks `expires_at_seconds`, checks `LocalEpochCircuitBreaker`, allocates `nextval(epoch_seq)` (recording `witness_sequence_gaps` on rollback), updates ticket to `COMMITTING_SIGNING_PENDING`, inserts `witness_signing_outbox` (`PENDING`, `OUTBOX_LEASE_TTL_SECONDS = 15`), commits Phase 1 (`lines 1550-1765`).
5. **Phase 2 (KMS Signing):** Calls `this.signer.signReceipt(canonicalPreimage, fencingGen)`. On failure, runs `executeTerminalFencing()` and throws (`lines 1779-1799`).
6. **Phase 3 (`finalizePhase3`):** Resolves predecessor sequence, atomically updates `witness_tickets` (`COMMITTED`), `witness_accumulators`, `witness_receipts`, and `witness_signing_outbox` (`COMPLETED`), then returns `DECISION_ALLOW` + receipt.

### 3.2 Seven Migration & Invariant Questions
1. **Duplicate `CommitTicket` across `etcd` commit / PG failure:**  
   Map `proposalId = "commit:" + fingerprint` (or `commit:<ticketId>:<idempotencyKey>`). If `etcd` commits `TICKET_COMMIT` and PG fails before `applyEntry()`, client receives retryable `UNAVAILABLE`; on recovery/retry, `CrossStoreRecoveryCoordinator` replays the `etcd` entry into PG and `PostgresConsensusStore.applyEntry()` deduplicates by `(epoch_id, proposal_id)`.
2. **Proposal ID mapping to idempotency keys:**  
   Deterministic derivation `proposalId = sha256(ticketId + ":" + fingerprint)` ensures identical retries produce the exact same `proposalId`, while conflicting parameters (`authorization_id`, `binding_digest`) fail `ALREADY_EXISTS` before proposing.
3. **KMS signing when consensus commits but signing fails:**  
   **Critical design choice:** In `GrpcWitnessServiceImpl`, KMS signing happens *before* final `COMMITTED` receipt persistence (`Phase 2 -> Phase 3`), and a signing failure triggers `executeTerminalFencing` (leaving a sequence gap rather than a forged receipt). Under consensus, **either** (a) KMS signing remains *before* `EtcdConsensusLogWriter.commitEntry()` (so `TICKET_COMMIT` in `etcd` already carries the immutable signature/preimage hash and PG `applyEntry()` is deterministic), **or** (b) `TICKET_COMMIT` commits the allocation/debit first and KMS signing runs via `witness_signing_outbox` *after* PG apply (meaning a KMS outage stalls receipt issuance until KMS recovers, without rolling back the consensus debit). Option **(a)** preserves `executeTerminalFencing` without orphaned consensus debits, while Option **(b)** avoids committing un-signed entries. **Recommended:** Option **(b)** with durable outbox retry OR Option **(a)** only if `OUTBOX_LEASE_TTL_SECONDS` fencing covers `etcd` proposal timeout.
4. **Outbox leases & retry semantics vs consensus replay:**  
   `CrossStoreRecoveryCoordinator` replays `witness_consensus_log` / `witness_raft_state` only; it does not renew `witness_signing_outbox` leases. If signing happens *before* `etcd` commit, no `etcd` replay ever touches unsigned outbox rows.
5. **Receipts & budget accumulators consistency:**  
   `PostgresConsensusStore.applyEntry()` must execute inside the same PostgreSQL transaction as (or atomically update) `witness_accumulators`, `witness_tickets`, and `witness_receipts`—OR `SerializedSnapshotManifest` / `ApplicationState` must be extended to include `budgetAccumulators` so snapshot recovery restores budget caps completely.
6. **Migrating existing PG-only (`BLK-02`) installations without dual writers:**  
   A node MUST NOT run `GrpcWitnessServiceImpl` PG-only writes concurrently with `EtcdConsensusLogWriter` consensus writes on the same `clusterId`/`epochId`. Migration requires a maintenance cutover (`epoch` freeze/quiesce -> snapshot/baseline anchor initialization at current PG `last_applied_index` -> restart in `etcd-consensus` mode).
7. **Reversible migration / compatibility period:**  
   Feasible via `consensusMode: "pg-only" | "etcd-consensus"` (default `"pg-only"`). Rollback from `etcd-consensus` to `pg-only` is safe **only** after draining in-flight `etcd` writes and verifying `CrossStoreCursorVerifier` reports `CONSISTENT` (so PG holds 100% of `etcd`-committed entries).

---

## 4. Part C — Proposed `ConsensusCoordinator` Architecture

### 4.1 Public Interfaces & Single-Writer Serialization
- **`IConsensusCoordinator`:**
  - `initializeFromRecovery(recoveryResult: CrossStoreRecoveryResult): void` — seeds `expectedPriorAnchorModRevision` and `nextAppLogIndex`.
  - `proposeAndCommit<T extends ConsensusCommandType>(proposal: ConsensusProposal<T>): Promise<ConsensusCommitResult>` — serialized via an async FIFO mutex (plus `etcd` CAS on `/web3user/clusters/<clusterId>/cursor-anchor` and PG `SELECT ... FROM witness_raft_state FOR UPDATE`).
  - `getCursorState(): { anchorModRevision: bigint; nextAppLogIndex: bigint; epochId: string; epochHeight: number }`.
- **Single-Writer Model:** Local FIFO mutex serializes proposals per daemon instance; `EtcdConsensusLogWriter` CAS (`Mod == expectedPriorAnchorModRevision`) enforces cluster-wide single-writer linearizability across replicas; PostgreSQL `FOR UPDATE` on `witness_raft_state` enforces single-writer persistence locally.

### 4.2 Transaction Ordering & Client Acknowledgement Boundary
```text
Client ──▶ GrpcWitnessServiceImpl ──▶ ConsensusCoordinator.proposeAndCommit()
                 │                              │
                 │ (1. Validate + Outbox/KMS)   │ (2. EtcdConsensusLogWriter.commitEntry)
                 │                              ├──▶ etcd txn(logKey + cursor-anchor CAS)
                 │                              │      [crash here -> client gets UNAVAILABLE]
                 │                              │ (3. PostgresConsensusStore.applyEntry +
                 │                              │     witness_tickets / accumulators / receipts)
                 │                              ├──▶ PG BEGIN ... COMMIT
                 │                              │      [crash before COMMIT -> client gets UNAVAILABLE;
                 │                              │       startup CrossStoreRecoveryCoordinator replays]
                 │◀─────────────────────────────┘
   ◀── ACK ──────┘ (4. Client ACK ONLY after PG COMMIT)
```

### 4.3 Crash / Retry Failure Matrix
| Failure Point | `etcd` State | PG State | Client Outcome | Recovery / Retry Behavior |
|---|---|---|---|---|
| Before `etcd` `txn()` | Unchanged | Unchanged | Error / `UNAVAILABLE` | Safe retry; no side effects |
| `etcd` `txn()` timeout (ambiguous) | Either committed or not | Unchanged | Error / `UNAVAILABLE` | `recoverAmbiguousTxn()` probes `logKey`; `INDETERMINATE` fails closed; startup replays if committed |
| `etcd` CAS conflict (`EtcdTransactionConflictError`) | Unchanged (another writer won) | Unchanged | `ABORTED` / retryable `UNAVAILABLE` | Refresh anchor from `etcd`; never mutate PG |
| Crash after `etcd` commit, before PG `COMMIT` | Committed + anchor advanced | Behind (`ETCD_AHEAD_RECOVERABLE`) | No ACK (connection closed / timeout) | Startup `CrossStoreRecoveryCoordinator` replays suffix into PG before `/readyz` 200 |
| Crash after PG `COMMIT`, before client ACK | Committed | Committed (`CONSISTENT`) | No ACK | Client retries with same `idempotency_key` -> `CACHED_RECEIPT_REPLAY` |
| `etcd` unavailable at startup | Unreachable | Any | Listener unbound; `/readyz` `503` | Fails closed (`ETCD_UNAVAILABLE`) in `etcd-consensus` mode; `BLK-02` `pg-only` unaffected |

### 4.4 Epoch Administration & PG-Only Compatibility
- **Epoch Administration:** `EPOCH_INITIALIZE` and `EPOCH_ADVANCE` MUST go through `ConsensusCoordinator.proposeAndCommit()` so `etcd` anchor and `witness_epochs` / `witness_raft_state` advance atomically.
- **PG-Only Compatibility:** `WitnessDaemonConfig.consensusMode` defaults to `"pg-only"`, leaving `BLK-02` completely independent of `etcd`.

---

## 5. Required Implementation Phases (Before Enabling `etcd-consensus`)
1. **Phase 3A — Snapshot & State Unification:** Extend `ApplicationState` + `SerializedSnapshotManifest` to include `budgetAccumulators` (or define deterministic relational hydration from `witness_consensus_log` + snapshot), and add `witness_tickets` / `witness_receipts` / `witness_accumulators` projection inside `PostgresConsensusStore.applyEntry()`.
2. **Phase 3B — `ConsensusCoordinator` Implementation:** Implement `ConsensusCoordinator` with FIFO mutex, `EtcdConsensusLogWriter`, `PostgresConsensusStore`, and `recoverAmbiguousTxn()` handling.
3. **Phase 3C — `GrpcWitnessServiceImpl` & `WitnessDaemon` Integration:** Gate behind `consensusMode: "etcd-consensus"` (default `"pg-only"`), wire `consensusRecoveryCheck` in `WitnessDaemon`, and preserve `BLK-02` behavior.
4. **Phase 3D — Live `etcd` v3.5.18 & Staging DR Verification:** Run live `etcd` v3.5.18 tests and `BLK-06`/`07`/`08` DR drills.

---

## 6. Remaining Security & Correctness Risks & Unresolved Assumptions
1. **Unresolved Assumption — Budget Accumulators in Snapshots:** `ApplicationState` currently lacks cumulative budget window balances; if log compaction removes old `TICKET_COMMIT` entries, a snapshot-restored node cannot enforce historical window caps unless `budgetAccumulators` is added to `SerializedSnapshotManifest`.
2. **Unresolved Assumption — KMS Signing Order:** Whether KMS signing occurs before `etcd` commit (with lease/fencing) or after PG commit (via outbox worker) must be decided by the owner.
3. **Unresolved Assumption — Multi-Replica Leadership:** `EtcdConsensusLogWriter` CAS prevents split-brain writes, but high-concurrency multi-replica `CommitTicket` traffic should either route per-partition/epoch to a single leader or implement bounded CAS-refresh backoff.

---

**Final Architecture Verdict: `DESIGN REQUIRES REVISION`**
