# Web3User Permission Lab — BLK-05 Phase 3B: ConsensusCoordinator Architecture & Integration Design
**(Revised per Phase 3B.1–3B.9 Closure Reviews — 2026-12-14)**

**Date:** 2026-12-14  
**Mode:** ARCHITECTURE INVESTIGATION & DESIGN ONLY (no source, test, migration, config, database, or Git mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

### Status Tag Legend
Every behavior in this specification is tagged as one of:
- **[Existing and verified in repository]**
- **[Previously owner-approved design decision]**
- **[New proposal requiring owner approval]** *(including **[REVISED in Phase 3B.1]** updates)*
- **[Unverified assumption]**

---

## 1. Executive Architecture Decision

- **[Previously owner-approved design decision]** `consensusMode: "pg-only"` remains the default; `BLK-02` PostgreSQL-only operation remains 100% independent of optional `etcd`.
- **[Previously owner-approved design decision]** No dual-writer architecture: in `etcd-consensus` mode, all state-mutating consensus commits (`EPOCH_INITIALIZE`, `EPOCH_ADVANCE`, `POLICY_UPDATE`, `DELEGATION_REVOKE`, `EPOCH_QUARANTINE`, `TICKET_COMMIT`) flow through `ConsensusCoordinator` -> `EtcdConsensusLogWriter` (atomic event + `/web3user/clusters/<clusterId>/cursor-anchor` CAS) -> `PostgresConsensusStore.applyEntry()` (single-tx PG projection + ticket/receipt finalization) -> client acknowledgement.
- **[Previously owner-approved design decision]** KMS signing (`WitnessSigner.signReceipt()`) remains **before** `EtcdConsensusLogWriter.commitEntry()`, with conditional outbox lease renewal (`WHERE fencing_generation = $expectedGen`) bridging KMS signing and `etcd` proposal.
- **[New proposal requiring owner approval]** Resolve the P1 `maxLimit` provenance gap by sourcing `maxLimit` from authoritative server-side policy (`ApplicationState.policies` `definitionJson` / `witness_policies`) rather than untrusted `req.budget_windows[].max_cumulative_amount` (`src/witness/grpc-service.ts:1135`).

---

## 2. Existing Execution-Path Analysis

| Component / Method | Exact File & Lines | Existing Verified Behavior |
|---|---|---|
| `GrpcWitnessServiceImpl.reserveTicket()` | `src/witness/grpc-service.ts:964-1250` | **[Existing and verified in repository]** `SERIALIZABLE` tx; locks `witness_epochs` (`FOR SHARE`), checks `ACTIVE` & `LocalEpochCircuitBreaker`; inserts/locks `witness_accumulators` (`lines 1131-1160`) using untrusted `req.budget_windows[0].max_cumulative_amount` (default `"1000000000"`); increments `held_amount`; inserts `witness_tickets` (`RESERVED`). |
| `GrpcWitnessServiceImpl.commitTicket()` | `src/witness/grpc-service.ts:1255-1800+` | **[Existing and verified in repository]** Validates `idempotency_key`; checks `witness_receipts` (`CACHED_RECEIPT_REPLAY`) & `witness_tickets`; Phase 1 (`SERIALIZABLE`) allocates `nextval(epoch_seq)`, sets `COMMITTING_SIGNING_PENDING`, inserts `witness_signing_outbox` (`PENDING`, `OUTBOX_LEASE_TTL_SECONDS = 15` at `line 30`); Phase 2 calls `this.signer.signReceipt()` (on error -> `executeTerminalFencing`); Phase 3 calls `resolvePredecessorSequence` + `finalizePhase3()`. |
| `GrpcWitnessServiceImpl.finalizePhase3()` | `src/witness/grpc-service.ts:1915-2075` | **[Existing and verified in repository]** Canonical lock order: Rank 1 `witness_epochs`, Rank 2 `witness_tickets`, Rank 3 `witness_signing_outbox` (`fencing_generation = signedGen`), Rank 4 `witness_accumulators` (`held_amount - requestedAmt`, `current_amount + requestedAmt`), Rank 5 `witness_receipts`, `witness_audit_log`. |
| `GrpcWitnessServiceImpl.executeTerminalFencing()` | `src/witness/grpc-service.ts:2309-2570` | **[Existing and verified in repository]** Single-flight coalesced `SERIALIZABLE` tx (`witness_epochs -> witness_tickets -> witness_signing_outbox -> witness_accumulators` when `enableUnifiedFencingLockOrder` is true); marks outbox/ticket fenced and releases `held_amount`. |
| `GrpcWitnessServiceImpl.startupOutboxReconciliationSweep()` | `src/witness/grpc-service.ts:2900-2941` | **[Existing and verified in repository]** Queries `witness_signing_outbox WHERE status IN ('PENDING', 'SIGNING')`; unconditionally calls `executeTerminalFencing()` when `db_now > lease_expires_at_seconds`. |
| `PostgresConsensusStore.applyEntry()` | `src/witness/consensus-store.ts:510-705` | **[Existing and verified in repository]** FIFO `withMutex()`; `READ COMMITTED` tx; `bootstrapAndLockRaftState()` (`FOR UPDATE`); `ConsensusStateMachine.apply()`; writes `witness_consensus_log`, `witness_raft_state`, and (when `TICKET_COMMIT`) `projectAccumulatorRow()`. |
| `PostgresConsensusStore.recover()` | `src/witness/consensus-store.ts:720-975` | **[Existing and verified in repository]** Verifies `witness_raft_state` & `witness_consensus_log` contiguity, loads `COMMITTED` snapshot (`<= L_c_persisted`), replays `ConsensusStateMachine.apply()` across `EPOCH_ADVANCE` lineage. |
| `EtcdConsensusLogWriter` | `src/witness/cross-store-recovery.ts:285-415` | **[Existing and verified in repository]** Standalone class (zero callers in `src/`); commits atomic `etcd.txn()` (`logKey` `Create==0` + `cursor-anchor` CAS `Create==0` or `Mod==expectedPriorAnchorModRevision`), handles `EtcdTimeoutError`/`EtcdUnavailableError` via `recoverAmbiguousTxn()`, returns `anchorKv.modRevision`. |
| `CrossStoreCursorVerifier` & `Coordinator` | `src/witness/cross-store-recovery.ts:445-1260` | **[Existing and verified in repository]** Standalone; 8 fail-closed states, cross-epoch verification, `v2` snapshot catch-up (`applySnapshotCatchUp()`). |
| `WitnessDaemon` & `startGrpcWitnessServer()` | `src/witness/daemon.ts:192-273`, `src/witness/grpc-server.ts:275-420` | **[Existing and verified in repository]** `WitnessDaemon` runs `BLK-02` `pg-only` (`consensusRecoveryCheck` omitted). In `grpc-server.ts:333-342`, `startupOutboxReconciliationSweep()` runs **before** `consensusRecoveryCheck()`. |

---

## 3. Proposed Component Boundaries & API Contracts

```ts
// [New proposal requiring owner approval] src/witness/consensus-coordinator.ts
export interface ConsensusCoordinatorConfig {
  readonly clusterId: string;
  readonly maxCasRetries?: number; // Default: 3 [Previously owner-approved design decision]
  readonly casRetryBaseDelayMs?: number; // Default: 15ms (jittered)
  readonly etcdTimeoutMs?: number; // Default: 5000ms
}

export interface ConsensusCommitRequest<T extends ConsensusCommandType = ConsensusCommandType> {
  readonly epochId: string;
  readonly epochHeight: number;
  readonly raftTerm: bigint;
  readonly commandType: T;
  readonly payload: CommittedConsensusEntry<T>["payload"];
  readonly proposalId: string;
  readonly canonicalizationVersion?: 1 | 2;
  /** Optional same-transaction PG projection hook (e.g., ticket/outbox/receipt/hold settlement). */
  readonly onBeforePgCommit?: (client: pg.PoolClient, state: ApplicationState) => Promise<void>;
}

export interface IConsensusCoordinator {
  initializeFromRecovery(result: CrossStoreRecoveryResult): void;
  proposeAndCommit<T extends ConsensusCommandType>(req: ConsensusCommitRequest<T>): Promise<ConsensusCommitResult>;
  getCursorSnapshot(): { anchorModRevision: bigint; nextAppLogIndex: bigint; epochId: string; epochHeight: number };
  close(): Promise<void>;
}
```

- **[Previously owner-approved design decision]** **Anchor CAS is optimistic concurrency control, NOT leader election.** `ConsensusCoordinator` serializes in-process proposals with a FIFO mutex, while cross-replica linearizability is enforced by `etcd` CAS (`Mod == expectedPriorAnchorModRevision`) on `/web3user/clusters/<clusterId>/cursor-anchor`.
- **[New proposal requiring owner approval]** In-memory `anchorModRevision` and `nextAppLogIndex` are **caches only**, never authoritative. On initialization, restart, or any `EtcdTransactionConflictError`, `ConsensusCoordinator` refreshes `(anchorModRevision, epochId, epochHeight, nextAppLogIndex)` from `etcd` (`get(anchorPath)`) + `CrossStoreRecoveryCoordinator.recoverAndVerify()`.
- **[New proposal requiring owner approval]** On `EtcdTransactionConflictError`: retry at most **3** times (`maxCasRetries = 3`) with jittered backoff:
  1. Re-verify/recover PG if another replica advanced `etcd` ahead of local PG.
  2. Check if `proposalId` is already committed in `witness_consensus_log` / `ApplicationState.appliedProposals` -> if so, return idempotently without re-proposing!
  3. Otherwise refresh `expectedPriorAnchorModRevision` and `nextAppLogIndex` and retry `EtcdConsensusLogWriter.commitEntry()`.
  4. After 3 failed CAS attempts, throw retryable `ConsensusCasExhaustedError` (`gRPC UNAVAILABLE`, `retryAfterMs: 100`) without mutating PG.

---

## 4. Detailed Commit State Machine (`CommitTicket` in `etcd-consensus` Mode)

1. **[Existing]** Request validation & `PeerAuthorizer.assertRolePermission(peer, "CommitTicket")`.
2. **[Existing]** Idempotency lookup in `witness_receipts` (`CACHED_RECEIPT_REPLAY` or `ALREADY_EXISTS` on conflicting `authorization_id`/`binding_digest`).
3. **[New proposal requiring owner approval]** Server-side policy & budget validation (`maxLimit` resolved from `ApplicationState.policies` / `witness_policies`, never from `req`).
4. **[Existing]** Reservation acquisition (`RESERVED` in `witness_tickets`, `held_amount` incremented in `witness_accumulators`).
5. **[Existing + New proposal]** Phase 1 PG tx (`COMMITTING_SIGNING_PENDING`, `witness_signing_outbox` `PENDING`, `OUTBOX_LEASE_TTL_SECONDS >= 30` in `etcd-consensus` mode) -> Phase 2 KMS `signReceipt(canonicalPreimage, fencingGen)`.
6. **[Previously owner-approved design decision]** Conditional lease renewal & fencing check: `UPDATE witness_signing_outbox SET status = 'SIGNING', lease_expires_at_seconds = $newLease WHERE intent_id = $1 AND fencing_generation = $signedGen AND status IN ('PENDING', 'SIGNING')`. If 0 rows updated -> throw `StaleWorkerFencedError` (never propose to `etcd`).
7. **[Previously owner-approved design decision]** `ConsensusCoordinator.proposeAndCommit()` -> `EtcdConsensusLogWriter.commitEntry()` (`TICKET_COMMIT` with deterministic `proposalId = "commit:" + sha256(epochId + ":" + ticketId + ":" + fingerprint)` and `budgetWindows[].maxLimit`).
8. **[Previously owner-approved design decision]** `PostgresConsensusStore.applyEntry()` (within one PG tx: `witness_raft_state` + `witness_consensus_log` + `projectAccumulatorRow()`).
9. **[New proposal requiring owner approval]** Inside `onBeforePgCommit(client, state)` of the **same** PG tx: decrement `held_amount` on `witness_accumulators`, transition `witness_tickets` to `COMMITTED`, mark `witness_signing_outbox` `COMPLETED`, insert `witness_receipts` + `witness_audit_log`.
10. **[Previously owner-approved design decision]** Client acknowledgement (`DECISION_ALLOW` + receipt) ONLY after Step 8–9 PG `COMMIT`.

---

## 5. Crash / Failure & Ambiguity Recovery Matrix **[REVISED in Phase 3B.1 & 3B.2]**

### 5.1 Definitive `etcd` Fencing Protocol & Proof (`CONFIRMED_FAILED`) **[REVISED in Phase 3B.3 & 3B.4]**
- **[Existing and verified gap]** `EtcdClientAdapter.recoverAmbiguousTxn()` (`src/witness/etcd-client-adapter.ts:677-719`) currently returns `CONFIRMED_FAILED` when `get(probeKey) === null` and `Date.now() - originalTxnTimestamp > originalTxnDeadlineMs`. Client-side elapsed time does **not** prove server-side Raft cancellation.
- **[New proposal requiring owner approval — Single-Transaction Atomic Fence (`IEtcdTxnBuilder.else()`)]**
  `IEtcdTxnBuilder` (`src/witness/etcd-client-adapter.ts:211-217`) supports `.if().and().then().else().commit()`, returning atomic `EtcdTxnResult { succeeded, revision, responses }`. No separate reads are needed. After any ambiguous `etcd` outcome (when `expectedMod > 0n`), `ConsensusCoordinator` executes **one** atomic fencing `txn()`:
  ```ts
  // For expectedMod > 0n (for bootstrap expectedMod === 0n, condition is anchorPath Create == 0 AND logKey Create == 0):
  IF (anchorPath Mod == expectedMod AND logKey Create == 0)
  THEN put(anchorPath, currentAnchorValue)   // advances anchorPath.modRevision > expectedMod
  ELSE get(logKey), get(anchorPath)          // atomic linearizable observation at same Raft revision
  ```
- **Six-Case Proof & Anchor-Identity Checks (`expectedMod > 0n`) **[REVISED in Phase 3B.6]**:**
  Before declaring `CONFIRMED_FAILED`, the fence `txn()` MUST prove that `anchorPath` belongs to the expected `(clusterId, epochId)`, has unchanged `createRevision === expectedAnchorCreateRevision` (never deleted and recreated), and has valid monotonic cursor lineage (`epochHeight >= expectedEpochHeight`, and if `epochId === expectedEpochId`, `lastAppliedAppIndex >= expectedPriorAppLogIndex`):
  1. **Original commits before fence:** `IF` is `false` -> `ELSE` atomically returns `responses[0].kv = logKey` with our `proposalId` & `payloadHash` -> **`CONFIRMED_COMMITTED`**.
  2. **Fence commits before original:** `IF` is `true` -> `put(anchorPath, ...)` advances `anchorPath.modRevision > expectedMod` while preserving `createRevision === expectedAnchorCreateRevision` and valid `(clusterId, epochId)` lineage. Delayed original `txn()` (`Mod == expectedMod`) is permanently rejected by `etcd` Raft -> **`CONFIRMED_FAILED`**.
  3. **Another proposal advances anchor first:** `IF` is `false` -> `ELSE` atomically shows `responses[0].kv === null` AND `responses[1].kv` has `createRevision === expectedAnchorCreateRevision`, `modRevision > expectedMod`, valid `clusterId === expectedClusterId`, and **proven** lineage:
     - **Same epoch (`anchor.epochId === expectedEpochId`):** `anchor.epochHeight === expectedEpochHeight` and `BigInt(anchor.lastAppliedAppIndex) >= expectedPriorAppLogIndex` -> **`CONFIRMED_FAILED`**.
     - **Higher epoch (`anchor.epochId !== expectedEpochId` and `anchor.epochHeight > expectedEpochHeight`):** `CONFIRMED_FAILED` **only** if contiguous `EPOCH_ADVANCE` lineage (`newHeight === prevHeight + 1`, matching `priorChainHeadHash`) from `expectedEpochId` to `anchor.epochId` is verified in `etcd` / `witness_consensus_log`; if lineage evidence is missing -> **retain `INDETERMINATE`**.
  4. **Anchor missing, deleted, recreated (`createRevision !== expectedAnchorCreateRevision`), wrong `clusterId`, same-height conflicting `epochId`, unexpected higher-height epoch without `EPOCH_ADVANCE` lineage, or regressed cursor:** **Retain `INDETERMINATE`** (or `ANCHOR_IDENTITY_MISMATCH`); **never** declare `CONFIRMED_FAILED` or release `held_amount`.
  5. **Log key exists with a different `proposalId` or `payloadHash`:** Fail closed (**`CONFLICT_PAYLOAD_MISMATCH`** / **`INDETERMINATE`**); **never** release `held_amount`.
  6. **Fence times out:** Outcome unknown -> **retain `INDETERMINATE`**; **prohibit** releasing `held_amount`; retry fence `txn()` idempotently.
  7. **Recovery crashes after fence commits, before recording outcome:** On restart, re-running the fence `txn()` takes `ELSE`, atomically observes `logKey === null` and `anchorPath` with `createRevision === expectedAnchorCreateRevision`, valid `(clusterId, epochId)` lineage, and `modRevision > expectedMod` -> **`CONFIRMED_FAILED`**.
- **Bootstrap Fence Proof (`expectedMod === 0n`) **[REVISED in Phase 3B.5]**:**
  Original bootstrap (`cross-store-recovery.ts:335-345`) requires `IF (anchorPath Create == 0 AND logKey Create == 0)`. Bootstrap fence executes:
  ```ts
  IF (anchorPath Create == 0 AND logKey Create == 0)
  THEN put(anchorPath, JSON.stringify({ clusterId, epochId: "__FENCE_BOOTSTRAP__", epochHeight: 0, lastAppliedAppIndex: "0", lastAppliedProposalId: fenceProposalId, lastAppliedPayloadHash: "0".repeat(64), priorEtcdRevision: "0", fencedBootstrap: true }))
  ELSE get(logKey), get(anchorPath)
  ```
  1. **Original bootstrap commits before fence:** `ELSE` returns `logKey` (`createRevision > 0`) & `anchorPath` (`createRevision > 0`, matching `clusterId`, `epochId`, `proposalId`, `payloadHash`) -> **`CONFIRMED_COMMITTED`**.
  2. **Fence commits before original bootstrap:** `IF` succeeds -> `anchorPath.createRevision > 0` (`modRevision > 0`). Delayed original bootstrap (`Create == 0`) is permanently rejected by `etcd` Raft -> **`CONFIRMED_FAILED`**.
  3. **Fence times out:** **Retain `INDETERMINATE`**; prohibit releasing `held_amount`.
  4. **Recovery crashes after fence commits:** Re-running fence takes `ELSE`, observes `logKey === null` and `anchorPath` with `fencedBootstrap: true`, `clusterId` matching, `lastAppliedProposalId === fenceProposalId`, `createRevision > 0` -> **`CONFIRMED_FAILED`**.
  5. **Anchor exists with unexpected `clusterId` or cursor:** **Retain `INDETERMINATE`** (`ANCHOR_MISMATCH`); do not declare `CONFIRMED_FAILED` or release `held_amount`.
  6. **Log key exists with different `proposalId` or `payloadHash`:** Fail closed (**`CONFLICT_PAYLOAD_MISMATCH`** / **`INDETERMINATE`**); do not release `held_amount` automatically.
- **Required Concurrency Test Specifications:**
  - Spawn a delayed `EtcdConsensusLogWriter.commitEntry()` (`expectedMod > 0n`), run fence `txn()` (`succeeded === true`), release delayed original `txn()`, and assert `EtcdTransactionConflictError` with `logKey` absent.
  - Spawn a delayed bootstrap `EtcdConsensusLogWriter.commitEntry()` (`expectedMod === 0n`), run bootstrap fence `txn()` (`succeeded === true`, `anchorPath.createRevision > 0`), release delayed bootstrap `txn()`, and assert `EtcdTransactionConflictError` with `logKey` absent.

| Scenario | Authoritative Store | `etcd` / PG State | May Reservation (`held_amount`) Be Released? | Recovery / Client Behavior |
|---|---|---|---|---|
| **1. CAS conflict from another replica committing a *different* proposal** (no ambiguity) | `etcd` anchor + log | `etcd` advanced by winning replica; our `proposalId` absent | **No (until retries exhausted & `CONFIRMED_FAILED`)** | Refresh anchor, recover PG if behind, retry CAS (max 3). |
| **2. CAS conflict after *this* proposal may already have committed** | `etcd` log + anchor | Either winning replica or prior ambiguous attempt committed our `proposalId` | **NO** | Probe `logKey` / `witness_consensus_log` by `proposalId`; if present, treat as committed & apply/finalize to PG. |
| **3. Three CAS retries exhausted without any ambiguous txn** | `etcd` + PG outbox | Synchronous `succeeded=false` x3; linearizable check confirms `proposalId` absent | **Yes (`CONFIRMED_FAILED` proven)** | Return retryable `UNAVAILABLE`; sweeper/worker may fence via `executeTerminalFencing()`. |
| **4. Ambiguous `etcd` txn followed by CAS conflict** | `etcd` Raft quorum | Ambiguous attempt may have committed our `proposalId` (causing our own retry CAS conflict!) | **NO — PROHIBITED until `CONFIRMED_FAILED` proven** | Must run `recoverAmbiguousTxn()` / linearizable `proposalId` check; if `INDETERMINATE`, quarantine & fail closed. |
| **5. Consensus log confirms proposal exists** | **`etcd` consensus log** | `proposalId` present in `etcd` log / `witness_consensus_log` | **NO — debit is irrevocable** | Replay/apply `TICKET_COMMIT` to PG, settle `held_amount`, mark `COMMITTED` + `COMPLETED`, persist receipt. |
| **6. Consensus log & anchor establish proposal was NOT committed** | `etcd` + PG outbox | Past `originalTxnDeadlineMs`; `proposalId` absent in `etcd` & PG | **Yes (`CONFIRMED_FAILED`)** | Safe to call `executeTerminalFencing()` and release `held_amount`. |
| **7. KMS confirmed failure / ambiguous timeout** | PG (`witness_tickets` + `witness_signing_outbox`) | `etcd` untouched | **Confirmed failure: Yes; Timeout: Yes after fencing `fencing_generation`** | Fence `fencing_generation` so stale KMS response cannot pass Step 6 conditional lease renewal. |
| **8. PG failure after `etcd` commit** | **`etcd` consensus log + anchor** | `etcd` committed; PG `ETCD_AHEAD_RECOVERABLE` | **NO** | Retry PG `applyEntry` with **identical** `CommittedConsensusEntry` (never re-sign or re-propose); startup replays before outbox sweep. |
| **9. Worker lease expiry during signing / active-worker recovery** | PG `witness_signing_outbox` + `etcd` | Active unexpired lease skipped; expired fenced only if `CONFIRMED_FAILED` | **Only if `CONFIRMED_FAILED`** | Stale worker fails Step 6 (`StaleWorkerFencedError`); sweeper never fences `INDETERMINATE` or unexpired leases. |
| **10. Duplicate proposal / ticket replay** | PG `witness_receipts` + `witness_consensus_log` | Committed in both stores | **NO (already settled)** | `CACHED_RECEIPT_REPLAY` from `witness_receipts`; `(epoch_id, proposal_id)` deduplicated in PG. |

---

## 6. Budget Policy, `maxLimit` Authority & Canonical Accumulator Identity **[REVISED in Phase 3B.1 & 3B.2]**

### 6.1 Policy Authority & `POLICY_UPDATE` <-> `ReserveTicket` Synchronization
- **[Existing and verified in repository]** `ApplicationState.policies` (`state-machine-types.ts:202`) stores `PolicyRecord { policyId, revision, policyHash, definitionJson?: string }`, updated strictly monotonically (`p.revision > existingPolicy.revision`) by `applyPolicyUpdate()` (`state-machine.ts:880-915`). `ReserveTicket` (`grpc-service.ts:1131-1143`) currently trusts `req.budget_windows[0].max_cumulative_amount` (default `"1000000000"`).
- **[New proposal requiring owner approval — Option C (Combined Authoritative Model)]**
  - `POLICY_UPDATE` commits through `ConsensusCoordinator` (`etcd` -> `witness_consensus_log` -> `ApplicationState.policies`) and projects atomically into PG `witness_policies (cluster_id, policy_id, revision, policy_hash, definition_json, updated_at_seconds)` inside `PostgresConsensusStore.applyEntry()`.
  - **`ReserveTicket` / `CommitTicket` Serialization Protocol:**
    1. `ReserveTicket` (`SERIALIZABLE` tx) locks `witness_policies` (`FOR SHARE` / `FOR UPDATE`) for `(cluster_id, policy_id)`, validates `revision` and `policy_hash`, resolves `maxLimit` from `definition_json`, and binds `witness_tickets` to `(policy_id, policy_revision)`. Client-supplied `max_cumulative_amount` is ignored/rejected.
    2. Concurrent `POLICY_UPDATE` acquires `witness_policies FOR UPDATE` inside `applyEntry()`, advancing `revision` monotonically. `ReserveTicket` and `POLICY_UPDATE` serialize cleanly in PG.
    3. At `CommitTicket`, if `witness_policies.revision` advanced since `ReserveTicket` and the new policy invalidates the prior revision (or lowers limits below `current_amount + held_amount`), `CommitTicket` rejects before `etcd` commit (`POLICY_REVISION_SUPERSEDED`).
    4. If `witness_policies` in PG disagrees with recovered `ApplicationState.policies` (`revision` or `policy_hash` mismatch), startup/verification **fails closed** (`POLICY_PROJECTION_DIVERGENCE`, `/readyz` `503`).

### 6.2 Canonical Accumulator Identity **[New proposal requiring owner approval]**
- **[Existing gap]** `witness_accumulators` (`src/witness/schema.sql:66-75`) currently has `(window_id, window_type, window_start)` with **no `cluster_id` and no `policy_id`**, and `ApplicationState.budgetAccumulators` uses `${windowType}:${windowStart}`—which would collide if two independent policies share `(DAILY, windowStart)`.
- **Required Canonical Identity:** `${clusterId}:${policyId}:${normalizedWindowType}:${windowStart}` (with `policy_revision` recorded on the row for mid-window limit-change tracking).
- **Schema Migration (Phase 3B):** Add `cluster_id`, `policy_id`, and `policy_revision` columns to `witness_accumulators` with `UNIQUE (cluster_id, policy_id, window_type, window_start)`, backfilling existing rows to the active/default policy without altering `current_amount` or `held_amount`.

## 7. Global PostgreSQL Lock Hierarchy, Limitations & Retry Boundaries **[REVISED in Phase 3B.1 & 3B.2]**

### 7.1 Global Lock-Order Matrix
| Lock Rank | Table | `reserveTicket()` | `CommitTicketPhase1` | `finalizePhase3()` | `executeTerminalFencing()` | `applyEntry()` + `onBeforePgCommit` | `applySnapshotCatchUp()` |
|---|---|---|---|---|---|---|---|
| **Rank 0** | `witness_raft_state` | — | — | — | — | `FOR UPDATE` | `FOR UPDATE` |
| **Rank 1** | `witness_epochs`, `witness_policies` | `FOR SHARE` | `FOR SHARE` | `FOR UPDATE NOWAIT` | `FOR UPDATE NOWAIT` | `FOR UPDATE NOWAIT` | `INSERT ... ON CONFLICT` |
| **Rank 2** | `witness_tickets` | `INSERT` | `FOR UPDATE NOWAIT` | `FOR UPDATE NOWAIT` | `FOR UPDATE NOWAIT` | `FOR UPDATE NOWAIT` | — |
| **Rank 3** | `witness_signing_outbox` | — | `INSERT` | `FOR UPDATE NOWAIT` | `FOR UPDATE NOWAIT` | `FOR UPDATE NOWAIT` | — |
| **Rank 4** | `witness_accumulators` | `FOR UPDATE` | — | `FOR UPDATE` | `FOR UPDATE` | `FOR UPDATE` | `FOR UPDATE` |
| **Rank 5** | `witness_consensus_log`, `witness_receipts`, `witness_audit_log` | `INSERT` | — | `INSERT` | `INSERT` | `INSERT` | — |

### 7.2 Resolved SQL Lock-Order Correction & Limitations **[REVISED in Phase 3B.3 & 3B.4]**
- **[Existing inversion identified]** `reserveTicket()` (`src/witness/grpc-service.ts:1078-1193`) currently executes Rank 1 (`witness_epochs`) -> **Rank 4 (`witness_accumulators` `FOR UPDATE`)** -> **Rank 2 (`INSERT INTO witness_tickets`)**.
- **[New proposal requiring owner approval — Option 1: Exact SQL Order Correction in `reserveTicket()`]:**
  Reorder `reserveTicket()` inside its `SERIALIZABLE` transaction so Rank 2 precedes Rank 4:
  1. **Rank 1:** `witness_epochs` (`FOR SHARE`) & `witness_policies` (`FOR SHARE`).
  2. **Rank 2:** `INSERT INTO witness_tickets (...)` (initial `state = 'RESERVED'`). On `BUDGET_CAPACITY_EXCEEDED` at Rank 4, `ROLLBACK` rolls back the `witness_tickets` insert atomically (preserving reservation atomicity and `uq_witness_auth_id` idempotency).
  3. **Rank 4:** Lock `witness_accumulators` rows sorted lexicographically by `${clusterId}:${policyId}:${windowType}:${windowStart}` (`FOR UPDATE`), check `cur + held + req <= max`, `UPDATE held_amount`.
  With this correction, **every** transaction (`reserveTicket`, `CommitTicketPhase1`, `finalizePhase3`, `executeTerminalFencing`, `applyEntry` + `onBeforePgCommit`, `applySnapshotCatchUp`) acquires locks in strictly ascending rank order `0 -> 1 -> 2 -> 3 -> 4 -> 5`.
- **Additional lock-safety requirements (table ordering alone is NOT sufficient):**
  1. **Multi-row ordering within Rank 4:** Always sort accumulator keys lexicographically before acquiring `FOR UPDATE`.
  2. **Upserts & FK locks:** `INSERT ... ON CONFLICT` and `witness_receipts` FK `REFERENCES witness_tickets(ticket_id)` require Rank 2 (`witness_tickets`) locked `FOR UPDATE NOWAIT` before Rank 5 inserts; use `NOWAIT` / `SET LOCAL lock_timeout = '2500ms'` (`55P03`) and `SERIALIZABLE` (`40001`) bounded retries (`executeWithRetry`, max 10 attempts).
  3. **Isolation:** `reserveTicket()`, `CommitTicketPhase1`, `executeTerminalFencing()`, and combined `applyEntry()` + `onBeforePgCommit` MUST use **`SERIALIZABLE`** isolation; pure consensus-only `applyEntry()` without ticket predicates may use `READ COMMITTED`.

### 7.3 PostgreSQL Retry, Receipt, Hold-Settlement & Recovery Concurrency **[REVISED in Phase 3B.2–3B.6]**
- **Before `etcd` commit:** `ReserveTicket` and `CommitTicketPhase1` may retry PG `40001`/`55P03` before KMS signing.
- **After `etcd` commit (`EtcdConsensusLogWriter.commitEntry()` succeeded):**
  1. **No False Rollback Assumption & Idempotent At-Most-Once Apply:** Acquiring `witness_raft_state FOR UPDATE` (`consensus-store.ts:550, 1074-1082`) and observing `proposalId` absent does NOT prove an earlier attempt rolled back. Both concurrent/retried attempts carry the exact same `CommittedConsensusEntry`:
     - **First winner:** Inserts `witness_consensus_log`, projects `witness_accumulators`, and runs `onBeforePgCommit` (see #2 and #3 below).
     - **Second / delayed / recovery attempt (`ALREADY_APPLIED`):** Observes `(epoch_id, proposal_id)` in `witness_consensus_log` with matching `appLogIndex` and `payloadHash`:
       - **Duplicate Receipt Verification vs Reconstruction (NEVER use `ON CONFLICT DO NOTHING`):**
         - **Ordinary Cached Receipt Replay:** Query `witness_receipts WHERE ticket_id = $1` inside the same transaction. Verify **all** immutable fields match (`ticket_id`, `authorization_id`, `epoch_id`, `sequence_number`, `binding_digest`, `signature`, `receipt_chain_hash`, `policy_id`, `policy_revision`, `debited_amount`, `committed_at_seconds`). If present and 100% matching -> return `ALREADY_APPLIED` + `CACHED_RECEIPT_REPLAY`. If any immutable field conflicts -> **fail closed (`RECEIPT_CONFLICT`)**.
         - **Receipt Reconstruction (only when `witness_consensus_log` exists but `witness_receipts` is absent) **[REVISED in Phase 3B.9]**:** Never return `CACHED_RECEIPT_REPLAY` without first reconstructing and persisting a verified receipt. Reconstruction is allowed **only** if ALL of the following pass:
           1. *Exact identity match:* `CommittedConsensusEntry`, `witness_tickets`, and `witness_signing_outbox` match on `ticket_id`, `authorization_id`, `epoch_id`, `sequence_number`, `binding_digest`, `policy_id`, `policy_revision`, `debited_amount`, and `committed_at_seconds`.
           2. *Canonical preimage:* Deterministically reconstructed preimage (`formatCanonicalPreimage`) matches `witness_signing_outbox.preimage`.
           3. *Historical signer-key validity & revocation:* Resolve `(witness_id, fencing_generation, committed_at_seconds)` against authoritative key metadata (`public_key_pem`, `valid_from_seconds`, `retired_at_seconds`, `revoked_at_seconds`, `revocation_reason`, `invalidate_earlier_signatures`) — never rely on current key status alone:
              - Normal retirement after signing (`valid_from <= committed_at < retired_at`, not compromised): **valid** if Ed25519 signature verifies.
              - Revoked effective before/at signing (`revoked_at <= committed_at`): **fail closed (`HISTORICAL_SIGNER_KEY_REVOKED`)**.
              - Key compromise with retroactive invalidation (`KEY_COMPROMISE` + `invalidate_earlier_signatures`): **fail closed (`HISTORICAL_SIGNER_KEY_COMPROMISED`)**.
              - Missing/unverifiable validity or revocation timeline: **fail closed (`HISTORICAL_SIGNER_KEY_UNAVAILABLE`)**.
           4. *Gap-aware historical chain verification:* Do **not** assume `sequence_number - 1` or `sequence_number + 1` exists:
              - Locate the nearest durable predecessor receipt (`sequence_number < targetSeq ORDER BY DESC LIMIT 1`) or epoch genesis (`EPOCH_INITIALIZE` / `EPOCH_ADVANCE`). Verify every intermediate `s` between predecessor and `targetSeq` has a durable `witness_sequence_gaps` record (`schema.sql:180-190`); if any intermediate `s` is missing from both `witness_receipts` and `witness_sequence_gaps` (or unavailable due to compaction/retention without durable gap/archive proof) -> **fail closed (`HISTORICAL_GAP_UNACCOUNTED` / `HISTORICAL_CHAIN_EVIDENCE_MISSING`)**.
              - Reconstruct canonical `receipt_json` and compute `reconstructedChainHash = SHA256("${predecessorChainHash}:${receiptJson}")`.
              - Locate the nearest durable successor receipt (`sequence_number > targetSeq ORDER BY ASC LIMIT 1`): verify any intermediate `s` is in `witness_sequence_gaps`, and forward-verify `SHA256("${reconstructedChainHash}:${nextReceiptJson}") === nextReceipt.receipt_chain_hash` (or if `targetSeq` is the latest receipt, verify `reconstructedChainHash === witness_epochs.chain_head_hash`). On mismatch -> **fail closed (`RECEIPT_CHAIN_HASH_MISMATCH`)**.
           5. *Idempotent insert + read-back:* Plain `INSERT INTO witness_receipts` followed by exact read-back `SELECT` verification; any failure -> **fail closed (`RECEIPT_RECONSTRUCTION_FAILED`)**.
  2. **Atomic, Guarded Hold Settlement (`onBeforePgCommit`):**
     - Lock `witness_tickets` (`FOR UPDATE NOWAIT`), `witness_signing_outbox` (`FOR UPDATE NOWAIT`), and sorted `witness_accumulators` (`FOR UPDATE`).
     - Verify `witness_tickets` (`ticket_id`, `authorization_id`, `epoch_id`, `binding_digest`, `policy_id`, `policy_revision`) and `witness_signing_outbox` (`fencing_generation === expectedGen`, `status IN ('PENDING', 'SIGNING')`).
     - Execute `UPDATE witness_accumulators SET held_amount = held_amount - $req, current_amount = $cumulativeSpent WHERE window_id = $id AND held_amount >= $req` (preventing negative `held_amount` and preventing releasing another ticket's hold). If `rowCount === 0` (`held_amount < req` or absent row) -> **fail closed (`HOLD_INSUFFICIENT_OR_ABSENT`)**.
     - If `witness_tickets.state` is already `RELEASED`, `FENCED`, or `EXPIRED` while `etcd` committed `TICKET_COMMIT` -> **fail closed (`TICKET_STATE_CONSENSUS_CONFLICT`)** (operator reconciliation required).
  3. **Narrow `RESERVED` Recovery Exception:** `onBeforePgCommit` may settle a ticket in `RESERVED` state **only** if full cryptographic & identity evidence is present (`CommittedConsensusEntry` / outbox carries verified `signatureHex`, `canonicalPreimage`, `fencingGeneration`, `proposalId`, and `witness_tickets` matches `(authorization_id, epoch_id, binding_digest)` with `held_amount >= req`). Otherwise **fail closed (`RESERVED_RECOVERY_EVIDENCE_MISSING`)** — never settle `held_amount` or manufacture a receipt.
  4. **Recovery Mutex Ownership, Transaction Boundary & Epoch-Aware Monotonicity **[REVISED in Phase 3B.7 & 3B.8]**:**
     - **Non-Reentrant Mutex Contract:** `PostgresConsensusStore.withMutex()` (`consensus-store.ts:428-440`) is **non-reentrant**. Public `applyEntry()` and public `recover()` acquire `withMutex()` once at the outer boundary and delegate to private `applyEntryInternal()` and private `recoverInternal()` (which assume the mutex is already held and never call `withMutex()`).
     - **Duplicate-Apply Transaction Boundary (`applyEntryInternal()` -> `recoverInternal()`):**
       1. `applyEntryInternal()` completes all durable duplicate/receipt checks inside its open PG transaction (`client`), then **COMMITs (or ROLLBACKs) that PG transaction and releases `client` back to the pool (`client.release()`) BEFORE calling `recoverInternal()`**.
       2. `recoverInternal()` MUST NEVER be called while `applyEntryInternal()`'s PG transaction is still open or holding `witness_raft_state FOR UPDATE` (preventing indefinite lock wait or pool-starvation deadlock).
       3. While `recoverInternal()` opens its own clean PG connection/transaction, the outer `withMutex()` remains held without being re-acquired.
       4. On connection loss or rollback failure during duplicate detection, `applyEntryInternal()` performs best-effort `ROLLBACK` + `client.release()`, propagates the error (never mutating `authoritativeState`), and `withMutex()` releases in `finally`.
     - **Lock Acquisition & Release Order:** `withMutex()` (outer in-process) -> PG `BEGIN` -> `witness_raft_state FOR UPDATE` -> `witness_consensus_log` / `onBeforePgCommit` -> `COMMIT`/`ROLLBACK` -> `client.release()` -> (optional `recoverInternal()` on fresh PG tx) -> `withMutex()` `finally { release(); }`.
     - **Epoch-Aware `authoritativeState` Monotonicity (never compare `epochHeight` alone):**
       - If `current.epochState === "INITIAL"` or `current.epochId === ""`: accept `candidate`.
       - If `candidate.epochId === current.epochId`: require `candidate.epochHeight === current.epochHeight`; accept only if `candidate.lastAppliedAppIndex > current.lastAppliedAppIndex` (equal -> no-op; older -> reject/ignore stale recovery).
       - If `candidate.epochId !== current.epochId`:
         - `candidate.epochHeight <= current.epochHeight`: **reject** (`CONFLICTING_EPOCH_AT_SAME_HEIGHT` if equal, or ignore stale older epoch).
         - `candidate.epochHeight > current.epochHeight`: accept **only** after verifying contiguous `EPOCH_ADVANCE` predecessor lineage in `witness_consensus_log` from `current.epochId` to `candidate.epochId`; otherwise **reject (`UNVERIFIED_EPOCH_LINEAGE`)**.
  5. **PROHIBITED:** Never repeat KMS signing, never allocate another `appLogIndex`, and never generate another `proposalId` after `etcd` commitment.

---

## 8. Startup & Outbox Recovery Sequence (`etcd-consensus` Mode)

1. **[Existing]** Initialize PostgreSQL pool and `EtcdClientAdapter`.
2. **[Previously owner-approved design decision]** Run `consensusRecoveryCheck()` (`CrossStoreRecoveryCoordinator.recoverAndVerify()`) **BEFORE** `startupOutboxReconciliationSweep()` (`src/witness/grpc-server.ts:333-341` must be inverted when `consensusRecoveryCheck` is provided).
3. **[Previously owner-approved design decision]** Replay `ETCD_AHEAD_RECOVERABLE` entries (and/or `v2` snapshot catch-up) into PG and finalize committed tickets (`COMMITTED`, `COMPLETED`, `witness_receipts`, `held_amount` settled).
4. **[New proposal requiring owner approval]** Run `startupOutboxReconciliationSweep()` with consensus-aware check: for any remaining expired `PENDING`/`SIGNING` row, check `witness_consensus_log` (`proposal_id`) and probe `etcd` (`recoverAmbiguousTxn`):
   - `CONFIRMED_COMMITTED` -> replay & finalize (never fence).
   - `INDETERMINATE` -> leave quarantined / fail closed (never fence).
   - `CONFIRMED_FAILED` -> `executeTerminalFencing()`.
5. **[Existing]** Start periodic `sweepExpiredOutboxLeases()` (using the exact same consensus-aware check) and `RevocationFreshnessWorker.start()`.
6. **[Existing]** Set `startupReconciliationComplete = true`, bind gRPC listener, and report `/readyz` `200` only after all checks pass.

---

## 9. Lease & Fencing Protocol

- **[Previously owner-approved design decision]** Increase `OUTBOX_LEASE_TTL_SECONDS` in `etcd-consensus` mode to `>= 30s` (above KMS `8s` + `etcd` `5s` + `recoverAmbiguousTxn` `5s` + PG commit).
- **[Previously owner-approved design decision]** Three ownership gates using `fencing_generation`:
  1. Before KMS signing (`witness_signing_outbox.fencing_generation`).
  2. Conditional lease renewal after KMS signing and **before** `EtcdConsensusLogWriter.commitEntry()` (`WHERE fencing_generation = $signedGen`); 0 rows -> `StaleWorkerFencedError`.
  3. Inside PG finalization (`WHERE fencing_generation = $signedGen` or `proposal_id` idempotency).
- **[Previously owner-approved design decision]** An expired worker cannot fence another worker's proposal because `executeTerminalFencing()` checks `fencing_generation = $expectedGeneration` AND consensus-aware sweep never fences `CONFIRMED_COMMITTED` or `INDETERMINATE` outcomes.

---

## 10. Migration, Cutover & Rollback Protocol **[REVISED in Phase 3B.1]**

1. **[Previously owner-approved design decision]** **Zero dual writers:** Never run `pg-only` and `etcd-consensus` replicas against the same `clusterId`/`epochId`.
2. **Pre-cutover sequence:**
   - Quiesce traffic and stop all `pg-only` replicas; drain/fence all `COMMITTING_SIGNING_PENDING` outbox rows (verify 0 `PENDING`/`SIGNING` rows) and resolve/expire active `RESERVED` holds.
   - Validate `witness_tickets`, `witness_receipts`, and `witness_accumulators` consistency, and seed authoritative `witness_policies` / `PolicyRecord`s.
   - Run cutover backfill tool: construct baseline `ApplicationState` (including `policies` with authoritative `maxLimit`s and `budgetAccumulators` from `witness_accumulators`), publish baseline `formatVersion: 2` `COMMITTED` snapshot, and write initial `cursor-anchor` (`Create == 0`) to `etcd`.
   - Start replicas with `consensusMode: "etcd-consensus"` and verify `/readyz` transitions to `200` (`CONSISTENT`).
3. **Failure before vs after the first `etcd` commit:**
   - **Failure BEFORE first `etcd` commit (anchor not yet written):** Safe to abort cutover, clean up staged baseline snapshot, and restart in `pg-only` mode.
   - **Failure AFTER first `etcd` commit:** `etcd` now holds authoritative consensus state; complete cutover forward using `CrossStoreRecoveryCoordinator` rather than reverting to `pg-only`.
4. **Abort conditions:** Non-zero `PENDING`/`SIGNING` outbox rows, existing `cursor-anchor` in `etcd`, `ACCUMULATOR_DIVERGENCE`, `MISSING_AUTHORITATIVE_MAX_LIMIT`, or `LEGACY_SNAPSHOT_MISSING_ACCUMULATORS`.
5. **Rollback Prohibition (`etcd-consensus` -> `pg-only`):** **[New proposal requiring owner approval]**
   - A one-time `CONSISTENT` check is **NOT** sufficient to authorize rolling back to `pg-only` once `etcd-consensus` has committed entries, because `pg-only` does not advance `etcd` `cursor-anchor` or `witness_consensus_log` (creating immediate split-brain/divergence if any replica or backup still references `etcd`).
   - **Therefore, returning to `pg-only` after the first `etcd` commit is PROHIBITED without a separate, explicit reverse-migration procedure** (full cluster stop, explicit `etcd` cluster/anchor retirement, and PG-only state re-baselining).

---

## 11. Observability Requirements

- **[New proposal requiring owner approval]** Expose Prometheus metrics & structured logs for:
  - `web3user_witness_consensus_recovery_status{status=...}` and `startup_recovery_duration_ms`
  - `web3user_witness_etcd_cas_conflicts_total`, `cas_exhausted_total`, `ambiguous_txn_total{outcome=...}`
  - `web3user_witness_accumulator_divergence_total`, `hold_conflict_total`, `missing_max_limit_total`
  - `web3user_witness_outbox_fenced_total{reason=...}`, `indeterminate_quarantined_total`
- **Readiness (`/readyz`):** Must return HTTP `503` for `ETCD_UNAVAILABLE`, `CAS` recovery failure, `ANCHOR_MISSING`/`ANCHOR_MISMATCH`, `v1` snapshot rejection, `ACCUMULATOR_DIVERGENCE`, `MISSING_AUTHORITATIVE_MAX_LIMIT`, `ACCUMULATOR_HOLD_CONFLICT`, `COMPACTION_BLOCKED`, `PG_AHEAD_DIVERGED`, or `OPERATOR_RECONCILIATION_REQUIRED`.

---

## 12. Test & Acceptance Matrix

| Test Category | Infrastructure | Required Coverage |
|---|---|---|
| Unit tests | In-memory / mocked | `ConsensusCoordinator` CAS retry (max 3) & `CONFIRMED_FAILED` vs `INDETERMINATE` evidence; `PolicyRecord` `definitionJson` `maxLimit` resolution; `StaleWorkerFencedError` on failed conditional lease renewal; canonical `${clusterId}:${policyId}:${windowType}:${windowStart}` accumulator isolation |
| Real PostgreSQL integration *(design-level target, not yet executed)* | Local PG 16 + `InMemoryEtcdAdapter` | Single-tx `SERIALIZABLE` `applyEntry` + `onBeforePgCommit`: consensus log present + receipt present & matching; consensus log present + receipt absent with valid gap-aware historical cryptographic reconstruction (including `witness_sequence_gaps` predecessor/successor gaps, after later receipts advance `chain_head_hash`, and across normal key rotation/retirement) vs unaccounted sequence gap (`HISTORICAL_GAP_UNACCOUNTED`), pre-signing revocation (`HISTORICAL_SIGNER_KEY_REVOKED`), compromise revocation (`HISTORICAL_SIGNER_KEY_COMPROMISED`), missing historical key metadata (`HISTORICAL_SIGNER_KEY_UNAVAILABLE`), invalid signature, `RECEIPT_CHAIN_HASH_MISMATCH`, or missing historical chain evidence; consensus log present + conflicting receipt (`RECEIPT_CONFLICT`); duplicate settlement protection; missing/insufficient hold (`HOLD_INSUFFICIENT_OR_ABSENT`); `RESERVED` ticket with valid vs missing recovery evidence; duplicate apply followed by `recoverInternal()` strictly after PG tx release + no open-tx lock wait + connection loss during duplicate detection + concurrent `recover()` and `applyEntry()`; recovery result from older epoch, valid epoch transition with reset app index, and same-height conflicting epoch; two concurrent PG `applyEntry` attempts + original delayed before `witness_raft_state` lock; PG `40001`/`55P03` retry reusing identical entry; sorted Rank 4 accumulator locking; `POLICY_UPDATE` <-> `ReserveTicket` serialization; inverted startup order; `INDETERMINATE` never fenced |
| Real `etcd` v3.5.18 integration *(design-level target, not yet executed)* | Live local `etcd` v3.5.18 + PG 16 | Atomic `txn()` + `anchorKv.modRevision`; delayed original `txn()` & delayed bootstrap `txn()` (`expectedMod === 0n`) fenced by atomic `else()` fence `txn()`; anchor identity mismatch (`clusterId`/`epochId`/missing `EPOCH_ADVANCE` lineage), unexpected higher-height epoch during fencing, & anchor deletion/recreation (`createRevision` change) retaining `INDETERMINATE`; real CAS conflict across concurrent `ConsensusCoordinator` instances; `compact()` + `getRange()` + `v2` snapshot catch-up; `recoverAmbiguousTxn()` |
| Crash-injection & multi-replica | Child processes / fault hooks + PG 16 + `etcd` | Crash after KMS sign, after `etcd` commit before PG commit, after PG commit before ACK; 2+ replicas racing `CommitTicket` |
| Staging DR drills (`BLK-06`/`07`/`08`) | Staging cluster | Full `pg-only` -> `etcd-consensus` cutover, `etcd` node loss, PG PITR rollback detection (`OPERATOR_RECONCILIATION_REQUIRED`), rollback |

---

## 13. Ordered Implementation Phases
- **Phase 3B.1:** Server-side `PolicyRecord.definitionJson` `maxLimit` schema & resolution (`state-machine.ts`, `grpc-service.ts` `reserveTicket` normalization).
- **Phase 3B.2:** `ConsensusCoordinator` implementation (`src/witness/consensus-coordinator.ts`) + `onBeforePgCommit` hook on `PostgresConsensusStore.applyEntry()`.
- **Phase 3B.3:** `GrpcWitnessServiceImpl` opt-in `etcd-consensus` commit path + conditional lease renewal + consensus-aware outbox sweeper + inverted startup order in `grpc-server.ts`.
- **Phase 3B.4:** `WitnessDaemon` opt-in `consensusMode: "etcd-consensus"` wiring (`"pg-only"` default preserved) + live `etcd` v3.5.18 & multi-replica tests.
- **Phase 3C:** Pre-cutover backfill CLI + staging DR drills (`BLK-06`/`07`/`08`).

---

## 14. Open Owner Decisions **[REVISED in Phase 3B.2]**
1. **Mid-window policy `maxLimit` decrease:** Reject via `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD` or defer until next `window_start` rollover?
2. **`createdAtSeconds` clock source:** Switch `SnapshotManager.createAndPublishSnapshot()` from host `Date.now()` to PostgreSQL `clock_timestamp()` and include it in `SerializedSnapshotManifest`?
3. **`pg-only` `ReserveTicket` hardening:** Update `pg-only` `ReserveTicket` to also require `witness_policies` (breaking legacy `max_cumulative_amount` callers), or scope `witness_policies` enforcement to `etcd-consensus` mode + opt-in flag?

---

## 15. Explicit Production-Readiness Blockers & Final Verdict **[REVISED in Phase 3B.3]**
1. `ConsensusCoordinator` is not yet implemented; `EtcdConsensusLogWriter` has zero production callers.
2. `EtcdClientAdapter.recoverAmbiguousTxn()` (`etcd-client-adapter.ts:700-712`) relies on a client-side deadline heuristic; server-side linearizable `etcd` fencing `txn()` (Section 5.1) must be implemented before `CONFIRMED_FAILED` can be declared.
3. `GrpcWitnessServiceImpl.reserveTicket()` (`grpc-service.ts:1131-1143`) still trusts `req.budget_windows[0].max_cumulative_amount` and acquires Rank 4 (`witness_accumulators`) before Rank 2 (`witness_tickets` `INSERT`).
4. `witness_accumulators` schema (`schema.sql:66-75`) lacks `cluster_id` and `policy_id` for multi-policy isolation (Section 6.2).
5. `grpc-server.ts:333-335` still runs `startupOutboxReconciliationSweep()` before `consensusRecoveryCheck()`.
6. Live `etcd` v3.5.18 integration tests and staging DR drills (`BLK-06`/`07`/`08`) have not been executed.

**Final Design Verdict (Phase 3B.9):** **`PHASE 3B DESIGN APPROVED FOR OWNER AUTHORIZATION REVIEW — IMPLEMENTATION NOT YET AUTHORIZED`** (Strictly design-only; no implementation or design-level tests have been executed; Phase 3B implementation requires explicit owner authorization, resolution of Section 14 open decisions, and live `etcd` v3.5.18 verification).
