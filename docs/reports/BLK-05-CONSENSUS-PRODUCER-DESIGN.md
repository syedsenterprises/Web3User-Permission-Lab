# Web3User Permission Lab — BLK-05 Phase 4: Consensus Producer & Daemon Integration Design

**Date:** 2026-12-14  
**Status:** DESIGN FOR OWNER REVIEW (not implemented in Phase 2.2 per Phase 4 stop boundary)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  

---

## 1. Why Architectural Redesign Is Required Before Wiring `EtcdConsensusLogWriter`

Inspection of `GrpcWitnessServiceImpl.commitTicket()` (`src/witness/grpc-service.ts:1255+`) confirms that the current ticket commit path uses a 3-phase PostgreSQL outbox + KMS signing protocol:
1. Request validation, idempotency fingerprint check, `witness_receipts` replay check, and `witness_tickets` pre-check (`RESERVED` / `COMMITTING_SIGNING_PENDING`).
2. Phase 1 PostgreSQL transaction: allocate sequence / `witness_signing_outbox` lease + transition ticket to `COMMITTING_SIGNING_PENDING`.
3. Phase 2 KMS signing (`WitnessSigner.signReceipt()`).
4. Phase 3 PostgreSQL transaction: persist `COMMITTED` state, `witness_receipts`, and `witness_accumulators`, then return the signed receipt to the client.

`GrpcWitnessServiceImpl` does **not** use `PostgresConsensusStore.applyEntry()` or `EtcdConsensusLogWriter`. Casually calling `EtcdConsensusLogWriter.commitEntry()` inside `GrpcWitnessServiceImpl.commitTicket()` without a unified consensus coordinator would create a split-brain dual-writer path (outbox-driven PG state vs `witness_consensus_log` + `etcd` anchor).

---

## 2. Target Consensus Producer Call Graph & Invariant

**Required Invariant:** A successful client acknowledgement (`DECISION_ALLOW` + signed receipt) **MUST NOT** occur before PostgreSQL durable commit completes (`PostgresConsensusStore.applyEntry()` + receipt persistence).

```text
Client CommitTicket / EpochAdmin RPC
  │
  ▼
1. Request Validation & Authorization
   - PeerAuthorizer.assertRolePermission() / assertTicketOwnership()
   - Idempotency / bindingDigest / policy checks
  │
  ▼
2. Consensus Proposal Creation
   - Construct ConsensusProposal { clusterId, epochId, epochHeight, commandType, payload, proposalId, canonicalizationVersion }
   - Read current expectedPriorAnchorModRevision & next appLogIndex from ConsensusCoordinator
  │
  ▼
3. etcd Atomic Event-Plus-Anchor Transaction (EtcdConsensusLogWriter.commitEntry)
   - CAS: Create==0 (bootstrap) OR Mod==expectedPriorAnchorModRevision on /web3user/clusters/<clusterId>/cursor-anchor
   - AND Create==0 on /web3user/clusters/<clusterId>/epochs/<epochId>/log/<appLogIndex>
   - On timeout/unavailable: recoverAmbiguousTxn(logKey, logValue, ...)
   - On CAS conflict: refresh anchor & retry/reject without mutating PG
  │
  ▼
4. PostgreSQL Durable Apply (PostgresConsensusStore.applyEntry)
   - Single-writer FOR UPDATE lock on witness_raft_state
   - State-machine apply (ConsensusStateMachine.apply)
   - ACID commit to witness_consensus_log + witness_raft_state (+ witness_epochs)
   - [If PG fails after etcd commit: client gets retryable UNAVAILABLE; CrossStoreRecoveryCoordinator replays on recovery/retry]
  │
  ▼
5. Durable Receipt & Response Creation
   - KMS signing (WitnessSigner) & witness_receipts persistence (or deterministic receipt from committed state)
  │
  ▼
6. Client Acknowledgement
   - Return signed receipt ONLY after Step 4 (and Step 5) commit in PostgreSQL
```

---

## 3. Proposed Interfaces

1. **`ConsensusCoordinator` (new module, e.g., `src/witness/consensus-coordinator.ts`):**
   - Owns serialized `expectedPriorAnchorModRevision` and `nextAppLogIndex` cache (seeded/refreshed from `CrossStoreRecoveryCoordinator.recoverAndVerify()`).
   - `proposeAndApply<T extends ConsensusCommandType>(input): Promise<ConsensusCommitResult>`
     - Runs `EtcdConsensusLogWriter.commitEntry(...)` -> `PostgresConsensusStore.applyEntry(...)`.
     - Updates cached `anchorModRevision` and `nextAppLogIndex` only after both succeed; refreshes from `etcd` + `PG` on any conflict or ambiguous failure.
2. **Exact Future Daemon Integration Point (`src/witness/daemon.ts`):**
   - `WitnessDaemonConfig`: opt-in `consensusMode?: "pg-only" | "etcd-consensus"` (default `"pg-only"` to preserve `BLK-02` and production defaults) + `etcdEndpoints`, `etcdTls...`, `clusterId`, `epochId`.
   - `startWitnessDaemon()` (`src/witness/daemon.ts:225-238`): when `consensusMode === "etcd-consensus"`, instantiate `EtcdClientAdapter`, `PostgresConsensusStore`, and `CrossStoreRecoveryCoordinator`, and pass `consensusRecoveryCheck` into `startGrpcWitnessServer()` (`src/witness/grpc-server.ts:49, 334-341`).

---

## 4. Failure Handling & Migration Implications

- **Crash between Step 3 (`etcd` commit) and Step 4 (`PG` commit):** Client receives error/timeout (never a false ACK); on restart or retry, `CrossStoreRecoveryCoordinator.recoverAndVerify()` replays the `etcd` suffix into PostgreSQL before `/readyz` returns `200` and before gRPC `bindAsync()`.
- **Ambiguous `etcd` outcome:** `recoverAmbiguousTxn()` returns `INDETERMINATE` until the original deadline expires; caller fails closed without advancing PG.
- **Migration implications:** Existing `BLK-02` deployments (`witness_tickets` / `witness_signing_outbox` / `witness_receipts`) must either run in `"pg-only"` mode or adopt a coordinated migration bridging `witness_tickets` / `witness_receipts` with `PostgresConsensusStore` (`witness_consensus_log`), ensuring zero dual-write split-brain during rollout.
