# Web3User Permission Lab — BLK-05 Phase 3B-2E Hardening Report

**Phase:** BLK-05 Phase 3B-2E Hardening  
**Status:** Implementation & Verification Complete (submitted for independent read-only audit)  
**Default Mode Preserved:** `consensusMode: "pg-only"`

---

## 1. Exact Files Changed / Added

- `src/witness/consensus-coordinator.ts` (modified)
- `src/witness/grpc-service.ts` (modified)
- `src/witness/daemon.ts` (modified)
- `test/witness/phase-3b2e-startup-daemon.test.ts` (modified)
- `docs/reports/BLK-05-PHASE-3B-2E-HARDENING-REPORT.md` (new)

---

## 2. Audit Findings & Resolutions

### Finding 1 (MEDIUM) — Proposal & fencing tombstone validation in `ConsensusCoordinator.inspectOrFencePendingTicketProposal()`
- **Resolution (`src/witness/consensus-coordinator.ts`):**
  - Committed log-entry lookup now validates `clusterId === this.clusterId`, `epochId === params.epochId`, `proposalId === proposalId`, `commandType === "TICKET_COMMIT"`, non-empty `appLogIndex` and `payloadHash`, and `payload.ticketId === params.ticketId` (and `payload.epochId` if present). A matched `proposalId` with malformed or mismatched identity fails closed as `"INDETERMINATE"`.
  - Existing fencing tombstone inspection (`fenceKv` in `else`) now parses JSON and validates `clusterId`, `epochId`, `proposalId`, `ticketId`, and `allocatedSeq` (when present) before returning `"CONFIRMED_FAILED"`. Malformed or mismatched tombstones fail closed as `"INDETERMINATE"`.
  - Preserved linearizable reads (`serializable: false`) and the atomic compare `anchor.Mod == observedAnchorMod && fenceKey.Create == 0`.

### Finding 2 (MEDIUM) — Runtime `CONFIRMED_COMMITTED` catch-up & inspection error telemetry
- **Resolution (`src/witness/consensus-coordinator.ts`, `src/witness/grpc-service.ts`):**
  - Added `ConsensusCoordinator.reconcileCommittedEpoch(epochId)` serialized under `this.withMutex(...)`, replaying committed etcd log entries for `epochId` into PostgreSQL via the single `PostgresConsensusStore` projection path (`applyToPostgresWithRetry`).
  - Updated `GrpcWitnessServiceImpl.reconcileOrFenceOutboxRow()` so:
    - On `"CONFIRMED_COMMITTED"`, it invokes `reconcileCommittedEpoch(row.epoch_id)` and never fences or releases `held_amount` (catching and logging any catch-up failure while preserving outbox state and `held_amount`).
    - On `"INDETERMINATE"` or unexpected inspection exceptions, it increments `metricsSweeperFailed` (`sweeper.failed`), emits structured JSON `console.error` telemetry (without secrets or payload contents), and fails closed without fencing or releasing `held_amount`.

### Finding 3 (LOW) — Empty `WITNESS_CLUSTER_ID`/`WITNESS_EPOCH_ID` & injected dependency ownership (`src/witness/daemon.ts`)
- **Resolution (4A):** `loadWitnessDaemonConfigFromEnv()` now rejects explicitly set empty/whitespace `WITNESS_CLUSTER_ID` and `WITNESS_EPOCH_ID`; `startWitnessDaemon()` also rejects empty `config.clusterId` or `config.epochId`.
- **Resolution (4B):** Added `pool`, `ownsPool`, `etcdClient`, and `ownsEtcdClient` to `StartWitnessDaemonDeps`. Externally passed `deps.pool` and `deps.etcdClient` default to `ownsPool = false` / `ownsEtcdClient = false` and are not closed on `shutdown()` or startup failure unless ownership is explicitly transferred (`ownsPool: true` / `ownsEtcdClient: true`). Factory hooks (`createPool`, `createEtcdClient`) preserve ownership transfer (`true` by default) for backwards compatibility.

### Finding 4 (LOW) — Prior-epoch unfinalized outbox rows at startup (`src/witness/daemon.ts`)
- **Resolution (4C):** `consensusRecoveryCheck` in `startWitnessDaemon()` now queries `SELECT DISTINCT epoch_id FROM witness_signing_outbox WHERE status IN ('PENDING', 'SIGNING') ORDER BY epoch_id ASC` and runs `consensusCoordinator.reconcileCommittedEpoch(otherEpochId)` for any prior epoch before running `CrossStoreRecoveryCoordinator.recoverAndVerify({ clusterId, epochId })` for the active epoch.

---

## 3. Verification Results

- `npx tsc --noEmit`: **PASS** (exit code `0`)
- `npm run build`: **PASS** (exit code `0`)
- `git diff --check -- src/witness/ test/witness/`: **PASS** (exit code `0`)
- Vitest regression suite (`NO_PROXY=127.0.0.1,localhost`): **12 test files passed, 102/102 tests passed, 0 skipped**:
  - `test/witness/phase-3b2e-startup-daemon.test.ts` (9 test blocks covering scenarios 1–30, including valid/malformed/mismatched tombstones, mismatched log entries, concurrent commit & anchor-advancement races, repeated idempotent sweeps, runtime `CONFIRMED_COMMITTED` catch-up & failure preservation, inspection error telemetry, empty cluster/epoch env rejection, external dependency ownership, and prior-epoch pending-row recovery)
  - `test/witness/phase-3b2d-grpc-consensus.test.ts` (2 tests)
  - `test/witness/consensus-coordinator.test.ts` (2 tests)
  - `test/witness/phase-3b2b-consensus-hooks.test.ts` (2 tests)
  - `test/witness/consensus-store.test.ts` (25 tests)
  - `test/witness/cross-store-recovery-blk05.test.ts` (13 tests)
  - `test/witness/snapshot-manager.test.ts` (13 tests)
  - `test/witness/phase-3b1-policy-migration.test.ts` (9 tests)
  - `test/witness/readiness-and-rpc-attempts-5i-49.test.ts` (3 tests)
  - `test/witness/observability-readiness-5i-54.test.ts` (2 tests)
  - `test/witness/revocation-worker.test.ts` (18 tests)
  - `test/witness/witness-daemon-5i-67.test.ts` (4 tests)

---

## 4. Environment, Limitations & Scope Confirmations

- **PostgreSQL:** Real disposable PostgreSQL `16.15` databases (`127.0.0.1:5432`).
- **etcd:** `InMemoryEtcdAdapter` simulation only (**no live `etcd v3.5.18` cluster validation** was performed).
- **Remaining limitation:** Runtime `reconcileCommittedEpoch()` projects `witness_consensus_log`, `witness_raft_state`, `witness_policies`, and `witness_accumulators` via `PostgresConsensusStore`; `witness_tickets`/`witness_signing_outbox` finalization remains driven by the `commitTicket()` `onBeforePgCommit` path (or client retry).
- **Phase 3C:** Not started.
- **Git / Production:** No Git commits, pushes, history mutations, migrations, or production configuration/infrastructure changes were performed.
