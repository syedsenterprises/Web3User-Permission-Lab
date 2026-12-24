# Web3User Permission Lab — BLK-05 Phase 3B-2E Implementation Report

**Phase:** BLK-05 Phase 3B-2E — Startup Recovery, Daemon Wiring, and Consensus-Aware Outbox Reconciliation  
**Status:** COMPLETE (verified against disposable PostgreSQL 16.15 databases and `InMemoryEtcdAdapter`)  
**Default Mode Preserved:** `consensusMode: "pg-only"` (`WITNESS_CONSENSUS_MODE` defaults to `"pg-only"`)

---

## 1. Summary of Changes

### 1.1 `ConsensusCoordinator.inspectOrFencePendingTicketProposal()` (`src/witness/consensus-coordinator.ts`)
- Added `inspectOrFencePendingTicketProposal({ epochId, ticketId, allocatedSeq })` returning `"CONFIRMED_COMMITTED" | "CONFIRMED_FAILED" | "INDETERMINATE"`.
- Derives the exact deterministic `proposalId` (`"TICKET_COMMIT"`, `${ticketId}:${epochId}:${allocatedSeq}`) matching `commitTicket()`.
- Performs linearizable `etcd.get(anchorPath, { serializable: false })` and `etcd.getRange(epochPrefix)` to check whether the proposal already committed.
- If absent, executes an atomic server-side etcd transaction:
  - `if(anchor.Mod == observedAnchorMod && fenceKey.Create == 0)`
  - `then(put fenceKey)` → returns `"CONFIRMED_FAILED"`
  - `else(get fenceKey)` → returns `"CONFIRMED_FAILED"` if `fenceKey` is already present, else `"INDETERMINATE"`.
- On any etcd transport/timeout error, fails safe by returning `"INDETERMINATE"`.

### 1.2 Consensus-Aware Sweepers & `deferActiveLeaseSuccessorFencing` Guard (`src/witness/grpc-service.ts`)
- **Phase 3B-2D Audit Finding 2 (`deferActiveLeaseSuccessorFencing` bypass):**
  - `GrpcWitnessServiceImpl` constructor now rejects `deferActiveLeaseSuccessorFencing: true` when `consensusMode === "etcd-consensus"`.
  - Both the `resumeState` construction/resumption path in `commitTicket()` and the `PredecessorActiveLeaseError` deferral catch path are explicitly guarded with `this.consensusMode === "pg-only"`.
- **Phase 3B-2D Audit Finding 1 (Consensus-aware sweepers):**
  - Added `reconcileOrFenceOutboxRow(row, reason, source)` used by both `startupOutboxReconciliationSweep()` and `sweepExpiredOutboxLeases()`.
  - In `etcd-consensus` mode, expired outbox rows are inspected via `ConsensusCoordinator.inspectOrFencePendingTicketProposal(...)`:
    - `CONFIRMED_COMMITTED` or `INDETERMINATE` (or inspection error): **never** terminally fenced and **never** releases `held_amount`.
    - `CONFIRMED_FAILED` (fence key durably written in etcd): calls `executeTerminalFencing(...)`.
  - In `pg-only` mode, existing behavior is preserved unchanged.

### 1.3 Startup Ordering & Readiness (`src/witness/grpc-server.ts`)
- Extended `GrpcServerOptions` with `consensusMode?: "pg-only" | "etcd-consensus"` and `etcdHealthCheck?: () => Promise<boolean>`, and `ServerHealthStatus` with `etcdAvailable?: boolean`.
- In `startGrpcWitnessServer()`:
  - When `consensusMode === "etcd-consensus"`, `consensusRecoveryCheck` is **required** and executes **strictly before** `startupOutboxReconciliationSweep()`.
  - Fails closed before binding the gRPC listener if `consensusRecoveryCheck` is missing or returns `{ ready: false }`.
  - In `pg-only` mode, existing startup ordering and etcd independence are preserved.
- In `checkHealth()` and `/readyz`:
  - When `etcdHealthCheck` is configured, it is bounded by `healthCheckTimeoutMs` (default 1500ms), factored into `ready`, and surfaced as `etcdAvailable` on `/readyz`.

### 1.4 Witness Daemon Opt-In Wiring (`src/witness/daemon.ts`)
- Extended `WitnessDaemonConfig` and `loadWitnessDaemonConfigFromEnv()` with:
  - `consensusMode` (`WITNESS_CONSENSUS_MODE`, default `"pg-only"`)
  - `clusterId` (`WITNESS_CLUSTER_ID`, default `"default-cluster"`)
  - `epochId` (`WITNESS_EPOCH_ID`, default `"epoch-1"`)
  - `etcdEndpoints` (`WITNESS_ETCD_ENDPOINTS`, required when `consensusMode === "etcd-consensus"`)
  - `etcdConsensusLeaseTtlSeconds` (`WITNESS_ETCD_CONSENSUS_LEASE_TTL_SECONDS`, default `30`, clamped `>= 30`)
- Preserved all Stage 5I.67 defaults (`healthPort=undefined`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `drainGraceMs=2000`, `healthCheckTimeoutMs=1500`, `consensusMode="pg-only"`).
- When `consensusMode === "etcd-consensus"`, `startWitnessDaemon()` constructs a single `IEtcdClientAdapter` (injectable via `deps?.createEtcdClient`), `PostgresConsensusStore`, `EtcdConsensusLogWriter`, `ConsensusCoordinator`, and `CrossStoreRecoveryCoordinator`, injects them into `GrpcWitnessServiceImpl` and `startGrpcWitnessServer()`, and closes owned `consensusStore` and `etcdClient` on `shutdown()` and startup failure.

---

## 2. Modified & Added Files

- `src/witness/consensus-coordinator.ts`
- `src/witness/grpc-service.ts`
- `src/witness/grpc-server.ts`
- `src/witness/daemon.ts`
- `test/witness/phase-3b2e-startup-daemon.test.ts` (new)
- `docs/reports/BLK-05-PHASE-3B-2E-IMPLEMENTATION-REPORT.md` (new)

---

## 3. Verification Results

- `npx tsc --noEmit`: **PASS** (exit code 0)
- `npm run build`: **PASS** (exit code 0)
- `git diff --check -- src/witness/ test/witness/`: **PASS** (exit code 0)
- Vitest regression suite (`NO_PROXY=127.0.0.1,localhost`): **12 test files passed, 99/99 tests passed**
  - `test/witness/phase-3b2e-startup-daemon.test.ts` (6 tests)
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

## 4. Scope Boundaries & Notes

- All `etcd` tests in `phase-3b2e-startup-daemon.test.ts` ran against `InMemoryEtcdAdapter` and disposable PostgreSQL 16.15 databases; live `etcd v3.5.18` cluster integration (Phase 3C) was **not** executed in this phase.
- `consensusMode: "pg-only"` remains the default; no production configuration, Git history, or infrastructure was modified.
