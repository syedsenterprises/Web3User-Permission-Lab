# Web3User Permission Lab — BLK-05 Phase 2.1: Runtime Integration and Implementation Audit

**Date:** 2026-12-14  
**Mode:** READ-ONLY AUDIT (no source, test, schema, config, database, etcd, Docker, Kubernetes, or Git mutations)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## 1. Executive Verdict

**Verdict: `IMPLEMENTATION REQUIRES CORRECTION`**

While `src/witness/grpc-server.ts` cleanly implements the fail-closed `consensusRecoveryCheck` startup hook and `CrossStoreCursorVerifier` / `CrossStoreRecoveryCoordinator` correctly fail closed (`ready: false`) across all tested error states, the BLK-05 Phase 2 implementation cannot be marked integrated or complete for three reasons:
1. **Zero runtime integration:** `EtcdConsensusLogWriter` is an unreferenced standalone class with zero callers in `src/`. `WitnessDaemon` (`src/witness/daemon.ts`) never instantiates `EtcdClientAdapter`, `PostgresConsensusStore`, or `CrossStoreRecoveryCoordinator`, and never passes `consensusRecoveryCheck` to `startGrpcWitnessServer()`.
2. **Defects in `src/witness/cross-store-recovery.ts`:**
   - **`TICKET_COMMIT` hydration bug (P0):** `hydrateEntryPayload()` (`src/witness/cross-store-recovery.ts:183-189`) calls `BigInt(String(raw.sequenceNumber))`, but `TicketCommitPayload` (`src/witness/state-machine-types.ts:82-91`) has no `sequenceNumber` field (causing `SyntaxError`, `parseStoredLogRecord() -> null`, and `ANCHOR_MISMATCH` on every `TICKET_COMMIT` entry) and fails to rehydrate `budgetWindows[].cumulativeSpentAfter` as `bigint`.
   - **Cross-epoch `EPOCH_ADVANCE` verification bug (P1):** `CrossStoreCursorVerifier.verify()` (`src/witness/cross-store-recovery.ts:556, 626-667`) compares per-epoch `anchorAppIndex` directly against `pgAppIndex` without handling `anchor.epochId !== epochId` (causing false `PG_AHEAD_DIVERGED` or skipped log indices when `etcd` has advanced to a newer epoch).
   - **Snapshot catch-up gap in `CrossStoreRecoveryCoordinator` (P1):** When `checkSnapshotFallbackOrBlocked()` returns `ETCD_AHEAD_RECOVERABLE` via `coveringSnapshot` (`missingEntries === undefined`), `CrossStoreRecoveryCoordinator.recoverAndVerify()` (`src/witness/cross-store-recovery.ts:838-865`) calls `PostgresConsensusStore.recover()`, which only loads snapshots `<= L_c_persisted` (`src/witness/consensus-store.ts:816`) and never advances `witness_raft_state`, leaving `finalStatus === "ETCD_AHEAD_RECOVERABLE"` and `ready: false`.
3. **No real `etcd` v3.5.18 test coverage:** All 19 scenarios in `test/witness/cross-store-recovery-blk05.test.ts` use `InMemoryEtcdAdapter` rather than a live `etcd` v3.5.18 process.

---

## 2. Exact Producer Call Graph

**Status:** **NOT INTEGRATED**

`Select-String` across `src/witness/*.ts` confirms:
- `EtcdConsensusLogWriter` is defined at `src/witness/cross-store-recovery.ts:277-403` and has **zero** imports or call sites anywhere under `src/`.
- Its only callers are in `test/witness/cross-store-recovery-blk05.test.ts:300` (unit/integration test harness).

```text
Production runtime (GrpcWitnessServiceImpl / WitnessDaemon):
  startWitnessDaemon() [src/witness/daemon.ts:192-273]
    └─> new PostgresWitnessStore({ pool, epochId: "witness-bootstrap" }) [line 209]
    └─> new GrpcWitnessServiceImpl({ pool, signer, ... }) [line 216]
    └─> startGrpcWitnessServer({ serviceImpl, ... }) [line 225]
          └─> ReserveTicket / CommitTicket / ReleaseTicket RPCs -> PostgreSQL only (NO EtcdConsensusLogWriter)

Implemented but disconnected producer:
  EtcdConsensusLogWriter.commitEntry() [src/witness/cross-store-recovery.ts:287-402]
    ├─> computeCanonicalPayloadHash() [line 301]
    ├─> etcd.txn().if(...).and(...).then(logKey, anchorPath).commit() [lines 334-352]
    ├─> etcd.recoverAmbiguousTxn(logKey, logValue, ...) on EtcdTimeoutError/EtcdUnavailableError [lines 359-367]
    └─> etcd.get(anchorPath) -> returns anchorKv.modRevision [lines 374-397]
    (Never invoked by GrpcWitnessServiceImpl, WitnessDaemon, or PostgresConsensusStore;
     does NOT coordinate PostgreSQL persistence before client acknowledgement.)
```

---

## 3. Exact Daemon Startup Call Graph

**Status:** **GATE IMPLEMENTED IN `grpc-server.ts`, NOT WIRED IN `daemon.ts`**

```text
runWitnessDaemonCli() [src/witness/daemon.ts:275-294]
  └─> loadWitnessDaemonConfigFromEnv(env) [lines 81-181] (no etcd config parsed)
  └─> startWitnessDaemon(config, deps) [lines 192-273]
        ├─> new Pool(...) [line 198]
        ├─> new PostgresWitnessStore({ pool, epochId: "witness-bootstrap" }).initializeSchema() [lines 209-210]
        ├─> createWitnessSignerFromConfig(config.signerConfig) [line 214]
        ├─> new GrpcWitnessServiceImpl({ pool, signer, ... }) [lines 216-222]
        └─> startGrpcWitnessServer({ ..., /* consensusRecoveryCheck NOT PASSED */ }) [lines 225-238]
              ├─> httpServer.listen(options.healthPort) [lines 276-330]
              │     └─> GET /readyz calls checkHealth() -> returns 503 while startupReconciliationComplete === false [lines 291-310]
              ├─> Step 1: await options.serviceImpl.startupOutboxReconciliationSweep() [line 333]
              ├─> Step 1: if (typeof options.consensusRecoveryCheck === "function") [lines 334-341]
              │     ├─> const recovery = await options.consensusRecoveryCheck()
              │     └─> if (!recovery.ready) throw new Error(...) -> caught, stops httpServer, rejects startup
              ├─> startupReconciliationComplete = true [line 342]
              ├─> Step 1.5: await worker.start() [lines 348-351]
              └─> Step 2+: load proto, create grpc.Server, bindAsync()
```

### Daemon & Gate Audit Checklist
| Question | Finding |
|---|---|
| Does `WitnessDaemon` create `CrossStoreRecoveryCoordinator`? | **No.** `src/witness/daemon.ts` has no `etcd` or `CrossStoreRecoveryCoordinator` imports. |
| Is coordinator passed into `consensusRecoveryCheck`? | **No.** `startGrpcWitnessServer()` call at `daemon.ts:225-238` omits `consensusRecoveryCheck`. |
| Does recovery complete before consensus listener binding? | **Yes (when `consensusRecoveryCheck` is provided).** `grpc-server.ts:334-341` runs before `startupReconciliationComplete = true` (line 342) and gRPC `bindAsync()`. |
| Does `/readyz` remain `503` throughout unresolved recovery? | **Yes.** `httpServer` starts at lines 276-330 while `startupReconciliationComplete` is `false`, so `/readyz` returns `503` until Step 1 completes. |
| Can an exception or timeout accidentally bypass the gate? | **No.** Both `consensusRecoveryCheck()` throwing/rejecting and returning `{ ready: false }` abort `startGrpcWitnessServer()` before line 342 and before `bindAsync()`. |
| Does `BLK-02` PG-only startup remain independent of `etcd`? | **Yes.** When `consensusRecoveryCheck` is `undefined`, Step 1 skips it and `WitnessDaemon` requires no `etcd` dependency. |

---

## 4. Anchor & Transaction Safety Findings

1. **Initial anchor creation & CAS (`cross-store-recovery.ts:333-345`):**
   - `expectedPriorAnchorModRevision === undefined || 0n` uses `Create == 0` on `/web3user/clusters/<clusterId>/cursor-anchor`.
   - Subsequent writes use `Mod == expectedPriorAnchorModRevision` AND `Create == 0` on `logKey`. Concurrent/stale writers fail with `EtcdTransactionConflictError` (lines 353-357).
2. **`anchorKv.modRevision` vs `last_applied_etcd_revision` (`lines 374-397, 556, 590`):**
   - `EtcdConsensusLogWriter` reads `anchorKv.modRevision` after commit and returns it in `entry.physicalCursor.etcdRevision` and `anchorModRevision`, matching `witness_raft_state.last_applied_etcd_revision`.
3. **Ambiguous transaction recovery (`lines 358-372`, `etcd-client-adapter.ts:677-730`):**
   - On `EtcdTimeoutError` or `EtcdUnavailableError`, `commitEntry()` calls `recoverAmbiguousTxn(logKey, logValue, { timeoutMs, originalTxnTimestamp: startedAt, originalTxnDeadlineMs: timeoutMs })`. Because `logKey` and `anchorPath` are in one atomic `txn()`, `CONFIRMED_COMMITTED` on `logKey` implies `anchorPath` also committed. `INDETERMINATE` or `CONFIRMED_FAILED` rethrows `err` (fail-closed).
4. **Duplicate proposal handling:**
   - `EtcdConsensusLogWriter` relies on `logKey` `Create == 0` + `anchorPath` CAS; it has no `proposalId` index in `etcd` to deduplicate a caller retrying the same `proposalId` at a *new* `appLogIndex`. Downstream `PostgresConsensusStore.applyEntry()` deduplicates by `proposal_id` in PostgreSQL.
5. **Defect — `TICKET_COMMIT` hydration (`lines 183-189` vs `state-machine-types.ts:76-91`):**
   - `hydrateEntryPayload()` sets `sequenceNumber: BigInt(String(raw.sequenceNumber))` on `TICKET_COMMIT`, but `TicketCommitPayload` has no `sequenceNumber` property (`raw.sequenceNumber` is `undefined` -> `BigInt("undefined")` throws `SyntaxError`). `parseStoredLogRecord()` catches this and returns `null`, causing `ANCHOR_MISMATCH`. It also does not convert `budgetWindows[].cumulativeSpentAfter` back to `bigint`.
6. **Defect — `EPOCH_ADVANCE` across epochs (`lines 556, 626-667`):**
   - `anchorPath` is cluster-scoped (`/web3user/clusters/<clusterId>/cursor-anchor`), whereas `pgAppIndex` and `witness_consensus_log` are queried per `options.epochId`. If `etcd` committed a new epoch `ep-2` (starting at `appLogIndex = 1n`) while PostgreSQL is still at `ep-1` (`pgAppIndex = 2n`), `anchorAppIndex (1n) < pgAppIndex (2n)` at line 556 falsely classifies as `PG_AHEAD_DIVERGED`. If `ep-2` reached `3n`, line 667 starts scanning `ep-2` at `pgAppIndex + 1n` (`3n`), skipping `ep-2` entries `1n..2n`.

---

## 5. Recovery-State Audit

| State | `ready` | Trigger / Handling | Audit Finding |
|---|---|---|---|
| `CONSISTENT` | `true` | Empty baseline (`pgAppIndex=0n`, `anchorKv=null`) or exact match (`anchorAppIndex===pgAppIndex`, `epochId`, `modRevision`, `proposalId`, `payloadHash`) | **Safe.** In `CrossStoreRecoveryCoordinator`, calls `consensusStore.recover()`. |
| `ETCD_AHEAD_RECOVERABLE` | `false` (until replayed) | `anchorAppIndex > pgAppIndex` with contiguous validated suffix keys, or covering `COMMITTED` snapshot | **Safe (fail-closed), but incomplete for snapshot & cross-epoch cases:** suffix replay via `consensusStore.applyEntry()` works and is idempotent; however, snapshot-only catch-up (`missingEntries === undefined`) leaves `witness_raft_state` behind and returns `ready: false`. |
| `PG_AHEAD_DIVERGED` | `false` | `anchorKv.modRevision < pgEtcdRevision || anchorAppIndex < pgAppIndex` | **Safe (fail-closed).** Never reports `ready=true`. |
| `ANCHOR_MISSING` | `false` | `pgAppIndex > 0n && anchorKv === null` | **Safe (fail-closed).** Catches fresh unrelated `etcd` cluster. |
| `ANCHOR_MISMATCH` | `false` | Malformed anchor, wrong `clusterId`, `epochHeight` mismatch, same-index `epochId`/`modRevision`/`proposalId`/`payloadHash` mismatch, or corrupt log entry | **Safe (fail-closed).** |
| `COMPACTION_BLOCKED` | `false` | `EtcdCompactedError` or missing suffix keys with no covering `COMMITTED` snapshot | **Safe (fail-closed).** Correctly distinguishes retained current-value `getRange()` keys from historical compaction loss. |
| `ETCD_UNAVAILABLE` | `false` | `healthCheck()` unhealthy or `etcd` throws during `get`/`getRange` | **Safe (fail-closed).** |
| `OPERATOR_RECONCILIATION_REQUIRED` | `false` | `options.operatorReconciliationRequired` or `options.pitrRollbackDetected` | **Safe (fail-closed).** Explicit PITR signal required; not inferred from `etcd` ahead. |

No unresolved state can report `ready: true`. Replay uses `PostgresConsensusStore.applyEntry()`, preserving state-machine validation, hash chaining, and idempotency.

---

## 6. Per-Scenario Test Evidence Classification (`test/witness/cross-store-recovery-blk05.test.ts`)

| # | Scenario Description | PG Store | etcd Store | Classification | Needs Real `etcd` v3.5.18? |
|---|---|---|---|---|---|
| 1 | Atomic `EPOCH_INITIALIZE` event + anchor commit | Real local PG 16 (unused in S1) | `InMemoryEtcdAdapter` | Unit / Simulated etcd | **Yes** (real multi-op `txn()` + `modRevision`) |
| 2 | Stale/concurrent writer CAS rejection (`EtcdTransactionConflictError`) | N/A | `InMemoryEtcdAdapter` | Unit / Simulated etcd | **Yes** |
| 3 | Atomic `EPOCH_ADVANCE` with `expectedPriorAnchorModRevision` | N/A | `InMemoryEtcdAdapter` | Unit / Simulated etcd | **Yes** (plus cross-epoch recovery test) |
| 4 | Authoritative `anchorKv.modRevision` returned in `physicalCursor` | N/A | `InMemoryEtcdAdapter` | Unit / Simulated etcd | **Yes** |
| 5 | Crash after `etcd` commit before PG commit (`ETCD_AHEAD_RECOVERABLE`) | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration (PG real, etcd simulated) | **Yes** |
| 6 | Idempotent replay to `CONSISTENT` via `CrossStoreRecoveryCoordinator` | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration (PG real, etcd simulated) | **Yes** |
| 7 | Reject invalid `proposalId`, `epochHeight`, `appLogIndex` | N/A | `InMemoryEtcdAdapter` | Unit-only | No |
| 8 | Corrupt `etcd` log entry (`ANCHOR_MISMATCH`) | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration | No |
| 9 | Explicit PITR rollback signal (`OPERATOR_RECONCILIATION_REQUIRED`) | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration | No |
| 10 | `etcd` rollback behind PG (`PG_AHEAD_DIVERGED`) | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration | **Yes** |
| 11–12 | Fresh unrelated `etcd` cluster with higher global revision (`ANCHOR_MISSING`) | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration | **Yes** |
| 13 | Mismatched anchor at same index (`ANCHOR_MISMATCH`) | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration | No |
| 14 | Retained append-only keys survive `etcd` compaction -> recoverable | Real local PG 16 | `InMemoryEtcdAdapter` | Hybrid Integration | **Yes** (verify real `etcd` v3.5.18 `compact()` + `getRange()` behavior) |
| 15 | Compacted suffix without covering snapshot (`COMPACTION_BLOCKED`) | Real local PG 16 | `InMemoryEtcdAdapter` (`failRangeWithCompacted`) | Hybrid Integration (simulated error) | **Yes** |
| 16 | Covering `COMMITTED` snapshot fallback (`ETCD_AHEAD_RECOVERABLE`) | Real local PG 16 + `SnapshotManager` | `InMemoryEtcdAdapter` | Hybrid Integration (`verifier.verify()` only; `coordinator` not called) | **Yes** |
| 17 | Consensus startup blocked when `etcd` unavailable (`ETCD_UNAVAILABLE`) | Real local PG 16 + `startGrpcWitnessServer` | `InMemoryEtcdAdapter` | Hybrid Integration | **Yes** |
| 18 | `BLK-02` PG-only startup succeeds when `etcd` unavailable (`/readyz` 200) | Real local PG 16 + `startGrpcWitnessServer` | `InMemoryEtcdAdapter` | Integration-tested (PG-only path) | No |
| 19 | `/readyz` stays `503` during recovery and becomes `200` after completion | Real local PG 16 + `startGrpcWitnessServer` | `InMemoryEtcdAdapter` | Hybrid Integration | **Yes** |

---

## 7. Prioritized Remediation Plan

| Priority | Item | Exact Files & Functions Requiring Changes |
|---|---|---|
| **P0** | Fix `TICKET_COMMIT` hydration (`sequenceNumber` removal + `budgetWindows[].cumulativeSpentAfter` `BigInt` conversion) and add `TICKET_COMMIT` round-trip test | `src/witness/cross-store-recovery.ts` (`hydrateEntryPayload`), `test/witness/cross-store-recovery-blk05.test.ts` |
| **P0** | Wire `EtcdConsensusLogWriter` into the actual consensus producer path (or explicit consensus coordinator) so `EPOCH_INITIALIZE`, `EPOCH_ADVANCE`, and consensus commits write `etcd` + PG in the approved order | `src/witness/grpc-service.ts` / consensus producer module, `src/witness/cross-store-recovery.ts` |
| **P0** | Wire opt-in `etcd` + `CrossStoreRecoveryCoordinator` into `WitnessDaemon` (`consensusRecoveryCheck`) when consensus mode is enabled, while preserving `BLK-02` PG-only default | `src/witness/daemon.ts` (`WitnessDaemonConfig`, `loadWitnessDaemonConfigFromEnv`, `startWitnessDaemon`) |
| **P1** | Fix cross-epoch `EPOCH_ADVANCE` verification when `anchor.epochId !== options.epochId` | `src/witness/cross-store-recovery.ts` (`CrossStoreCursorVerifier.verify`, `CrossStoreRecoveryCoordinator.recoverAndVerify`) |
| **P1** | Implement snapshot-based catch-up persistence in `PostgresConsensusStore` / `CrossStoreRecoveryCoordinator` when `coveringSnapshot` is used (`missingEntries === undefined`) | `src/witness/consensus-store.ts` (`recover` / snapshot fast-forward), `src/witness/cross-store-recovery.ts` (`CrossStoreRecoveryCoordinator.recoverAndVerify`) |
| **P1** | Add live `etcd` v3.5.18 integration tests (scenarios 1–6, 10–12, 14–17, 19) using `EtcdClientAdapter` | `test/witness/cross-store-recovery-blk05.real.test.ts` (new) |
| **P2** | Add ambiguous-txn retry/recovery test for `EtcdConsensusLogWriter.commitEntry()` and optional `proposalId` deduplication | `src/witness/cross-store-recovery.ts`, `test/witness/cross-store-recovery-blk05.test.ts` |

---

## 8. Mutation Confirmation

No source files, tests, schemas, configuration, databases, `etcd` state, Docker/Kubernetes resources, or Git history were modified during this audit. Only the required audit report `docs/reports/BLK-05-PHASE-2.1-RUNTIME-INTEGRATION-AUDIT.md` was created.
