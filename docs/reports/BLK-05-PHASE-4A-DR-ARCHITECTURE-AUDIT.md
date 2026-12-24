# Web3User Permission Lab — BLK-05 Phase 4A: Cross-Store Disaster Recovery Architecture Audit

**Mode:** Read-Only Architecture & Implementation Audit  
**Scope:** Persistent store inventory, failure-mode analysis, recovery ordering, monotonicity & trust boundaries, accounting invariants, test coverage mapping, RPO/RTO measurement plan, production-readiness blockers, and Phase 4B–4F recommendations.  
**Default Runtime Mode:** `consensusMode = "pg-only"` (`src/witness/daemon.ts#L172`).

---

## 1. Storage and Dependency Architecture

| Store | Authoritative / Primary Data | Backup Mechanism | Recovery Mechanism | Dependencies & Consistency Guarantees |
| --- | --- | --- | --- | --- |
| **PostgreSQL 16.15** (`src/witness/schema.sql`, `migrations/002..008`, `consensus-store.ts`, `grpc-service.ts`) | `witness_epochs`, `witness_policies`, `witness_accumulators` (`current_amount`, `held_amount`, `quarantined_amount`), `witness_tickets`, `witness_receipts`, `witness_signing_outbox` (signing evidence, leases, `fencing_generation`), `witness_trusted_keys`, `witness_raft_state`, `witness_consensus_log`, `witness_snapshots`. | External `pg_dump` / physical PITR WAL archiving (`docs/OPERATIONS.md §2.4`, Stage 5I.49B). No automated backup scheduler in `src/`. | `PostgresConsensusStore.recover()`, `applyEntry()`, `applySnapshotCatchUp()`, `CrossStoreRecoveryCoordinator.recoverAndVerify()`, `startupOutboxReconciliationSweep()`. | `SERIALIZABLE` isolation (`applyEntryInternal`, `reserveTicket`, `commitTicket` finalization), row-level `FOR UPDATE` locking, `CHECK` constraints (`chk_ticket_window_amount_consistency`, `chk_outbox_window_amount_consistency`, `chk_outbox_signing_evidence_tuple`, `quarantined_amount <= current_amount`). |
| **etcd v3.5.18** (`etcd-client-adapter.ts`, `cross-store-recovery.ts`, `compaction-coordinator.ts`) | Cluster cursor anchor (`/web3user/clusters/<id>/anchor`), per-epoch consensus log (`/log/<index>`), atomic proposal fence tombstones (`/fence/<proposalId>`), revocation registry state. | External `etcdctl snapshot save` (`docs/OPERATIONS.md §2.5`). No automated etcd snapshot exporter in `src/`. | Raft quorum replication (3-node mTLS), linearizable reads (`serializable: false`), `EtcdConsensusLogWriter.fenceAmbiguousProposal()`, `CrossStoreCursorVerifier.verify()`. | Linearizable Raft quorum (`>= 2/3` members) and atomic multi-key `txn()` compare-and-swap (`Create`/`Mod` revisions). |
| **SDK Embedded SQLite WAL** (`src/authorization-store.ts`, `src/durable-witness.ts`, `src/key-store.ts`, `src/policy-store.ts`, `src/sqlite-transaction.ts`) | Single-host consumed `authorization_id` replay table, `policy_budget_accumulators`, `policies`/`policy_revisions`, `issuer_keys`, local witness state. | External block-level / quiescent `VACUUM INTO` / `PRAGMA wal_checkpoint(TRUNCATE)` (`docs/OPERATIONS.md §2.1–2.2`). No built-in online backup API in `src/`. | `PRAGMA integrity_check`, `walCheckpoint()`, `beginImmediateWithRetry()`, operator DR runbook (`docs/OPERATIONS.md §4.1`: revoke key, TTL drain, NTP check, on-chain reconcile, register new key). | `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, `PRAGMA busy_timeout`. Single-host local block storage only; vulnerable to whole-volume rollback without external monotonicity. |
| **Snapshot Object Storage** (`src/witness/snapshot-manager.ts`, `src/witness/aws-s3-adapter.ts`) | Serialized `ApplicationState` v1/v2/v3 envelopes (`SerializedSnapshotManifest` + SHA-256 `integrityHash`) for `PosixSnapshotStorageBackend`, `S3SnapshotStorageBackend`, `GcsSnapshotStorageBackend`. | Immutable write-once object puts (`ifNoneMatch: "*"` for S3, `ifGenerationMatch: 0` for GCS, `O_CREAT \| O_EXCL` for POSIX). | `SnapshotManager.loadAndVerify()`, `PostgresConsensusStore.applySnapshotCatchUp()`, `CrossStoreRecoveryCoordinator.recoverAndVerify()`. | **Depends on PostgreSQL `witness_snapshots`** for discovery, `snapshotHash`, `byteSize`, and `status = 'COMMITTED'`. Note: `AwsS3ClientAdapter` exists for S3, whereas `GcsSnapshotStorageBackend` has only an interface (`GcsObjectStorageAdapter`) and no concrete `@google-cloud/storage` adapter in `src/witness/`. |
| **Cloud KMS / Signer** (`aws-kms-signer.ts`, `gcp-kms-signer.ts`, `signing.ts`) | Ed25519 receipt signing keys (`WITNESS_SIGNER_PROVIDER`). | Cloud KMS HSM key retention; public keys projected into `witness_trusted_keys` via `EPOCH_INITIALIZE` / `EPOCH_ADVANCE`. | Historical outbox verification via `witness_trusted_keys` (fail-closed in `etcd-consensus` mode; no live KMS key required to verify archived/persisted signatures). | Out-of-band `WITNESS_BOOTSTRAP_TRUSTED_KEYS_JSON` digest verification (`verifyBootstrapTrustConsistency()`). |

---

## 2. Failure-Mode Matrix

| Failure Scenario | Current Detection | Current Behavior & Recovery Path | Gap / Risk |
| --- | --- | --- | --- |
| **PostgreSQL complete loss** | `/readyz` fails (`503`); `daemon.ts` startup fails. | Restore PG via external PITR/backup, then run `CrossStoreRecoveryCoordinator.recoverAndVerify()` to replay etcd ahead entries. | **HIGH:** If restored PG predates etcd compaction, `checkSnapshotFallbackOrBlocked()` queries PG `witness_snapshots`; missing `witness_snapshots` rows cause `COMPACTION_BLOCKED` even if snapshots exist in S3/POSIX. |
| **etcd quorum loss (1/3 up)** | `EtcdTimeoutError` / `EtcdUnavailableError`; `/readyz` `etcdHealthCheck` returns `false` (`503`). | `commitEntry()` / `inspectOrFencePendingTicketProposal()` fail closed as `INDETERMINATE`; `held_amount` preserved. Recovers automatically once quorum returns. | Verified in Phase 3C Test 5; if leader held an uncommitted Raft entry, quorum restoration may commit it asynchronously. |
| **etcd complete data-directory loss or snapshot rollback** | `CrossStoreCursorVerifier.verify()` returns `ANCHOR_MISSING` or `PG_AHEAD_DIVERGED`. | `daemon.ts` refuses startup (`ready: false`); `/readyz` stays `503`. | **HIGH:** No automated or documented tool to safely re-seed etcd anchor/log from authoritative PostgreSQL without risking split-brain or lost `fenceKey` tombstones. |
| **SQLite rollback or corruption** | `SQLITE_CORRUPT` / `SQLITE_IOERR` via `isFatalIOError()` (`src/sqlite-transaction.ts#L59`); `integrityCheck()`. | Fails closed on I/O corruption; operator follows `docs/OPERATIONS.md §4.1` manual key revocation + TTL drain. | **HIGH:** Whole-volume rollback (old `.db` + `.db-wal` restored together) is undetectable locally by SQLite; replays & budget rewinds occur unless external witness / key revocation is enforced. |
| **Snapshot corruption, staleness, or deletion** | `verifyAndDeserializeSnapshot()` checks `byteSize`, `sha256Hex`, `integrityHash`, `formatVersion` (v3 required by default). | Corrupt/missing snapshots fail verification and return `COMPACTION_BLOCKED` if etcd was compacted past PG. | **MEDIUM:** `integrityHash` is unkeyed SHA-256 (not KMS-signed); `daemon.ts` does not wire `snapshotLoader` into `recoverAndVerify()` at all (`src/witness/daemon.ts#L379`). |
| **Partial restoration (only PG or only etcd restored)** | `CrossStoreCursorVerifier.verify()` detects `ETCD_AHEAD_RECOVERABLE`, `PG_AHEAD_DIVERGED`, or `ANCHOR_MISSING`. | If etcd is ahead and uncompacted (or covered by PG `witness_snapshots`), `CrossStoreRecoveryCoordinator` catches PG up. If PG is ahead, blocks startup. | **HIGH:** No automated operator reconciliation workflow when PG PITR target and etcd snapshot target are from different timestamps and etcd was compacted in between. |
| **Interrupted recovery / process restart during recovery** | `CrossStoreRecoveryCoordinator.recoverAndVerify()` + `PostgresConsensusStore.applyEntry()` are idempotent; `grpc-server.ts` runs recovery before listener bind. | Re-running recovery replays remaining entries (`ON CONFLICT` / cursor check) and re-runs `startupOutboxReconciliationSweep()`. | Safe and idempotent once `daemon.ts` completes recovery before binding gRPC (`src/witness/grpc-server.ts#L366-L374`). |
| **Duplicate recovery execution** | `ConsensusCoordinator.withMutex()`, `PostgresConsensusStore.withMutex()`, `SERIALIZABLE` tx + `FOR UPDATE`. | Concurrent `reconcileCommittedEpoch()` and `sweepExpiredOutboxLeases()` serialize cleanly; second pass is a no-op (`appliedCount = 0`). | Verified in Phase 3C Tests 11–12. |
| **Recovery using snapshot from older epoch** | `CrossStoreCursorVerifier` checks `epochId`; `applySnapshotCatchUp()` checks `record.epochId === loadedState.epochId` and `snapshotIndex > state.lastAppliedAppIndex`. | Rejected (`SNAPSHOT_STATE_MISMATCH` / `EPOCH_MISMATCH`) against newer PG state. | If PG itself was wiped/rolled back to an older epoch, an older snapshot + older PG backup together cannot be detected without an external monotonic anchor. |
| **Receipt-chain or trusted-key inconsistency** | `finalizeCommittedTicketFromRecovery()` requires unambiguous `witness_trusted_keys` match; `verifyBootstrapTrustConsistency()` checks `bootstrap_trust_digest`. | Fails closed (`COMMITTED_TICKET_MISSING_TRUSTED_KEY`, `COMMITTED_TICKET_TRUSTED_KEY_CORRUPT`, `TRUST_ANCHOR_CONFLICT`); preserves `QUARANTINED_UNCONFIRMED`. | Verified in Migration 008 Closure Audit + Phase 3C Tests 8–10. |
| **Budget & quarantine accounting divergence** | `PostgresConsensusStore` strict accumulator projection, `chk_budget_limit`, `chk_ticket_window_amount_consistency`, `quarantined_amount <= current_amount`. | Rejects mismatch (`INVALID_BUDGET_WINDOW_CARDINALITY`, `ACCUMULATOR_DIVERGENCE`); single-`UPDATE` atomic settlement. | Verified in Phase 3A.1, Migration 008, and Phase 3C. |

---

## 3. Existing Recovery Mechanisms

1. **Witness Startup Recovery Ordering (`src/witness/grpc-server.ts#L360-L385`, `src/witness/daemon.ts#L350-L393`):**
   - In `etcd-consensus` mode: Migration 008 schema check → `verifyBootstrapTrustConsistency()` → reconcile pending prior epochs → `CrossStoreRecoveryCoordinator.recoverAndVerify()` → `startupOutboxReconciliationSweep()` → bind gRPC listener & `/readyz`.
   - **Gap:** `daemon.ts#L379-L382` omits `snapshotLoader` when calling `recoveryCoordinator.recoverAndVerify({ clusterId, epochId })`.
2. **Cross-Store Verification & Catch-Up (`src/witness/cross-store-recovery.ts#L649-L1489`):**
   - `CrossStoreCursorVerifier.verify()` performs linearizable etcd reads of `anchorPath` and `/log/`, compares against PG `witness_raft_state` and `witness_consensus_log`, and classifies into `CONSISTENT`, `ETCD_AHEAD_RECOVERABLE`, `PG_AHEAD_DIVERGED`, `ANCHOR_MISSING`, or `COMPACTION_BLOCKED`.
3. **Atomic Ambiguous Fencing (`src/witness/cross-store-recovery.ts#L486-L642`, `src/witness/consensus-coordinator.ts#L482-L595`):**
   - `fenceAmbiguousProposal()` and `inspectOrFencePendingTicketProposal()` use atomic etcd `txn()` comparing `logKey.Create == 0 && fenceKey.Create == 0` to write `fenceKey`, permanently blocking delayed proposals.
4. **Migration 008 Recovery & Quarantine (`src/witness/grpc-service.ts#L2870-L3220`):**
   - `finalizeCommittedTicketFromRecovery()` verifies `witness_signing_outbox` canonical preimage (`parseOutboxPreimage()`) and `signature_hex` against `witness_trusted_keys` (fail-closed), or quarantines legacy unverified commits (`QUARANTINED_UNCONFIRMED`, `QUARANTINED`, `quarantined_amount`).
   - `reconcileQuarantinedTicketWithArchivedReceipt()` supports operator archived-receipt reconciliation.
5. **SQLite Local Recovery (`src/authorization-store.ts#L2295-L2380`):**
   - `walCheckpoint()`, `integrityCheck()`, `beginImmediateWithRetry()` (`src/sqlite-transaction.ts`).

---

## 4. Recovery Ordering Proposal

For **multi-store Witness recovery (`etcd-consensus` mode)**:

1. **Quiesce & Gate Traffic:** Keep Witness gRPC ports closed and `/readyz` returning `503` (enforced by `grpc-server.ts` startup order).
2. **Verify External Trust Root:** Confirm `WITNESS_BOOTSTRAP_TRUSTED_KEYS_JSON` and Cloud KMS key accessibility (`verifyBootstrapTrustConsistency()`).
3. **Restore etcd Quorum First (or Verify Healthy Quorum):** Bring up 3-node mTLS etcd cluster from consistent raft snapshot/data dirs so linearizable `anchorPath`, `/log/`, and `/fence/` tombstones are authoritative.
4. **Restore PostgreSQL:** Restore PG to the latest PITR point *at or behind* etcd's `anchorPath` (avoiding `PG_AHEAD_DIVERGED`).
5. **Wire Snapshot Loader & Catch Up PG:** Run `CrossStoreRecoveryCoordinator.recoverAndVerify({ clusterId, epochId, snapshotLoader })` so PG catches up via verified v3 snapshot (if compacted) + contiguous etcd `/log/` replay.
6. **Reconcile Outbox & Quarantine:** Run `startupOutboxReconciliationSweep()` to finalize `CONFIRMED_COMMITTED` tickets (via `witness_trusted_keys`) and fence `CONFIRMED_FAILED` expired leases.
7. **Re-verify & Open Readiness:** Re-run `CrossStoreCursorVerifier.verify()` (`CONSISTENT`), bind gRPC, and flip `/readyz` to `200`.

For **Core SDK (SQLite)** single-host recovery: follow `docs/OPERATIONS.md §4.1` (revoke compromised issuer key → wait authorization TTL drain → verify NTP → reconcile external receipts → register fresh issuer key).

---

## 5. Monotonicity and Trust Analysis

| Vector | Detection Today | Limitation / External Trust Requirement |
| --- | --- | --- |
| **Sequence rollback** | PG `witness_epochs.last_sequence_number` + unique `(epoch_id, sequence_number)` + `witness_consensus_log` contiguous `appLogIndex`. | Local to PG/etcd; if *both* PG and etcd are rolled back together, sequence rollback is undetectable without an external monotonic anchor (e.g., KMS-signed external checkpoint / transparency log). |
| **Epoch rollback** | `witness_epochs.epoch_height` monotonicity + etcd `anchorPath.epochHeight` + `EPOCH_ADVANCE` `priorChainHeadHash` chain. | Same external monotonicity limit if both stores are rolled back to before `EPOCH_ADVANCE`. |
| **Receipt-chain rollback** | `witness_receipts` `previous_chain_hash` + `chain_head_hash` + `EPOCH_ADVANCE.priorChainHeadHash`. | Protects against partial/gap tampering; full-history rollback requires external chain-head publication or client-held receipts. |
| **SQLite whole-volume rollback** | **None locally.** `PRAGMA integrity_check` passes on an old consistent snapshot. | **Requires external monotonic witness or mandatory key revocation + TTL drain** (`docs/OPERATIONS.md §5`). |
| **Snapshot replay / tampering** | `verifyAndDeserializeSnapshot()` checks `byteSize`, `sha256Hex`, `integrityHash`, `formatVersion === 3`, `applySnapshotCatchUp()` checks `snapshotIndex > lastAppliedAppIndex`. | `integrityHash` is **unkeyed SHA-256** (not signed). Authenticity & freshness depend entirely on PostgreSQL `witness_snapshots` (`status = 'COMMITTED'`, `snapshot_hash`). |
| **Stale consensus anchors** | `EtcdConsensusLogWriter.commitEntry()` uses `anchor.Mod == expectedMod` CAS; `CrossStoreCursorVerifier` checks `anchor.lastAppliedAppIndex` vs PG. | Detects stale in-memory replica caches; does not detect restoring an old etcd snapshot if PG was also rolled back. |

---

## 6. Accounting Invariants

Across `reserveTicket()`, `commitTicket()`, `executeTerminalFencing()`, `PostgresConsensusStore.applyEntryInternal()`, `finalizeCommittedTicketFromRecovery()`, and `reconcileQuarantinedTicketWithArchivedReceipt()`:
- **No double debit:** `SERIALIZABLE` transactions + `witness_tickets` state machine (`RESERVED` → `COMMITTING_SIGNING_PENDING` → `COMMITTED`) + `witness_consensus_log` `(epoch_id, app_log_index)` PK + `cumulativeSpentAfter === current_amount_before + requested_amount`.
- **No duplicate receipts:** `witness_receipts` PK on `ticket_id` + identity verification on duplicate apply (conflicts throw `COMMITTED_TICKET_RECEIPT_CONFLICT` / `RECEIPT_CONFLICT`).
- **No unsafe release of held amounts:** `INDETERMINATE` outcomes preserve `held_amount`; release occurs only on explicit `CONFIRMED_FAILED` atomic fence (`fenceKey` committed) or explicit `RELEASED_AFTER_AUDIT` operator reconciliation.
- **No loss of quarantined amounts:** Legacy committed tickets without durable signing evidence atomically transfer `held_amount` → `quarantined_amount` and project `current_amount` in a **single `UPDATE`** (`quarantined_amount <= current_amount`).
- **No budget-limit bypass:** `chk_budget_limit` + `chk_ticket_window_amount_consistency` + `chk_outbox_window_amount_consistency` + `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD` check on `POLICY_UPDATE`.
- **No sequence/cursor regression:** `LogicalIndexGapError`, `applySnapshotCatchUp()` `snapshotIndex > lastAppliedAppIndex`, and `witness_raft_state` monotonic `last_applied_app_index` / `last_applied_etcd_revision`.

---

## 7. Existing Test Coverage

| Category | Existing Test Suites | Verified Scope | Untested Scenarios (Phase 4 Gaps) |
| --- | --- | --- | --- |
| **Real PostgreSQL 16.15 + Real 3-Node mTLS `etcd v3.5.18`** | `phase-3c-live-etcd-faults.real.test.ts` (11), `raft-compaction-reconciliation.real.test.ts` (2), `compaction-coordinator.real.test.ts` (1), `real-etcd-cluster.real.test.ts` (8), `etcd-client-adapter.real.test.ts` (26) | Timeout/fence races, 1-node & 2-node loss, leader failover, lease expiry, crash before/after etcd commit, epoch transition, duplicate recovery, compaction failover. | **1)** Complete PG loss + PITR restore + etcd catch-up via S3/POSIX snapshot; **2)** Complete etcd loss (`PG_AHEAD_DIVERGED` / `ANCHOR_MISSING`); **3)** Live S3 + real etcd + real PG end-to-end snapshot catch-up through `daemon.ts`. |
| **`InMemoryEtcdAdapter` + Real PG 16.15** | `phase-3b2f-migration-008.test.ts`, `phase-3b2e-startup-daemon.test.ts`, `phase-3b2d-grpc-consensus.test.ts`, `consensus-coordinator.test.ts`, `phase-3b2b-consensus-hooks.test.ts`, `consensus-store.test.ts`, `cross-store-recovery-blk05.test.ts`, `phase-3b1-policy-migration.test.ts` | Migration 007/008 constraints, rollback guards, trusted-key fail-closed recovery, snapshot v3 catch-up, outbox reconciliation. | Multi-epoch `witness_snapshots` catch-up across `EPOCH_ADVANCE` boundaries under real `daemon.ts` wiring. |
| **SQLite WAL Integration** | `test/persistence-recovery.test.ts`, `test/sqlite-transaction.test.ts`, `test/durable-witness.test.ts` | `BEGIN IMMEDIATE` contention, `PRAGMA integrity_check`, crash/WAL persistence, `SQLITE_CORRUPT`/`IOERR`. | Automated `VACUUM INTO` / online backup + restore drill; external monotonicity verification. |
| **Snapshot & Object Storage** | `test/witness/snapshot-manager.test.ts`, `test/witness/aws-s3-adapter.test.ts`, `test/witness/aws-s3-adapter.real.test.ts` | POSIX/S3/GCS backend contracts (mocked GCS), v1/v2/v3 manifest validation, corruption/size/hash rejection. | **Real GCS adapter** (no `gcp-gcs-adapter.ts` exists); snapshot restore when PG `witness_snapshots` row was lost. |
| **Pure Unit Tests** | `etcd-client-adapter.test.ts`, `state-machine.test.ts`, `receipt-canonicalization.test.ts`, `unit-d2.test.ts` | State machine determinism, canonicalization, adapter error translation. | Signed/KMS-authenticated snapshot manifest verification. |

---

## 8. RPO/RTO Measurement Plan

Currently, **no measured cross-store DR RPO/RTO numbers exist** in the repository (only Stage 5I.49B local PostgreSQL PITR pass evidence and Phase 3C functional fault-injection pass evidence). To establish empirical RPO/RTO without inventing targets:

1. **RPO Measurement:**
   - **etcd-consensus mode:** Measure committed transaction loss (`RPO_etcd_pg`) under: (a) PG crash before `applyEntry` (expected `RPO = 0` via etcd WAL replay), (b) PG PITR restore + S3/POSIX snapshot catch-up (bounded by PG WAL archive interval), (c) etcd total loss (`PG_AHEAD_DIVERGED` — currently undefined until Phase 4 etcd re-seed protocol is designed).
   - **Core SDK (SQLite):** Measure uncommitted/uncheckpointed loss (`RPO_sqlite`) between `PRAGMA wal_checkpoint` / external volume backup intervals.
2. **RTO Measurement:**
   - Instrument wall-clock phases: `T_infra_restore` (PG PITR + etcd 3-node bootstrap) + `T_snapshot_download_verify` (`SnapshotManager.loadAndVerify`) + `T_log_replay` (`CrossStoreRecoveryCoordinator.recoverAndVerify` across 1k / 10k / 50k entries) + `T_outbox_sweep` (`startupOutboxReconciliationSweep`) + `T_readyz_200`.

---

## 9. Production-Readiness Blockers

1. **Blocker 1 (CRITICAL): `daemon.ts` Does Not Wire `SnapshotManager` / `snapshotLoader` (`src/witness/daemon.ts#L379-L382`):** Any compacted etcd history ahead of PostgreSQL results in `COMPACTION_BLOCKED` on daemon startup even when valid v3 snapshots exist.
2. **Blocker 2 (CRITICAL): `witness_snapshots` Metadata Coupling (`src/witness/cross-store-recovery.ts#L1318-L1364`, `src/witness/consensus-store.ts#L1596-L1604`):** Complete PostgreSQL loss (or PITR to before the latest snapshot) loses `witness_snapshots`, preventing snapshot discovery and verification from object storage.
3. **Blocker 3 (HIGH): No Recovery Path for `PG_AHEAD_DIVERGED` / `ANCHOR_MISSING` (`src/witness/cross-store-recovery.ts#L846,L903,L1141`):** Total etcd loss leaves the cluster permanently unready (`503`) with no safe operator re-seed or anchor-reconciliation procedure.
4. **Blocker 4 (HIGH): `daemon.ts` Lacks `WITNESS_ETCD_TLS_*` Configuration (`src/witness/daemon.ts#L327`):** Standalone `daemon.ts` cannot connect to an mTLS etcd cluster without code-level `deps.createEtcdClient` injection.
5. **Blocker 5 (MEDIUM): Unauthenticated Snapshot Envelopes & Missing Concrete GCS Adapter (`src/witness/snapshot-manager.ts#L365-L418`, `#L989-L1070`):** Snapshot envelopes use unkeyed SHA-256 (`integrityHash`) rather than KMS/Ed25519 signatures, and `GcsSnapshotStorageBackend` has no concrete `@google-cloud/storage` implementation.
6. **Blocker 6 (MEDIUM): No SQLite Online Backup / Whole-Volume Rollback Protection (`src/authorization-store.ts`):** Relies entirely on external block backups and manual operator key-revocation runbooks.

---

## 10. Phase 4B–4F Implementation Recommendations

- **Phase 4B — Daemon Snapshot & mTLS Wiring:** Wire `SnapshotManager` (`PosixSnapshotStorageBackend` / `S3SnapshotStorageBackend`) and `WITNESS_ETCD_TLS_*` env configuration into `src/witness/daemon.ts`; add `CompactionCoordinator` lifecycle hooks.
- **Phase 4C — Signed Snapshot Manifests & External Manifest Discovery:** Add Ed25519/KMS signature to `SerializedSnapshotEnvelope` (verified against `witness_trusted_keys` / bootstrap trust root) and object-storage manifest index recovery so PostgreSQL total loss can bootstrap from S3/POSIX without prior `witness_snapshots` rows.
- **Phase 4D — `PG_AHEAD_DIVERGED` / `ANCHOR_MISSING` Operator Recovery Tooling:** Design and implement a strictly fenced, operator-authorized etcd anchor/log reconstruction CLI that preserves active epoch/sequence monotonicity and refuses split-brain.
- **Phase 4E — SQLite Online Backup & Concrete GCS Adapter:** Add `VACUUM INTO` / `sqlite3` backup helper + verification test for Core SDK, and implement `GcsObjectStorageAdapter` if GCS is a supported target.
- **Phase 4F — Full Cross-Store DR Chaos Drill & RPO/RTO Benchmark:** Execute end-to-end PG PITR + S3 snapshot + 3-node mTLS etcd recovery drills and record empirical RPO/RTO metrics.
