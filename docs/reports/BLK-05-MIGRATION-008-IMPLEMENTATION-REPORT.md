# Web3User Permission Lab — BLK-05 Migration 008 Implementation Report

**Phase:** BLK-05 Migration 008 & Durable Signing Evidence Recovery  
**Status:** Implementation & Verification Complete (Phase 3C not started)  
**Default Mode Preserved:** `consensusMode: "pg-only"`

---

## 1. Files Changed / Added

### Added
- `src/witness/migrations/008_blk05_durable_signing_evidence.sql`
- `src/witness/migrations/008_blk05_durable_signing_evidence.rollback.sql`
- `test/witness/phase-3b2f-migration-008.test.ts`
- `docs/reports/BLK-05-MIGRATION-008-IMPLEMENTATION-REPORT.md`

### Modified
- `src/witness/schema.sql`
- `src/witness/state-machine-types.ts`
- `src/witness/state-machine.ts`
- `src/witness/consensus-store.ts`
- `src/witness/grpc-service.ts`
- `src/witness/daemon.ts`
- `test/witness/phase-3b2e-startup-daemon.test.ts`

---

## 2. Migration SQL & Rollback Behavior

- **Forward (`008_blk05_durable_signing_evidence.sql`):**
  - **Mandatory preflight:** Aborts before altering any table if existing `witness_tickets` or `witness_signing_outbox` rows violate `(window_id IS NULL AND requested_amount = 0) OR (window_id IS NOT NULL AND requested_amount > 0)` (never repairs historical rows).
  - **`witness_signing_outbox`:** Adds `signature_hex TEXT NULL`, `signer_key_id VARCHAR(512) NULL`, `signer_public_key_hex VARCHAR(64) NULL`, `signing_generation BIGINT NULL`; extends `chk_outbox_status` with `'QUARANTINED'`; adds `chk_outbox_signature_hex_format`, `chk_outbox_signer_key_id_nonempty`, `chk_outbox_signer_pubkey_format`, `chk_outbox_signing_generation_pos`, `chk_outbox_signing_evidence_tuple` (all-`NULL` or all-`NOT NULL`), and `chk_outbox_window_amount_consistency`.
  - **`witness_tickets`:** Adds `chk_ticket_window_amount_consistency`.
  - **`witness_accumulators`:** Adds `quarantined_amount NUMERIC(78, 0) NOT NULL DEFAULT 0`, updates `chk_positive_amounts`, and adds `chk_quarantined_within_current` (`CHECK (quarantined_amount <= current_amount)`).
  - **`witness_trusted_keys`:** Creates `(cluster_id, epoch_id, witness_id)` primary-keyed table storing `public_key_hex`, `key_fingerprint`, `bootstrap_trust_digest`, `activated_at_seconds`, and `source_log_index`.
- **Rollback (`008_blk05_durable_signing_evidence.rollback.sql`):**
  - Enforces the **irreversible-once-populated** policy: aborts with `ROLLBACK_BLOCKED` if `witness_trusted_keys` has any rows, if any `witness_signing_outbox` row (any status) has non-NULL signing evidence or `status = 'QUARANTINED'`, or if any `witness_accumulators` row has `quarantined_amount > 0`. Rolls back cleanly only in a pre-evidence state.

---

## 3. Architecture Changes

1. **Cryptographic Trust Bootstrap & Rotation (`state-machine-types.ts`, `state-machine.ts`, `consensus-store.ts`):**
   - Added `computeBootstrapTrustDigest()`, `formatEpochInitializeBootstrapMessage()`, `formatEpochAdvanceRotationMessage()`, `verifyEpochInitializeBootstrapAuth()`, and `verifyEpochAdvanceRotationAuth()`.
   - `PostgresConsensusStore` projects `witness_trusted_keys` on `EPOCH_INITIALIZE` / `EPOCH_ADVANCE` and exposes `verifyBootstrapTrustConsistency(epochId)` (`TRUST_ROOT_DIGEST_MISMATCH` on divergent replica trust roots).
2. **Phase 2.5 Durable Signing Evidence (`grpc-service.ts`):**
   - In `etcd-consensus` mode, `commitTicket()` atomically persists `(signature_hex, signer_key_id, signer_public_key_hex, signing_generation)` with `status = 'SIGNING'` where `status = 'PENDING' AND signature_hex IS NULL AND fencing_generation = $gen` before proposing to etcd (throwing `StaleWorkerFencedError` on `rowCount !== 1`).
   - `finalizeCommittedTicketFromRecovery()` reads durable outbox evidence and validates `signer_public_key_hex` against `witness_trusted_keys` when populated.
3. **Atomic Single-`UPDATE` Quarantine & Operator Reconciliation (`consensus-store.ts`, `grpc-service.ts`):**
   - Legacy `NULL`-evidence `CONFIRMED_COMMITTED` tickets execute a single atomic `UPDATE witness_accumulators` (`current_amount = $2, held_amount = held_amount - $3, quarantined_amount = quarantined_amount + $3 WHERE ... AND $2 = current_amount + $3`) and transition to `witness_tickets.state = 'QUARANTINED_UNCONFIRMED'` and `witness_signing_outbox.status = 'QUARANTINED'` inside the same `SERIALIZABLE` consensus transaction.
   - Added `reconcileQuarantinedTicketWithArchivedReceipt()` (Path A → `'COMMITTED'`) and `reconcileQuarantinedTicketByAudit()` (Path B → `'RELEASED_AFTER_AUDIT'`, no fabricated receipt).
   - `reserveTicket()` rejects `quarantined_amount > 0`, `budget_windows.length > 1`, and budgeted `requested_amount <= 0`.
4. **Daemon & Startup Compatibility (`daemon.ts`):**
   - Added `WITNESS_BOOTSTRAP_TRUSTED_KEYS_JSON` parsing and startup checks in `etcd-consensus` mode verifying Migration 008 schema presence and `verifyBootstrapTrustConsistency()` before recovery/sweep.

---

## 4. Verification & Exact Test Results

- **PostgreSQL:** Real disposable PostgreSQL `16.15` (`127.0.0.1:5432`).
- **etcd:** `InMemoryEtcdAdapter` simulation (**live `etcd v3.5.18` cluster integration was NOT tested**).
- `npx tsc --noEmit`: **PASS** (exit code `0`)
- `npm run build`: **PASS** (exit code `0`)
- `git diff --check -- src/witness/ test/witness/`: **PASS** (exit code `0`)
- Vitest regression suite (`NO_PROXY=127.0.0.1,localhost npx vitest run --maxWorkers=2 ...`, 13 files): **13 passed, 108/108 tests passed, 0 failed, 0 skipped**:
  - `test/witness/phase-3b2f-migration-008.test.ts`: **5/5 passed**
  - `test/witness/phase-3b2e-startup-daemon.test.ts`: **10/10 passed**
  - `test/witness/phase-3b2d-grpc-consensus.test.ts`: **2/2 passed**
  - `test/witness/consensus-coordinator.test.ts`: **2/2 passed**
  - `test/witness/phase-3b2b-consensus-hooks.test.ts`: **2/2 passed**
  - `test/witness/consensus-store.test.ts`: **25/25 passed**
  - `test/witness/cross-store-recovery-blk05.test.ts`: **13/13 passed**
  - `test/witness/snapshot-manager.test.ts`: **13/13 passed**
  - `test/witness/phase-3b1-policy-migration.test.ts`: **9/9 passed**
  - `test/witness/readiness-and-rpc-attempts-5i-49.test.ts`: **3/3 passed**
  - `test/witness/observability-readiness-5i-54.test.ts`: **2/2 passed**
  - `test/witness/revocation-worker.test.ts`: **18/18 passed**
  - `test/witness/witness-daemon-5i-67.test.ts`: **4/4 passed**

---

## 5. Deviations & Remaining Risks

- **Design deviation:** In `PostgresConsensusStore.applyEntryInternal()`, rejecting `budgetWindows.length > 1` is enforced whenever `options.onBeforePgCommit` is present OR a `witness_tickets` row exists for `ticketId` (and `reserveTicket()` always rejects `budget_windows.length > 1`), preserving compatibility with Phase 3A/3A.1 synthetic multi-window unit fixtures in `cross-store-recovery-blk05.test.ts` that do not seed `witness_tickets`.
- **Remaining risks:**
  1. Live `etcd v3.5.18` cluster integration (Phase 3C) has not yet been executed.
  2. Pre-Migration-008 `CONFIRMED_COMMITTED` `NULL`-evidence rows require operator Path A or Path B reconciliation to clear `quarantined_amount`.

---

## 6. Updated BLK-05 Readiness Assessment

- **Migration 008 & Phase 3B-2E crash-recovery implementation:** Complete and verified against disposable PostgreSQL 16.15 and `InMemoryEtcdAdapter`.
- **BLK-05 overall:** **Ready for Phase 3C authorization** (live `etcd v3.5.18` multi-replica integration and fault-injection testing); production `etcd-consensus` remains disabled (`pg-only` default).
