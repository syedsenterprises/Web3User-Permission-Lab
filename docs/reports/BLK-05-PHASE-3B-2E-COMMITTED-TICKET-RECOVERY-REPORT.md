# Web3User Permission Lab — BLK-05 Phase 3B-2E Committed Ticket Finalization & Crash Recovery Report

**Phase:** BLK-05 Phase 3B-2E (Critical Correction)  
**Status:** Implementation & Verification Complete (submitted for independent read-only audit; Phase 3C not started)  
**Default Mode Preserved:** `consensusMode: "pg-only"`

---

## 1. Signing Lifecycle Investigation Findings

Tracing `GrpcWitnessServiceImpl.commitTicket()`, `commitViaEtcdConsensus()`, `ConsensusCoordinator.proposeAndCommit()`, `reconcileCommittedEpoch()`, `PostgresConsensusStore.applyEntryInternal()`, and `WitnessSigner`:

1. **Phase 1 (`src/witness/grpc-service.ts:1939-1964`):** `witness_signing_outbox` is inserted with `preimage` (canonical `ReceiptPreimageData`), `fencing_generation`, `window_id`, `requested_amount`, and `lease_expires_at_seconds`. No signature or receipt is stored in Phase 1.
2. **Phase 2 (`src/witness/grpc-service.ts:2017-2023`):** `this.signer.signReceipt(canonicalPreimage, fencingGen)` generates `{ signatureHex, generation }` in memory only.
3. **Phase 3 (`src/witness/grpc-service.ts:2416-2586`, `src/witness/state-machine-types.ts:93-102`):**
   - `TicketCommitPayload` carries `{ ticketId, epochId, authorizationId, bindingDigest, policyId, policyRevision, debitedAmount, budgetWindows }` — it does **not** carry `signatureHex` or `finalReceipt`.
   - Under the current PostgreSQL schema (`src/witness/schema.sql:81-94, 223-226`), `witness_signing_outbox` does **not** have a `signature_hex` or `signer_public_key` column.
   - Consequently, if the process crashes **after** etcd commits `TICKET_COMMIT` and **before** `onBeforePgCommit` writes `witness_receipts`, no durable signature exists in PostgreSQL or etcd without a schema/protocol extension.

---

## 2. Implemented Shared Recovery & Client-Retry Integration

### 2.1 Shared Transactional Finalization (`src/witness/grpc-service.ts`)
- Extracted `insertReceiptAndFinalizeTicketTx(phase3Client, params)` shared by both `commitViaEtcdConsensus()` (`onBeforePgCommit`) and `finalizeCommittedTicketFromRecovery()`.
- Added `GrpcWitnessServiceImpl.finalizeCommittedTicketFromRecovery(...)`:
  1. Calls `this.consensusCoordinator.reconcileCommittedEpoch(epochId)` (serialized under `ConsensusCoordinator.withMutex`, using `PostgresConsensusStore` only — no second projection writer).
  2. Executes a `SERIALIZABLE` transaction (`SET lock_timeout = '2500ms'`) acquiring locks in canonical order (`witness_epochs` → `witness_tickets` → `witness_signing_outbox` → `witness_accumulators`).
  3. Validates `witness_consensus_log` (`TICKET_COMMIT`) against `witness_tickets` (`ticketId`, `epochId`, `authorizationId`, `bindingDigest`, `sequenceNumber`).
  4. Checks `witness_receipts`:
     - If an existing matching receipt is present and `witness_tickets.state === 'COMMITTED'`, returns idempotently without touching `held_amount` or `current_amount`.
     - If an existing receipt conflicts on identity, throws `COMMITTED_TICKET_RECEIPT_CONFLICT`.
     - If an existing valid receipt is present while `state === 'COMMITTING_SIGNING_PENDING'`, finalizes `witness_tickets` (`'COMMITTED'`), `witness_signing_outbox` (`'COMPLETED'`), `held_amount` settlement, and `witness_audit_log` without re-inserting the receipt or double-debiting `current_amount`.
  5. When no receipt exists yet:
     - Validates `witness_signing_outbox.preimage` against ticket identity.
     - Requires explicit verifiable `signingEvidence` (`signatureHex` verified via `node:crypto` `verify` against `outbox.preimage` and `signer.getPublicKeyHex()` / `publicKeyHex`).
     - **Never fabricates a receipt** and **never assumes re-signing produces the same signature**.
     - **Never modifies `witness_accumulators.current_amount`** (`PostgresConsensusStore` remains the sole writer of `current_amount`).

### 2.2 Explicit Handling of Cases A–F
- **Case A (durable receipt or verified signing evidence present):** Atomically persists receipt (if not already persisted), updates `witness_epochs`, settles `held_amount` once, transitions `witness_tickets` to `'COMMITTED'` and `witness_signing_outbox` to `'COMPLETED'`.
- **Case B / C (crash after etcd commit without durable signature under current schema):** Consensus state (`witness_consensus_log`, `current_amount`) is projected; ticket finalization fails closed with `COMMITTED_TICKET_MISSING_SIGNING_EVIDENCE`, preserving `held_amount` and `COMMITTING_SIGNING_PENDING` state, never fencing the committed proposal.
- **Case D (KMS key version unavailable):** Fails closed with `COMMITTED_TICKET_SIGNING_KEY_UNAVAILABLE`, preserving consensus state and `held_amount`.
- **Case E (missing, malformed, or mismatched evidence):** Fails closed with `COMMITTED_TICKET_INVALID_SIGNING_EVIDENCE` / `COMMITTED_TICKET_RECEIPT_CONFLICT`.
- **Case F (repeated PG finalization failures):** Retried via `executeWithRetry` on transient serialization/lock errors; persistent errors increment `metricsSweeperFailed`, emit structured JSON `console.error` telemetry (without secrets/payloads), and preserve consensus state and `held_amount`.

### 2.3 Client Retry Integration (`src/witness/grpc-service.ts`)
- In `etcd-consensus` mode, retrying `commitTicket()` on a `COMMITTING_SIGNING_PENDING` ticket now calls `consensusCoordinator.inspectOrFencePendingTicketProposal(...)`:
  - `CONFIRMED_COMMITTED`: invokes `finalizeCommittedTicketFromRecovery(...)` (using in-process `pendingActiveLeaseCommits` evidence if available, or durable `witness_receipts`; failing closed with `FAILED_PRECONDITION` code `9` if durable signing evidence is absent).
  - `CONFIRMED_FAILED`: invokes `executeTerminalFencing(...)` and throws `FAILED_PRECONDITION` (code `9`).
  - `INDETERMINATE`: preserves state and throws retryable `UNAVAILABLE` (code `14`, `retryAfterMs: 250`).
- Existing `pg-only` `resumeState` behavior is unchanged.

### 2.4 Startup & Runtime Sweepers (`src/witness/grpc-service.ts`)
- `reconcileOrFenceOutboxRow()` (used by both `startupOutboxReconciliationSweep()` and `sweepExpiredOutboxLeases()`) invokes `finalizeCommittedTicketFromRecovery(...)` on `CONFIRMED_COMMITTED`, never terminally fencing or releasing `held_amount`, and reporting errors via `metricsSweeperFailed` + structured logs.

---

## 3. Minimum Required Schema / Protocol Change (For Future Owner Approval)

Under the current schema, a process crash **after** Phase 2 signing and etcd commit but **before** `onBeforePgCommit` leaves no durable signature in PostgreSQL or etcd. To enable autonomous post-crash receipt persistence without requiring in-memory state or KMS re-signing, one of the following explicitly approved changes is required:
1. **PostgreSQL Migration 008 (preferred minimal change):** Add `signature_hex TEXT NULL`, `signer_key_id VARCHAR(128) NULL`, and `signing_generation BIGINT NULL` to `witness_signing_outbox`, persisted via an atomic outbox update in Phase 2 *after* `signReceipt()` and *before* `proposeAndCommit()` (or read by `finalizeCommittedTicketFromRecovery()`).
2. **Protocol alternative:** Include `signatureHex` and `signerKeyId` in `TicketCommitPayload` (v2) so etcd itself durably replicates the signature.

No migration was added in this task.

---

## 4. Exact Files Changed & Verification

- **Modified:**
  - `src/witness/grpc-service.ts`
  - `test/witness/phase-3b2e-startup-daemon.test.ts`
- **Added:**
  - `docs/reports/BLK-05-PHASE-3B-2E-COMMITTED-TICKET-RECOVERY-REPORT.md`
- **Verification commands & results:**
  - `npx tsc --noEmit`: **PASS** (exit code `0`)
  - `npm run build`: **PASS** (exit code `0`)
  - `git diff --check -- src/witness/ test/witness/`: **PASS** (exit code `0`)
  - `NO_PROXY=127.0.0.1,localhost npx vitest run --maxWorkers=2 ...` (12 witness test files): **12 passed, 103/103 tests passed, 0 skipped**
- **Environment:** Real disposable PostgreSQL `16.15` (`127.0.0.1:5432`) and `InMemoryEtcdAdapter` simulation (**no live `etcd v3.5.18` cluster validation**). Phase 3C was not started; no Git history, migrations, or production infrastructure were modified.
