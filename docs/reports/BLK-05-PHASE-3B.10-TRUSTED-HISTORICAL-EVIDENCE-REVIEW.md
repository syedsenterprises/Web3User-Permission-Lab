# Web3User Permission Lab — BLK-05 Phase 3B.10: Trusted Historical Evidence & Chain Integrity Review

**Date:** 2026-12-14  
**Mode:** DESIGN ONLY — NO IMPLEMENTATION AUTHORIZED  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  

---

## 1. Executive Verdict

**Verdict: `ARCHITECTURE BLOCKED — INDEPENDENT HISTORICAL TRUST NOT ESTABLISHED`**

Inspection of the current repository confirms that **no independent historical trust anchor currently exists** for PostgreSQL receipt-chain checkpoints, `witness_sequence_gaps`, or historical signer-key metadata:
1. `witness_epochs.chain_head_hash` (`src/witness/schema.sql:218`) is a mutable column in the same PostgreSQL database being restored.
2. `witness_sequence_gaps` (`src/witness/schema.sql:180-196`) lacks `BEFORE UPDATE / DELETE` immutability triggers, lacks `cluster_id`, and is not anchored in `etcd` or KMS-signed checkpoints—meaning a restored or tampered database could fabricate or omit gap rows.
3. No `witness_signer_keys` historical key registry exists in `src/witness/schema.sql` or `src/witness/migrations/`.
4. `GrpcWitnessServiceImpl.finalizePhase3()` (`src/witness/grpc-service.ts:1995-1996`) computes `receipt_chain_hash` via `this.sha256(`${priorChainHead}:${JSON.stringify(finalReceipt)}`)` (JS insertion-order JSON, not `computeCanonicalPayloadHash`), and `executeTerminalFencing()` (`line 2512`) computes `gapHash = this.sha256(`${priorChainHead}:GAP:${epochId}:${sequenceNumber}`)`, while `PHASE1_ROLLBACK` (`line 1749`) writes `gap_hash = ''` without advancing `chain_head_hash`.

Until the trusted checkpoint, immutable/anchored gap, and append-only historical signer-key architectures specified below are approved and implemented, historical receipt reconstruction cannot rely on independent trust.

---

## 2. Repository Evidence (Exact File Paths & Line References)

| Artifact / Mechanism | Exact Location | Observed State |
|---|---|---|
| Receipt construction (`finalReceipt`) | `src/witness/grpc-service.ts:1406-1435, 1800-1832` | Constructs object with both `snake_case` and `camelCase` keys; `BigInt` fields serialized as decimal strings. |
| Receipt-chain hash formula | `src/witness/grpc-service.ts:1994-1996` | `receiptJson = JSON.stringify(finalReceipt)`; `receiptChainHash = this.sha256(`${priorChainHead}:${receiptJson}`)`. |
| Canonical preimage (KMS signing) | `src/witness/signing.ts:140-230` | `formatCanonicalPreimage()` normalizes `budgetWindows` via `normalizeBudgetWindowType()` (`HOURLY`/`DAILY`). |
| `OUTBOX_FENCED` gap hash | `src/witness/grpc-service.ts:2511-2536` | `gapHash = this.sha256(`${priorChainHead}:GAP:${epochId}:${sequenceNumber}`)`; updates `witness_epochs.chain_head_hash = gapHash`. |
| `PHASE1_ROLLBACK` gap write | `src/witness/grpc-service.ts:1746-1758` | Inserts `gap_hash = ''`, does **not** advance `witness_epochs.chain_head_hash`. |
| `witness_sequence_gaps` schema | `src/witness/schema.sql:180-196, 235-236` | PK `(epoch_id, sequence_number)`; has `BEFORE TRUNCATE` trigger only; **no** `UPDATE`/`DELETE` immutability trigger, **no** `cluster_id`. |
| `witness_epochs.chain_head_hash` | `src/witness/schema.sql:217-221` | Mutable column in PG; updated by `finalizePhase3` and `executeTerminalFencing`. |
| `witness_signer_keys` | N/A | **Does not exist** in `schema.sql` or `migrations/001..005`. |

---

## 3. Existing Chain-Hash Algorithm & Canonicalization Findings

- **Hash Function:** SHA-256 over UTF-8 string, output as 64-char lowercase hex (`createHash("sha256").update(...).digest("hex")`).
- **Receipt Serialization:** `JSON.stringify(finalReceipt)` (`src/witness/grpc-service.ts:1995`), **NOT** `computeCanonicalPayloadHash` (`src/witness/state-machine.ts` / `canonical-serializer.ts`).
- **Field Ordering & Normalization:** Relies on fixed JS property insertion order (`version`, `witness_id`, `epoch_id`, `sequence_number`, `ticket_id`, `authorization_id`, `binding_digest`, `policy_id`, `policy_revision`, `debited_amount`, `budget_windows`, `committed_at_seconds`, `signature`, followed by `camelCase` equivalents `witnessId`..`committedAtSeconds`). `BigInt` values are decimal strings; timestamps are integer Unix seconds; `budgetWindows[].windowType` is normalized via `normalizeBudgetWindowType()`.
- **Compatibility with Phase 3B.9:** Phase 3B.9's proposed historical reconstruction **matches** the production formula `SHA256("${predecessorChainHash}:${receiptJson}")` **only if** reconstruction serializes `finalReceipt` using the exact `grpc-service.ts:1800-1832` property order (and accounts for `gap_hash = sha256("${priorChainHead}:GAP:${epochId}:${sequenceNumber}")` on `OUTBOX_FENCED` vs `gap_hash = ''` on `PHASE1_ROLLBACK`).

---

## 4. Trusted Historical Checkpoint Architecture (Proposed)

To eliminate reliance on mutable `witness_epochs.chain_head_hash` in the same PG database:
1. **Authoritative Checkpoint Source:**
   - **Primary:** Consensus-committed `v2` snapshots (`SnapshotManager`) whose `snapshotHash`, `chainHeadHash`, `sequenceNumber`, `appLogIndex`, `clusterId`, `epochId`, and `createdAtSeconds` are committed in **`etcd` consensus log** (`SNAPSHOT_CHECKPOINT` or `cursor-anchor` + immutable `etcd` log key) **and** signed by an offline/KMS checkpoint key (or `WitnessSigner` with dedicated checkpoint domain prefix `WEB3USER_CHECKPOINT_V1:`).
2. **Checkpoint Binding & Immutability:**
   - Payload binds `{ formatVersion: 1, clusterId, epochId, epochHeight, appLogIndex, sequenceNumber, receiptChainHash, snapshotHash, createdAtSeconds, signerKeyId }`.
   - Stored append-only in `etcd` (`/web3user/clusters/<clusterId>/epochs/<epochId>/checkpoints/<seq>`) with `Create == 0` CAS (cannot be replaced or rolled back) + PG `witness_chain_checkpoints` with `BEFORE UPDATE/DELETE/TRUNCATE` triggers.
3. **Checkpoint-Signing Keys:**
   - Managed via KMS/HSM or dedicated checkpoint key registry with `(key_id, public_key_pem, valid_from_seconds, retired_at_seconds, revoked_at_seconds, compromise_invalidation)` anchored in `etcd`.
4. **Survival Across PITR, Snapshot Restoration & Compaction:**
   - `etcd` holds the latest checkpoint + `cursor-anchor`; if PG undergoes PITR rollback, `CrossStoreCursorVerifier` detects `PG_AHEAD_DIVERGED` / `OPERATOR_RECONCILIATION_REQUIRED` and refuses to trust PG's rolled-back `chain_head_hash`.
5. **Verification Path:**
   - Start from the nearest trusted checkpoint at `seq_cp <= targetSeq`, verify its KMS signature + `etcd` anchor/log presence, walk every receipt and chained `gap_hash` forward to `targetSeq`, and forward-verify from `targetSeq` to the next trusted checkpoint or `etcd`-anchored chain head.
   - If a checkpoint is missing, stale, contradictory, or fails signature verification -> **fail closed (`TRUSTED_CHECKPOINT_UNAVAILABLE` / `CHECKPOINT_CONFLICT`)**.

---

## 5. Sequence-Gap Schema & Durability Audit (`witness_sequence_gaps`)

- **Existing Schema (`schema.sql:180-196, 235-236`):** `(epoch_id, sequence_number)` PK, `gap_reason`, `ticket_id`, `gap_hash`, `detected_at_seconds`, `details`. Has `BEFORE TRUNCATE` trigger only.
- **Identified Durability Deficiencies:**
  1. **Mutable rows:** No `BEFORE UPDATE` or `BEFORE DELETE` trigger—an operator or compromised DB session could alter or delete gap rows.
  2. **No `cluster_id`:** Not scoped by `cluster_id`.
  3. **Unauthenticated `PHASE1_ROLLBACK` gaps:** `grpc-service.ts:1749` writes `gap_hash = ''`, which is not bound into `chain_head_hash`.
  4. **No external anchor:** A restored PG database cannot independently prove a gap was recorded at failure time rather than fabricated post-restore.
- **Required Design for Phase 3B+:**
  - Add `BEFORE UPDATE / DELETE` immutability triggers on `witness_sequence_gaps`.
  - Include `cluster_id` and record sequence gaps as consensus events (`SEQUENCE_GAP_RECORDED` in `etcd` consensus log, or bound inside `TICKET_COMMIT` / `OUTBOX_FENCED` consensus records) so gap existence is proved by `etcd` / trusted checkpoints, not PG alone.

---

## 6. Historical Signer-Key Registry Architecture (Proposed)

- **Append-Only, Tamper-Evident Registry (`witness_signer_keys` in PG + `etcd` key-event log `/web3user/clusters/<clusterId>/keys/...`):**
  - Fields: `cluster_id`, `witness_id`, `key_id`, `fencing_generation`, `public_key_fingerprint` (SHA-256 of SPKI), `public_key_pem`, `valid_from_seconds`, `retired_at_seconds`, `revoked_at_seconds`, `recorded_at_seconds`, `revocation_reason` (`NORMAL_ROTATION` | `KEY_COMPROMISE` | `ADMIN_REVOKE`), `invalidate_earlier_signatures` (`boolean`), `signing_operation_id` / `actor_id`, `registry_entry_hash` (chained), `registry_signature`.
- **Effective Time vs Recorded Time:**
  - `effective_time` (`valid_from_seconds`, `retired_at_seconds`, `revoked_at_seconds`): governs whether a signature created at `committed_at_seconds` was valid at signing time.
  - `recorded_at_seconds`: when the registry recorded the event (audit trail; never overrides `invalidate_earlier_signatures`).
- **Verification Matrix:**
  - Normally retired after signing (`valid_from <= committed_at < retired_at`, not compromised): **VALID** if Ed25519 signature verifies.
  - Revoked effective before/at signing (`revoked_at <= committed_at`): **FAIL (`HISTORICAL_SIGNER_KEY_REVOKED`)**.
  - Revoked after signing with `KEY_COMPROMISE` (`invalidate_earlier_signatures: true`): **FAIL (`HISTORICAL_SIGNER_KEY_COMPROMISED`)**.
  - Missing/contradictory metadata or restored DB with older key history (detected via `etcd` key-log anchor mismatch): **FAIL (`HISTORICAL_SIGNER_KEY_UNAVAILABLE` / `KEY_REGISTRY_DIVERGENCE`)**.

---

## 7. Historical Verification Acceptance Matrix (**ALL NOT EXECUTED — DESIGN ONLY**)

| # | Scenario | Expected Result | Fail-Closed Error / Status | Required Durable Evidence | Recovery Mode |
|---|---|---|---|---|---|
| 1 | Valid historical receipt with trusted checkpoint | **PASS** | `ALREADY_APPLIED` / reconstructed | Trusted checkpoint + intermediate receipts/gaps + valid Ed25519 sig | Automatic |
| 2 | Missing predecessor receipt with authenticated gap | **PASS** | `ALREADY_APPLIED` / reconstructed | Trusted checkpoint + `etcd`-anchored `witness_sequence_gaps` (`gap_hash`) | Automatic |
| 3 | Missing predecessor receipt without authenticated gap | **FAIL** | `HISTORICAL_GAP_UNACCOUNTED` | None (gap unverified) | Operator reconciliation |
| 4 | Corrupted predecessor chain hash | **FAIL** | `RECEIPT_CHAIN_HASH_MISMATCH` | Hash mismatch vs checkpoint | Operator reconciliation |
| 5 | Corrupted intermediate receipt | **FAIL** | `RECEIPT_CHAIN_HASH_MISMATCH` | Intermediate receipt fails SHA-256 link | Operator reconciliation |
| 6 | Corrupted successor receipt | **FAIL** | `RECEIPT_CHAIN_HASH_MISMATCH` | Forward-link verification fails | Operator reconciliation |
| 7 | Missing or invalid checkpoint | **FAIL** | `TRUSTED_CHECKPOINT_UNAVAILABLE` | No valid signed/anchored checkpoint | Operator reconciliation |
| 8 | Checkpoint rollback after PG PITR | **FAIL** | `PG_AHEAD_DIVERGED` / `OPERATOR_RECONCILIATION_REQUIRED` | `etcd` anchor/checkpoint ahead of PG | Operator reconciliation |
| 9 | Normal key retirement after signing | **PASS** | Valid historical sig | `witness_signer_keys` (`valid_from <= committed_at < retired_at`) + `etcd` anchor | Automatic |
| 10 | Revocation effective before signing | **FAIL** | `HISTORICAL_SIGNER_KEY_REVOKED` | `revoked_at <= committed_at` | Operator reconciliation |
| 11 | Retroactive key compromise | **FAIL** | `HISTORICAL_SIGNER_KEY_COMPROMISED` | `KEY_COMPROMISE` + `invalidate_earlier_signatures=true` | Operator reconciliation |
| 12 | Missing signer-key history | **FAIL** | `HISTORICAL_SIGNER_KEY_UNAVAILABLE` | Key metadata absent or unanchored | Operator reconciliation |
| 13 | Missing gap history after compaction | **FAIL** | `HISTORICAL_CHAIN_EVIDENCE_MISSING` | No covering trusted checkpoint | Operator reconciliation |
| 14 | Conflicting checkpoint and PG chain head | **FAIL** | `CHECKPOINT_CONFLICT` | PG `chain_head_hash` disagrees with `etcd`/KMS checkpoint | Operator reconciliation |
| 15 | Cross-epoch receipt-chain verification | **PASS / FAIL** | `EPOCH_LINEAGE_VERIFIED` or `UNVERIFIED_EPOCH_LINEAGE` | `EPOCH_ADVANCE` lineage + per-epoch trusted checkpoints | Automatic if valid |

---

## 8. Required Changes for a Future Implementation Phase
1. Implement KMS/HSM-signed + `etcd`-anchored `witness_chain_checkpoints` (`SNAPSHOT_CHECKPOINT`).
2. Add `BEFORE UPDATE / DELETE` immutability triggers, `cluster_id`, and `etcd` consensus anchoring for `witness_sequence_gaps`.
3. Implement append-only `witness_signer_keys` (PG + `etcd` key-event log) with `effective_time` vs `recorded_at_seconds` and compromise invalidation.
4. Standardize `finalReceipt` canonicalization or store exact pre-hashed `receipt_json` in consensus payloads for deterministic historical reconstruction.

---

## 9. Remaining Open Owner Decisions (Preserved Unchanged)
1. **Mid-window policy `maxLimit` decrease:** Reject via `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD` or defer until next `window_start` rollover?
2. **Snapshot `createdAtSeconds` clock source:** Host `Date.now()` vs PostgreSQL `clock_timestamp()`?
3. **PG-only `ReserveTicket` policy authority:** Require `witness_policies` in `pg-only` mode or scope to `etcd-consensus` mode only?

---

## 10. Updated Blocker List
1. No independent trusted checkpoint mechanism (`witness_epochs.chain_head_hash` is mutable in PG).
2. `witness_sequence_gaps` lacks `UPDATE`/`DELETE` immutability triggers, `cluster_id`, and `etcd` anchoring.
3. No `witness_signer_keys` historical key registry exists in `schema.sql` or migrations.
4. `ConsensusCoordinator` and atomic server-side `etcd` fencing `txn()` are not yet implemented.
5. `GrpcWitnessServiceImpl.reserveTicket()` still trusts `req.budget_windows[0].max_cumulative_amount` and acquires Rank 4 before Rank 2.
6. `witness_accumulators` lacks `cluster_id` and `policy_id`.
7. `grpc-server.ts:333-335` still runs `startupOutboxReconciliationSweep()` before `consensusRecoveryCheck()`.
8. Live `etcd` v3.5.18 integration tests and staging DR drills (`BLK-06`/`07`/`08`) have not been executed.

---

## 11. Explicit Authorization Boundary & Final Recommendation
- **Authorization Boundary:** Strictly **DESIGN ONLY**. No source code, tests, schemas, migrations, databases, infrastructure, production defaults, or Git history were modified, and **zero** tests were executed.
- **Recommendation:** Do **not** authorize Phase 3B implementation of historical receipt reconstruction until trusted checkpoints, immutable/anchored `witness_sequence_gaps`, and `witness_signer_keys` are added to the Phase 3B implementation plan (or explicitly scope Phase 3B.1–3B.4 to fail closed with `RECEIPT_MISSING_AFTER_CONSENSUS_COMMIT` without attempting historical reconstruction).
