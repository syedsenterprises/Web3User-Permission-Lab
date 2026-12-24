# BLK-05 Phase 3B-1.2 — Independent Corrective Audit

**Audit Mode:** STRICT READ-ONLY (no code, test, migration, database, or Git modifications; no tests executed during this audit)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Audited Scope:** `src/witness/grpc-service.ts`, `src/witness/state-machine.ts`, `test/witness/phase-3b1-policy-migration.test.ts`, `docs/reports/BLK-05-PHASE-3B-1.2-CORRECTION-REPORT.md`

---

## Final Verdict: **ACCEPTED**

Phase 3B-1.2 cleanly resolves both **Finding B-1.1 [HIGH]** and **Finding A-1.1 [MEDIUM]** without introducing lock-order inversions or breaking `pg-only` (`BLK-02`) defaults. Two minor **LOW** hardening observations (explicit `rowCount === 1` assertions on `ReserveTicket`'s own `UPDATE`s and `executeTerminalFencing()`) and minor test-gap notes (**INFO**) are recorded below for completeness; none block acceptance.

---

## 1. Legacy Accumulator Identity & Transaction Correctness

Inspected `ReserveTicket` (`src/witness/grpc-service.ts:1150-1425`), `CommitTicket` (`lines 2140-2270`), `ReleaseTicket` (`lines 2845-2960`), and `executeTerminalFencing()` (`lines 2655-2740`).

### Verified Properties
1. **Legacy `window_id` reservation & reconciliation (`lines 1349-1420`):** On 007-migrated databases (`canonicalColsPresent === true`), `ReserveTicket` Rank 4 locks `witness_accumulators` by `(cluster_id, policy_id, window_type, window_start)` (`FOR UPDATE [NOWAIT]`), increments `held_amount` on `lockedWindowId`, and—when `lockedWindowId !== windowId`—updates `witness_tickets.window_id = lockedWindowId` (`lines 1404-1412`) and updates `windowId` for the Rank 5 `witness_audit_log` entry (`line 1419`) inside the same `SERIALIZABLE` transaction before `COMMIT`.
2. **Atomic rollback on failure:** Both `held_amount` increment and `witness_tickets.window_id` reconciliation execute inside `BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE` (`line 1100`); any exception triggers `ROLLBACK` via `executeWithRetry()`.
3. **Commit & Release settlement (`lines 2208-2225, 2918-2950`):**
   - `CommitTicket` Phase 3 updates `witness_accumulators` using `ticket.window_id` and explicitly checks `if (accUpd.rowCount !== 1)` -> `await phase3Client.query("ROLLBACK")` and throws `FAILED_PRECONDITION`.
   - `ReleaseTicket` locks `witness_accumulators` `FOR UPDATE [NOWAIT]`, checks `if (accSel.rows.length === 0)` -> `ROLLBACK` + `FAILED_PRECONDITION`, updates `held_amount`, and checks `if (accUpd.rowCount !== 1)` -> `ROLLBACK` + `FAILED_PRECONDITION`.
4. **Duplicate & retry safety:** `CommitTicket` rejects tickets not in `COMMITTING_SIGNING_PENDING` (`line 2144`) and handles `COMMITTED` idempotently; `ReleaseTicket` handles `RELEASED` idempotently (`lines 2892-2899`) and rejects `COMMITTED` (`line 2885`). Neither path can double-debit or double-release.
5. **Lock order & pending tickets:** Preserves **Rank 1 (`witness_epochs`, `witness_policies`) -> Rank 2 (`witness_tickets`) -> Rank 4 (`witness_accumulators`) -> Rank 5 (`witness_audit_log`)**. Reconciling our own newly inserted uncommitted `ticketId` row after Rank 4 introduces no lock-order inversion or cross-transaction wait. Pending tickets keep their immutable `policy_revision` and settle cleanly after newer policy revisions are published.

### Minor Findings (Non-Blocking)
- **Finding 1.1 [LOW] — `ReserveTicket` `UPDATE`s do not explicitly assert `rowCount === 1`:** `src/witness/grpc-service.ts:1396-1412` does not check `rowCount === 1` on `UPDATE witness_accumulators` or `UPDATE witness_tickets`. Risk is minimal because `lockedWindowId` was just locked `FOR UPDATE` at `line 1349` and `ticketId` was just inserted by the same transaction at Rank 2.
- **Finding 1.2 [LOW] — `executeTerminalFencing()` accumulator `UPDATE` does not check `rowCount !== 1`:** `src/witness/grpc-service.ts:2676-2681` and the subsequent `held_amount` release use `outboxCheck.window_id` (which is now reconciled at `ReserveTicket` time), but unlike `CommitTicket` and `ReleaseTicket`, `executeTerminalFencing()` was not updated with an explicit `rowCount !== 1` guard.

---

## 2. Canonical Identity Validation

Inspected `validateCanonicalIdentityInputs()`, `getCanonicalAccumulatorKey()`, and `computeCanonicalWindowId()` (`src/witness/state-machine.ts:309-368`) and all callers (`grpc-service.ts:1250, 1269`; `consensus-store.ts:1570`; `state-machine.ts:1180`).

- Rejects empty or whitespace-only `clusterId` and `policyId` (`INVALID_CANONICAL_IDENTITY`).
- Rejects non-number, negative, fractional, `NaN`, `±Infinity`, and unsafe-integer `windowStart` values via `typeof windowStart !== "number" || !Number.isSafeInteger(windowStart) || windowStart < 0`.
- Normalizes `windowType` consistently via `normalizeBudgetWindowType()`.
- Preserves exact deterministic 64-char SHA-256 hex output (`["w3u-window-id-v1", clusterId, policyId, normType, windowStart]`) for all valid inputs.

---

## 3. Migration & Backward Compatibility

- Legacy migrated `witness_accumulators` rows retain their original `window_id` (e.g., `'win-mig-1'`, `'win-legacy-mig'`) and are uniquely constrained by `(cluster_id, policy_id, window_type, window_start)`.
- `ReserveTicket` (`lines 1330, 1354`) uses `ON CONFLICT DO NOTHING` and locks by canonical 4-tuple, then reconciles `witness_tickets.window_id` to `lockedWindowId`, preventing duplicate accumulator creation or orphaned holds.

---

## 4. Regression Evidence Review

Inspected `test/witness/phase-3b1-policy-migration.test.ts:1103-1315` (Tests 8 & 9) and `docs/reports/BLK-05-PHASE-3B-1.2-CORRECTION-REPORT.md`.

- **Genuine PostgreSQL 16 coverage:** Test 8 exercises a real disposable PostgreSQL 16 database through Migration 007, legacy `'win-legacy-mig'` reservation, `witness_tickets.window_id` reconciliation, rev 2 policy upgrade while pending, `CommitTicket` settlement, `ReleaseTicket` refund, new canonical accumulator creation, and fail-closed `CommitTicket` / `ReleaseTicket` after accumulator deletion. Test 9 verifies all 11 invalid-input cases and valid determinism.
- **Not explicitly repeated in Tests 8–9 [INFO]:** Duplicate `CommitTicket`/`ReleaseTicket` idempotent replay on a legacy accumulator, synthetic `UPDATE witness_tickets` failure rollback, and `40001` retry during legacy reservation (duplicate settlement/retry mechanics are covered in existing witness suites).
- **Reported verification:** `BLK-05-PHASE-3B-1.2-CORRECTION-REPORT.md` reports `npx tsc --noEmit` (exit 0), `npm run build` (exit 0), `git diff --check` (exit 0), and 11/11 Vitest suites (124/124 tests, 0 skipped). *(Not re-executed during this read-only audit.)*

---

## 5. Scope & Production Safety

- `consensusMode: "pg-only"` and `enableStrictAuthoritativePolicyInPgOnly: false` remain defaults.
- Phase 3B-2 (`ConsensusCoordinator` / `etcd-consensus`) has not started.
- No production/staging migrations, infrastructure changes, commits, pushes, merges, or deployments occurred; unrelated modifications and untracked files remain intact.
