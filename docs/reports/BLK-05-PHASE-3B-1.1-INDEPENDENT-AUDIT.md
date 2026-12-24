# Web3User Permission Lab — BLK-05 Phase 3B-1.1 Independent Corrective Audit

**Audit Mode:** STRICT READ-ONLY (no code, test, migration, database, or Git modifications; no tests executed during this audit)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Audited Against:** `BLK-05-PHASE-3B-1-INDEPENDENT-AUDIT.md`, `BLK-05-PHASE-3B-1.1-CORRECTION-REPORT.md`, and approved Phase 3B-1 / 3B-1.1 specifications

---

## Final Verdict: **REQUIRES CORRECTION**

While `computeCanonicalWindowId()` and the `enableStrictAuthoritativePolicyInPgOnly` checks resolve the original truncation and multi-policy `window_id` aliasing issues for newly created windows, this audit identified **one HIGH** defect (**B-1.1**: `witness_tickets.window_id` diverges from `witness_accumulators.window_id` when `ReserveTicket` hits a legacy migrated accumulator row) and **one MEDIUM** defect (**A-1.1**: `computeCanonicalWindowId()` does not validate `windowStart` or non-empty `clusterId`/`policyId`). Both should be corrected before closing Phase 3B-1.1.

---

## 1. A-1: Canonical Window Identity

Inspected `computeCanonicalWindowId()` (`src/witness/state-machine.ts:324-339`) and all callers (`src/witness/consensus-store.ts:43, 1570`; `src/witness/grpc-service.ts:17, 1250, 1269`).

### Verified Properties
- **Deterministic & collision-resistant:** Uses `sha256(JSON.stringify(["w3u-window-id-v1", clusterId, policyId, normType, windowStart]))`, producing 64 lowercase hex characters with no `.slice(0, 64)` truncation.
- **Long IDs & normalization:** Handles `clusterId` and `policyId` up to column limits without truncation; normalizes `windowType` via `normalizeBudgetWindowType()` consistently across `state-machine.ts`, `consensus-store.ts`, and `grpc-service.ts`.
- **Canonical DB uniqueness:** `uq_witness_accumulators_canonical UNIQUE (cluster_id, policy_id, window_type, window_start)` remains authoritative; `PostgresConsensusStore.projectAccumulatorRow()` uses `ON CONFLICT DO NOTHING` (`consensus-store.ts:1577`).
- **No import cycles:** `grpc-service.ts` imports from `state-machine.ts`; `state-machine.ts` does not import `grpc-service.ts` or `consensus-store.ts`.

### Finding A-1.1 [MEDIUM] — `computeCanonicalWindowId()` does not reject invalid or unsafe `windowStart` values (or empty IDs)
- **Locations:** `src/witness/state-machine.ts:324-339`, `src/witness/grpc-service.ts:1165, 1250, 1269`.
- **Evidence:** `computeCanonicalWindowId()` calls `normalizeBudgetWindowType(windowType)` (which throws on invalid `windowType`), but passes `clusterId`, `policyId`, and `windowStart` straight into `JSON.stringify(...)` without checking `Number.isSafeInteger(windowStart) && windowStart >= 0` or non-empty `clusterId`/`policyId`.
- **Failure scenario:** If a caller supplies `windowStart = NaN`, `Infinity`, `-1`, or `1.5`, `JSON.stringify([..., NaN])` silently serializes `NaN` / `Infinity` as `null`, producing a valid 64-char hex digest for an invalid window timestamp instead of failing closed.
- **Required correction:** Validate `typeof clusterId === "string" && clusterId.trim().length > 0`, `typeof policyId === "string" && policyId.trim().length > 0`, and `typeof windowStart === "number" && Number.isSafeInteger(windowStart) && windowStart >= 0` inside `computeCanonicalWindowId()` (and `getCanonicalAccumulatorKey()`).

---

## 2. B-1: Multi-Policy Safety

Inspected `GrpcWitnessServiceImpl.reserveTicket()` (`src/witness/grpc-service.ts:1150-1370`), `commitTicket()` (`lines 2140-2175`), and `releaseTicket()` (`lines 2845-2920`).

### Verified Properties
- **Policy-scoped accumulator identity on 007 DBs:** When `canonicalColsPresent` is `true`, `reserveTicket()` always populates `cluster_id`, `policy_id`, `policy_revision`, and `computeCanonicalWindowId(...)` regardless of `enableStrictAuthoritativePolicyInPgOnly`.
- **Non-strict single-policy compatibility:** `enableStrictAuthoritativePolicyInPgOnly` defaults to `false`; single-policy `BLK-02` flows work on both pre-007 and post-007 schemas.
- **Strict mode validation (`lines 1166-1252`):** Requires non-empty `policy_id`, positive integer `policy_revision`, `reqRev === activeRev` in `witness_policies`, valid `definition_json` + `policy_hash` via `parseAndValidatePolicyDefinition()`, and defined `windowLimits[normType]`. Client `max_cumulative_amount` cannot override `resolvedMaxLimit`. Missing, mismatched, or malformed policies fail closed with `INVALID_ARGUMENT` / `FAILED_PRECONDITION`.

### Finding B-1.1 [HIGH] — `witness_tickets.window_id` diverges from `witness_accumulators.window_id` on legacy migrated accumulator rows
- **Locations:** `src/witness/grpc-service.ts:1228, 1250, 1269, 1278-1370` (`ReserveTicket`), `src/witness/grpc-service.ts:2846, 2869` (`ReleaseTicket`), and `CommitTicket` accumulator settlement.
- **Evidence:**
  1. In `ReserveTicket` Rank 2 (`lines 1228-1246`), `INSERT INTO witness_tickets (..., window_id, ...)` writes `windowId = computeCanonicalWindowId(...)` (a 64-char SHA-256 hex digest).
  2. In `ReserveTicket` Rank 4 (`lines 1295-1340`), `witness_accumulators` is locked by `(cluster_id, policy_id, window_type, window_start)` and updated using `lockedWindowId = String(acc.window_id)`.
  3. On a legacy database upgraded via Migration `007`, an existing `witness_accumulators` row retains its pre-007 `window_id` (e.g., `'win-mig-1'` or `'DAILY_1700000000'`), which is **not** equal to `computeCanonicalWindowId(...)`.
  4. `CommitTicket` and `ReleaseTicket` (`line 2846`) subsequently look up `witness_accumulators` by `ticket.window_id` (`WHERE window_id = $1`).
- **Failure scenario:** A `ReserveTicket` call hits a legacy migrated `witness_accumulators` row (`window_id = 'win-mig-1'`). `ReserveTicket` increments `held_amount` on `'win-mig-1'`, but records `witness_tickets.window_id = '<sha256>'`. When `CommitTicket` or `ReleaseTicket` runs, `WHERE window_id = '<sha256>'` matches **0 rows** — failing to settle or release `held_amount` on `'win-mig-1'` and leaving a permanent phantom hold.
- **Required correction:** After locking the `witness_accumulators` row in `ReserveTicket` Rank 4 (`lockedWindowId`), if `lockedWindowId !== windowId`, update `witness_tickets SET window_id = $1 WHERE ticket_id = $2` within the same transaction (and/or update `CommitTicket` and `ReleaseTicket` to resolve `witness_accumulators` by `(cluster_id, policy_id, window_type, window_start)` when 007 columns are present).

### Finding B-1.2 [LOW] — Concurrent first-reservation multi-policy guard relies on PostgreSQL `SERIALIZABLE` SSI `rw`-conflict detection
- **Locations:** `src/witness/grpc-service.ts:1100, 1259-1269`.
- **Evidence:** When two concurrent `ReserveTicket` transactions (`TX1` for `pol-A`, `TX2` for `pol-B`) run simultaneously on an empty `witness_accumulators` table with `enableStrictAuthoritativePolicyInPgOnly = false`, both read `0` rows from `SELECT 1 FROM witness_accumulators WHERE cluster_id = $1 AND policy_id <> $2 LIMIT 1` and each inserts its own policy row. Because `reserveTicket()` runs under `ISOLATION LEVEL SERIALIZABLE`, PostgreSQL SSI detects the mutual `rw`-antidependency cycle, aborts the second committer with SQLSTATE `40001`, and `executeWithRetry` retries it—whereupon the retry sees the first policy's committed row and fails closed with `MULTI_POLICY_REQUIRES_STRICT_AUTHORITATIVE_POLICY`.
- **Assessment:** Safe under PostgreSQL `SERIALIZABLE` (enforced at `line 1100`), though an explicit cluster-scoped lock or configuration flag would make the serialization independent of SSI predicate-lock behavior.

---

## 3. Policy Revision and Pending-Ticket Behavior

- **New reservations:** Under strict mode, `reserveTicket()` enforces `reqRev === activeRev` against `witness_policies` (`grpc-service.ts:1194-1201`).
- **Pending tickets & `CommitTicket`:** `witness_tickets.policy_revision` is immutable once reserved (`line 1228`). `CommitTicket` settles using `ticket.policy_revision` (`line 1777`) without re-validating against newer `witness_policies` revisions, so pending reservations settle cleanly after a policy upgrade.
- **Policy updates:** `PostgresConsensusStore.projectPolicyUpdate()` (`consensus-store.ts:1458-1487`) preserves `current_amount` and `held_amount` while atomically updating `policy_revision` and `max_limit`.

---

## 4. Regression and Scope Verification

- **Diff & working tree:** Inspected `git status --short` and `git diff --stat`; no Phase 3B-2 `ConsensusCoordinator`, no `etcd-consensus` activation, no production default changes (`consensusMode: "pg-only"`, `enableStrictAuthoritativePolicyInPgOnly: false`, `healthPort=undefined`), and all untracked files (`STAGE-5I-51-FINAL-REPORT.zip`, `funding/application/`, `scratch/`, prior reports) are preserved.
- **Reported test evidence:** `BLK-05-PHASE-3B-1.1-CORRECTION-REPORT.md` reports `npx tsc --noEmit` (exit 0), `npm run build` (exit 0), `git diff --check` (exit 0), and 11/11 Vitest files (122/122 tests, 0 skipped). *(Not re-executed during this read-only audit.)*

---

## Required Corrections Before Phase 3B-1.1 Closure
1. **[HIGH — Finding B-1.1]:** Sync `witness_tickets.window_id` with `lockedWindowId` in `ReserveTicket` Rank 4 (and/or settle `CommitTicket`/`ReleaseTicket` by canonical 4-tuple on 007-migrated databases) so legacy migrated `witness_accumulators` rows never suffer orphaned `held_amount`.
2. **[MEDIUM — Finding A-1.1]:** Validate `Number.isSafeInteger(windowStart) && windowStart >= 0` and non-empty `clusterId` / `policyId` inside `computeCanonicalWindowId()` (and `getCanonicalAccumulatorKey()`).
