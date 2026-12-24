# Web3User Permission Lab — BLK-05 Phase 3B-1 Independent Implementation Audit

**Audit Mode:** STRICT READ-ONLY (no source, test, migration, database, or Git modifications)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / Baseline HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4`  
**Audited Scope:** BLK-05 Phase 3B-1 (`007_blk05_policy_and_accumulators.sql`, `.rollback.sql`, `state-machine-types.ts`, `state-machine.ts`, `snapshot-manager.ts`, `consensus-store.ts`, `cross-store-recovery.ts`, `grpc-service.ts`, `grpc-server.ts`, `phase-3b1-policy-migration.test.ts`, `cross-store-recovery-blk05.test.ts`, `BLK-05-PHASE-3B-1-IMPLEMENTATION-REPORT.md`)

---

## Final Verdict: **ACCEPTED WITH CONDITIONS**

Phase 3B-1 satisfies its authorized scope, preserves all `pg-only` (`BLK-02`) production defaults, passes `npx tsc --noEmit`, `npm run build`, `git diff --check`, and 112/112 tests across 10 Vitest suites, and leaves Phase 3B-2 (`ConsensusCoordinator` / `etcd-consensus`) unstarted. Two **MEDIUM** findings (**A-1** `window_id` 64-char truncation mismatch for long `clusterId`/`policyId` combinations, and **B-1** `pg-only` shared `window_id` on 007-migrated databases when `enableStrictAuthoritativePolicyInPgOnly=false`) and two **LOW** findings (**A-2**, **B-2**) are documented below as conditions to address before Phase 3B-2 / multi-policy cutover.

---

## Section A — Migration 007 Safety

Inspected: `src/witness/migrations/007_blk05_policy_and_accumulators.sql` (lines 1–161) and `src/witness/migrations/007_blk05_policy_and_accumulators.rollback.sql` (lines 1–56).

### Verified Properties
- **Legacy accumulator classification & mapping (`007_blk05_policy_and_accumulators.sql:61-132`):** Locks `witness_accumulators` rows `FOR UPDATE`, checks `witness_accumulator_migration_map` first (`lines 68-71`), and otherwise requires unambiguous single-`policy_id` lineage in `witness_tickets` (`lines 75-95`), single-`cluster_id` lineage via `witness_tickets JOIN witness_raft_state` (`lines 98-113`), and authoritative `MAX(p.revision)` in `witness_policies` (`lines 116-124`). Never uses `MAX(witness_tickets.policy_revision)` or `max_limit` matching.
- **Zero-ticket and zero-spend rows (`lines 82-85`):** Any row with `v_ticket_policy_count = 0` or `v_ticket_null_policy_count > 0` aborts, even if `current_amount = 0 AND held_amount = 0`, unless mapped in `witness_accumulator_migration_map`. Fail-closed; never invents defaults.
- **Multiple ticket revisions within one accumulator (`lines 92-124`):** Uses `COUNT(DISTINCT t.policy_id)` (not `policy_revision`), then resolves governing `policy_revision` from `witness_policies`. Multiple historical ticket revisions under one `policy_id` migrate cleanly.
- **Duplicate canonical identities (`lines 135-145, 155-158`):** Verifies zero duplicate `(cluster_id, policy_id, window_type, window_start)` groups before applying `NOT NULL` and `uq_witness_accumulators_canonical`.
- **Balance preservation (`lines 127-131`):** Updates only `cluster_id`, `policy_id`, `policy_revision`; `current_amount`, `held_amount`, `max_limit`, `window_type`, and `window_start` remain untouched.
- **Transactional atomicity & rerunnability (`lines 15-161`):** Wrapped in `BEGIN TRANSACTION; ... COMMIT;`. Uses `CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`, `pg_constraint` existence checks, and `WHERE cluster_id IS NULL OR policy_id IS NULL OR policy_revision IS NULL`, making `007` safely rerunnable on an already-migrated database.
- **Rollback guards (`007_blk05_policy_and_accumulators.rollback.sql:15-56`):** Aborts if `witness_policies` is non-empty (`lines 16-19`) or if `(window_type, window_start)` has multi-policy collisions (`lines 28-37`), unless `blk05.allow_destructive_rollback = 'true'` is explicitly set. When forced, rollback drops `witness_policies`, `witness_accumulator_migration_map`, and `cluster_id`/`policy_id`/`policy_revision` (discarding post-migration policy/identity state).

### Findings

#### Finding A-1 [MEDIUM] — `window_id` 64-character truncation mismatch between `reserveTicket()` and `ConsensusStateMachine` / `PostgresConsensusStore`
- **Locations:** `src/witness/schema.sql:67` (`window_id VARCHAR(64) PRIMARY KEY`), `src/witness/grpc-service.ts:1191`, `src/witness/state-machine.ts` (`getCanonicalAccumulatorKey()`), `src/witness/consensus-store.ts:1503-1550`.
- **Evidence:** `grpc-service.ts:1191` constructs `windowId = \`${this.clusterId}:${pId}:${normType}:${winStartSec}\`.slice(0, 64)`. By contrast, `getCanonicalAccumulatorKey()` in `state-machine.ts` does not truncate to 64 characters, and `PostgresConsensusStore.projectAccumulatorRow()` inserts the untruncated canonical key into `witness_accumulators.window_id` (`VARCHAR(64)`).
- **Failure scenario:** If `clusterId` + `policyId` + `windowType` + `windowStart` exceeds 64 characters, `reserveTicket()` silently truncates `window_id` (allowing two long `policy_id`s with the same 64-char prefix to collide on `window_id` `PRIMARY KEY`), while `PostgresConsensusStore` fails with PostgreSQL `22001: value too long for type character varying(64)`.
- **Required correction:** Before Phase 3B-2 / production multi-policy cutover, use a consistent deterministic fixed-length `window_id` (e.g., SHA-256 hex `<= 64` chars or widened column) across `grpc-service.ts`, `state-machine.ts`, and `consensus-store.ts`, while keeping `(cluster_id, policy_id, window_type, window_start)` as the canonical unique key.

#### Finding A-2 [LOW] — Pre-migration operator mapping requires pre-creating `witness_accumulator_migration_map` or `witness_policies`
- **Locations:** `src/witness/migrations/007_blk05_policy_and_accumulators.sql:17-35, 68-71, 116-124`.
- **Evidence:** Both `witness_policies` and `witness_accumulator_migration_map` are created inside Migration 007 itself (`CREATE TABLE IF NOT EXISTS`). If an operator upgrades an existing non-empty `witness_accumulators` table, `007` aborts unless `witness_policies` or `witness_accumulator_migration_map` was pre-created and seeded beforehand.
- **Assessment:** Fail-closed and safe (no default invention). Documented in `phase-3b1-policy-migration.test.ts` and should be noted in operator runbooks before running `007` on legacy databases.

---

## Section B — Policy Authority and Execution Paths

Inspected: `src/witness/grpc-service.ts`, `src/witness/consensus-store.ts`, `src/witness/state-machine.ts`.

1. **Who writes `witness_policies` in default `pg-only` mode?** Nobody. `PostgresConsensusStore.projectPolicyUpdate()` (`src/witness/consensus-store.ts:1420-1488`) is the sole writer to `witness_policies` in the repository; `GrpcWitnessServiceImpl` and `PostgresWitnessStore` never write to `witness_policies`.
2. **Who reads `witness_policies` in default `pg-only` mode?** Nobody. `GrpcWitnessServiceImpl.reserveTicket()` only queries `witness_policies` when `enableStrictAuthoritativePolicyInPgOnly === true` (`src/witness/grpc-service.ts:1169-1191`).
3. **What happens when `enableStrictAuthoritativePolicyInPgOnly = false`?**
   - `reserveTicket()` skips `witness_policies`, uses client-supplied `bw.max_cumulative_amount` (`grpc-service.ts:1194`), and sets `windowId = \`${bw.window_type}_${bw.window_start_seconds}\`` (`line 1193`).
   - If Migration 007 columns exist (`hasCanonicalAccumulatorCols`), it inserts `(window_id, cluster_id, policy_id, policy_revision, ...)` using `req.policy_id || "default"` and `req.policy_revision || 1` (`lines 1269-1287`).
4. **Can a new policy be accepted without an authoritative `witness_policies` record?**
   - When `enableStrictAuthoritativePolicyInPgOnly = false`: **Yes** (preserving `BLK-02` compatibility).
   - When `enableStrictAuthoritativePolicyInPgOnly = true`: **No** (`FAILED_PRECONDITION: Authoritative policy '${pId}' not found in witness_policies`, `grpc-service.ts:1188-1193`).
5. **Can client-supplied `max_cumulative_amount` influence authorization?**
   - When `enableStrictAuthoritativePolicyInPgOnly = false`: **Yes** (`line 1194`).
   - When `enableStrictAuthoritativePolicyInPgOnly = true`: **No** (`resolvedMaxLimit` is overwritten by `defObj.windowLimits[normType]` from `witness_policies`, `lines 1195-1204`).
6. **CommitTicket & pending reservations:**
   - `commitTicket()` (`grpc-service.ts:1375+`) reads immutable `policy_id` and `policy_revision` from `witness_tickets` without re-reading `witness_policies`.
   - `projectPolicyUpdate()` (`consensus-store.ts:1458-1487`) locks `witness_accumulators` rows `FOR UPDATE`, rejects `newLimit < current_amount + held_amount` with `POLICY_LIMIT_BELOW_COMMITTED_OR_HELD`, and atomically updates `policy_revision` and `max_limit`.

### Findings

#### Finding B-1 [MEDIUM] — Multi-policy `window_id` aliasing in `pg-only` mode on 007-migrated databases when `enableStrictAuthoritativePolicyInPgOnly = false`
- **Locations:** `src/witness/grpc-service.ts:1192-1195, 1269-1288`.
- **Evidence:** With `enableStrictAuthoritativePolicyInPgOnly = false`, `windowId` is `${bw.window_type}_${bw.window_start_seconds}` (omitting `policy_id`), and `INSERT INTO witness_accumulators ... ON CONFLICT (window_id) DO NOTHING` ignores conflicts on `window_id`.
- **Failure scenario:** On a 007-migrated DB with `enableStrictAuthoritativePolicyInPgOnly = false`, if two distinct policies (`pol-A`, `pol-B`) reserve for `(DAILY, 1700000000)`, both target `window_id = "DAILY_1700000000"` and share `pol-A`'s accumulator row.
- **Required correction:** Safe for single-policy `BLK-02` compatibility, but multi-policy deployments must enable `enableStrictAuthoritativePolicyInPgOnly: true` (or include `policy_id` in `windowId` when `hasCanonicalAccumulatorCols` is true).

#### Finding B-2 [LOW] — `POLICY_UPDATE` bypasses `parseAndValidatePolicyDefinition()` when `definitionJson === "{}"`
- **Locations:** `src/witness/state-machine.ts:1005-1013`, `src/witness/consensus-store.ts:1433-1456`.
- **Evidence:** Both functions skip `parseAndValidatePolicyDefinition()` if `definitionJson === "{}"`.
- **Failure scenario:** A `POLICY_UPDATE` carrying `"{}"` can be persisted into `witness_policies` without `windowLimits`, causing subsequent strict `ReserveTicket` calls to fail with `FAILED_PRECONDITION: Policy ... does not define limit`.
- **Required correction:** Intentional for legacy test compatibility in Phase 3B-1; remove the `"{}"` exemption once legacy consensus test fixtures are updated in Phase 3B-2.

#### Finding B-3 [INFO] — `ConsensusStateMachine.applyPolicyUpdate()` checks `cumulativeSpent` only, while `PostgresConsensusStore.projectPolicyUpdate()` enforces `current_amount + held_amount`
- **Locations:** `src/witness/state-machine.ts:1021-1026`, `src/witness/consensus-store.ts:1471-1478`.
- **Evidence:** `ApplicationState` models committed `cumulativeSpent` (not `held_amount`). `PostgresConsensusStore.projectPolicyUpdate()` locks `witness_accumulators FOR UPDATE` and enforces `newLimit >= current_amount + held_amount`, which is strictly stronger and protects active reservations.

---

## Section C — Reservation Concurrency

Inspected: `src/witness/grpc-service.ts:1035-1365`.

- **Lock ordering:** Verified **Rank 1 -> Rank 2 -> Rank 4 -> Rank 5**:
  1. **Rank 1 (`lines 1094-1105, 1179-1186`):** `witness_epochs ... FOR SHARE` -> `witness_policies ... FOR SHARE` (when `enableStrictAuthoritativePolicyInPgOnly=true`).
  2. **Rank 2 (`lines 1219-1246`):** `INSERT INTO witness_tickets`.
  3. **Rank 4 (`lines 1252-1342`):** `INSERT INTO witness_accumulators ... ON CONFLICT (window_id) DO NOTHING` -> `SELECT ... FROM witness_accumulators WHERE window_id = $1 FOR UPDATE [NOWAIT]` -> `UPDATE witness_accumulators SET held_amount = held_amount + $1`.
  4. **Rank 5 (`lines 1346-1350`):** `INSERT INTO witness_audit_log`.
- **Isolation, retries & rollback:** Runs under `BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE; SET lock_timeout = '2500ms';` (`line 1100`) inside `executeWithRetry("ReserveTicket", ..., 10)` (`line 1035`, retrying `40001`/`55P03`/`40P01` up to 10 times). If `cur + held + reqBig > max`, `await client.query("ROLLBACK")` (`line 1326`) undoes the Rank 2 `witness_tickets` insert before returning `DECISION_DENY`.
- **Two-transaction concurrency analysis:**
  - Suppose `TX1` and `TX2` concurrently call `reserveTicket` on the same budget window (`cur=400, held=0, max=500`, each requesting `200`).
  - Both acquire compatible `FOR SHARE` locks on `witness_epochs` / `witness_policies` and insert distinct `witness_tickets` rows.
  - At Rank 4: if the accumulator row exists, `TX1` acquires `FOR UPDATE [NOWAIT]`. With `NOWAIT` (`accumulatorLockTimeoutMs === 0`), `TX2` immediately fails with `55P03` and retries via `executeWithRetry` after `TX1` commits (`held=200`), then sees `400 + 200 + 200 > 500` and rolls back with `DECISION_DENY`. With `lock_timeout > 0`, `TX2` blocks until `TX1` commits, then PostgreSQL `SERIALIZABLE` throws `40001` (`could not serialize access due to concurrent update`), `TX2` retries with a fresh snapshot, sees `held=200`, and returns `DECISION_DENY`.
  - If the accumulator row does not yet exist, `TX2`'s `INSERT ... ON CONFLICT DO NOTHING` blocks until `TX1` commits/rolls back; upon `TX1` commit, `TX2`'s `FOR UPDATE` hits `40001` and retries cleanly.
  - **Result:** Two concurrent transactions cannot both pass budget validation and exceed `max_limit` (additionally guarded by `chk_budget_limit`).

---

## Section D — Snapshot Compatibility and Trust

Inspected: `src/witness/snapshot-manager.ts:370-630` and `src/witness/cross-store-recovery.ts:555-660, 1133-1175`.

- **v1, v2, v3 behavior (`snapshot-manager.ts:370-398`):**
  - `v1` is rejected with `LEGACY_SNAPSHOT_MISSING_ACCUMULATORS` unless `options?.allowLegacyV1` is `true`.
  - `v2` is rejected with `LEGACY_V2_SNAPSHOT_MISSING_POLICY_IDENTITY` unless `options?.allowLegacyV2` or `options?.singlePolicyCutoverContext` is provided.
  - `v3` requires per-accumulator `clusterId === m.clusterId` (`SNAPSHOT_CLUSTER_MISMATCH`), non-empty `policyId` (`MISSING_ACCUMULATOR_POLICY_ID`), `policyRevision >= 1` (`INVALID_ACCUMULATOR_POLICY_REVISION`), exact canonical key `${clusterId}:${policyId}:${windowType}:${windowStart}` (`NON_CANONICAL_ACCUMULATOR_KEY`), and no duplicate canonical keys (`DUPLICATE_ACCUMULATOR_KEY`).
- **`singlePolicyCutoverContext` validation (`lines 391-398, 596-613`):** Validates `m.clusterId === expectedClusterId` (`SNAPSHOT_CLUSTER_MISMATCH`), non-empty `policyId` and integer `policyRevision >= 1` (`LEGACY_V2_SNAPSHOT_AMBIGUOUS_MAPPING`), and rejects duplicate canonical keys after mapping (`LEGACY_V2_SNAPSHOT_AMBIGUOUS_MAPPING`).
- **`allowLegacyV2` semantics (`lines 600-602`):** When `allowLegacyV2: true` without `singlePolicyCutoverContext`, assigns `policyId = "legacy-pg-only"`, `policyRevision = 1` for explicit backward-compatibility recovery only.
- **Consensus recovery & etcd anchor trust (`cross-store-recovery.ts:562, 639-654, 1140`):** `cross-store-recovery.ts` strictly skips any snapshot with `rec.formatVersion !== 3`, and `CrossStoreCursorVerifier` returns `ANCHOR_MISSING` whenever `pgAppIndex > 0n && anchorKv === null`. No code path initializes an etcd cursor anchor from a PG-only snapshot.

---

## Section E — Scope and Regression

Inspected `git status --short`, `git diff -- src/witness/grpc-server.ts`, and `git diff --stat -- src/witness/ test/witness/`.

- **No Phase 3B-2 / `ConsensusCoordinator` / `etcd-consensus`:** Confirmed via codebase search (`Select-String`); `consensusMode: "pg-only"` remains the default.
- **Production defaults preserved:** `enableStrictAuthoritativePolicyInPgOnly` defaults to `false`; `healthPort`, `consensusRecoveryCheck`, `releaseCommitPreCheckConnBetweenPolls`, `enablePreTxAdmissionControl`, `maxAdmissionRetries` are unchanged; `src/witness/daemon.ts` was not modified.
- **Existing untracked files preserved:** `STAGE-5I-51-FINAL-REPORT.zip`, `funding/application/`, `scratch/`, and all prior reports remain untouched.
- **No non-disposable DB mutations:** All verification tests ran against isolated disposable PostgreSQL 16 databases.

---

## Conditions for Full Phase 3B-2 Closure
1. Resolve **Finding A-1** (`window_id` 64-char truncation mismatch between `grpc-service.ts` and `state-machine.ts`/`consensus-store.ts`).
2. Enforce **Finding B-1** (`enableStrictAuthoritativePolicyInPgOnly: true` or policy-scoped `window_id`) for multi-policy deployments on 007-migrated databases.
3. Remove the **Finding B-2** `definitionJson === "{}"` validation exemption once consensus test fixtures are upgraded.
