# Web3User Permission Lab — Stage 5I.60: Docker Build TypeScript Failure Investigation

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.60 Status:** **PASS (Investigation Only; Implementation BLOCKED Pending Explicit User Authorization)**  
**Overall Production Decision:** **NO-GO**

---

## 1. Executive Summary

The fresh Docker image build progressed past Docker Hub metadata fetch, Debian `apt-get`, `npm`, and `npm ci` (`156` packages, `0` vulnerabilities), then failed at `Dockerfile` lines 27–28 (`RUN npm run build && npx tsc --noEmit`) due to the six pre-existing TypeScript diagnostics in untracked `scripts/benchmark/run-p4-benchmarks.ts`.

- **`npm run build` (`tsc -p tsconfig.build.json`)** compiles only `src/**/*.ts` (excluding `test/**/*` and `src/persistent-replay-demo.ts`) and is **not** where these diagnostics originate.
- **`npx tsc --noEmit` (`tsconfig.json`, `"strict": true`)** includes `test/**/*.ts`, and three Vitest suites (`benchmark-telemetry-5i-40.test.ts`, `commit-queue-isolation-b4-5i-43a.test.ts`, `readiness-and-rpc-attempts-5i-49.test.ts`) import directly from `../../scripts/benchmark/run-p4-benchmarks.js`, pulling `scripts/benchmark/run-p4-benchmarks.ts` into the strict type-check graph.

---

## 2. Exact Six Diagnostics

All six errors are in `scripts/benchmark/run-p4-benchmarks.ts`:

| Line | Code | Message | Underlying Code |
|---|---|---|---|
| `259` | `TS18048` | `'res.reasons' is possibly 'undefined'.` | `throw new Error(\`DENY_RESERVE:\${res.reasons.join(",")}\`);` |
| `274` | `TS18048` | `'commit.reasons' is possibly 'undefined'.` | `reason: \`commit_denied:\${commit.reasons.join(",")}\`` |
| `276` | `TS18048` | `'commit.reasons' is possibly 'undefined'.` | `throw new Error(\`DENY_COMMIT:\${commit.reasons.join(",")}\`);` |
| `973` | `TS2353` | `'maxStaleAgeMs' does not exist in type 'RevocationFreshnessWorkerOptions'.` | `new RevocationFreshnessWorker({ pool: ctx.pool, registry: reg1, pollIntervalMs: 50, maxStaleAgeMs: 5000 })` |
| `974` | `TS2353` | `'maxStaleAgeMs' does not exist in type 'RevocationFreshnessWorkerOptions'.` | `new RevocationFreshnessWorker({ pool: ctx.pool, registry: reg2, pollIntervalMs: 50, maxStaleAgeMs: 5000 })` |
| `1405` | `TS18048` | `'c2b.reasons' is possibly 'undefined'.` | `c2b.reasons.includes("CACHED_RECEIPT_REPLAY")` |

---

## 3. Root-Cause Analysis

1. **Optional `reasons?: string[]` (Lines 259, 274, 276, 1405):** Under `"strict": true`, `res.reasons`, `commit.reasons`, and `c2b.reasons` are optional arrays (`string[] | undefined`), so direct `.join(",")` and `.includes(...)` without null-coalescing fail `TS18048`.
2. **Stale `maxStaleAgeMs` Option (Lines 973–974):** `src/witness/revocation-worker.ts:58-62,240` defines `RevocationFreshnessWorkerOptions.maxFreshnessSeconds?: number` (default `30`), **not** `maxStaleAgeMs`. Lines 971–972 of `run-p4-benchmarks.ts` already pass `maxFreshnessSeconds: 5` (`5000ms`) to `reg1` and `reg2`, confirming `maxStaleAgeMs: 5000` in lines 973–974 is an obsolete property name.

---

## 4. Git Status and File Ownership Findings

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1`.
- **`scripts/benchmark/run-p4-benchmarks.ts`:** Untracked (`?? scripts/benchmark/`), pre-existing workspace artifact prior to Stage 5I.40 and actively imported by three tracked/untracked Vitest suites (`benchmark-telemetry-5i-40.test.ts`, `commit-queue-isolation-b4-5i-43a.test.ts`, `readiness-and-rpc-attempts-5i-49.test.ts`).

---

## 5. Build Configuration Findings

- `package.json`: `"build": "tsc -p tsconfig.build.json"`.
- `tsconfig.json`: `strict: true`, `include: ["src/**/*.ts", "test/**/*.ts"]`.
- `tsconfig.build.json`: extends `./tsconfig.json`, `rootDir: "src"`, `include: ["src/**/*.ts"]`, `exclude: ["src/persistent-replay-demo.ts", "test/**/*"]`.
- `Dockerfile`: line 27–28 runs `RUN npm run build && npx tsc --noEmit` to validate both production SDK emission (`dist/`) and full strict type-checking across `src/` + `test/` (and imported helpers).

---

## 6. Fix Options Comparison and Recommendation

| Option | Files Affected | Runtime / Benchmark Behavior | SDK Compilation & Strictness | Required Validation | Risks & Rollback |
|---|---|---|---|---|---|
| **A + C (Recommended): Fix `reasons ?? []` and replace `maxStaleAgeMs: 5000` with `maxFreshnessSeconds: 5` in `run-p4-benchmarks.ts`** | `scripts/benchmark/run-p4-benchmarks.ts` only (6 lines) | Zero SDK runtime change; prevents `TypeError` if `reasons` is undefined and aligns `w1`/`w2` freshness window (`5s`) with `reg1`/`reg2` | **Full** (`tsconfig.json` strictness and `Dockerfile` `tsc --noEmit` preserved 100%) | `npx tsc --noEmit`, `npm run build`, Vitest (`benchmark-telemetry-5i-40`, `commit-queue-isolation-b4-5i-43a`, `readiness-and-rpc-attempts-5i-49`, `observability-readiness-5i-54`), fresh `docker build` | Very low risk; revert 6 lines in `run-p4-benchmarks.ts` |
| **B. Exclude `scripts/benchmark/` in `tsconfig.json`** | `tsconfig.json` | No behavior change, **but fails** because `test/witness/*.test.ts` explicitly imports `run-p4-benchmarks.js` (TypeScript still type-checks imported files) | Would require weakening test imports or `skipLibCheck`/removing `tsc --noEmit` | N/A | **Not recommended** (ineffective & weakens type safety) |
| **D. Suppress with `any` / `@ts-ignore` / `strict: false`** | `run-p4-benchmarks.ts` or `tsconfig.json` | Masks real API mismatch (`maxStaleAgeMs` silently ignored at runtime) | Weakens strictness | N/A | **Rejected** per Stage 5I.60 rules |

**Recommended Minimal Fix (Pending Explicit Approval):**
In `scripts/benchmark/run-p4-benchmarks.ts`:
- Line 259: `(res.reasons ?? []).join(",")`
- Line 274: `(commit.reasons ?? []).join(",")`
- Line 276: `(commit.reasons ?? []).join(",")`
- Lines 973–974: replace `maxStaleAgeMs: 5000` with `maxFreshnessSeconds: 5`
- Line 1405: `(c2b.reasons ?? []).includes("CACHED_RECEIPT_REPLAY")`

---

## 7. Tests Required (Post-Approval)

1. `npx tsc --noEmit` (expect exit code `0`)
2. `npm run build` (expect exit code `0`)
3. `npx vitest run test/witness/benchmark-telemetry-5i-40.test.ts test/witness/commit-queue-isolation-b4-5i-43a.test.ts test/witness/readiness-and-rpc-attempts-5i-49.test.ts test/witness/observability-readiness-5i-54.test.ts`
4. Fresh Docker build (`docker build -t web3user-permission-lab:stage-5i61 .`) and fresh-image `/healthz`, `/readyz`, `/metrics`, and PG outage/recovery verification.

---

## 8. Actions Not Performed

Per Phase 3 Authorization Gate:
- Did **not** modify `scripts/benchmark/run-p4-benchmarks.ts`, `src/`, `test/`, `Dockerfile`, `tsconfig.json`, or `tsconfig.build.json`.
- Did **not** change production defaults, commit/push, deploy, or run AWS/GCP operations.

---

## 9. Decision

- **Stage 5I.60 Investigation:** **PASS**
- **Implementation & Fresh Docker Build:** **BLOCKED** *(pending explicit user authorization for the 6-line fix in `scripts/benchmark/run-p4-benchmarks.ts`)*
- **Overall Production Decision:** **NO-GO**
