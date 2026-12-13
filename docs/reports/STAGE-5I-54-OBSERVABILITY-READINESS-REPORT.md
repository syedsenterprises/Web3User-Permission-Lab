# Web3User Permission Lab — Stage 5I.54: Witness Observability & Readiness Hardening Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.54 Decision:** **PASS (Observability & Bounded Readiness Hardening Complete; Overall Production Decision Remains NO-GO Pending External Gates B/C & Alert Receiver)**

---

## 1. Root Cause Analysis (`/readyz` Timeout During PostgreSQL Outage)

In Stage 5I.53, `/readyz` timed out at the 3s probe client (`OUTAGE_RZ=0`) during `docker compose stop postgres`. Inspection of `src/witness/grpc-server.ts` (`checkHealth()`) showed:
- `checkHealth()` executed `await pool.query("SELECT 1")` with **no timeout bound**.
- When the `postgres` container stopped, `pg.Pool` (whose default `connectionTimeoutMillis` is `0` / unbounded) blocked waiting on connection acquisition / TCP+DNS resolution to `postgres:5432`, causing `/readyz` to stall past the 3s HTTP probe timeout instead of returning HTTP `503`.

---

## 2. Implementation Changes

Modified `src/witness/grpc-server.ts` only (plus new focused test file `test/witness/observability-readiness-5i-54.test.ts`):
1. Added optional `healthCheckTimeoutMs?: number` to `GrpcServerOptions` (default `1500` ms, clamped `>= 1`).
2. Updated `checkHealth()` to short-circuit with `databaseAvailable: false` when `serverStopped` is true, and otherwise race `pool.query("SELECT 1")` against a bounded `setTimeout` (`timer.unref?.()`, cleared in `finally`, with late query rejection caught cleanly).
3. Added `renderPrometheusMetrics()` and `GET /metrics` handler on the opt-in HTTP server (`healthPort`).

---

## 3. Readiness Timeout Behavior Before and After

| State | Stage 5I.53 (Before) | Stage 5I.54 (After) | Status |
|---|---|---|---|
| **Healthy DB (`/readyz`)** | `200` | `200` | **PASS** |
| **PG Outage (`/readyz`)** | Timed out at 3s client (`OUTAGE_RZ=0`) | **`503`** in **`1528ms`** (`databaseAvailable: false, ready: false`) | **PASS** |
| **PG Outage (`/healthz`)** | `200` (`alive: true`) | `200` (`alive: true`) | **PASS** |
| **PG Restored (`/readyz`)** | `200` | `200` (`databaseAvailable: true, ready: true`) | **PASS** |

---

## 4. Metrics Endpoint Design

- **Route:** `GET /metrics` on the opt-in `healthPort` HTTP server (`healthPort=undefined` default preserved).
- **Content-Type:** `text/plain; version=0.0.4; charset=utf-8` (Prometheus 0.0.4 exposition format, zero new npm dependencies).
- **Zero Request Interference:** Reads in-memory readiness state, `getActiveAdmissionScopeCount()`, `getMetricsSnapshot()`, and `process` counters without executing DB queries.
- **Shutdown Behavior:** Continues serving HTTP `200` (with `web3user_witness_alive 0`, `web3user_witness_shutting_down 1`) while draining, then closes cleanly with `httpServer.close()` (connections rejected thereafter).

---

## 5. Metric Catalog

| Metric Name | Type | Labels | Source |
|---|---|---|---|
| `web3user_witness_alive` | `gauge` | — | `getReadiness().alive` |
| `web3user_witness_ready` | `gauge` | — | `getReadiness().ready` (sync readiness) |
| `web3user_witness_shutting_down` | `gauge` | — | `getReadiness().shuttingDown` |
| `web3user_witness_startup_reconciliation_complete` | `gauge` | — | `getReadiness().startupReconciliationComplete` |
| `web3user_witness_admission_accepting` | `gauge` | — | `getReadiness().admissionAccepting` |
| `web3user_witness_active_admission_scopes` | `gauge` | — | `serviceImpl.getActiveAdmissionScopeCount()` |
| `web3user_witness_reserves_succeeded_total` | `counter` | — | `snap.reservesSucceeded` |
| `web3user_witness_commits_succeeded_total` | `counter` | — | `snap.commitsSucceeded` |
| `web3user_witness_grpc_unavailable_total` | `counter` | — | `snap.grpcUnavailableCount` |
| `web3user_witness_grpc_deadline_exceeded_total` | `counter` | — | `snap.grpcDeadlineExceededCount` |
| `web3user_witness_phase2_failures_total` | `counter` | — | `snap.phase2Failures` |
| `web3user_witness_quarantined_total` | `counter` | — | `snap.quarantinedCount` |
| `web3user_witness_pg_pool_connections` | `gauge` | `state="total\|idle\|waiting"` | `snap.pgPool` |
| `web3user_witness_admission_commit_queue_depth` | `gauge` | — | `snap.admission.commitQueueDepth` |
| `web3user_witness_admission_commit_queue_timed_out_total` | `counter` | — | `snap.admission.commitQueueTimedOut` |
| `process_resident_memory_bytes` | `gauge` | — | `process.memoryUsage().rss` |
| `process_uptime_seconds` | `gauge` | — | `Math.floor(process.uptime())` |

---

## 6. Unit / Integration Test Results

New suite: `test/witness/observability-readiness-5i-54.test.ts` (**2/2 passed**):
- Bounded `/readyz` timeout (`healthCheckTimeoutMs: 120`, hanging `SELECT 1` returned HTTP `503` in `< 1000ms` with `databaseAvailable: false`, `/healthz` stayed `200`, recovered to `200`).
- `/metrics` exposition format, `text/plain; version=0.0.4; charset=utf-8` content-type, bounded labels, exclusion of sensitive/high-cardinality labels, and listener closure on `server.stop()`.

---

## 7. Docker Verification

Executed on isolated Compose project `web3user-5i53-gate-a` (reusing cached `web3user-permission-lab:verify` with `src/` mounted read-only; `docker build` was not used due to host proxy TLS error `x509: certificate signed by unknown authority` on `auth.docker.io`, without bypassing TLS):
- **Status:** **PASS** (`STAGE_5I54_DOCKER_VERIFIED=1`)
- Healthy: `/healthz` `200`, `/readyz` `200`, `/metrics` `200` (`text/plain; version=0.0.4; charset=utf-8`).
- `stop postgres`: `/healthz` `200`, `/readyz` **`503`** in **`1528ms`** (`databaseAvailable: false, ready: false`).
- `start postgres`: `/readyz` recovered to **`200`**.

---

## 8. Prometheus Scrape Evidence

Captured in `scratch/gate-a-5i-53/stage-5i54-docker-evidence.json`:
- **Status:** **PASS**
- `GET http://127.0.0.1:19090/api/v1/targets`: `job="witness-health-endpoint"` (`http://witness:8080/metrics`) reported **`health: "up"`**, `lastError: ""`, `lastScrapeDuration: 0.001455997`.
- `GET /api/v1/query?query=web3user_witness_alive`: `status: "success"`, value `"1"`.
- `GET /api/v1/query?query=web3user_witness_ready`: `status: "success"`, value `"1"`.

---

## 9. Regression Results

Command:
```powershell
$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
npx vitest run test/witness/observability-readiness-5i-54.test.ts test/witness/readiness-and-rpc-attempts-5i-49.test.ts test/witness/forced-shutdown-safety-5i-43c.test.ts test/witness/deferred-cleanup-and-recovery-5i-43d.test.ts test/witness/commit-queue-isolation-b4-5i-43a.test.ts test/witness/benchmark-telemetry-5i-40.test.ts test/witness/cloud-kms-signer.test.ts test/witness/grpc-kms-integration.test.ts
```

- **Exit Code:** `VITEST_5I54_EXIT=0`
- **Totals:** `8` files passed (`8`), `81` tests passed (`81`), `0` failed, `0` skipped, `0` cancelled (`37.37s`).

---

## 10. Security Review

- **Status:** **PASS**
- Zero secrets, credentials, tokens, key IDs, ticket IDs, policy IDs, or `perPartition` keys are exposed on `/metrics` or `/readyz`.
- Label cardinality is strictly bounded to a 3-value `state` enum (`total`, `idle`, `waiting`).
- `healthPort` remains opt-in (`undefined` by default).

---

## 11. Repository Integrity

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (unchanged).
- **Modified/Added Files:** Only `src/witness/grpc-server.ts`, `test/witness/observability-readiness-5i-54.test.ts`, and `docs/reports/STAGE-5I-54-OBSERVABILITY-READINESS-REPORT.md`.
- **Static Checks:**
  - `npx tsc --noEmit`: `TSC_EXIT=2` — `0` errors in `src/` or `test/`; only the `6` inherited diagnostics in `scripts/benchmark/run-p4-benchmarks.ts`.
  - `git diff --check`: `DIFF_CHECK_EXIT=2` — only the inherited trailing blank line at `src/witness/schema.sql:520`.
- **Production Defaults:** `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`, `healthPort=undefined` all preserved.
- **External Cloud / Alerts:** Zero AWS/GCP operations; zero external notifications sent.

---

## 12. Remaining Blockers

1. **External Alert Delivery (`BLOCKED`):** No authorized non-production Alertmanager receiver configured.
2. **AWS KMS Live Sandbox (`BLOCKED`):** Expired AWS CLI session & missing sandbox key/fingerprint/opt-in (Gate B).
3. **GCP KMS Live Sandbox (`BLOCKED`):** Missing sandbox CryptoKeyVersion/fingerprint/ADC/opt-in (Gate C).

---

## 13. Final Decision

- **Stage 5I.54 Observability & Readiness Hardening:** **PASS**
- **Overall Production Readiness Decision:** **NO-GO** (pending external Gates B/C and authorized alert-delivery verification).
