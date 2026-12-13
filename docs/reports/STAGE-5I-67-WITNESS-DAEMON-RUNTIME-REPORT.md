# Web3User Permission Lab — Stage 5I.67: Minimal Witness Daemon & Runtime Container Report

**Stage:** 5I.67  
**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Overall Classification:** **PASS**

---

## 1. Executive Summary

Stage 5I.67 implemented the Witness gRPC daemon entrypoint (`src/witness/daemon.ts`), added `"start": "node dist/witness/daemon.js"` and runtime asset copying (`schema.sql`, `proto/`) to `package.json`, and added a dedicated non-root multi-stage `AS runtime` target to `Dockerfile` while preserving `AS verify` and all production defaults (`healthPort=undefined`, `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`).

Following the user's fresh build of `web3user-permission-lab:stage-5i67-runtime` (`sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`) from normal Windows PowerShell, isolated Docker Compose runtime verification (`web3user-5i67-runtime`) succeeded across every check: image inspection (`node` uid `1000`, `CMD ["node", "dist/witness/daemon.js"]`), runtime assets, live gRPC readiness, `/healthz`, `/readyz`, `/metrics`, PostgreSQL outage (`200`/`503` in `1503.69 ms`), PostgreSQL recovery (`200` in `265.2 ms`), and `SIGTERM` graceful shutdown (`ExitCode: 0` in `1467.38 ms`). Investigation of `protobufjs@7.6.6` confirmed its `postinstall` script has zero runtime impact.

---

## 2. Classification Matrix

| Workstream | Status | Evidence Summary |
|---|---|---|
| 1. Witness Daemon Entrypoint (`src/witness/daemon.ts`) | **PASS** | Implemented config loader, PG pool, schema init, signer factory, gRPC service, gRPC/health server, partial-init cleanup, and idempotent `SIGTERM`/`SIGINT` (`server.stop()` before `pool.end()`). |
| 2. Build & Start Scripts (`package.json`) | **PASS** | Added `"start": "node dist/witness/daemon.js"` and copied `src/witness/schema.sql` and `src/witness/proto/` into `dist/witness/` during `npm run build`. |
| 3. Runtime Container Target (`Dockerfile`) | **PASS** | Added `FROM node:26.11.1-bookworm-slim AS runtime` (`USER node`, `npm ci --omit=dev`, `dist/` + `migrations/`). Built & verified as `web3user-permission-lab:stage-5i67-runtime`. |
| 4. TypeScript & Build Verification | **PASS** | `npx tsc --noEmit` (exit `0`), `npm run build` (exit `0`), verified `dist/witness/daemon.js`, `dist/witness/schema.sql`, `dist/witness/proto/witness.proto` exist. |
| 5. Daemon Unit & Child-Process Tests | **PASS** | `test/witness/witness-daemon-5i-67.test.ts`: 4/4 passed, including real compiled `node dist/witness/daemon.js` startup, `/healthz`, `/readyz`, `/metrics`, and `SIGTERM` exit `0`. |
| 6. Witness Regression Suite | **PASS** | 7 suites, 87/87 tests passed (`observability-readiness-5i-54`, `readiness-and-rpc-attempts-5i-49`, `forced-shutdown-safety-5i-43c`, `deferred-cleanup-and-recovery-5i-43d`, `cloud-kms-signer`, `grpc-kms-integration`, `signer-factory`). |
| 7. Isolated Docker `runtime` Container Verification | **PASS** | `web3user-5i67-runtime` verified gRPC readiness, `/healthz` (`200`), `/readyz` (`200`), `/metrics` (`200`), PG outage (`200`/`503`), PG recovery (`200`), and `SIGTERM` (`ExitCode: 0`). |
| 8. `protobufjs@7.6.6` `postinstall` Audit | **PASS** | `scripts/postinstall.js` (32 lines) only checks `pkg.versionScheme` and prints a `WARN` to `stderr`; skipping it has zero runtime impact. |

---

## 3. Repository Integrity & Production Defaults

### 3.1 Git State
- **Branch:** `main`
- **HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`
- **No commits or pushes performed.** All pre-existing modified and untracked files, existing Docker containers/volumes/networks/images, and AWS/GCP sandbox resources were preserved untouched.
- **Stage 5I.67 Files Added / Modified:**
  - `src/witness/daemon.ts` (added)
  - `test/witness/witness-daemon-5i-67.test.ts` (added)
  - `package.json` (modified `"build"` and added `"start"`)
  - `Dockerfile` (appended `AS runtime` target; preserved `AS verify` as first target)
  - `scratch/stage-5i-67/docker-compose.yml`, `scratch/stage-5i-67/verify-runtime.mjs` (isolated test harness)
  - `docs/reports/STAGE-5I-67-WITNESS-DAEMON-RUNTIME-REPORT.md` (this report)
- **Diff Hygiene (`git diff --check`):**
  - `git diff --check -- package.json Dockerfile src/witness/daemon.ts test/witness/witness-daemon-5i-67.test.ts`: exit `0` (clean).
  - Full `git diff --check` reports only a pre-existing trailing blank line in untouched `src/witness/schema.sql:520`.

### 3.2 Production Defaults Preserved
Verified via `loadWitnessDaemonConfigFromEnv` and existing config loaders:
- `healthPort`: `undefined` (opt-in only via `WITNESS_HEALTH_PORT`)
- `releaseCommitPreCheckConnBetweenPolls` (E2): `false`
- `enablePreTxAdmissionControl` (E3): `false`
- `maxAdmissionRetries`: `0`
- `grpcHost` / `healthHost`: `"127.0.0.1"` by default (overridden to `"0.0.0.0"` only inside the isolated container via `WITNESS_GRPC_HOST` / `WITNESS_HEALTH_HOST` while host port bindings remain restricted to `127.0.0.1`).

---

## 4. Isolated Docker Runtime Image & Verification Evidence

### 4.1 Image Inspection
- **Tag:** `web3user-permission-lab:stage-5i67-runtime`
- **Image ID / Manifest Digest:** `sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`
- **RepoDigests:** `["web3user-permission-lab@sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c"]`
- **User:** `node` (`uid: 1000`)
- **Entrypoint:** `["docker-entrypoint.sh"]`
- **Cmd:** `["node","dist/witness/daemon.js"]`
- **WorkingDir:** `/workspace`
- **Verified In-Image Assets:**
  - `dist/witness/daemon.js` (`true`)
  - `dist/witness/schema.sql` (`true`)
  - `dist/witness/proto/witness.proto` (`true`)
  - `dist/witness/migrations/` (`002_d2_epoch_state.sql` through `006_blk03_partition_epochs.sql` and rollback files)

### 4.2 Isolated Compose Stack & Container IDs
- **Compose Project:** `web3user-5i67-runtime` (`scratch/stage-5i-67/docker-compose.yml`)
- **PostgreSQL Container (`postgres:16-alpine`):** `6e7fa424b8e5d4093e488852f1117a12df629f6c72b162f32bf0ecb0e8815c9b`
- **Witness Container (`web3user-permission-lab:stage-5i67-runtime`):** `e806b4e9e1226ef05596629ec61db53915c598c8d05137df2b09013ad17aa666`
- **Published Host Bindings:** `127.0.0.1:50167 -> 50051` (gRPC), `127.0.0.1:18167 -> 8080` (HTTP health/metrics)
- **Witness Config:** `NODE_ENV=test`, `WITNESS_SIGNER_PROVIDER=local`, `WITNESS_ALLOW_INSECURE_GRPC=true`, `WITNESS_HEALTH_CHECK_TIMEOUT_MS=1500`

### 4.3 Runtime Probe, gRPC, Outage, Recovery & SIGTERM Results

| Check | Result | Timing | Response / Evidence |
|---|---|---|---|
| **gRPC Channel (`127.0.0.1:50167`)** | **PASS** | `9.97 ms` | `waitForReady` succeeded; `WitnessService` RPCs loaded (`GetSyncStatus`, `ReserveTicket`, `CommitTicket`, `ReleaseTicket`, `ReconcileTicket`, `ListUnfinalizedTickets`) |
| **`GET /healthz` (healthy)** | **HTTP 200** | `2.64 ms` | `{"alive":true,"status":"ok"}` |
| **`GET /readyz` (healthy)** | **HTTP 200** | `19.16 ms` | `{"alive":true,"ready":true,"startupReconciliationComplete":true,"shuttingDown":false,"admissionAccepting":true,"databaseAvailable":true,"revocationReady":true}` |
| **`GET /metrics` (healthy)** | **HTTP 200** | — | `text/plain; version=0.0.4; charset=utf-8`, `3200` bytes (`web3user_witness_alive 1`, `web3user_witness_ready 1`, `web3user_witness_shutting_down 0`) |
| **`GET /healthz` (PG stopped)** | **HTTP 200** | `4.74 ms` | `{"alive":true,"status":"ok"}` |
| **`GET /readyz` (PG stopped)** | **HTTP 503** | `1503.69 ms` | Bounded by `WITNESS_HEALTH_CHECK_TIMEOUT_MS=1500`; `{"alive":true,"ready":false,"startupReconciliationComplete":true,"shuttingDown":false,"admissionAccepting":true,"databaseAvailable":false,"revocationReady":true}` |
| **`GET /readyz` (PG restarted)** | **HTTP 200** | `265.2 ms` | `{"alive":true,"ready":true,"startupReconciliationComplete":true,"shuttingDown":false,"admissionAccepting":true,"databaseAvailable":true,"revocationReady":true}` |
| **`SIGTERM` (`docker compose stop -t 10 witness`)** | **Exit `0`** | `1467.38 ms` | Clean exit `0`; `witness_daemon_stopping` → `witness_daemon_stopped` logged |

### 4.4 Container Logs
```text
{"event":"witness_daemon_started","grpcPort":50051,"healthPort":8080,"signerProvider":"local","tlsEnabled":false}
{"event":"witness_daemon_stopping","signal":"SIGTERM"}
{"event":"witness_daemon_stopped","signal":"SIGTERM"}
[witness-daemon] PostgreSQL pool idle error: terminating connection due to administrator command
```
- The single `PostgreSQL pool idle error` occurred during the intentional `docker compose stop postgres` outage drill; the pool recovered automatically once PostgreSQL restarted and closed cleanly on `SIGTERM`.
- Zero startup errors, zero unhandled rejections, zero missing dependencies, and zero leaked secrets or credential strings.

### 4.5 `protobufjs@7.6.6` Postinstall Investigation
Inspected `node_modules/protobufjs/scripts/postinstall.js` (32 lines) and `protobufjs@7.6.6` `package.json`:
- The `postinstall` script only inspects dependent `package.json` `versionScheme` declarations and prints a compatibility `WARN` to `stderr`.
- It performs no native compilation, code generation, or network fetches, and creates no runtime artifacts.
- Skipping `postinstall` during `npm ci --omit=dev` has **zero effect on runtime operation**.

---

## 5. TypeScript, Build & Automated Test Evidence

- `npx tsc --noEmit` → **Exit `0`**
- `npm run build` → **Exit `0`** (`dist/witness/daemon.js`, `dist/witness/schema.sql`, `dist/witness/proto/witness.proto` verified)
- `npx vitest run test/witness/witness-daemon-5i-67.test.ts` → **Exit `0`**, **4/4 passed**
- Witness regression suites (7 files) → **Exit `0`**, **87/87 passed**

---

## 6. Next Step

Stage 5I.67 is **PASS**. The repository and verified `web3user-permission-lab:stage-5i67-runtime` image are ready for **Stage 5I.66 Phase 1 (Kubernetes Probe Verification)** when separately authorized.
