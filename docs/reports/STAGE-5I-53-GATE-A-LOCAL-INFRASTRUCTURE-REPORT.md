# Web3User Permission Lab — Stage 5I.53 Gate A: Local Docker & Monitoring Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Gate A Decision:** **PARTIAL / BLOCKED** *(Containerized PostgreSQL, Witness `/healthz`+`/readyz` lifecycle, Prometheus, and Alertmanager startup PASSED; Witness Prometheus `/metrics` endpoint and External Alert Delivery remain **BLOCKED**)*

---

## 1. Executive Summary

Stage 5I.53 executed **Gate A (Local Docker & Monitoring)** under non-production isolation boundaries without modifying application code, production defaults, schemas, existing user Docker resources, or AWS/GCP state.

- **Docker Stack & PostgreSQL 16 Isolation:** **PASS** — Isolated Compose stack `web3user-5i53-gate-a` (`postgres:16-alpine`, `web3user-permission-lab:verify`, `prom/prometheus:v2.55.1`, `prom/alertmanager:v0.27.0`) started cleanly on an isolated bridge network (`gate_a_net`) and volume (`gate_a_pgdata`), with zero conflict with host PostgreSQL (`5432`) or existing Docker volumes/containers.
- **Containerized Witness `/healthz` & `/readyz`:** **PASS (with DB-outage timeout observation)** — Both endpoints returned HTTP `200` when healthy; during simulated `postgres` container stop, `/healthz` remained HTTP `200` (`{"alive":true,"status":"ok"}`) while `/readyz` timed out at the 3s client probe (`OUTAGE_RZ=0`); after `postgres` restart, `/readyz` recovered to HTTP `200`.
- **Prometheus Startup & Alert Rule Evaluation:** **PASS (Self-Scrape & Rule Eval) / BLOCKED (Witness `/metrics` Application Metrics)** — Prometheus `v2.55.1` started, scraped `127.0.0.1:9090/metrics` (`up`), loaded `WitnessMetricsEndpointMissing`, and evaluated it to `firing` because `witness:8080/metrics` returned `HTTP 404 Not Found` (`GrpcWitnessServer` exposes `/healthz` and `/readyz` only, and application code edits were prohibited).
- **Alertmanager & Actual Alert Delivery:** **BLOCKED** — Alertmanager `v0.27.0` started (`status: ready`) with `unconfigured-null-sink`; **zero** external notifications were sent because no authorized non-production external receiver is configured.
- **Regression Verification:** **PASS** — `7/7` Vitest files (`79/79` tests passed, `VITEST_5I53_EXIT=0`).

---

## 2. Docker Environment

- **Docker Engine:** `29.8.2` (`OSType=linux`), started cleanly via `docker desktop start` (`DD_START_EXIT=0`).
- **Docker Compose:** `v5.5.1` (`COMPOSE_EXIT=0`).
- **Pre-existing Docker State Preserved:** `web3user-dr2b-postgres` (`Exited (255) 2 weeks ago`), existing volumes (`c8fdd10df58756...`, `paxel-cache-197609`), and host PostgreSQL on port `5432` (`PID 8284`) were untouched.
- **Image Note:** `docker build` from `Dockerfile` encountered a host TLS proxy error fetching `node:26.11.1-bookworm-slim` (`x509: certificate signed by unknown authority`); the existing locally cached `web3user-permission-lab:verify` image (`19d593e45534`) was reused with `src/` mounted read-only (`/workspace/src:ro`) and zero application code changes.

---

## 3. Compose Stack Architecture

Isolated Compose project `web3user-5i53-gate-a` defined in `scratch/gate-a-5i-53/docker-compose.gate-a.yml`:
- `postgres` (`postgres:16-alpine`): dedicated volume `gate_a_pgdata`, internal `5432/tcp`, `pg_isready` healthcheck (`healthy`).
- `witness` (`web3user-permission-lab:verify`): mounts `src/` read-only + `witness-boot.ts` read-only, loopback port `127.0.0.1:18080:8080`, Docker `HEALTHCHECK` on `http://127.0.0.1:8080/healthz` (`healthy`).
- `prometheus` (`prom/prometheus:v2.55.1`): loopback port `127.0.0.1:19090:9090`, scrapes self + `witness:8080/metrics`, loads `alert-rules.yml`.
- `alertmanager` (`prom/alertmanager:v0.27.0`): loopback port `127.0.0.1:19093:9093`, configured with `unconfigured-null-sink`.

---

## 4. PostgreSQL Verification

- **Status:** **PASS**
- Isolated `postgres:16-alpine` started healthy (`web3user_gate_a`), initialized schema via `PostgresWitnessStore.initializeSchema()`, survived controlled `stop`/`start` outage drill, and left host PostgreSQL (`5432`) untouched.

---

## 5. Witness Health / Readiness Verification

| Lifecycle Phase | Observed `GET /healthz` | Observed `GET /readyz` | Status |
|---|---|---|---|
| **Healthy (post-startup)** | `200` `{"alive":true,"status":"ok"}` | `200` `{"alive":true,"ready":true,"startupReconciliationComplete":true,"shuttingDown":false,"admissionAccepting":true,"databaseAvailable":true,"revocationReady":true}` | **PASS** |
| **Simulated PG Outage (`stop postgres`)** | `200` `{"alive":true,"status":"ok"}` | Client timed out at 3s (`OUTAGE_RZ=0`, did not return `200`) | **PASS (Liveness 200; Readiness non-200)** |
| **Post-Recovery (`start postgres`)** | `200` | `200` `{"alive":true,"ready":true,...,"databaseAvailable":true}` | **PASS** |

*Note:* During container boot script setup, `witness-boot.ts` required `NODE_PATH=/workspace/node_modules` and a `pool.on("error", ...)` listener in the scratch harness so `pg.Pool` idle socket termination on `stop postgres` would not terminate the Node process. Application files in `src/` were not modified.

---

## 6. Prometheus Scrape Evidence

- **Status:** **PASS (Prometheus Runtime) / BLOCKED (Witness Application `/metrics`)**
- Query `GET http://127.0.0.1:19090/api/v1/targets`:
  - `job="prometheus"` (`http://127.0.0.1:9090/metrics`): `health: "up"`, `lastError: ""`.
  - `job="witness-health-endpoint"` (`http://witness:8080/metrics`): `health: "down"`, `lastError: "server returned HTTP status 404 Not Found"`.
- **Root Cause:** `src/witness/grpc-server.ts` serves `/healthz` and `/readyz` only and does not expose a `/metrics` Prometheus exposition endpoint; Stage 5I.53 prohibits modifying application code.

---

## 7. Alert-Rule Evaluation

- **Status:** **PASS**
- Query `GET http://127.0.0.1:19090/api/v1/rules` and `/api/v1/alerts`:
  - Group `web3user-witness-gate-a` loaded (`health: "ok"`, `evaluationTime: 0.000434s`).
  - Rule `WitnessMetricsEndpointMissing` (`up{job="witness-health-endpoint"} == 0`) evaluated to `state: "firing"` (`value: "0e+00"`).

---

## 8. Actual Alert Delivery Evidence

- **Status:** **BLOCKED**
- Alertmanager `v0.27.0` (`GET http://127.0.0.1:19093/api/v2/status`) reached `status: "ready"` with `receiver: "unconfigured-null-sink"`.
- **Missing Prerequisite:** No authorized non-production external notification receiver (`SLACK_WEBHOOK_URL`, `PAGERDUTY_ROUTING_KEY`, or sandbox webhook) was configured; **0** external alerts were sent.

---

## 9. Regression Test Results

Command:
```powershell
$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
npx vitest run test/witness/readiness-and-rpc-attempts-5i-49.test.ts test/witness/forced-shutdown-safety-5i-43c.test.ts test/witness/deferred-cleanup-and-recovery-5i-43d.test.ts test/witness/commit-queue-isolation-b4-5i-43a.test.ts test/witness/benchmark-telemetry-5i-40.test.ts test/witness/cloud-kms-signer.test.ts test/witness/grpc-kms-integration.test.ts
```

- **Exit Code:** `VITEST_5I53_EXIT=0`
- **Totals:** `7` test files passed (`7`), `79` tests passed (`79`), `0` failed, `0` skipped, `0` cancelled (`33.06s`).

---

## 10. Repository Integrity

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (unchanged).
- **Working Tree:** Zero existing tracked or untracked files modified or overwritten (`STAGE-5I-53-GATE-A-LOCAL-INFRASTRUCTURE-REPORT.md` is the sole new repo file).
- **AWS/GCP:** Untouched (`0` cloud calls or auth actions).

---

## 11. Production-Default Verification

Unchanged:
- `releaseCommitPreCheckConnBetweenPolls=false` (`src/witness/grpc-service.ts:352`)
- `enablePreTxAdmissionControl=false` (`src/witness/grpc-service.ts:354`)
- `maxAdmissionRetries=0` (`src/witness/remote-witness-client.ts:146`)
- `healthPort=undefined` (`src/witness/grpc-server.ts:213`)

---

## 12. Blockers and Cleanup Instructions

### Remaining Gate A Blockers
1. **Prometheus Application Metrics (`/metrics`):** `GrpcWitnessServer` does not implement a `/metrics` exposition endpoint (`404 Not Found`); requires explicit authorization to add a `/metrics` handler in `src/witness/grpc-server.ts` (and a short query timeout in `checkHealth()` so `/readyz` returns `503` promptly instead of waiting past 3s on stopped PG TCP sockets).
2. **External Alert Delivery:** Requires an explicitly authorized non-production receiver URL (e.g., sandbox Slack/webhook receiver) in `alertmanager.yml` to verify end-to-end delivery.

### Non-Destructive Cleanup
All `web3user-5i53-gate-a` containers were stopped cleanly (`docker compose -p web3user-5i53-gate-a stop`, preserving all volumes/existing resources). When you are ready to remove only the Gate A temporary containers/network/volume later:
```powershell
docker compose -p web3user-5i53-gate-a -f "C:\Users\syeds\.gemini\antigravity\brain\66c5769e-69dd-4b5a-9bab-658a933e05d0\scratch\gate-a-5i-53\docker-compose.gate-a.yml" down -v
```

---

## 13. Final Gate A Decision

**Gate A Status: PARTIAL / BLOCKED.**  
Isolated Docker Compose startup, PostgreSQL 16 isolation, containerized `/healthz` + `/readyz` lifecycle & recovery, Prometheus rule evaluation, and Alertmanager startup **PASSED**; Witness `/metrics` exposition (`404`) and external alert delivery remain **BLOCKED** pending explicit authorization for `/metrics` code implementation and a non-production alert receiver. Overall production readiness remains **NO-GO**.
