# Web3User Permission Lab — Stage 5I.62: Docker Proxy Lifecycle Recovery & Fresh Image Verification Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.62 Decision:** **PASS** *(Fresh image `web3user-permission-lab:stage-5i61` built outside Antigravity proxy, image ID/digest verified, isolated Compose `/healthz`, `/readyz`, `/metrics`, Prometheus scrape, and PostgreSQL outage/recovery all **PASS**)*  
**Overall Production Decision:** **NO-GO** *(Pending external AWS KMS Gate B, GCP KMS Gate C, external alert receiver, and Kubernetes orchestrator probes)*

---

## 1. Proxy Lifecycle Recovery Summary

| Step | Environment | Outcome |
|---|---|---|
| **Before Restart (Phase 1)** | Docker Desktop originally launched from proxied Antigravity shell (`127.0.0.1:59125`) | `docker build` failed with `x509: certificate signed by unknown authority` |
| **Manual Restart (Phase 2)** | User quit Docker Desktop from tray and restarted it outside Antigravity | `Client=29.8.2`, `Server=29.8.2`, `desktop-linux *`, BuildKit `v0.33.1` ready |
| **Build from Antigravity Shell (Phase 3A)** | Antigravity shell injected `http_proxy=http://127.0.0.1:61332` | `BLOCKED` (`x509` on `auth.docker.io/token`) |
| **Build from Normal Windows PowerShell (Phase 3B)** | Non-proxied Windows PowerShell (no `http_proxy`/`https_proxy`, valid public TLS) | **PASS** — User built `web3user-permission-lab:stage-5i61` cleanly |

---

## 2. Phase 1 — Fresh Image Identity Verification

Inspected via `docker image inspect web3user-permission-lab:stage-5i61`:
- **Image Tag:** `web3user-permission-lab:stage-5i61`
- **Image ID:** `sha256:391c87cd57cff87642ccf59ff8072fec44bf6ce1e84f647a259b20f5590ecc28` (exact match to supplied ID)
- **Repository Digest:** `web3user-permission-lab@sha256:391c87cd57cff87642ccf59ff8072fec44bf6ce1e84f647a259b20f5590ecc28`
- **Created:** `2026-12-08T23:01:49.958471925Z`
- **Architecture / OS:** `amd64/linux`

---

## 3. Phase 2 — Isolated Runtime Verification & Prometheus Scrape

Executed in a dedicated Compose project **`web3user-5i62-fresh`** (`scratch/stage-5i-62/docker-compose.5i62.yml`) using **only** `image: web3user-permission-lab:stage-5i61` (no host `src/` bind mount):
- **Containers:**
  - `web3user-5i62-fresh-postgres-1` (`postgres:16-alpine`, `Up (healthy)`, network `stage_5i62_net`, volume `stage_5i62_pgdata`)
  - `web3user-5i62-fresh-witness-1` (`web3user-permission-lab:stage-5i61`, `Up (healthy)`, `127.0.0.1:28080->8080/tcp`)
  - `web3user-5i62-fresh-prometheus-1` (`prom/prometheus:v2.55.1`, `Up`, `127.0.0.1:39090->9090/tcp`)
- **Healthy Endpoints (`COMPOSE_5I62_UP_EXIT=0`):**
  - `GET /healthz`: **`200`** `{"alive":true,"status":"ok"}`
  - `GET /readyz`: **`200`** `{"alive":true,"ready":true,"startupReconciliationComplete":true,"shuttingDown":false,"admissionAccepting":true,"databaseAvailable":true,"revocationReady":true}`
  - `GET /metrics`: **`200`** (`content-type: text/plain; version=0.0.4; charset=utf-8`), serving `web3user_witness_alive 1`, `web3user_witness_ready 1`, `web3user_witness_shutting_down 0`, `web3user_witness_startup_reconciliation_complete 1`, etc.
- **Prometheus Scrape (`http://127.0.0.1:39090`):**
  - Target `job="witness-stage-5i62"` (`http://witness:8080/metrics`): **`health: "up"`**, `lastError: ""`, `lastScrapeDuration: 0.00229555`.
  - Query `/api/v1/query?query=web3user_witness_alive`: `status: "success"`, value `"1"`.

---

## 4. Phase 3 — PostgreSQL Outage & Recovery Drill

| Phase | Endpoint | HTTP Status | Elapsed | Payload | Status |
|---|---|---|---|---|---|
| **PG Stopped** | `GET /healthz` | **`200`** | — | `{"alive":true,"status":"ok"}` | **PASS** |
| **PG Stopped** | `GET /readyz` | **`503`** | **`1542ms`** | `{"alive":true,"ready":false,"startupReconciliationComplete":true,"shuttingDown":false,"admissionAccepting":true,"databaseAvailable":false,"revocationReady":true}` | **PASS** |
| **PG Restarted** | `GET /readyz` | **`200`** | — | `{"alive":true,"ready":true,"startupReconciliationComplete":true,"shuttingDown":false,"admissionAccepting":true,"databaseAvailable":true,"revocationReady":true}` | **PASS** |

Evidence recorded in `scratch/stage-5i-62/fresh-runtime-evidence.json`.

---

## 5. Phase 4 — Integrity & Resource Preservation

- **Git HEAD & Branch:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (unchanged; zero commits or pushes).
- **Code & Production Defaults:** Zero application code, test, `Dockerfile`, `tsconfig*.json`, or production-default modifications (`releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`, `healthPort=undefined`).
- **Docker Resource Preservation:** All Stage 5I.53 (`web3user-5i53-gate-a`), Stage 5I.55 (`web3user-5i55-local`), Stage 5I.62 (`web3user-5i62-fresh`, containers cleanly stopped via `docker compose stop`), and `web3user-dr2b-postgres` resources and volumes remain preserved without deletion or `prune`.

---

## 6. Decisions & Remaining Limitations

- **Stage 5I.62 Fresh Docker Build & Runtime Verification:** **PASS**
- **Remaining Blocked External Gates:**
  1. **AWS KMS Live Sandbox (Gate B):** **BLOCKED** (expired AWS session, missing sandbox key/fingerprint/opt-in).
  2. **GCP KMS Live Sandbox (Gate C):** **BLOCKED** (missing sandbox CryptoKeyVersion/fingerprint/ADC/opt-in).
  3. **External Non-Production Alert Receiver:** **BLOCKED** (local Alertmanager delivery verified in Stage 5I.55; external webhook not configured).
  4. **Kubernetes Cluster Probes:** **BLOCKED** (no active `kubectl` context).
- **Overall Production Readiness Decision:** **NO-GO** *(restricted capacity qualification remains `25 RPS` max under `E2=ON, E3=OFF, retries=0`)*.
