# Web3User Permission Lab — Stage 5I.55: Docker Build Integrity & Alert Delivery Readiness Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.55 Decision:** **PARTIAL / BLOCKED** *(Workstream C Local Non-Production Alert Delivery **PASS**; Workstream B Fresh Docker Build **BLOCKED** by TLS proxy CA trust)*  
**Overall Production Decision:** **NO-GO**

---

## 1. Executive Summary

Stage 5I.55 investigated the Docker BuildKit TLS failure, attempted a fresh image build (`web3user-permission-lab:stage-5i55`) under strict TLS validation, verified end-to-end local Prometheus -> Alertmanager -> local HTTP receiver alert firing and resolution delivery, and re-ran regression and repository integrity checks.

- **Workstream A (Docker TLS/Proxy Root Cause):** **PASS (Diagnosed)** — BuildKit inside Docker Desktop (`desktop-linux`, proxy `http.docker.internal:3128`) does not trust the host TLS-inspecting proxy root CA (`SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` set on host; `%USERPROFILE%\.docker\certs.d` absent).
- **Workstream B (Fresh Docker Build Integrity):** **BLOCKED** — `docker build --progress=plain -t web3user-permission-lab:stage-5i55 .` exited `1` at `auth.docker.io/token` with `x509: certificate signed by unknown authority`. Per safety rules, TLS verification was not bypassed and cached `verify` was not claimed as fresh-image proof.
- **Workstream C (Local Non-Production Alert Delivery):** **PASS** — Isolated Compose stack `web3user-5i55-local` verified Prometheus scraping `witness:8080/metrics`, `WitnessTargetDown` firing, Alertmanager routing, and local HTTP receiver (`http://receiver:9999/alert`) receiving both `"status":"firing"` and `"status":"resolved"` POST notifications.
- **Workstream D (Regression & Integrity):** **PASS** — `8/8` Vitest files (`81/81` tests passed, `VITEST_5I55_EXIT=0`), zero new TypeScript/diff errors, production defaults unchanged, and `HEAD` preserved.

---

## 2. Authorization and Scope

Executed strictly within local non-production authorization:
- Read-only inspection of repository and Docker proxy/CA config without printing secrets or disabling TLS.
- Attempted fresh `docker build` under strict TLS validation.
- Created isolated Stage 5I.55 Compose project (`web3user-5i55-local`) with local-only HTTP receiver (`127.0.0.1:19999` / internal `receiver:9999`).
- Zero AWS/GCP actions, zero external webhooks/notifications, zero Git commits/pushes, and zero code changes.

---

## 3. Preflight Evidence

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (matched baseline).
- **Working Tree:** Preserved all 16 modified tracked files and untracked files/directories (`docs/reports/` contains Stage 5I.51–5I.54 reports; `STAGE-5I-55-DOCKER-BUILD-ALERT-DELIVERY-REPORT.md` verified absent before creation).
- **Docker Versions & Context:** Client `29.8.2`, Server `29.8.2`, Docker Compose `v5.5.1`, active context `desktop-linux` (`npipe:////./pipe/dockerDesktopLinuxEngine`).
- **Pre-existing Stage 5I.53/5I.54 & Earlier Resources:** Preserved untouched (`web3user-5i53-gate-a-*`, `web3user-dr2b-postgres`, volumes `c8fdd1...`, `d68f29...`, `fe6ccc...`, `paxel-cache-197609`, `web3user-5i53-gate-a_gate_a_pgdata`).

---

## 4. Docker TLS/Proxy Root-Cause Investigation

Observed configuration (without printing secret/cert values):
- **Host env:** `HTTP_PROXY=True`, `HTTPS_PROXY=True`, `SSL_CERT_FILE=True`, `NODE_EXTRA_CA_CERTS=True`.
- **Docker Engine (`docker info`):** `HTTPProxy=http.docker.internal:3128`, `HTTPSProxy=http.docker.internal:3128`, `RegistryMirrors=[]`, `InsecureRegistries=[127.0.0.0/8 ::1/128]`.
- **Docker Config:** `%USERPROFILE%\.docker\daemon.json` contains only `builder.gc` and `experimental: false`; `%USERPROFILE%\.docker\certs.d` does not exist (`False`).
- **Root Cause:** BuildKit inside the `desktop-linux` VM routes outbound HTTPS (`https://auth.docker.io/token`) through Docker Desktop's local TLS-inspecting proxy (`http.docker.internal:3128`), whose intercepting root CA is configured for host processes (`SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`) but is not trusted by BuildKit in the Docker Desktop Linux VM.
- **Required Remediation (Separate Approval):** Install/import the approved proxy root CA into Windows Trusted Root Certification Authorities (and restart Docker Desktop) or place the approved CA cert under `%USERPROFILE%\.docker\certs.d\auth.docker.io\ca.crt` and `registry-1.docker.io\ca.crt`.

---

## 5. Fresh Image Build Evidence

- **Status:** **BLOCKED**
- **Command:** `docker build --progress=plain -t web3user-permission-lab:stage-5i55 .`
- **Exit Code:** `DOCKER_BUILD_EXIT=1`
- **Failure Output:**
  `#2 [internal] load metadata for docker.io/library/node:26.11.1-bookworm-slim`
  `#2 ERROR: failed to authorize: failed to fetch oauth token: Post "https://auth.docker.io/token": tls: failed to verify certificate: x509: certificate signed by unknown authority`

---

## 6. Image Identity and Source Revision

- **Fresh Stage 5I.55 Image:** **NOT BUILT (`BLOCKED`)** — no `web3user-permission-lab:stage-5i55` image exists.
- **Workstream C Note:** To avoid blocking Workstream C alert-delivery testing on the BuildKit TLS error, Workstream C ran the Prometheus/Alertmanager/local-receiver pipeline using the pre-existing `web3user-permission-lab:verify` (`19d593e45534`) image with `src/` mounted read-only (`/workspace/src:ro`). This is **not** counted as fresh-image proof for Workstream B.

---

## 7. Runtime Health / Readiness / Metrics Evidence (Fresh Image)

- **Fresh-Image Runtime Verification:** **NOT RUN** *(blocked by Workstream B build failure; Stage 5I.54 host-mounted verification remains valid for `src/witness/grpc-server.ts` behavior)*.

---

## 8. PostgreSQL Outage and Recovery Evidence (Fresh Image)

- **Fresh-Image PG Outage/Recovery:** **NOT RUN** *(blocked by Workstream B build failure)*.

---

## 9. Prometheus Scrape Evidence (Workstream C)

- **Status:** **PASS**
- Evidence in `scratch/stage-5i-55/alert-delivery-evidence.json`:
  - Scrape target `job="witness-stage-5i55"` (`http://witness:8080/metrics`) reported **`health: "up"`**, `lastError: ""`, `lastScrapeDuration: 0.005416664` (`PROM_TARGET_INITIAL_UP=1`).

---

## 10. Alert Firing Delivery Evidence (Workstream C)

- **Status:** **PASS** (`ALERT_FIRING_DELIVERED=True`)
- Trigger: `docker compose -p web3user-5i55-local stop witness` caused `up{job="witness-stage-5i55"} == 0` for `4s`, firing `WitnessTargetDown` (`severity: critical`).
- Receiver (`http://receiver:9999/alert` inside `stage_5i55_net`) logged:
  - `receivedAt`: `2026-12-08T22:04:31.210Z`
  - `httpMethod`: `POST`, `path`: `/alert`, HTTP response `200`
  - `status`: `"firing"`, `alertname`: `"WitnessTargetDown"`, `startsAt`: `2026-12-08T22:04:30.187Z`

---

## 11. Alert Resolution Delivery Evidence (Workstream C)

- **Status:** **PASS** (`ALERT_RESOLVED_DELIVERED=True`)
- Trigger: `docker compose -p web3user-5i55-local start witness` restored `up{job="witness-stage-5i55"} == 1`.
- Receiver logged:
  - `receivedAt`: `2026-12-08T22:04:41.191Z`
  - `httpMethod`: `POST`, `path`: `/alert`, HTTP response `200`
  - `status`: `"resolved"`, `alertname`: `"WitnessTargetDown"`, `startsAt`: `2026-12-08T22:04:30.187Z`, `endsAt`: `2026-12-08T22:04:38.187Z`

---

## 12. Test Results and Static-Check Results

- **Vitest (`VITEST_5I55_EXIT=0`):** `8` test files passed (`8`), `81` tests passed (`81`), `0` failed, `0` skipped, `0` cancelled (`39.11s`):
  - `observability-readiness-5i-54.test.ts` (2), `readiness-and-rpc-attempts-5i-49.test.ts` (3), `forced-shutdown-safety-5i-43c.test.ts` (4), `deferred-cleanup-and-recovery-5i-43d.test.ts` (3), `commit-queue-isolation-b4-5i-43a.test.ts` (6), `benchmark-telemetry-5i-40.test.ts` (7), `cloud-kms-signer.test.ts` (45), `grpc-kms-integration.test.ts` (11).
- **`npx tsc --noEmit` (`TSC_EXIT=2`):** `0` errors in `src/` or `test/`; only the `6` inherited diagnostics in `scripts/benchmark/run-p4-benchmarks.ts` (`259, 274, 276, 973, 974, 1405`).
- **`git diff --check` (`DIFF_CHECK_EXIT=2`):** Only the inherited trailing blank line at `src/witness/schema.sql:520`.

---

## 13. Production-Default Verification

Unchanged:
- `releaseCommitPreCheckConnBetweenPolls=false` (`src/witness/grpc-service.ts:352`)
- `enablePreTxAdmissionControl=false` (`src/witness/grpc-service.ts:354`)
- `maxAdmissionRetries=0` (`src/witness/remote-witness-client.ts:146`)
- `healthPort=undefined` (`src/witness/grpc-server.ts:213`)

---

## 14. Git and Workspace Integrity

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (unchanged).
- **Modified/Added Files:** Zero source or test changes in Stage 5I.55; only `docs/reports/STAGE-5I-55-DOCKER-BUILD-ALERT-DELIVERY-REPORT.md` was created.
- **External Actions:** Zero AWS/GCP operations; zero external notifications sent.

---

## 15. Temporary Docker Resources and Cleanup Status

All Stage 5I.55 containers were stopped cleanly (`docker compose -p web3user-5i55-local stop`), preserving volumes and evidence without `prune` or `down -v`:
- **Compose Project:** `web3user-5i55-local` (`scratch/stage-5i-55/docker-compose.5i55.yml`)
- **Containers (stopped):** `web3user-5i55-local-postgres-1`, `web3user-5i55-local-witness-1`, `web3user-5i55-local-receiver-1`, `web3user-5i55-local-prometheus-1`, `web3user-5i55-local-alertmanager-1`
- **Network:** `web3user-5i55-local_stage_5i55_net`
- **Volume:** `web3user-5i55-local_stage_5i55_pgdata`

*Explicit permission is requested before running `docker compose -p web3user-5i55-local down -v`.*

---

## 16. Explicitly Untested Items

- Fresh `Dockerfile` image build (`web3user-permission-lab:stage-5i55`) and fresh-image runtime/PG-outage checks (`BLOCKED` / `NOT RUN`).
- External alert receiver (Slack/PagerDuty/email) delivery (`NOT AUTHORIZED` / `BLOCKED`).
- Live AWS KMS Gate B and GCP KMS Gate C (`NOT AUTHORIZED` / `BLOCKED`).
- Kubernetes cluster liveness/readiness probe execution (`BLOCKED`).

---

## 17. Stage Decision and Remaining Blockers

- **Stage 5I.55 Decision:** **PARTIAL / BLOCKED** *(Local alert firing + resolution delivery **PASS**; Fresh Docker build **BLOCKED** by BuildKit TLS proxy CA trust)*
- **Overall Production Decision:** **NO-GO**

### Remaining Actions Requiring Separate Authorization
1. Approve installing/configuring the local proxy root CA for Docker Desktop BuildKit and re-running `docker build -t web3user-permission-lab:stage-5i55 .`.
2. Authorize non-production external alert receiver testing (if desired beyond local receiver proof).
3. Authorize AWS KMS Gate B and GCP KMS Gate C sandbox verification.
4. Approve cleanup of `web3user-5i55-local` (`docker compose -p web3user-5i55-local down -v`) and `web3user-5i53-gate-a` when no longer needed for review.
