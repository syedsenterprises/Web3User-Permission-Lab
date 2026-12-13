# Web3User Permission Lab — Stage 5I.66: Kubernetes Probe Verification Phase 0 Preflight

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Phase 0 Classification:** **PASS (Read-Only Inspection & Design Complete)**  
**Kubernetes Probe Execution Gate:** **BLOCKED** *(no active cluster/context, no K8s manifests/daemon entrypoint in repo)*  
**Overall Production Decision:** **NO-GO**

---

## 1. Repository Integrity

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (unchanged).
- **Working Tree:** All existing modified tracked files and untracked files/directories preserved untouched (`docs/reports/STAGE-5I-66-KUBERNETES-PROBE-PREFLIGHT.md` verified absent before creation).

---

## 2. Existing Deployment Assets

Repository scan (excluding `node_modules` and `.git`):
- `Dockerfile` (verification-only SDK test image; `CMD` runs Vitest/examples/pack)
- `docker-compose.yml` (DR-2B ephemeral Postgres + test runner)
- `.github/workflows/ci.yml`, `.github/workflows/codeql.yml`, `.github/FUNDING.yml`
- **Gaps:** Zero Kubernetes manifests, Helm charts, Kustomize overlays, or production `SIGTERM` daemon entrypoint scripts exist in the repository (`GrpcWitnessServer` is launched programmatically).

---

## 3. Actual Health Endpoint & Shutdown Semantics (`src/witness/grpc-server.ts`)

Verified directly in `src/witness/grpc-server.ts`:
- **`GET /healthz` (lines 178–183):** Synchronous `getReadiness().alive` (`!serverStopped`). Returns HTTP `200` (`{"alive":true,"status":"ok"}`) even during PostgreSQL outages, preventing crash-loop restarts.
- **`GET /readyz` (lines 184–204, 150–183):** Calls `checkHealth()` which checks `!serverStopped`, `startupReconciliationComplete`, `registry.isFresh()`, `revocationWorker.ready`, and executes `pool.query("SELECT 1")` raced against `healthCheckTimeoutMs` (default `1500` ms). Returns HTTP `503` promptly on DB timeout/outage and recovers to `200` on DB restoration.
- **`GET /metrics` (lines 205–209):** Prometheus 0.0.4 exposition (`200`, zero DB queries) until `httpServer.close()` runs in `closeDependenciesOnce()`.
- **Opt-In Default:** `healthPort` defaults to `undefined` (`grpc-server.ts:323`).
- **Shutdown Lifecycle (lines 517–680):**
  1. `stop()` sets `serverStopped = true` immediately (`/healthz` and `/readyz` return `503`).
  2. `drainAdmission(drainGraceMs)` runs (default `2000` ms).
  3. On `FORCED` drain (unfinished scopes > 0), `server.forceShutdown()` stops transport while **deferring** `leaseSweeper`, `revocationWorker`, `httpServer`, and `signer` closure until `whenAdmissionScopesReleased()` completes.
  4. On `DRAINED` drain, `server.tryShutdown()` runs with a `drainGraceMs` (`2000` ms) fallback to `forceShutdown()`, followed by `closeDependenciesOnce()`.
  5. **Caller-Owned Pool:** `grpc-server.ts` does **not** close `pg.Pool`; the hosting process entrypoint must invoke `await pool.end()` after `await server.stop()`.

---

## 4. Kubernetes Runtime Availability (Read-Only)

- **Docker Desktop (`docker info`):** Not running (`DOCKER_INFO_EXIT=1`).
- **`kubectl`:** Client `v1.36.1`, Kustomize `v5.8.1`.
- **Contexts / Local Clusters:** `kubectl config get-contexts` is empty; `current-context` is not set (`KUBECTL_CTX_EXIT=1`).
- **`kind` / `minikube` / `k3d` / `helm`:** All `NOT_FOUND`.

---

## 5. Proposed Liveness, Readiness & Startup Probes

Grounded in `healthCheckTimeoutMs=1500ms` (Stage 5I.54/5I.62) and `drainGraceMs=2000ms`:

| Probe | Path / Port | `initialDelaySeconds` / `periodSeconds` | `timeoutSeconds` | `failureThreshold` | Rationale |
|---|---|---|---|---|---|
| **`startupProbe`** | `GET /readyz :8080` | `periodSeconds: 2` | `3` | `15` (30s budget) | Protects `startupOutboxReconciliationSweep()` + KMS `initialize()` (up to 8s HARD_MAX) before liveness begins |
| **`livenessProbe`** | `GET /healthz :8080` | `periodSeconds: 10` | `2` | `3` | Independent of PG/KMS transient outages; detects deadlocked/stopped server process |
| **`readinessProbe`** | `GET /readyz :8080` | `periodSeconds: 5` | `3` (> `1500ms` DB cap) | `2` (10s removal) | Promptly removes pod on DB outage (`503` in `~1.5s`) or stale revocation; recovers cleanly on restoration |

---

## 6. Graceful-Shutdown Risks

1. **Missing Repo Daemon Entrypoint:** No committed `SIGTERM` wrapper exists in `src/witness/` to run `await server.stop()` and `await pool.end()`.
2. **Service Endpoint Propagation Race:** When `SIGTERM` hits, `/readyz` flips to `503` immediately, but `kube-proxy`/Service endpoint removal takes `~2–5s`. A `lifecycle.preStop` hook (`["sh", "-c", "sleep 5"]`) is recommended so new traffic drains before `server.stop()`.
3. **`terminationGracePeriodSeconds` Sizing:** Must exceed `preStop (5s) + drainAdmission (2s) + tryShutdown (2s) + dependency/pool close` → set `terminationGracePeriodSeconds: 30`.
4. **Probe Port Exposure:** Enabling `healthPort: 8080` (`healthHost: "0.0.0.0"`) exposes `/metrics` and `/readyz` inside the cluster network; restrict via `NetworkPolicy` to kubelet & Prometheus only.

---

## 7. Exact Test Plan (Phase 1 — Pending Approval)

1. Enable Docker Desktop built-in Kubernetes (or `kind`) and confirm non-prod `kubectl` context.
2. Create an **isolated non-production manifest** in scratch/staging using `web3user-permission-lab:stage-5i61` (`healthPort=8080`, `healthHost=0.0.0.0`, `healthCheckTimeoutMs=1500`), isolated PG pod (`postgres:16-alpine`), and explicit `SIGTERM` shutdown wrapper.
3. Verify pod startup (`startupProbe` completes -> `Ready=True`, `0` restarts).
4. Scale PG StatefulSet/Deployment to `0` -> confirm `readinessProbe` flips pod to `Ready=False` (`503`), while `livenessProbe` keeps container `Running` with **`0` restarts**.
5. Scale PG back to `1` -> confirm pod recovers to `Ready=True`.
6. Trigger `kubectl delete pod` -> observe `preStop` + graceful `server.stop()` drain logs and clean exit `0`.

---

## 8. Required Infrastructure & Estimated Costs

- **Option A (Recommended — Local Docker Desktop Kubernetes):** `\$0.00` (built into Docker Desktop 4.94.0 already installed; requires only enabling Kubernetes in Docker Desktop Settings).
- **Option B (`kind` CLI):** `\$0.00` (open-source single-binary local cluster on Docker).
- **Option C (Cloud Managed K8s — EKS / GKE):** Not recommended for Stage 5I.66 probe validation (~`\$73/mo` control plane + node compute).

---

## 9. Explicit Approval Requirements for Phase 1

1. Confirm enabling **Docker Desktop Kubernetes** (or installing `kind`) on this workstation for non-production verification.
2. Authorize creating temporary non-production K8s YAML manifests (under `scratch/` or `deploy/`) deploying `web3user-permission-lab:stage-5i61` + isolated PG into a dedicated namespace (`web3user-5i66-test`).
3. Confirm no changes to production defaults (`healthPort=undefined` remains default in code; K8s manifest overrides explicitly via non-prod startup options).
