# Web3User Permission Lab — Stage 5I.66: Kubernetes Probe Verification Report

**Date:** 2026-12-13  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.66 Phase 1 Classification:** **PASS** *(After migrating Docker Desktop Kubernetes from `kind` to `kubeadm`, the verified Stage 5I.67 runtime image `web3user-permission-lab:stage-5i67-runtime` passed startup, liveness, readiness, gRPC, `/metrics`, PostgreSQL outage `503`/recovery `200` with `0` restarts, and graceful `SIGTERM` Pod termination in `6.58s`)*  
**Overall Production Decision:** **NO-GO** *(Non-production Kubernetes probe verification is now **PASS**; external commercial audit `BLK-10`, key ceremony `BLK-04`, cross-store DR `BLK-05`, production HA `BLK-06`/`BLK-08`, live S3/GCS `BLK-07`, 24h baseline `BLK-09`, and public SDK/API `BLK-11` remain open)*

---

## 1. `kubeadm` Migration & Image Availability Evidence

- **Docker Desktop / Engine:** `4.102.0` / `29.10.1`
- **`docker desktop kubernetes status`:** `Mode: kubeadm`, `State: running`, `Node Count: 1`, `Version: v1.36.1`
- **`kubectl get nodes -o wide`:** `docker-desktop`, `Ready`, `control-plane`, `v1.36.1`, `CONTAINER-RUNTIME: docker://29.10.1`
- **Verified Images in Local Docker Engine (`imagePullPolicy: Never`):**
  - `web3user-permission-lab:stage-5i67-runtime`: `sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`
  - `postgres:16-alpine`: `sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf`
- **In-Pod Verified Image ID (`kubectl describe pod witness-5i66-759798d85d-zxgz7`):**
  `docker-pullable://web3user-permission-lab@sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`

---

## 2. Manifests & Probe Configuration (`scratch/stage-5i-66/k8s-manifests.yaml`)

- **Namespace:** `web3user-5i66-k8s` (`ClusterIP` services only; zero Ingress, NodePort, or LoadBalancer)
- **PostgreSQL Dependency:** `deployment/postgres-5i66` (`postgres:16-alpine`, `imagePullPolicy: Never`) backed by `PersistentVolumeClaim/postgres-5i66-pvc` (`1Gi`, `hostpath` default `StorageClass`) so scaling `postgres-5i66` to `0` and back to `1` preserves the initialized Witness schema (`witness_revocation_state`, etc.) across Pod recreation.
- **Witness Deployment (`deployment/witness-5i66`):**
  - `initContainers`: `wait-for-postgres` (Node.js TCP poll on `postgres-5i66:5432` using `web3user-permission-lab:stage-5i67-runtime`)
  - `NODE_ENV=test`, `WITNESS_SIGNER_PROVIDER=local`, `WITNESS_ALLOW_INSECURE_GRPC=true`, `WITNESS_GRPC_HOST=0.0.0.0`, `WITNESS_HEALTH_HOST=0.0.0.0`, `WITNESS_HEALTH_CHECK_TIMEOUT_MS=1500`
  - `startupProbe`: `GET /readyz:8080`, `periodSeconds: 2`, `timeoutSeconds: 3`, `failureThreshold: 15`
  - `livenessProbe`: `GET /healthz:8080`, `periodSeconds: 10`, `timeoutSeconds: 2`, `failureThreshold: 3`
  - `readinessProbe`: `GET /readyz:8080`, `periodSeconds: 5`, `timeoutSeconds: 3`, `failureThreshold: 2`
  - `terminationGracePeriodSeconds: 30`, `lifecycle.preStop`: `["sh", "-c", "sleep 5"]`

*(Note: An initial `emptyDir` test run demonstrated that wiping PostgreSQL storage during a `scale -> 0 -> 1` outage leaves `databaseAvailable: true` but `revocationReady: false` (`503`) because `witness_revocation_state` is lost; switching `postgres-5i66` to `PersistentVolumeClaim/postgres-5i66-pvc` resolved this and accurately models a persistent database restart.)*

---

## 3. Verification Results (`node scratch/stage-5i-66/verify-k8s-probes.mjs`)

Executed cleanly against Pod `witness-5i66-759798d85d-8tbxl` (`restartCount: 0`):

| Test | Status | Timing / Evidence |
|---|---|---|
| **1. Witness Pod Startup & Startup Probe** | **PASS** | `witness-5i66-759798d85d-8tbxl`: `Running`, `started: true`, `ready: true`, `restartCount: 0` |
| **2. Liveness Probe (`GET /healthz`)** | **PASS** | HTTP `200` (`20.23 ms`), `{"alive":true,"status":"ok"}` |
| **3. Readiness Probe (`GET /readyz`)** | **PASS** | HTTP `200` (`7.03 ms`), `ready: true`, `databaseAvailable: true`, `revocationReady: true` |
| **4. gRPC Reachability (`svc/witness-5i66-grpc:50051`)** | **PASS** | `waitForReady` via `127.0.0.1:50166` port-forward succeeded in `21.71 ms` (`GetSyncStatus`, `ReserveTicket`, `CommitTicket`, `ReleaseTicket`, `ReconcileTicket`, `ListUnfinalizedTickets`) |
| **5. Metrics Endpoint (`GET /metrics`)** | **PASS** | HTTP `200`, `text/plain; version=0.0.4; charset=utf-8`, `3201` bytes |
| **6. PostgreSQL Outage (`scale postgres-5i66 -> 0`)** | **PASS** | Pod transitioned to `Ready=False` (`ContainersNotReady`, event `Readiness probe failed: HTTP probe failed with statuscode: 503`) in `11333 ms`; `/healthz` stayed HTTP `200` (`12.75 ms`); `/readyz` returned HTTP `503` (`3.48 ms`, `databaseAvailable: false`); **`restartCount: 0`** |
| **7. PostgreSQL Recovery (`scale postgres-5i66 -> 1`)** | **PASS** | Pod recovered to `Ready=True` in `3474 ms`; `/readyz` returned HTTP `200` (`11.77 ms`, `databaseAvailable: true`); **`restartCount: 0`** |
| **8. Graceful Pod Deletion / `SIGTERM`** | **PASS** | `kubectl delete pod witness-5i66-759798d85d-8tbxl --wait=true` completed in **`6581.18 ms`** (`5000 ms` `preStop` + ~`1581 ms` graceful drain, well under `terminationGracePeriodSeconds: 30` — no forced `SIGKILL`); replacement Pod `witness-5i66-759798d85d-zxgz7` became `Ready=True` with `restartCount: 0` |

---

## 4. Remaining Limitations & Resource Inventory

- **Limitations:**
  - Verified on single-node local `kubeadm` (`docker-desktop`) with `NODE_ENV=test`, `LocalEd25519WitnessSigner`, and `WITNESS_ALLOW_INSECURE_GRPC=true` (gRPC checked via channel `waitForReady`, not mTLS + cloud KMS inside K8s).
  - `kubectl logs -f` closed as kubelet terminated `witness-5i66-759798d85d-8tbxl`, so `witness_daemon_stopping`/`witness_daemon_stopped` stdout lines were not captured in the `kubectl logs -f` stream; graceful exit without `SIGKILL` is evidenced by the `6581.18 ms` deletion duration (`5s` `preStop` + ~`1.58s` shutdown vs `30s` grace limit).
- **Preserved Resources:** All existing Docker Compose containers/volumes/networks, AWS/GCP sandbox keys, Discord secret, and `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` remain untouched.
- **Temporary Stage 5I.66 Resources Currently Active in `web3user-5i66-k8s`:**
  - `namespace/web3user-5i66-k8s`
  - `secret/witness-5i66-db`, `pvc/postgres-5i66-pvc`
  - `deployment/postgres-5i66`, `pod/postgres-5i66-795f5894bd-nj96c`, `service/postgres-5i66`
  - `deployment/witness-5i66`, `pod/witness-5i66-759798d85d-zxgz7`, `service/witness-5i66-grpc`, `service/witness-5i66-health`
