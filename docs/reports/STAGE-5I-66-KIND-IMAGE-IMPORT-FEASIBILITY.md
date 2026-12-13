# Web3User Stage 5I.66 — Kind Image Import Feasibility Analysis

**Date:** 2026-12-13  
**Mode:** Read-Only Feasibility Analysis (zero cluster, container, image, WSL, or source mutations)  
**Environment:** Docker Desktop `4.102.0`, Docker Engine `29.10.1`, Kubernetes `v1.36.1` (`kind` mode, node `desktop-control-plane`)  
**Target Images:**
- `web3user-permission-lab:stage-5i67-runtime` (`sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`)
- `postgres:16-alpine` (`a0aa83bb6b60`)

---

## 1. Executive Summary

Docker Desktop `4.102.0` is running Kubernetes in **`kind` mode** (`docker desktop kubernetes status`: `Mode: kind`, `Node Count: 1`, `Version: 1.36.1`), where `desktop-control-plane` uses an isolated `containerd://2.3.1` store that does **not** share the host Docker Engine's image cache.

Read-only inspection confirms there is **no supported, zero-tool way to import local Docker Engine images into Docker Desktop's built-in `kind` node without either installing/using external `kind` tooling (which still cannot see hidden internal Docker Desktop node containers via `docker ps`) or switching Docker Desktop's Kubernetes provisioning mode to `kubeadm`**.

---

## 2. Read-Only Findings

### 2.1 Docker Desktop Kubernetes CLI & Supported Interfaces
Inspected `docker desktop kubernetes --help`, `docker desktop kubernetes status`, and `docker desktop kubernetes images`:
- Available CLI commands: `images`, `reset-cluster`, `status`.
- **No `load` or `import` command exists** in `docker desktop kubernetes`.
- `kind` mode uses internal images `docker/desktop-containerd-registry-mirror:v0.0.5`, `docker/desktop-cloud-provider-kind:v0.9.1`, `envoyproxy/envoy:v1.36.7`, and `kindest/node:v1.36.1`.

### 2.2 `kind` Node (`desktop-control-plane`) `containerd` Store
- `kubectl get node desktop-control-plane -o json` shows `containerRuntimeVersion: containerd://2.3.1` and `status.images` containing only the 10 Kubernetes/`kindest` system images.
- `docker ps` shows `0` user-visible running containers (the `kind` node is managed internally by Docker Desktop).
- `wsl -d docker-desktop` does not expose `ctr` or `crictl` (`ctr: not found`, `crictl: not found`).
- `kind` CLI is not installed on the host.

### 2.3 Local Registry Availability
- `Test-NetConnection 127.0.0.1 -Port 5000` is occupied by an unrelated Windows service (`IoloOrchestratorService`, PID `5856`).
- No local Docker image registry container exists. Creating a new registry is outside scope and would also require `containerd` mirror configuration on `desktop-control-plane`.

---

## 3. Options Evaluated

| Option | Digest Preserved? | Requires Cluster Reset? | Feasible Under Constraints? | Assessment |
|---|---|---|---|---|
| **A. Switch Docker Desktop K8s to `kubeadm`** | **Yes** (uses exact host Docker Engine image `sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`) | **Yes** (UI switch resets K8s cluster only; preserves all Docker containers/volumes/images) | **Yes** (supported Docker Desktop UI setting; zero new tools) | **Recommended.** Shares host image store directly with `kubelet` (`imagePullPolicy: Never`). |
| **B. `kind load docker-image` / `ctr import`** | Yes | No | **No** | `kind` CLI not installed; `desktop-control-plane` hidden from `docker ps`; `ctr` absent in `docker-desktop` WSL. |
| **C. Local Registry (`localhost:5000`)** | Requires re-tag/push | No | **No** | Port `5000` occupied; no registry exists; prohibited from creating a registry or pushing images. |
| **D. Change `imagePullPolicy` to `IfNotPresent`** | Unverified | No | **Uncertain / Risky** | `web3user-permission-lab:stage-5i67-runtime` does not exist on Docker Hub; `desktop-containerd-registry-mirror` behavior for unpushed local tags is unverified and risks `ErrImagePull`. |

---

## 4. Security, Compatibility & Rollback Assessment (Recommended Option A)

- **Security:** Keeps `imagePullPolicy: Never` (zero outbound registry pulls, zero TLS bypass, zero public exposure). Uses the exact verified Stage 5I.67 image digest `sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`.
- **Compatibility:** `kubeadm` mode in Docker Desktop `4.102.0` runs single-node Kubernetes `v1.36.1` directly against the host Docker Engine's image store, matching Stage 5I.66's single-node probe verification requirements. All existing Docker Compose containers, networks, and volumes are untouched.
- **Rollback:** Reversible at any time in **Docker Desktop → Settings → Kubernetes** by switching back from `kubeadm` to `kind` and clicking **Apply & Restart**.

---

## 5. Recommended Method & Exact Prerequisites

**Recommended Method:** Switch Docker Desktop Kubernetes provisioning from **`kind`** to **`kubeadm`** in Docker Desktop Settings (accepting the Kubernetes-only cluster reset; all Docker Engine images, containers, and volumes remain intact).

### Exact Prerequisites & Execution Steps (Upon User Authorization)
1. **User Action in Docker Desktop UI:**
   - Open **Docker Desktop → Settings → Kubernetes**.
   - Select **`kubeadm`** as the **Cluster provisioning method**.
   - Click **Apply & Restart** and wait for Kubernetes to report **Running**.
2. **Pre-Run Verification Commands (Read-Only):**
   ```powershell
   docker desktop kubernetes status
   kubectl get nodes
   docker image inspect web3user-permission-lab:stage-5i67-runtime --format '{{.Id}}'
   ```
   Expected: `Mode: kubeadm`, node `docker-desktop` `Ready`, and exact digest `sha256:43287688149361dff12029d98375237a3425ff5a32b62368aace3eaf1a12c91c`.
3. **Stage 5I.66 Execution Command (After Authorization):**
   ```powershell
   $env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
   node scratch/stage-5i-66/verify-k8s-probes.mjs
   ```
   *(Re-applies `scratch/stage-5i-66/k8s-manifests.yaml` with `imagePullPolicy: Never` and executes all startup, liveness, readiness, gRPC, `/metrics`, PG outage/recovery, and `SIGTERM` checks.)*
