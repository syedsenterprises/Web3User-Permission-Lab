# Web3User Permission Lab — Stage 5I.58: Docker Desktop Proxy Bypass Investigation Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.58 Status:** **PASS (Investigation Only; Implementation BLOCKED Pending Explicit User Authorization)**  
**Overall Production Decision:** **NO-GO**

---

## 1. Environment and Configuration Findings

Read-only inspection of Windows proxy state, Docker configuration files, and running Docker Engine state:

| Layer / File | Observed State | Finding |
|---|---|---|
| **Windows WinINET** (`HKCU:\...\Internet Settings`) | `ProxyEnable: 0`, `ProxyServer: http://127.0.0.1:50095`, `AutoConfigURL: ""` | System WinINET proxy is **disabled** (`ProxyEnable=0`). |
| **Windows WinHTTP** (`netsh winhttp show proxy`) | `Direct access (no proxy server).` | No WinHTTP proxy configured. |
| **Docker CLI Config** (`%USERPROFILE%\.docker\config.json`) | `auths: {}`, `credsStore: "desktop"`, `currentContext: "desktop-linux"`, **no `proxies` key** | Zero CLI/container proxy injection configured. |
| **Docker Desktop Settings** (`%APPDATA%\Docker\settings-store.json`) | No `Proxy*` / `Http*` keys persisted on disk | Zero persistent Docker Desktop manual proxy overrides. |
| **Docker Engine** (`docker info`) | `ServerVersion=29.8.2`, `HTTPProxy=http.docker.internal:3128`, `HTTPSProxy=http.docker.internal:3128`, `NoProxy=hubproxy.docker.internal` (`DOCKER_INFO_EXIT=0`) | Running Docker Desktop VM still forwards `http.docker.internal:3128` through the **in-memory** `HTTP_PROXY`/`HTTPS_PROXY` (`127.0.0.1:59125`) inherited when `Docker Desktop.exe` was started from the Antigravity shell in Stage 5I.53. |

**Key Explanation:** Even when a normal Windows PowerShell has no `HTTP_PROXY`/`HTTPS_PROXY` variables, `docker build` sent from that clean shell still goes to the **already-running** `com.docker.backend.exe` / `desktop-linux` daemon, which retains the Antigravity proxy (`127.0.0.1:59125`) in its process memory until Docker Desktop is completely quit and restarted from a non-proxied Windows environment.

---

## 2. Evidence and Commands Used

- `git rev-parse HEAD` -> `4c0f58803418a17c822535f66cde96a083ece4b1`
- `Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"` -> `ProxyEnable : 0`
- `netsh winhttp show proxy` -> `Direct access (no proxy server).`
- `Get-Content "$env:USERPROFILE\.docker\config.json"` -> no `proxies` object
- `Get-Content "$env:APPDATA\Docker\settings-store.json"` -> no proxy keys
- `docker info --format "ServerVersion={{.ServerVersion}} HTTPProxy={{.HTTPProxy}} HTTPSProxy={{.HTTPSProxy}} NoProxy={{.NoProxy}}"` -> `HTTPProxy=http.docker.internal:3128 HTTPSProxy=http.docker.internal:3128 NoProxy=hubproxy.docker.internal`

---

## 3. Option Comparison

| Option | Exact Steps | Restart Docker Desktop? | Existing Resources Affected? | Registry + `RUN` Both Work? | TLS / Security Implications | Rollback Procedure | Risks & Limitations |
|---|---|---|---|---|---|---|---|
| **A. Restart Docker Desktop from genuinely non-proxied Windows env (Recommended)** | 1. Fully quit Docker Desktop (tray + `com.docker.backend.exe`).<br>2. Launch Docker Desktop from normal Windows Start Menu / clean non-proxied PowerShell.<br>3. Run `docker build -t web3user-permission-lab:stage-5i55 .` in clean PowerShell. | **Yes** | **No** (stopped containers/volumes like `web3user-5i55-local` remain intact) | **Yes** (both `auth.docker.io`/`registry-1.docker.io` and `RUN apt-get`/`npm ci` connect directly) | **Highest security:** standard public CAs only, zero custom CA trust | None needed (restores clean workstation state; optional `docker rmi web3user-permission-lab:stage-5i55`) | Requires user to quit & relaunch Docker Desktop outside Antigravity |
| **B. Temporarily change Docker Desktop manual proxy settings** | Configure Docker Desktop Settings -> Resources -> Proxies -> Manual bypass/direct. | **Yes** | **No** | Yes, if manual proxy overrides inherited env | Persists settings in `settings-store.json` until reverted | Revert proxy toggle in Docker Desktop Settings and restart | Unnecessary disk config churn when Option A works natively |
| **C. Temporary `docker-container` BuildKit builder with empty proxy env** | `docker buildx create --name temp-direct --driver docker-container --driver-opt env.HTTP_PROXY="" --driver-opt env.HTTPS_PROXY="" --use` then build. | **No** | **No** (isolated builder container only) | Registry pulls use direct VM route; `RUN` steps do not get `http.docker.internal:3128` unless Engine injects it | Preserves full TLS validation; no custom CA | `docker buildx use desktop-linux; docker buildx rm temp-direct` | VM outbound NAT may still route or require testing; `desktop-linux` Engine `HTTPProxy` remains active for `docker run` |
| **D. `--build-arg HTTP_PROXY="" HTTPS_PROXY=""` on `desktop-linux`** | Pass empty proxy build-args to `docker build`. | **No** | **No** | **No** (`RUN` args only; BuildKit `desktop-linux` registry pull still uses Engine's `http.docker.internal:3128` and fails on `auth.docker.io`) | Preserves TLS, but fails on base image pull | None | Does **not** solve the `auth.docker.io` metadata failure |

---

## 4. Recommended Remediation

**Recommend Option A (Restart Docker Desktop from a genuinely non-proxied Windows environment):**
1. Completely quit Docker Desktop (`Quit Docker Desktop` from system tray, confirming `com.docker.backend.exe` is no longer running).
2. Start Docker Desktop from Windows Start Menu (or a normal Windows PowerShell where `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, and `NODE_EXTRA_CA_CERTS` are all absent).
3. In that normal Windows PowerShell, confirm `docker info` no longer routes through `127.0.0.1:59125` and run:
   ```powershell
   cd C:\Users\syeds\Projects\Web3User
   docker build --progress=plain -t web3user-permission-lab:stage-5i55 .
   ```
4. Once `web3user-permission-lab:stage-5i55` is built with valid TLS, verify `/healthz`, `/readyz` (healthy + bounded 503 outage + recovery), and `/metrics` from the fresh image.

---

## 5. Rollback Procedure

No system, Docker, or repository files were modified in Stage 5I.58. If Option A is executed later, it makes zero persistent configuration changes; removing the stage tag (`docker rmi web3user-permission-lab:stage-5i55`) fully reverts the build artifact.

---

## 6. Explicit List of Actions Not Performed

Per Stage 5I.58 Phase 3 Authorization Gate:
- Did **not** change Docker Desktop settings, `daemon.json`, `config.json`, or BuildKit configuration.
- Did **not** quit or restart Docker Desktop.
- Did **not** create or delete BuildKit builders.
- Did **not** pull or build any Docker images.
- Did **not** import certificates or modify Windows trust stores.
- Did **not** stop, remove, or recreate any containers, networks, or volumes (`web3user-5i53-gate-a` and `web3user-5i55-local` remain intact).
- Did **not** modify application source files or commit/push anything.

---

## 7. Final Status

- **Stage 5I.58 Investigation:** **PASS**
- **Fresh Docker Build Implementation:** **BLOCKED** *(pending explicit user execution/authorization of Option A restart outside Antigravity proxy)*
- **Overall Production Readiness Decision:** **NO-GO** *(pending fresh Docker build verification and external AWS/GCP KMS Gates B & C)*
