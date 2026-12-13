# Web3User Permission Lab — Stage 5I.57: Docker BuildKit Proxy & CA Recovery Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.57 Status:** **PASS (Read-Only Diagnosis & Remediation Plan Complete; Stopped at Phase 3 Authorization Gate)**  
**Overall Production Decision:** **NO-GO**

---

## 1. Findings

1. **Docker Engine & BuildKit Status (Read-Only):**
   - `docker info`: `ServerVersion=29.8.2`, `HTTPProxy=http.docker.internal:3128`, `HTTPSProxy=http.docker.internal:3128`, `NoProxy=hubproxy.docker.internal` (`DOCKER_INFO_EXIT=0`).
   - `docker buildx ls`: Active builder `desktop-linux*` (`driver: docker`, `BuildKit: v0.33.1`, `Status: running`).
2. **Host Proxy & CA Delivery Mechanism:**
   - The Antigravity host environment sets `HTTP_PROXY` / `HTTPS_PROXY` to `http://127.0.0.1:59125` and supplies `CN=antigravity CA` (`SHA-256: c6edd8968c1d3a02cd36e13b9a043e16708418eeb9287ec6fa10ee4fab31458e`) via `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS` (`proxy_cert_3285001680.pem`).
   - `CN=antigravity CA` is **not** in Windows `LocalMachine\Root` or `CurrentUser\Root`, and `%USERPROFILE%\.docker\certs.d` does not exist.
3. **Docker Desktop Proxy Logs:**
   - `%LOCALAPPDATA%\Docker\log\host\electron-2026-12-09.log` independently logged the same `x509: certificate signed by unknown authority` error on `POST https://login.docker.com/oauth/token`, confirming Docker Desktop itself was launched with traffic routed through the Antigravity proxy (`http.docker.internal:3128` -> `127.0.0.1:59125`) without trusting `CN=antigravity CA`.
4. **Dockerfile Network Operations (`Dockerfile` lines 3–27):**
   - **Registry pull:** `FROM node:26.11.1-bookworm-slim` (`auth.docker.io`, `registry-1.docker.io`).
   - **APT:** `RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates` (`deb.debian.org` / `security.debian.org`).
   - **npm:** `RUN npm install --global npm@11.20.0` and `RUN npm ci` (`registry.npmjs.org`).
   - All outbound HTTPS calls during `docker build` (both BuildKit registry pulls and `RUN` npm/HTTPS steps) transit `http.docker.internal:3128` when Docker Desktop's proxy is active.

---

## 2. Root Cause

Docker Desktop (`desktop-linux`, BuildKit `v0.33.1`) was started from the proxied Antigravity runtime and routes all outbound HTTP/HTTPS through `http.docker.internal:3128` (`127.0.0.1:59125`), where TLS is terminated with `CN=antigravity CA`. Because Docker Desktop's Linux VM and BuildKit do not inherit host shell `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`, TLS validation fails with `x509: certificate signed by unknown authority`.

---

## 3. Remediation Options Evaluation

| Option | Scope & Coverage (Registry vs `RUN`) | Security Implications | Restart Required? | Rollback Procedure |
|---|---|---|---|---|
| **A. Dedicated BuildKit `docker-container` builder with `buildkitd.toml` CA config** | Covers **registry access only** (`auth.docker.io`, `registry-1.docker.io`); does **not** supply CA to `RUN npm install`/`npm ci` inside build containers | Narrowly scoped to 1 temporary builder; zero host/Windows cert changes | **No** (no Docker Desktop restart) | `docker buildx use desktop-linux; docker buildx rm <temp-builder>` |
| **B. Temporary build env using Antigravity CA via scoped trust (`certs.d` / BuildKit CA + secret mount)** | `certs.d` covers registry only; `RUN` steps would also require passing `--secret` + `NODE_EXTRA_CA_CERTS` (requiring temporary Dockerfile/build-arg change) | Preserves TLS validation; avoids Windows Root store; slightly more complex | No (for `docker-container` builder / `certs.d`) | Remove temp builder & `%USERPROFILE%\.docker\certs.d\{auth,registry-1}.docker.io` |
| **C. Docker Desktop proxy configuration (restart outside Antigravity proxy)** | Covers **both** registry access **and** all `RUN` (`apt`, `npm`) steps using native public CAs | **Highest security:** zero custom CA trust needed; standard DigiCert/Let's Encrypt CAs | **Yes** (quit & restart Docker Desktop from normal non-proxied Windows session) | None (restores clean default workstation state) |
| **D. Non-proxied host user terminal build (`docker build -t web3user-permission-lab:stage-5i55 .`)** | Covers **both** registry access **and** all `RUN` (`apt`, `npm`) steps once Docker Desktop is running outside `127.0.0.1:59125` | **Safest & cleanest:** zero Dockerfile edits, zero custom CA files, zero TLS weakening | **Yes** (if Docker Desktop was originally started inside proxied env) | None |

---

## 4. Recommended Remediation

**Recommend Option D / C (Safest):**
Quit Docker Desktop and start it from your **normal Windows desktop/terminal (outside the Antigravity sandbox proxy)**, then run:
```powershell
docker build -t web3user-permission-lab:stage-5i55 .
```
Why this is safest:
- Zero certificates imported into Windows Trusted Root stores.
- Zero `Dockerfile`, `daemon.json`, or `certs.d` modifications.
- Covers `auth.docker.io`, `registry-1.docker.io`, `deb.debian.org`, and `registry.npmjs.org` simultaneously with standard public CAs.

*(If building strictly inside the proxied session without restarting Docker Desktop is required, **Option A** can verify registry pull/metadata, while **Option B** with ephemeral BuildKit `--mount=type=secret` would be needed for `RUN npm` steps—which would require explicit authorization to temporarily adjust `Dockerfile`.)*

---

## 5. Security Analysis & Integrity

- **Zero unauthorized changes executed:** No certificates were imported, no Windows Root store was touched, no `daemon.json`/`certs.d`/proxy settings were modified, Docker Desktop was not restarted, no builders were created/deleted, no image builds were run, and all existing Docker containers/volumes and Git working-tree files (`main` @ `4c0f58803418a17c822535f66cde96a083ece4b1`) remain intact.
- **No TLS weakening:** `--allow-insecure-entitlement`, `insecure-registries`, and `NODE_TLS_REJECT_UNAUTHORIZED=0` are explicitly rejected.

---

## 6. Rollback Procedure

No changes were made in Stage 5I.57, so no rollback is required right now. For the recommended Option C/D execution, no persistent configuration changes are made; only the temporary `web3user-permission-lab:stage-5i55` tag would exist (`docker rmi web3user-permission-lab:stage-5i55` removes it).

---

## 7. Outstanding Blockers & GO / NO-GO Decision

- **Fresh Docker Image Build (`BLOCKED`):** Awaiting your explicit authorization to either (1) restart Docker Desktop outside the Antigravity proxy and run `docker build -t web3user-permission-lab:stage-5i55 .`, or (2) authorize a scoped temporary builder/CA configuration.
- **AWS KMS Gate B & GCP KMS Gate C:** Remain **BLOCKED** (separate stages).
- **Stage 5I.57 Decision:** **PASS** (diagnosis & safe recovery plan complete; stopped at Phase 3 authorization gate).
- **Overall Production Decision:** **NO-GO**.
