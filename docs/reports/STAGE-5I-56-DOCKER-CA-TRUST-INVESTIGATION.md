# Web3User Permission Lab — Stage 5I.56: Docker Desktop BuildKit CA Trust Investigation

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.56 Decision:** **PASS (Root Cause & Approved Remediation Plan Established; Implementation Pending Explicit User Authorization)**  
**Overall Production Decision:** **NO-GO**

---

## 1. Executive Summary

Stage 5I.56 conducted a strictly read-only investigation of the Docker BuildKit `x509: certificate signed by unknown authority` failure observed in Stages 5I.53–5I.55 when fetching `node:26.11.1-bookworm-slim` from `https://auth.docker.io/token`.

- **Root Cause Established:** The Antigravity host runtime sets `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, and `NODE_EXTRA_CA_CERTS` pointing to `proxy_cert_3285001680.pem` (`CN=antigravity CA`, SHA-256 `c6edd8968c1d3a02cd36e13b9a043e16708418eeb9287ec6fa10ee4fab31458e`). This CA is **not** installed in Windows `LocalMachine\Root` or `CurrentUser\Root`, and Docker Desktop's `desktop-linux` BuildKit daemon (`http.docker.internal:3128`) does not inherit host shell `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` variables.
- **Recommended Narrowest Path:** Execute `docker build -t web3user-permission-lab:stage-5i55 .` in a normal host terminal outside the sandbox proxy (zero CA changes required), **or** if building through the sandbox proxy is required, use a scoped per-user/BuildKit trust configuration only with explicit user approval.

---

## 2. Authorization Boundary

Read-only investigation and planning only:
- Zero certificates installed, imported, exported (private), or removed.
- Zero changes to Windows cert stores, `%USERPROFILE%\.docker\`, Docker Desktop settings, environment variables, or `Dockerfile`.
- Zero Docker Desktop restarts, zero new image builds, zero AWS/GCP calls, and zero Git commits/pushes.

---

## 3. Preflight Evidence

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (matches baseline).
- **Tool Versions:** Docker Client `29.8.2`, Docker Compose `v5.5.1`, Buildx `v0.37.2` (`2d379c0c3f22da0d2759d132a0ec81ca949098f0`), active context `desktop-linux` (`npipe:////./pipe/dockerDesktopLinuxEngine`).
- **Docker Engine Status During Preflight:** Pipe `dockerDesktopLinuxEngine` was inactive at Stage 5I.56 start and was **not** started/restarted per authorization boundary (Stage 5I.55 observed `Server=29.8.2` and `HTTPProxy=HTTPSProxy=http.docker.internal:3128`).
- **Report Destination:** Verified `docs/reports/STAGE-5I-56-DOCKER-CA-TRUST-INVESTIGATION.md` did not exist before writing.

---

## 4. Host Certificate-Store Findings

Inspected `$env:SSL_CERT_FILE` (`proxy_cert_3285001680.pem`, identical to `$env:NODE_EXTRA_CA_CERTS`) and Windows `Cert:\LocalMachine\Root`, `Cert:\CurrentUser\Root`, `Cert:\LocalMachine\CA`, `Cert:\CurrentUser\CA`:

- **Certificate Count in PEM:** `1`
- **Subject:** `CN=antigravity CA`
- **Issuer:** `CN=antigravity CA` (self-signed root CA)
- **Serial Number:** `008ECC3074BC541A38A2FCDB5493C60EE7`
- **Validity:** `2026-12-09T02:08:21+05:30` to `2036-12-09T02:08:21+05:30`
- **Basic Constraints:** `Subject Type=CA, Path Length Constraint=0`
- **Key Usage:** `Certificate Signing (04)`
- **SHA-256 Fingerprint:** `c6edd8968c1d3a02cd36e13b9a043e16708418eeb9287ec6fa10ee4fab31458e`
- **Windows Store Presence:** `InRoot=False`, `InCA=False` (not in Windows Trusted Root or Intermediate stores).

---

## 5. Docker Desktop and BuildKit Findings

- `%USERPROFILE%\.docker\daemon.json` contains only `builder.gc` and `experimental: false`.
- `%USERPROFILE%\.docker\certs.d` does not exist (`False`).
- `%APPDATA%\Docker\settings-store.json` has no custom proxy/CA overrides (`InferenceCanUseGPUVariant=True`).
- Docker Desktop Linux VM (`desktop-linux`) automatically syncs CAs from Windows Trusted Root stores on startup and reads per-registry CAs from `%USERPROFILE%\.docker\certs.d\<registry>\ca.crt`, but does **not** read host shell `SSL_CERT_FILE` or `NODE_EXTRA_CA_CERTS`.
- **Per-Registry (`certs.d`) Limitation:** Placing `ca.crt` in `certs.d\auth.docker.io` and `certs.d\registry-1.docker.io` only covers Docker Engine registry/token calls—it does **not** inject the CA into `RUN apt-get update` or `RUN npm ci` inside Dockerfile build containers if those containers also route through `http.docker.internal:3128`.

---

## 6. Proxy TLS Chain Findings

Verified via read-only `CONNECT` through `HTTPS_PROXY` (`inspect-proxy-chain.cjs`) using `SSL_CERT_FILE`:
- **`auth.docker.io:443`:** `authorized: true`; Leaf `CN=auth.docker.io` (`SHA256=A7:31:00:...`) -> Issuer `CN=antigravity CA` (`SHA256=C6:ED:D8:96:8C:1D:3A:02:CD:36:E1:3B:9A:04:3E:16:70:84:18:EE:B9:28:7E:C6:FA:10:EE:4F:AB:31:45:8E`).
- **`registry-1.docker.io:443`:** `authorized: true`; Leaf `CN=registry-1.docker.io` (`SHA256=AF:72:62:...`) -> Issuer `CN=antigravity CA` (`SHA256=C6:ED:D8:96:...`).
- Neither certificate is expired or mismatched; validation fails in BuildKit solely because BuildKit lacks `CN=antigravity CA` in its trust store.

---

## 7. Approved CA Source and Fingerprint

- **Authoritative Source:** Antigravity local sandbox runtime proxy (`SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` -> `proxy_cert_3285001680.pem`), **not** a corporate IT-managed enterprise root in Windows `Root`.
- **Verified Fingerprint:** `c6edd8968c1d3a02cd36e13b9a043e16708418eeb9287ec6fa10ee4fab31458e`.
- Because this is a local agent-sandbox proxy CA (rather than a permanent system root), installing it system-wide into `LocalMachine\Root` is unnecessarily broad unless explicitly desired by the workstation owner.

---

## 8. Root-Cause Conclusion

`docker build` fails because Docker Desktop's `desktop-linux` BuildKit daemon routes HTTPS requests through `http.docker.internal:3128` (where the Antigravity proxy terminates TLS using `CN=antigravity CA`), while `CN=antigravity CA` exists only in the agent shell's `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` and is absent from Windows Root stores and Docker's trust directories.

---

## 9. Remediation Options Comparison

| Option | Applicability to Failure | Privileges / Approval | Trust Scope | Restart Required | Security & Rollback |
|---|---|---|---|---|---|
| **1. Build outside sandbox proxy (native host shell)** | **Full** (`auth.docker.io`, `registry-1.docker.io`, `apt`, `npm` use native CAs directly) | Standard user; **no CA changes** | Zero trust expansion | None | Highest security; zero rollback needed |
| **2. Docker Desktop Windows User Root (`CurrentUser\Root`) import** | Partial-to-Full for Docker Engine/BuildKit host-synced CAs (still requires container CA for `apt`/`npm` if proxied) | Standard user + **explicit user approval** | All user-context Windows/Docker TLS | Docker Desktop restart required | Medium risk (trusts ephemeral proxy CA for user); rollback via `certutil -delstore -user Root` |
| **3. Per-registry `%USERPROFILE%\.docker\certs.d\`** | Registry/token only (`auth.docker.io`, `registry-1.docker.io`); **does not** cover `RUN apt-get` / `npm ci` | Standard user + **explicit user approval** | 2 registry hostnames only | Usually none / daemon reload | Narrowest CA scope, but incomplete if `apt`/`npm` also hit `3128` |
| **4. Scoped BuildKit `docker-container` builder + `buildkitd.toml`** | Registry/BuildKit pulls only (not `RUN` steps unless build-arg/secret CA) | Standard user + **explicit user approval** | Single named builder instance | None (builder create/rm) | Clean rollback via `docker buildx rm` |
| **5. Org-managed IT Root CA** | Not applicable (`CN=antigravity CA` is local sandbox runtime, not org IT CA) | IT Admin | Machine-wide | Yes | N/A |

---

## 10. Recommended Remediation

1. **Primary (Preferred, Zero-Risk):** Run `docker build -t web3user-permission-lab:stage-5i55 .` from a **non-proxied user PowerShell terminal** (outside the Antigravity sandbox proxy) so Docker Hub, Debian `apt`, and `npm` validate against standard public CAs without trusting any proxy CA.
2. **Secondary (If building inside sandbox proxy is mandatory):** Obtain explicit user approval to either configure `%USERPROFILE%\.docker\certs.d\{auth.docker.io,registry-1.docker.io}\ca.crt` (for base image pull) or import the verified `c6edd896...` CA into `CurrentUser\Root` temporarily with mandatory post-build removal.

---

## 11. Exact Future Implementation Plan (Pending Approval)

1. Confirm approved CA (`CN=antigravity CA`, SHA-256 `c6edd896...`) or choose Option 1 (non-proxied terminal).
2. *(If Option 1 chosen by user)* User runs `docker build -t web3user-permission-lab:stage-5i55 .` in a normal terminal and returns build output/digest.
3. *(If Option 2/3 chosen & explicitly approved)* Back up `%USERPROFILE%\.docker\`, apply scoped CA config, restart Docker Desktop if required, run `docker build -t web3user-permission-lab:stage-5i55 .`, verify `web3user-permission-lab:stage-5i55` contains Stage 5I.54 `/readyz` timeout + `/metrics`, run Compose outage/recovery & Prometheus scrape checks, then execute rollback.

---

## 12. Rollback Plan

- **Option 1:** None required (no system state altered).
- **Option 2 (`CurrentUser\Root`):** Remove cert by SHA-256 thumbprint `c6edd8968c1d3a02cd36e13b9a043e16708418eeb9287ec6fa10ee4fab31458e` and restart Docker Desktop.
- **Option 3 (`certs.d`):** Remove `%USERPROFILE%\.docker\certs.d\auth.docker.io` and `%USERPROFILE%\.docker\certs.d\registry-1.docker.io`.

---

## 13. Security Considerations

- Never use `--allow-insecure-entitlement`, `insecure-registries`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, or `ca-certificates` bypasses.
- Never bake a local/ephemeral proxy CA into the committed `Dockerfile` or `web3user-permission-lab:stage-5i55` image.

---

## 14. Unresolved Questions and Blockers

- **Docker Build Execution (`BLOCKED`):** Remains blocked inside the sandboxed proxy until the user either runs the build outside the proxy (Option 1) or explicitly approves a scoped CA trust change.
- **Gates B & C (AWS/GCP KMS):** Remain `BLOCKED` (separate future stages).

---

## 15. Integrity Verification

- Zero certificates installed, imported, modified, or removed.
- Zero Docker Desktop, daemon, proxy, or env var changes.
- Zero Docker restarts or image builds executed.
- Zero AWS/GCP actions or external notifications.
- `HEAD` unchanged at `4c0f58803418a17c822535f66cde96a083ece4b1`; all existing workspace modifications and untracked files intact.

---

## 16. Final Stage Decision

- **Stage 5I.56 Investigation & Plan:** **PASS**
- **Fresh Docker Build Gate:** **BLOCKED** (remediation path established, pending user authorization)
- **Overall Production Decision:** **NO-GO**
