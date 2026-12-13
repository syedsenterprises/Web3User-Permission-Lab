# Web3User Permission Lab — Stage 5I.52 External Sandbox Readiness & Provisioning Plan

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**Baseline HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage Type:** **PLANNING ONLY** — Zero resources created, zero APIs enabled, zero IAM changes, zero code edits, zero deployments.

---

## 1. Architecture

Stage 5I.52 defines the minimal, isolated, non-production infrastructure required to unblock the four external verification gates identified in Stage 5I.51 (`NO-GO`):

```text
+-------------------------------------------------------------------+
| Local Developer Workstation / Isolated Test Runner (NODE_ENV=test)|
|                                                                   |
|  +-----------------------+      +------------------------------+  |
|  | Vitest Live KMS Suite |      | GrpcWitnessServer (Container)|  |
|  | cloud-kms-live.real   |      | :50051 gRPC | :8080 /healthz |  |
|  +-----------+-----------+      |             |      /readyz   |  |
|              |                  +------+------+------+---------+  |
|              |                         |             |            |
|      +-------+--------+                |             |            |
|      |                |                v             v            |
|      v                v         +------------+ +---------------+  |
| +---------+     +-----------+   | Postgres 16| | Prometheus    |  |
| | AWS KMS |     | GCP Cloud |   | (Docker)   | | + Alertmanager|  |
| | Sandbox |     | KMS       |   +------------+ +-------+-------+  |
| | Ed25519 |     | Sandbox   |                          |          |
| +---------+     +-----------+                          v          |
|                                                +---------------+  |
|                                                | Authzd Sandbox|  |
|                                                | Receiver/Hook |  |
|                                                +---------------+  |
+-------------------------------------------------------------------+
```

**Design Principles:**
1. **Strict Sandbox Isolation:** All cloud keys must include `sandbox`, `dev`, `staging`, or `test` in their resource identifier/alias and are rejected fail-closed by `test/witness/helpers/kms-live-guardrails.ts` if `prod`/`production` appears or if `NODE_ENV=production`.
2. **Least Privilege:** Runtime test credentials only receive signing/public-key read permissions scoped to the single sandbox key; key creation/destruction remains separate operator-only action.
3. **Local-First Containerization:** Prefer local Docker Compose (PostgreSQL 16 + Witness container + Prometheus + Alertmanager) before optional local Kubernetes (`kind` / Docker Desktop Kubernetes).
4. **No Production Default Changes:** Production defaults (`releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`, `healthPort=undefined`) remain untouched.

---

## 2. AWS Setup Plan (Phase 2)

### 2.1 Existing vs. Missing
- **Existing:** `aws.exe` installed (`C:\Users\syeds\AppData\Local\Programs\Amazon\AWSCLIV2\aws.exe`).
- **Missing:** Active AWS session (`AWS_STS_EXIT=255`, expired), designated non-production sandbox AWS account, `ECC_NIST_EDWARDS25519` KMS key + alias, expected 64-char SHA-256 public-key fingerprint, and `WEB3USER_KMS_LIVE_TEST=1` opt-in.

### 2.2 Required KMS Key Specification
- **Key Spec:** `ECC_NIST_EDWARDS25519` (verified in `src/witness/aws-kms-signer.ts:108`)
- **Key Usage:** `SIGN_VERIFY`
- **Signing Algorithm:** `ED25519_SHA_512` (`MessageType: "RAW"`)
- **Alias Requirement:** Must contain `sandbox|staging|dev|test` and never `prod|production` (e.g., `alias/web3user-witness-sandbox-ed25519`), enforced by `assertSandboxGuardrails("aws", ...)`.
- **Region:** Single non-production region with KMS `ECC_NIST_EDWARDS25519` support (e.g., `us-east-1` or `ap-south-1`). Set `WITNESS_AWS_USE_FIPS=false` unless testing a FIPS-enabled region.

### 2.3 Reproducible Setup Procedure (Requires Explicit Authorization)
1. Authenticate operator CLI to the non-production AWS account:
   `aws login` (or `aws sso login --profile <sandbox-profile>`) and verify via `aws sts get-caller-identity`.
2. Create an asymmetric Ed25519 KMS key tagged `Environment=sandbox`, `Project=Web3User-5I52`:
   `aws kms create-key --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY --description "Web3User Stage 5I.52 Sandbox Ed25519" --region <REGION>`
3. Attach sandbox alias:
   `aws kms create-alias --alias-name alias/web3user-witness-sandbox-ed25519 --target-key-id <KEY_ID> --region <REGION>`
4. Export DER SPKI public key and compute the raw 32-byte Ed25519 SHA-256 fingerprint (matching `computeKeyFingerprint` / `extractRawEd25519PublicKey`):
   - Call `aws kms get-public-key --key-id <KEY_ARN> --region <REGION>`
   - Extract the raw 32-byte Ed25519 public key (last 32 bytes of SPKI DER) and compute lowercase hex SHA-256 (`64` hex chars).
5. Run live verification:
   ```powershell
   $env:NODE_ENV="test"
   $env:WEB3USER_KMS_LIVE_TEST="1"
   $env:WITNESS_AWS_KEY_ID="arn:aws:kms:<REGION>:<ACCOUNT>:key/<KEY_ID>"
   $env:WITNESS_AWS_SANDBOX_CONFIRM=$env:WITNESS_AWS_KEY_ID
   $env:WITNESS_AWS_REGION="<REGION>"
   $env:WITNESS_AWS_EXPECTED_KEY_FINGERPRINT="<64-hex-sha256>"
   $env:WITNESS_AWS_USE_FIPS="false"
   npx vitest run test/witness/cloud-kms-live.real.test.ts
   ```
6. Exercise negative/fault-mode checks in a sandbox harness: invalid/disabled key rejection, throttling/transient failure handling, and timeout/quarantine verification.

---

## 3. GCP Setup Plan (Phase 3)

### 3.1 Existing vs. Missing
- **Existing:** `gcloud.ps1` installed; active account `syedsinterprises@gmail.com`, default project `gen-lang-client-0820078885`.
- **Missing:** Dedicated or explicitly approved non-production GCP sandbox project, enabled `cloudkms.googleapis.com` API, sandbox KeyRing + `EC_SIGN_ED25519` CryptoKey + CryptoKeyVersion, least-privilege service account / ADC credentials (`GOOGLE_APPLICATION_CREDENTIALS`), expected 64-char SHA-256 fingerprint, and `WEB3USER_KMS_LIVE_TEST=1` opt-in.

### 3.2 Required Cloud KMS Key Specification
- **API:** `cloudkms.googleapis.com`
- **Purpose:** `asymmetric-signing` (`ASYMMETRIC_SIGN`)
- **Algorithm:** `ec-sign-ed25519` (`EC_SIGN_ED25519`, verified in `src/witness/gcp-kms-signer.ts:124,166`)
- **Protection Level:** `software` in sandbox (requires `WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX="true"`) or `hsm`
- **Resource Name Requirement:** Must contain `sandbox|staging|dev|test` and never `prod|production` (e.g., `projects/<SANDBOX_PROJECT>/locations/global/keyRings/web3user-sandbox-kr/cryptoKeys/witness-sandbox-ed25519/cryptoKeyVersions/1`).

### 3.3 Reproducible Setup Procedure (Requires Explicit Authorization)
1. Confirm non-production GCP project (`<SANDBOX_PROJECT>`) and enable Cloud KMS API:
   `gcloud services enable cloudkms.googleapis.com --project=<SANDBOX_PROJECT>`
2. Create KeyRing and Ed25519 signing key:
   - `gcloud kms keyrings create web3user-sandbox-kr --location=global --project=<SANDBOX_PROJECT>`
   - `gcloud kms keys create witness-sandbox-ed25519 --keyring=web3user-sandbox-kr --location=global --purpose=asymmetric-signing --default-algorithm=ec-sign-ed25519 --protection-level=software --project=<SANDBOX_PROJECT>`
3. Create least-privilege service account (`web3user-kms-sandbox-runner`) and grant `roles/cloudkms.signerVerifier` scoped to `witness-sandbox-ed25519` only; configure short-lived ADC (prefer `gcloud auth application-default login --impersonate-service-account=...` over long-lived JSON keys).
4. Fetch PEM public key (`gcloud kms keys versions get-public-key 1 ...`) and compute the 64-char lowercase hex SHA-256 fingerprint of the raw 32-byte Ed25519 key.
5. Run live verification:
   ```powershell
   $env:NODE_ENV="test"
   $env:WEB3USER_KMS_LIVE_TEST="1"
   $env:WITNESS_GCP_KEY_VERSION_NAME="projects/<SANDBOX_PROJECT>/locations/global/keyRings/web3user-sandbox-kr/cryptoKeys/witness-sandbox-ed25519/cryptoKeyVersions/1"
   $env:WITNESS_GCP_SANDBOX_CONFIRM=$env:WITNESS_GCP_KEY_VERSION_NAME
   $env:WITNESS_GCP_EXPECTED_KEY_FINGERPRINT="<64-hex-sha256>"
   $env:WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX="true"
   npx vitest run test/witness/cloud-kms-live.real.test.ts
   ```

---

## 4. Monitoring Setup Plan (Phase 4)

### 4.1 Architecture
Run a local Docker Compose monitoring profile alongside the witness container:
- **Prometheus (`prom/prometheus:v2.55.1`):** Scrapes witness health/metrics endpoint (and/or blackbox HTTP probe on `/readyz` & `/healthz`) every `15s`.
- **Alertmanager (`prom/alertmanager:v0.27.0`):** Loads alert rules and routes firing alerts to an **explicitly authorized non-production test receiver** (e.g., dedicated `#web3user-sandbox-alerts` Slack webhook or local HTTP webhook sink for deterministic payload capture).

### 4.2 Alert Rules & Runbook Mapping
- `WitnessReadinessDown` (`probe_success{endpoint="readyz"} == 0` for `2m`) -> Runbook #9 (DB outage / stale revocation / startup reconciliation incomplete)
- `WitnessLivenessDown` (`probe_success{endpoint="healthz"} == 0` for `1m`) -> Runbook #9/#10 (process down)
- `WitnessCommitQueueSaturation` (`commitQueueDepth > 16` or `commitQueueTimedOut > 0`) -> Runbook #13
- `WitnessKmsAmbiguityOrFailure` (`WitnessUnavailableError > 3/min` or `AMBIGUOUS_COMMIT_TIMEOUT_QUARANTINED > 0`) -> Runbooks #4–5
- `WitnessRpcUnavailableSpike` (`grpcUnavailableCount > 1%`) -> Runbooks #1, #4

### 4.3 Delivery Verification
1. Verify Prometheus `/targets` shows `UP`.
2. Stop the test PostgreSQL container briefly to trip `/readyz` (`503`) while `/healthz` stays `200`.
3. Confirm Alertmanager transitions `WitnessReadinessDown` from `Pending` to `Firing` and delivers one sanitized test notification to the authorized non-production receiver.

---

## 5. Docker / Kubernetes Setup Plan (Phase 5)

### 5.1 Local Docker Verification First (Recommended Primary Step)
1. Start Docker Desktop Linux engine (`docker info` returns `DOCKER_EXIT=0`).
2. Add a temporary non-production Compose override (outside committed production defaults) running:
   - `postgres:16-alpine` with `pg_isready` healthcheck.
   - Witness service container exposing gRPC (`50051`) and opt-in health HTTP (`healthPort=8080`), with Docker `HEALTHCHECK` polling `http://127.0.0.1:8080/readyz` (or `/healthz`).
3. Verify lifecycle transitions:
   - Startup -> `/healthz` `200`, `/readyz` `200`.
   - Pause/stop `postgres` container -> `/healthz` remains `200` (no crash-loop), `/readyz` returns `503`.
   - Restart `postgres` -> `/readyz` recovers to `200`.
   - Graceful `SIGTERM` -> `/readyz` returns `503` (`shuttingDown: true`) and process drains cleanly.

### 5.2 Optional Local Kubernetes Step
If orchestrator validation is also required:
1. Enable Docker Desktop Kubernetes (or `kind create cluster --name web3user-sandbox`) so `kubectl config current-context` targets a non-production local cluster.
2. Deploy non-production `Deployment` manifest with `livenessProbe` (`GET /healthz:8080`) and `readinessProbe` (`GET /readyz:8080`), verify pod `Ready=True`, simulate DB pod outage (`Ready=False`, `0` container restarts), and verify recovery (`Ready=True`).

---

## 6. Environment-Variable Matrix

| Variable | Provider / Scope | Required Value / Constraint | Secret? |
|---|---|---|---|
| `NODE_ENV` | Live KMS | `"test"` or `"development"` (refused if unset or `"production"`) | No |
| `WEB3USER_KMS_LIVE_TEST` | Live KMS | `"1"` (suite skipped otherwise) | No |
| `WITNESS_AWS_KEY_ID` | AWS KMS | Sandbox Key ARN/ID containing `sandbox\|staging\|dev\|test` | No |
| `WITNESS_AWS_SANDBOX_CONFIRM` | AWS KMS | Must exactly equal `WITNESS_AWS_KEY_ID` | No |
| `WITNESS_AWS_REGION` | AWS KMS | Target non-prod AWS region (e.g. `us-east-1`) | No |
| `WITNESS_AWS_EXPECTED_KEY_FINGERPRINT` | AWS KMS | 64-char lowercase hex SHA-256 of raw Ed25519 key | No |
| `WITNESS_AWS_USE_FIPS` | AWS KMS | `"false"` (unless testing FIPS region) | No |
| `WITNESS_GCP_KEY_VERSION_NAME` | GCP KMS | `projects/.../cryptoKeyVersions/1` containing `sandbox\|staging\|dev\|test` | No |
| `WITNESS_GCP_SANDBOX_CONFIRM` | GCP KMS | Must exactly equal `WITNESS_GCP_KEY_VERSION_NAME` | No |
| `WITNESS_GCP_EXPECTED_KEY_FINGERPRINT` | GCP KMS | 64-char lowercase hex SHA-256 of raw Ed25519 key | No |
| `WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX` | GCP KMS | `"true"` for `SOFTWARE` protection level | No |
| `GOOGLE_APPLICATION_CREDENTIALS` | GCP KMS | Path to ADC/impersonation config (never commit) | **Yes (if keyfile)** |
| `PROMETHEUS_URL` / `ALERTMANAGER_URL` | Monitoring | Local/non-prod URLs (e.g. `http://127.0.0.1:9090`, `:9093`) | No |
| `SLACK_WEBHOOK_URL` *(if used)* | Monitoring | Authorized non-prod test channel webhook | **Yes** |

---

## 7. IAM Permission Matrix

| Principal | Platform | Minimum Permissions / Roles | Resource Scope | Purpose |
|---|---|---|---|---|
| **Sandbox Operator** | AWS | `kms:CreateKey`, `kms:CreateAlias`, `kms:TagResource`, `kms:DescribeKey`, `kms:GetPublicKey`, `kms:ScheduleKeyDeletion`, `kms:DeleteAlias` | Sandbox account/region | Provision & retire sandbox key |
| **Live Test Runner** | AWS | `kms:GetPublicKey`, `kms:Sign` | Single sandbox KMS key ARN only | Execute `cloud-kms-live.real.test.ts` |
| **Sandbox Operator** | GCP | `roles/serviceusage.serviceUsageAdmin`, `roles/cloudkms.admin`, `roles/iam.serviceAccountAdmin` | Non-prod sandbox project only | Enable API, create KeyRing/Key, bind SA |
| **Live Test Runner SA** | GCP | `roles/cloudkms.signerVerifier` (`useToSign`, `viewPublicKey`, `get`) | Single `witness-sandbox-ed25519` key only | Execute `cloud-kms-live.real.test.ts` |

---

## 8. Cost Estimate (No Free-Tier Eligibility Assumed)

*Conversion reference used for estimation: `1 USD ≈ 85 INR` (approximate; actual billing depends on provider FX rate and applicable taxes/GST).*

| Item | Category | Estimated USD | Estimated INR | Billing Model / Notes |
|---|---|---|---|---|
| **AWS KMS Customer Managed Key** (`1` key) | Recurring infrastructure | `\$1.00 / month` | `₹85 / month` | Prorated per month while key exists (pending deletion stops billing once scheduled/deleted; minimum 7-day waiting period ≈ `\$0.23` / `₹20`) |
| **AWS KMS ECC_NIST_EDWARDS25519 Sign/GetPublicKey calls** (`~1,000` test calls) | Usage-based | `\$0.03–\$0.15` | `₹3–₹13` | Asymmetric ECC signing requests are billed per 10,000 requests (~`\$0.03–\$0.15` per 10k depending on key/operation) |
| **GCP Cloud KMS Asymmetric Software Key Version** (`1` active version) | Recurring infrastructure | `\$0.06 / month` | `₹5 / month` | Per active software key version per month (HSM version would be `\$1.00 / month` / `₹85 / month`) |
| **GCP Cloud KMS Asymmetric Sign operations** (`~1,000` test calls) | Usage-based | `< \$0.05` | `< ₹5` | Billed per 10,000 asymmetric cryptographic operations |
| **GCP / AWS Setup & Teardown** | One-time setup | `\$0.00` | `₹0` | No upfront provisioning fee for KMS keys |
| **Local Docker + Prometheus + Alertmanager + Postgres** | Local compute | `\$0.00` | `₹0` | Runs on developer workstation (local CPU/RAM/disk only) |
| **Retention / Cleanup Window** | Cleanup cost | `\$0.25–\$1.06` | `₹21–₹90` | AWS minimum 7-day key deletion wait + GCP 24h–30d destroy schedule window |
| **Total Estimated Sandbox Campaign** | **Combined (1-month cap)** | **~`\$1.20–\$1.30`** | **~`₹102–₹111`** | Assuming prompt teardown after Stage 5I.53 verification |

---

## 9. Security Controls

1. **Fail-Closed Production Key Rejection:** `assertSandboxGuardrails` (`test/witness/helpers/kms-live-guardrails.ts:11-68`) blocks execution if `NODE_ENV=production`, `WEB3USER_KMS_LIVE_TEST !== "1"`, any `prod`/`production` token appears in the key ID, or the explicit `*_SANDBOX_CONFIRM` variable mismatches.
2. **Cryptographic Key Pinning:** Both AWS and GCP signers verify the returned public key's SHA-256 fingerprint against `WITNESS_*_EXPECTED_KEY_FINGERPRINT` before signing.
3. **No Secret Persistence in Git:** All credentials/webhooks stay in transient shell env vars or untracked local secret stores; never commit `.env` or ADC JSON keys.
4. **Short-Lived Credentials:** Prefer AWS SSO/short-lived STS sessions and GCP ADC service-account impersonation over static IAM access keys or exported JSON keyfiles.

---

## 10. Execution Sequence

1. **Checkpoint 1 (User Auth):** Start Docker Desktop (+ optional local K8s) -> execute local Docker Compose Postgres + Witness `/healthz`/`/readyz` outage & recovery test.
2. **Checkpoint 2 (User Auth):** Launch local Prometheus + Alertmanager -> verify scraping, alert rule firing, and authorized test-receiver delivery.
3. **Checkpoint 3 (User Auth):** Re-authenticate AWS CLI & create sandbox `ECC_NIST_EDWARDS25519` key -> run AWS live KMS verification (`cloud-kms-live.real.test.ts` + fault drills).
4. **Checkpoint 4 (User Auth):** Confirm GCP sandbox project, enable `cloudkms.googleapis.com`, create `EC_SIGN_ED25519` key & least-privilege SA -> run GCP live KMS verification.
5. **Checkpoint 5 (Teardown):** Schedule deletion/destruction of sandbox KMS keys, revoke temporary credentials, stop Compose stack, and capture Stage 5I.53 closure evidence.

---

## 11. Rollback and Cleanup

- **AWS KMS:**
  - `aws kms delete-alias --alias-name alias/web3user-witness-sandbox-ed25519 --region <REGION>`
  - `aws kms schedule-key-deletion --key-id <KEY_ID> --pending-window-in-days 7 --region <REGION>`
  - Remove temporary IAM inline/runner policies.
- **GCP Cloud KMS:**
  - `gcloud kms keys versions destroy 1 --key=witness-sandbox-ed25519 --keyring=web3user-sandbox-kr --location=global --project=<SANDBOX_PROJECT>` *(note: GCP KeyRings cannot be deleted, but destroyed versions incur zero key-version charges)*
  - Delete temporary service account `web3user-kms-sandbox-runner` and remove IAM bindings.
- **Monitoring & Containers:**
  - `docker compose down -v --remove-orphans` (removes ephemeral Postgres, Witness, Prometheus, and Alertmanager containers/volumes).
  - Unset all `WEB3USER_KMS_LIVE_TEST`, `WITNESS_*`, `SLACK_WEBHOOK_URL`, and `GOOGLE_APPLICATION_CREDENTIALS` shell variables.

---

## 12. Explicit Authorization Checkpoints

No provisioning, API enablement, IAM change, test notification, or deployment will occur without your explicit approval at each gate:

- **[ ] Gate A — Local Container & Monitoring Authorization:** Permission to start/use Docker Desktop, run a local Witness + Postgres + Prometheus + Alertmanager Compose stack, and send a test alert to a specified non-production receiver.
- **[ ] Gate B — AWS Sandbox Provisioning Authorization:** Confirmation of target non-production AWS account/region, refreshed AWS CLI session, and permission to create 1 sandbox `ECC_NIST_EDWARDS25519` KMS key + run `WEB3USER_KMS_LIVE_TEST=1`.
- **[ ] Gate C — GCP Sandbox Provisioning Authorization:** Confirmation of target non-production GCP project, permission to enable `cloudkms.googleapis.com`, create 1 sandbox `EC_SIGN_ED25519` key + least-privilege SA, and run `WEB3USER_KMS_LIVE_TEST=1`.
