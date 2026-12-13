# Web3User Permission Lab — Stage 5I.64 Gate C: GCP Cloud KMS Live Sandbox Verification Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Executive Result:** **PASS** *(Live GCP Cloud KMS `EC_SIGN_ED25519` signing, ADC authentication, public-key fingerprint pinning, `cloud-kms-live.real.test.ts` GCP test `PASS`, negative tests `PASS`, and `98/98` regression tests `PASS`)*  
**Overall Production Decision:** **NO-GO** *(Gate C is one external gate; external operator alert delivery, Kubernetes orchestrator probes, and external commercial audit `BLK-10` remain open)*

---

## 1. Project, Account, and Location Verification

- **Google Cloud SDK:** `594.0.1` (`beta`, `bq`, `core`)
- **Active Account:** `syedsinterprises@gmail.com`
- **Project:** `gen-lang-client-0820078885` (`name: Web3user`, `projectNumber: 555990830048`, `lifecycleState: ACTIVE`)
- **Location:** `global`
- **Cloud KMS API:** `cloudkms.googleapis.com` (pre-enabled; zero API enablement changes made)

---

## 2. Sandbox KeyRing, CryptoKey, and Version Metadata

Created with explicit user approval (`CREATE_KR_EXIT=0`, `CREATE_KEY_EXIT=0`):
- **KeyRing:** `projects/gen-lang-client-0820078885/locations/global/keyRings/web3user-sandbox-kr`
- **CryptoKey:** `projects/gen-lang-client-0820078885/locations/global/keyRings/web3user-sandbox-kr/cryptoKeys/witness-sandbox-ed25519`
- **CryptoKeyVersion:** `projects/gen-lang-client-0820078885/locations/global/keyRings/web3user-sandbox-kr/cryptoKeys/witness-sandbox-ed25519/cryptoKeyVersions/1`
- **Purpose / Algorithm / Protection:** `ASYMMETRIC_SIGN` / `EC_SIGN_ED25519` / `SOFTWARE`
- **State / Creation Time:** `ENABLED` / `2026-12-08T23:34:47.264040521Z`
- **Labels:** `project=web3user`, `environment=sandbox`, `stage=5i-64`
- **Raw Ed25519 Public Key Hex:** `2fc5de89af452a6d81a143869d15c5631e32533f14c2a8643db690d9add96792`
- **Raw Ed25519 SHA-256 Fingerprint:** `92cfc5d847c4c5de757432e0903d2849a8917b0d4004a5efbe2c4901f9b53585`

---

## 3. Authentication Identity & Owner-Role Limitation

- **Authentication:** Application Default Credentials (`%APPDATA%\gcloud\application_default_credentials.json`) for `syedsinterprises@gmail.com`; zero service accounts or downloadable SA private keys created, zero IAM bindings added.
- **Owner-Role Limitation:** The authenticated account holds project-wide `roles/owner`. Therefore, this verification proves live GCP Cloud KMS `EC_SIGN_ED25519` cryptographic and adapter compatibility, **not** least-privilege operational access. Before production or automated staging deployment, bind `roles/cloudkms.signerVerifier` scoped strictly to the target CryptoKey on a dedicated workload identity / service account.

---

## 4. Live GCP Cloud KMS Signing & Wrapper Verification Evidence

### A. Existing Live Vitest Wrapper (`test/witness/cloud-kms-live.real.test.ts`)
Executed with `NODE_ENV=test`, `WEB3USER_KMS_LIVE_TEST=1`, `WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX=true`, `WITNESS_GCP_KEY_VERSION_NAME`, `WITNESS_GCP_SANDBOX_CONFIRM`, and `WITNESS_GCP_EXPECTED_KEY_FINGERPRINT`:
- **Exit Code:** `VITEST_GCP_LIVE_EXIT=0`
- **Result:** **`1 passed | 1 skipped (2)`** (`4378ms`):
  - `GCP Cloud KMS sandbox: initializes, checks protection level & CRC32C, signs Ed25519 receipt, verifies signature, and closes`: **PASS** (`4377ms`)
  - `AWS Cloud KMS sandbox: ...`: **SKIPPED** (expected; AWS live env vars intentionally unset in Stage 5I.64)

### B. Direct Adapter & Negative Verification (`scratch/stage-5i-64/verify-gcp-kms-live.ts`, `LIVE_GCP_EXIT=0`)
- **`GcpKmsWitnessSigner.initialize()`:** `3832ms`, `state=READY`, `fingerprintMatchesExpected=true` (`92cfc5d847c4c5de757432e0903d2849a8917b0d4004a5efbe2c4901f9b53585`).
- **`signer.signReceipt(preimage, 1)`:** **`629ms`**, `64`-byte Ed25519 signature via live `EC_SIGN_ED25519`.
- **Local Verification (`verifyWitnessReceipt`):** **`true`** (`localVerifyValid=true`).

---

## 5. Negative-Test Results

| Check | Outcome | Evidence |
|---|---|---|
| **Tampered-message rejection** | **PASS** | Bit-flipped preimage rejected by `crypto.verify` (`tamperedRejected: true`) |
| **Invalid fingerprint rejection** | **PASS** | `expectedKeyFingerprint="0".repeat(64)` threw `KMS Public Key Fingerprint mismatch...` (`rejected: true`) |
| **Nonexistent key version fails closed** | **PASS** | `.../cryptoKeys/nonexistent-5i64/cryptoKeyVersions/1` failed closed (`GCP Cloud KMS initialization failed (type=Error, code=5)`) |
| **`SOFTWARE` key without opt-in fails closed** | **PASS** | `allowSoftwareInSandbox: false` threw `Unexpected protectionLevel: expected HSM, received 'SOFTWARE'` (`rejected: true`) |

---

## 6. Regression, TypeScript, and Build Results

Command (`VITEST_REG_EXIT=0`, `TSC_EXIT=0`, `BUILD_EXIT=0`, `DIFF_CHECK_EXIT=2`):
```powershell
$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
npx vitest run test/witness/cloud-kms-signer.test.ts test/witness/grpc-kms-integration.test.ts test/witness/cloud-kms-e2e-pipeline.test.ts test/witness/cloud-kms-live-guardrails.test.ts test/witness/aws-kms-constructor-guard.test.ts test/witness/signer-factory.test.ts test/witness/readiness-and-rpc-attempts-5i-49.test.ts test/witness/observability-readiness-5i-54.test.ts
```

- **Vitest:** **`8` files passed (`8`), `98` tests passed (`98`), `0` failed, `0` skipped (`27.87s`)**.
- **`npx tsc --noEmit`:** `TSC_EXIT=0` (`0` errors).
- **`npm run build`:** `BUILD_EXIT=0` (clean `dist/` build).
- **`git diff --check`:** `DIFF_CHECK_EXIT=2` (only inherited trailing blank line at `src/witness/schema.sql:520` and LF/CRLF notice on `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`).

---

## 7. Cost Estimate, Lifecycle Implications & Cleanup Options (Not Executed)

- **Created GCP Resources:**
  - KeyRing: `web3user-sandbox-kr` (`global`)
  - CryptoKey: `witness-sandbox-ed25519` (`cryptoKeyVersions/1`, `SOFTWARE`, `ENABLED`)
- **API / IAM Changes:** None (`0` APIs toggled, `0` IAM bindings or service accounts added).
- **Estimated Cost (No Free-Tier Assumed):** `\$0.06/month` (`~₹5/mo`) for 1 active `SOFTWARE` key version + `< \$0.01` for `~5` signing/public-key RPCs.
- **GCP Lifecycle Note:** In GCP Cloud KMS, **KeyRing and CryptoKey metadata shells cannot be deleted** once created. However, scheduling version destruction stops active key-version storage billing once destroyed.
- **Cleanup Option (Requires Separate Approval — Not Executed):**
  ```powershell
  gcloud kms keys versions destroy 1 --key=witness-sandbox-ed25519 --keyring=web3user-sandbox-kr --location=global --project=gen-lang-client-0820078885
  ```
  *(Note: AWS sandbox key `48350059-596e-4f81-b148-0814692424f9` from Stage 5I.63 also remains untouched awaiting separate cleanup approval.)*

---

## 8. Git Integrity & Remaining Blockers

- **Git HEAD Before & After:** `4c0f58803418a17c822535f66cde96a083ece4b1` (`main`, unchanged).
- **Files Changed in Stage 5I.64:** Only `docs/reports/STAGE-5I-64-GATE-C-GCP-KMS-LIVE-VERIFICATION-REPORT.md`. Zero source, test, production-default, AWS, or Docker resource changes.
- **Remaining External Blockers (Overall Production Decision Remains `NO-GO`):**
  1. External operator alert delivery (`BLOCKED`).
  2. Kubernetes orchestrator probe verification (`BLOCKED`).
  3. Independent commercial security audit `BLK-10` (`OPEN`), air-gapped key ceremony `BLK-04` (`OPEN`), and multi-node/HA production hardening (`BLK-05`–`BLK-08`).
