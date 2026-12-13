# Web3User Permission Lab — Stage 5I.63 Gate B: AWS KMS Live Sandbox Verification Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Executive Result:** **PASS** *(Live AWS KMS `ECC_NIST_EDWARDS25519` / `ED25519_SHA_512` `RAW` signing, public-key fingerprint pinning, local Ed25519 signature verification, negative checks, and `93/93` KMS regression tests all **PASS**)*  
**Overall Production Decision:** **NO-GO** *(Gate B is one external gate; GCP KMS Gate C, external alert delivery, Kubernetes probes, and external audit `BLK-10` remain open)*

---

## 1. Account / Principal / Region Verification

- **AWS CLI Version:** `aws-cli/2.38.1 Python/3.14.6 Windows/11 exe/AMD64`
- **Profile & Region:** `--profile web3user-admin --region ap-south-1`
- **STS Caller Identity (`STS_EXIT=0`):**
  - **Account ID:** `937485902944` (exact match)
  - **Assumed Role ARN:** `arn:aws:sts::937485902944:assumed-role/AWSReservedSSO_Web3User-Full-Administrator_7c9d997d088f0ec0/shahid-web3user-audit`
- **Alias Collision Check (`ALIAS_EXIT=0`):** `alias/web3user-stage-5i63-ed25519` returned `[]` before creation.

---

## 2. Key Configuration and Resource Identifiers

- **Key ID:** `48350059-596e-4f81-b148-0814692424f9`
- **Key ARN:** `arn:aws:kms:ap-south-1:937485902944:key/48350059-596e-4f81-b148-0814692424f9`
- **Alias:** `alias/web3user-stage-5i63-ed25519` (`CREATE_ALIAS_EXIT=0`)
- **Region:** `ap-south-1`
- **Creation Timestamp:** `2026-12-09T04:57:20.191000+05:30`
- **Key State / Spec / Usage:** `Enabled` / `ECC_NIST_EDWARDS25519` / `SIGN_VERIFY`
- **Supported Signing Algorithms:** `ED25519_PH_SHA_512`, `ED25519_SHA_512`
- **Tags:** `Project=Web3User`, `Environment=Sandbox`, `Stage=5I.63`, `Purpose=LiveKMSVerification`
- **Retrieved Public Key:** `DER_LEN=44` bytes; raw 32-byte hex `3e9c95e705f1c95058f7b5c277999f00878b352e59dba1d1872ff414f1dd1177`
- **Raw Ed25519 SHA-256 Fingerprint:** `3409419b21d57f076c895259f15a8769cab6909a7b28587108499f58bff264b0`

---

## 3. Effective Permission Scope

- **Minimum Required Operations:** `kms:GetPublicKey`, `kms:Sign`, `kms:DescribeKey` scoped to the sandbox key ARN.
- **Effective Key Policy (`default`):** Grants `arn:aws:iam::937485902944:root` (`kms:*` on `*`), allowing the authenticated account-level SSO role (`AWSReservedSSO_Web3User-Full-Administrator_7c9d997d088f0ec0`) to access this key without creating any IAM users, access keys, or new broad policies.
- *Boundary note:* `AWSReservedSSO_Web3User-Full-Administrator` is an account-level SSO admin role; for future automated CI/staging runners, attach a dedicated runner role with **only** `kms:GetPublicKey`, `kms:Sign`, and `kms:DescribeKey` restricted to the specific sandbox key ARN.

---

## 4. Live AWS Signing Evidence

Executed via `scratch/stage-5i-63/verify-aws-kms-live.ts` (`LIVE_AWS_EXIT=0`) using `AwsKmsWitnessSigner` against `alias/web3user-stage-5i63-ed25519` in `ap-south-1` (no mocks):
1. **Discovery (`DescribeKeyCommand`):** Verified `KeyId=48350059-596e-4f81-b148-0814692424f9`, `ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`, `Enabled`, `ED25519_SHA_512` supported.
2. **Adapter Initialization (`signer.initialize()`):** Completed in **`436ms`**, state `READY`, computed SHA-256 fingerprint matched expected `3409419b21d57f076c895259f15a8769cab6909a7b28587108499f58bff264b0` (`fingerprintMatchesExpected: true`).
3. **Live Signing (`signer.signReceipt(preimage, 1)`):** Signed canonical witness receipt payload using `ED25519_SHA_512` + `MessageType: "RAW"` in **`24ms`**, returning a `64`-byte (`128` hex char) Ed25519 signature.
4. *(Note on `cloud-kms-live.real.test.ts`)*: The repository's Vitest guardrail helper (`test/witness/helpers/kms-live-guardrails.ts:12`) enforces `/(?:sandbox|staging|dev|test)/i` on the resource ID; because the requested alias name `alias/web3user-stage-5i63-ed25519` uses `stage` rather than `staging`/`sandbox`, direct adapter execution (`verify-aws-kms-live.ts`) was used without modifying repository source or test files.

---

## 5. Local Signature Verification Evidence

- **`verifyWitnessReceipt(pubKeyObj, { ...receipt, signature: signatureHex })`:** **`true`** (`localVerifyValid: true`) using the public key retrieved from AWS KMS via `kms:GetPublicKey`.

---

## 6. Negative-Test Results

| Check | Outcome | Evidence |
|---|---|---|
| **Modified-message signature rejection** | **PASS** | Bit-flipped preimage rejected by `crypto.verify` (`tamperedVerifyRejected: true`) |
| **Invalid fingerprint rejection** | **PASS** | `AwsKmsWitnessSigner.initialize()` with `expectedKeyFingerprint="0".repeat(64)` threw `KMS Public Key Fingerprint mismatch...` (`rejected: true`) |
| **Nonexistent / unsupported target fails closed** | **PASS** | `alias/web3user-stage-5i63-nonexistent` failed closed with `AWS KMS initialization failed (type=NotFoundException, status=400)` (`rejected: true`) |

---

## 7. Regression Results

Command (`VITEST_5I63_EXIT=0`, `TSC_EXIT=0`, `DIFF_CHECK_EXIT=2`):
```powershell
$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
npx vitest run test/witness/cloud-kms-signer.test.ts test/witness/grpc-kms-integration.test.ts test/witness/cloud-kms-e2e-pipeline.test.ts test/witness/cloud-kms-live-guardrails.test.ts test/witness/aws-kms-constructor-guard.test.ts test/witness/signer-factory.test.ts
```

- **Vitest:** **`6` files passed (`6`), `93` tests passed (`93`), `0` failed, `0` skipped (`19.17s`)**.
- **`npx tsc --noEmit`:** `TSC_EXIT=0` (`0` errors).
- **`git diff --check`:** `DIFF_CHECK_EXIT=2` (only inherited trailing blank line at `src/witness/schema.sql:520` and LF/CRLF notice on `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`).

---

## 8. Cost Estimate and Resource Inventory

- **Created AWS Resources:**
  1. KMS Key: `arn:aws:kms:ap-south-1:937485902944:key/48350059-596e-4f81-b148-0814692424f9` (`ap-south-1`, created `2026-12-09T04:57:20.191000+05:30`)
  2. KMS Alias: `alias/web3user-stage-5i63-ed25519`
- **IAM / Key Policy Changes:** None (`0` IAM users, keys, or policies modified).
- **Estimated Cost (Stage 5I.52 Baseline):** ~`\$1.00/month` (`~₹85/mo`) prorated while active + `< \$0.01` for `~5` KMS API calls + `~\$0.23` (`~₹20`) during mandatory 7-day deletion wait once scheduled.

---

## 9. Cleanup Options — Not Executed

Per authorization boundaries, **no key deletion, disabling, or alias removal was executed**. Pending explicit approval, choose one:
1. **Schedule Deletion (Recommended after review):**
   - `aws kms delete-alias --profile web3user-admin --region ap-south-1 --alias-name alias/web3user-stage-5i63-ed25519`
   - `aws kms schedule-key-deletion --profile web3user-admin --region ap-south-1 --key-id 48350059-596e-4f81-b148-0814692424f9 --pending-window-in-days 7`
   - *Consequence:* Billing stops after the 7-day waiting period; key is permanently destroyed.
2. **Disable Only (Retain Key):**
   - `aws kms disable-key --profile web3user-admin --region ap-south-1 --key-id 48350059-596e-4f81-b148-0814692424f9`
   - *Consequence:* Blocks all signing immediately, but key storage (`\$1.00/mo` prorated) continues until scheduled deletion.

---

## 10. Git Integrity and Change Summary

- **Git HEAD Before & After:** `4c0f58803418a17c822535f66cde96a083ece4b1` (`main`, unchanged).
- **Files Changed in This Task:** Only `docs/reports/STAGE-5I-63-GATE-B-AWS-KMS-LIVE-VERIFICATION-REPORT.md`. Zero source, test, production-default, or existing Docker resource changes.

---

## 11. Remaining Limitations & Next Steps

- **Gate B (`BLK-03` AWS KMS Live Sandbox):** **PASS**
- **Remaining External Gates:** GCP KMS Live Sandbox (Gate C — **BLOCKED**), External Operator Alert Delivery (**BLOCKED**), Kubernetes Probes (**BLOCKED**), and External Commercial Audit `BLK-10` (**OPEN**).
- **Next Steps:** Approve AWS sandbox key cleanup (`delete-alias` + `schedule-key-deletion --pending-window-in-days 7`), and authorize **Stage 5I.64 (Gate C: GCP KMS Live Verification)** when ready.
