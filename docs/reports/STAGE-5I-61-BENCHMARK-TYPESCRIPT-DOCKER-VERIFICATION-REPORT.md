# Web3User Permission Lab — Stage 5I.61: Benchmark TypeScript Fix & Fresh Docker Verification Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Stage 5I.61 Decision:** **PARTIAL / BLOCKED** *(Benchmark TypeScript fix, `npx tsc --noEmit`, `npm run build`, and 4 Vitest suites **PASS**; fresh `docker build` **BLOCKED** by BuildKit TLS proxy `x509` error on `auth.docker.io`; fresh-image runtime verification **NOT RUN**)*  
**Overall Production Decision:** **NO-GO**

---

## 1. Preflight Repository State

- **Branch & HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1`
- **Working Tree:** Preserved all `16` modified tracked files and pre-existing untracked files/directories (`docs/reports/`, `scripts/benchmark/`, etc.).
- **Report Path:** Verified `docs/reports/STAGE-5I-61-BENCHMARK-TYPESCRIPT-DOCKER-VERIFICATION-REPORT.md` did not exist before writing.

---

## 2. Exact Six-Line Code Correction

Modified **only** `scripts/benchmark/run-p4-benchmarks.ts`:

1. Line `259`: `res.reasons.join(",")` → `(res.reasons ?? []).join(",")`
2. Line `274`: `commit.reasons.join(",")` → `(commit.reasons ?? []).join(",")`
3. Line `276`: `commit.reasons.join(",")` → `(commit.reasons ?? []).join(",")`
4. Line `973`: `maxStaleAgeMs: 5000` → `maxFreshnessSeconds: 5`
5. Line `974`: `maxStaleAgeMs: 5000` → `maxFreshnessSeconds: 5`
6. Line `1405`: `c2b.reasons.includes("CACHED_RECEIPT_REPLAY")` → `(c2b.reasons ?? []).includes("CACHED_RECEIPT_REPLAY")`

Zero edits to `src/`, `test/`, `Dockerfile`, `tsconfig.json`, or `tsconfig.build.json`.

---

## 3. TypeScript and SDK Build Results

| Command | Exit Code | Result | Status |
|---|---|---|---|
| `npx tsc --noEmit` | `TSC_EXIT=0` | `0` diagnostics across entire `tsconfig.json` graph (`src/`, `test/`, and imported `scripts/benchmark/run-p4-benchmarks.ts`) | **PASS** |
| `npm run build` (`tsc -p tsconfig.build.json`) | `BUILD_EXIT=0` | Clean SDK build to `dist/` | **PASS** |

---

## 4. Four Vitest Suite Results

Command:
```powershell
$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"
npx vitest run test/witness/benchmark-telemetry-5i-40.test.ts test/witness/commit-queue-isolation-b4-5i-43a.test.ts test/witness/readiness-and-rpc-attempts-5i-49.test.ts test/witness/observability-readiness-5i-54.test.ts
```

- **Exit Code:** `VITEST_EXIT=0`
- **Totals:** `4` test files passed (`4`), `18` tests passed (`18`), `0` failed, `0` skipped, `0` cancelled (`28.00s`):
  - `test/witness/benchmark-telemetry-5i-40.test.ts`: `7` passed
  - `test/witness/commit-queue-isolation-b4-5i-43a.test.ts`: `6` passed
  - `test/witness/readiness-and-rpc-attempts-5i-49.test.ts`: `3` passed
  - `test/witness/observability-readiness-5i-54.test.ts`: `2` passed

---

## 5. Fresh Docker Build Evidence and Image Identity

- **Command:** `docker build --pull --no-cache --progress=plain -t web3user-permission-lab:stage-5i61 .`
- **Exit Code:** `DOCKER_BUILD_EXIT=1`
- **Status:** **BLOCKED**
- **Exact Output:**
  `#2 [internal] load metadata for docker.io/library/node:26.11.1-bookworm-slim`
  `#2 ERROR: failed to authorize: failed to fetch oauth token: Post "https://auth.docker.io/token": tls: failed to verify certificate: x509: certificate signed by unknown authority`
- **Image Identity:** Not created (`web3user-permission-lab:stage-5i61` does not exist). Older cached images (`web3user-permission-lab:verify`) were **not** substituted.
- **Cause:** As diagnosed in Stage 5I.58, the running `desktop-linux` Docker Desktop instance still holds the Antigravity sandbox proxy (`http.docker.internal:3128` -> `127.0.0.1:59125`) in memory and has not been quit/restarted from a non-proxied Windows session.

---

## 6. Runtime Health, Readiness, Metrics & PG Outage/Recovery Results

- **Fresh-Image Runtime Verification (`web3user-permission-lab:stage-5i61`):** **NOT RUN** *(blocked because `web3user-permission-lab:stage-5i61` failed to build in Section 5)*.
- **Existing Docker Resources:** Stage 5I.53 (`web3user-5i53-gate-a`) and Stage 5I.55 (`web3user-5i55-local`) containers, networks, and volumes were left untouched.

---

## 7. Git Integrity and Production-Default Verification

- **Git HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1` (`main`, unchanged; zero commits or pushes).
- **Modified Files in Stage 5I.61:** Only `scripts/benchmark/run-p4-benchmarks.ts` and this report (`docs/reports/STAGE-5I-61-BENCHMARK-TYPESCRIPT-DOCKER-VERIFICATION-REPORT.md`).
- **`git diff --check`:** `DIFF_CHECK_EXIT=2` — reports only the pre-existing inherited blank line at `src/witness/schema.sql:520` (`new blank line at EOF.`) and LF/CRLF warning on `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`.
- **Production Defaults Verified Unchanged:**
  - `releaseCommitPreCheckConnBetweenPolls=false` (`src/witness/grpc-service.ts:352`)
  - `enablePreTxAdmissionControl=false` (`src/witness/grpc-service.ts:354`)
  - `maxAdmissionRetries=0` (`src/witness/remote-witness-client.ts:146`)
  - `healthPort=undefined` (`src/witness/grpc-server.ts:323`)

---

## 8. Remaining Production Readiness Gates

1. **Fresh Docker Build & Fresh-Image Probe Verification (`BLOCKED`):** Requires quitting Docker Desktop and restarting it from a genuinely non-proxied Windows session (outside `127.0.0.1:59125`), then running `docker build --pull --no-cache --progress=plain -t web3user-permission-lab:stage-5i61 .` and isolated `/healthz`, `/readyz`, `/metrics`, and PG outage/recovery checks.
2. **AWS KMS Live Sandbox (`BLOCKED` — Gate B):** Expired AWS session and missing sandbox key/fingerprint/opt-in.
3. **GCP KMS Live Sandbox (`BLOCKED` — Gate C):** Missing sandbox CryptoKeyVersion/fingerprint/ADC/opt-in.
4. **External Non-Production Alert Receiver (`BLOCKED`):** Local alert-delivery passed in Stage 5I.55; external non-production receiver not yet authorized/configured.

**Final Stage 5I.61 Decision:** **PARTIAL / BLOCKED**  
**Overall Production Decision:** **NO-GO**
