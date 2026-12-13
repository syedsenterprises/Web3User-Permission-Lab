# Web3User Permission Lab — Full Project Depth Audit & AI Agent Handoff

**Generated / Reviewed:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD Commit:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Latest Verified Stage:** Stage 5I.62 (**PASS**)  
**Overall Production Readiness Decision:** **NO-GO** *(Local software, TypeScript/SDK build, regression suites, PostgreSQL PITR, SIGKILL recovery, bounded readiness, `/metrics`, local Prometheus+Alertmanager delivery, and fresh Docker build + fresh-image runtime verification from normal Windows PowerShell are **VERIFIED / PASS**; AWS KMS Gate B, GCP KMS Gate C, actual external operator alert delivery, and Kubernetes orchestrator probes remain **BLOCKED**.)*

---

## 1. Executive Summary for Incoming AI Agent

**Web3User Permission Lab** (`web3user-permission-lab@0.1.0-rc.1`) is an off-chain authorization, policy governance, and monotonic durable witness SDK (`src/`) with a PostgreSQL-backed gRPC witness service (`src/witness/`), mTLS 1.3 peer authentication, etcd revocation freshness, and Cloud KMS (AWS KMS `ECC_NIST_EDWARDS25519` & GCP Cloud KMS `EC_SIGN_ED25519`) signing support.

At handoff:
- **Zero TypeScript errors (`TSC_EXIT=0`):** `npx tsc --noEmit` and `npm run build` (`tsc -p tsconfig.build.json`) both pass cleanly.
- **Core witness, admission, shutdown, fencing, KMS mock/guardrail, bounded readiness, Prometheus `/metrics`, and fresh-image runtime verification suites pass.**
- **Docker Build & Runtime Distinction:** Building from the **Antigravity agent shell** remains **BLOCKED** (`x509: certificate signed by unknown authority` due to Antigravity's injected proxy/CA), whereas building from **normal non-proxied Windows PowerShell** succeeded in Stage 5I.62 (`web3user-permission-lab:stage-5i61`, `sha256:391c87cd57cff87642ccf59ff8072fec44bf6ce1e84f647a259b20f5590ecc28`), passing isolated runtime health, `/metrics`, Prometheus scrape, and PostgreSQL outage/recovery verification.
- **Stage 5I.61 Historical Result Preserved:** Stage 5I.61 was recorded as **PARTIAL / BLOCKED** at the time (`TSC_EXIT=0`, `BUILD_EXIT=0`, `4/4` Vitest suites passed, `docker build` blocked in agent shell); Stage 5I.62 subsequently resolved the fresh-image build and runtime verification blocker via normal Windows PowerShell.
- **Discrepancy Note (`BLK-02`):** `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md` classifies `BLK-02` as *"Implemented & CI-Verified (Pending Production Activation)"*, whereas `funding/application/Web3User-Application-Content.md` summarizes `BLK-02` as *"closed on main"*. Both agree code/tests (`18/18`) are on `main` while live production activation has not occurred.
- **Production defaults are intentionally conservative and MUST NOT be changed without explicit owner authorization.**
- **Uncommitted workspace changes** (`16` modified tracked files + untracked `src/witness/admission-control.ts`, `migrations/006_*`, `scripts/benchmark/`, `test/witness/`, `docs/reports/`, `funding/`) belong to the active BLK-03 engineering campaign and **must be preserved** (never run `git reset`, `git clean`, or `git checkout`).

---

## 2. Repository & File Inventory

- **Source Files (`56` files under `src/`):**
  - Core SDK (`17` files): `src/index.ts`, `src/engine.ts`, `src/authorization-{binding,crypto,lifecycle,store}.ts`, `src/policy{,-store,-transaction}.ts`, `src/durable-witness.ts`, `src/monotonic-witness.ts`, `src/key-{registry,store}.ts`, `src/sqlite-transaction.ts`, `src/transaction-envelope.ts`, `src/clock.ts`, `src/persistent-replay-demo.ts`.
  - Witness Service & Control Plane (`29` TS/SQL/proto files under `src/witness/`):
    - Transport & Endpoints: `grpc-server.ts` (gRPC mTLS 1.3 + opt-in HTTP `/healthz`, `/readyz`, `/metrics`), `grpc-service.ts` (`GrpcWitnessServiceImpl`), `proto/witness.proto`, `mtls-certs.ts`, `auth.ts`, `revocation-worker.ts`, `etcd-client-adapter.ts`.
    - Persistence & Concurrency: `postgres-store.ts`, `schema.sql`, `admission-control.ts`, `state-machine.ts`, `state-machine-types.ts`, `idempotency.ts`, `pg-pool-lifecycle.ts`, `consensus-store.ts`, `snapshot-manager.ts`, `compaction-coordinator.ts`.
    - Cloud KMS & Storage: `cloud-kms-signer.ts`, `aws-kms-signer.ts`, `gcp-kms-signer.ts`, `signer-factory.ts`, `signing.ts`, `aws-s3-adapter.ts`, `circuit-breaker.ts`, `dependency-validator.ts`, `disposal-adapter.ts`, `canonical-serializer.ts`.
  - Database Migrations (`src/witness/migrations/`): `002_d2_epoch_state.sql` through `006_blk03_partition_epochs.sql` (with `.rollback.sql` counterparts for `003`–`006`).
- **Tests:** `88` files under `test/` (including `test/witness/*.test.ts`, `test/witness/cloud-kms-live.real.test.ts`, `test/witness/helpers/kms-live-guardrails.ts`).
- **Stage Reports (`docs/reports/`):** `STAGE-5I-51` through `STAGE-5I-62` (11 reports).

### Current SHA-256 Hashes of Core Files

| File | SHA-256 |
|---|---|
| `src/witness/grpc-server.ts` | `722DCBBBE2C739609599C9605F90D3366DD27A6FC52E4F7449E3F863CCEB5E64` |
| `src/witness/grpc-service.ts` | `322AF6D151BF5188937533AF0824BDC1D883E4DDCABDD7EF060FF0CE0BB2F368` |
| `src/witness/remote-witness-client.ts` | `267C84AEBD6B768B064AB5F352C7D3357A42DCE1DE10AD7A01082AE3BE19B543` |
| `src/witness/postgres-store.ts` | `AE73F12349F42C4AD8D23575B57A3367302C0BBE2DCA3BA83CBD81903B742F39` |
| `src/witness/admission-control.ts` | `EF72D06783FD67C2772B0DA4A695AA51F4AD5A0F77E463A50B651426CA4C1B32` |
| `src/witness/aws-kms-signer.ts` | `715F62AFCF4C0D462F39251E15A55CDD1FCA249D71D51E5210014D60B37EB41C` |
| `src/witness/gcp-kms-signer.ts` | `E117F300F458ABAA8EFB918BD97E35C00C92B97E5C5A5DD11202DEE4D85657F5` |
| `src/witness/cloud-kms-signer.ts` | `D6834F8AFD1541B17642239E0919865A9BD020E3C1D44D7138E9CD0B9967EEF0` |
| `scripts/benchmark/run-p4-benchmarks.ts` | `367810934EDFDCC59D145321F4CD0A216CE10E664B88CB0BD4BCE0190382B649` |

---

## 3. Architecture & Production Configuration Defaults

### Core Request Lifecycle
1. **Reserve (`ReserveTicket`):** Validates authorization/policy/budget windows in PostgreSQL using policy-partitioned epochs (`migrations/006`), acquiring a reservation lease with monotonic sequence ordering.
2. **Commit (`CommitTicket`):** Pre-checks predecessor state (optionally releasing connection between polls when `releaseCommitPreCheckConnBetweenPolls=true`, i.e., **E2**), signs canonical receipt via `WitnessSigner` (AWS KMS / GCP KMS / Local Ed25519), persists `witness_signing_outbox` + committed state in PostgreSQL, and fences/quarantines ambiguous KMS timeouts fail-closed (`0` retries on `CommitTicket`).
3. **Recovery & Fencing:** Startup outbox reconciliation sweep (`startupOutboxReconciliationSweep()`) gates listener readiness (`startupReconciliationComplete`) until expired in-flight outbox entries are fenced; periodic lease sweeper handles orphaned reservations.
4. **Observability & Probes (`src/witness/grpc-server.ts`):**
   - `GET /healthz`: synchronous liveness (`!serverStopped`), stays HTTP `200` during DB outages to prevent orchestrator crash loops.
   - `GET /readyz`: readiness (`alive`, `startupReconciliationComplete`, `revocation.ready`, plus bounded `SELECT 1` DB check with `healthCheckTimeoutMs` default `1500` ms), returning HTTP `503` promptly on DB outage/timeout and recovering to `200` on DB restoration.
   - `GET /metrics`: Prometheus 0.0.4 exposition (`text/plain; version=0.0.4; charset=utf-8`), exposing bounded-cardinality gauges/counters from `getReadiness()`, `getMetricsSnapshot()`, `pgPool`, `admission`, and `process`—explicitly excluding `perPartition` and all secrets/IDs.

### Production Defaults (Verified Unchanged)
- `releaseCommitPreCheckConnBetweenPolls = false` (`src/witness/grpc-service.ts:352`)
- `enablePreTxAdmissionControl = false` (`src/witness/grpc-service.ts:354`)
- `maxAdmissionRetries = 0` (`src/witness/remote-witness-client.ts:146`)
- `healthPort = undefined` (`src/witness/grpc-server.ts:323`)

---

## 4. Verified Evidence Baseline vs. Open Blockers

| Gate / Area | Status | Evidence & Notes |
|---|---|---|
| **TypeScript & SDK Build** | **PASS** | `npx tsc --noEmit` (`TSC_EXIT=0`), `npm run build` (`BUILD_EXIT=0`) after Stage 5I.61 6-line fix in `scripts/benchmark/run-p4-benchmarks.ts` |
| **Core Regression Suites** | **PASS** | `18/18` files (`171/171` tests, Stage 5I.51); `4/4` targeted files (`18/18` tests, Stage 5I.61) including `observability-readiness-5i-54.test.ts` |
| **Capacity Qualification** | **PASS (Restricted)** | Qualified up to **`25 RPS` maximum** under **`E2=ON, E3=OFF, maxAdmissionRetries=0`** (`50 RPS` not qualified, `100 RPS` unsupported) |
| **OS-Level `SIGKILL` Recovery** | **PASS (Simulator KMS)** | `6/6 PASS` in Stage 5I.46 against isolated PG schemas |
| **PostgreSQL WAL / Physical PITR** | **PASS** | `pg_basebackup` + WAL recovery verified on PostgreSQL 16.15 (Stage 5I.49B) |
| **Local Prometheus + Alertmanager Delivery** | **PASS (Local Receiver)** | Stage 5I.55 (`web3user-5i55-local`) delivered both `"firing"` and `"resolved"` HTTP POST alerts to isolated `receiver:9999` (does not substitute for external operator alert delivery) |
| **Fresh `Dockerfile` Image Build & Runtime (`Stage 5I.62`)** | **PASS (Normal PowerShell)** | Built from non-proxied Windows PowerShell (`Docker Desktop 4.94.0`, `Engine 29.8.2`, `BuildKit v0.33.1`) as `web3user-permission-lab:stage-5i61` (`sha256:391c87cd57cff87642ccf59ff8072fec44bf6ce1e84f647a259b20f5590ecc28`). Verified in `web3user-5i62-fresh` without host `src/` mount: `/healthz` `200`, `/readyz` `200`, `/metrics` `200` (`up` in Prometheus), PG stopped → `/healthz` `200` & `/readyz` `503` (`1542ms`), PG restarted → `/readyz` `200`. *(Note: Stage 5I.61 historical status remains **PARTIAL / BLOCKED**; builds from the Antigravity agent shell remain **BLOCKED**.)* |
| **AWS KMS Live Sandbox (Gate B)** | **BLOCKED** | Expired AWS CLI session; missing `WEB3USER_KMS_LIVE_TEST=1`, `WITNESS_AWS_KEY_ID`, `WITNESS_AWS_SANDBOX_CONFIRM`, `WITNESS_AWS_REGION`, `WITNESS_AWS_EXPECTED_KEY_FINGERPRINT` |
| **GCP KMS Live Sandbox (Gate C)** | **BLOCKED** | Missing `GOOGLE_APPLICATION_CREDENTIALS`, `WEB3USER_KMS_LIVE_TEST=1`, `WITNESS_GCP_KEY_VERSION_NAME`, `WITNESS_GCP_SANDBOX_CONFIRM`, `WITNESS_GCP_EXPECTED_KEY_FINGERPRINT` |
| **External Operator Alert Delivery** | **BLOCKED** | No authorized external Slack/PagerDuty/email receiver configured |
| **Kubernetes Orchestrator Probes** | **BLOCKED** | `kubectl` has no active cluster context |

*Capacity qualification note:* Maximum qualified capacity remains **25 RPS global** under established E2-only conditions (`E2=ON, E3=OFF, maxAdmissionRetries=0`); **50 RPS** is not qualified and **100 RPS** is unsupported (not a per-tenant or per-customer allowance).

---

## 5. Critical Environment Quirks for the Next Agent

1. **PowerShell & Vitest:** Always set `$env:NO_PROXY="127.0.0.1,localhost"; $env:no_proxy="127.0.0.1,localhost"` before running Vitest mTLS/gRPC tests so Antigravity's HTTP proxy does not intercept loopback traffic.
2. **Docker Build from Antigravity Shell vs Normal PowerShell:** The Antigravity runtime sets `http_proxy`/`https_proxy` + `SSL_CERT_FILE` (`CN=antigravity CA`), so `docker build` invoked *from the Antigravity agent shell* remains **BLOCKED** on `auth.docker.io`. Stage 5I.62 already completed the fresh build (`web3user-permission-lab:stage-5i61`) from a **normal non-proxied Windows PowerShell** and verified it cleanly.
3. **`git diff --check`:** Still returns exit `2` due to one inherited trailing blank line at `src/witness/schema.sql:520` and LF/CRLF notice on `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`. Do not touch unless authorized.
4. **Preserved Scratch / Docker Resources:** Stopped Compose stacks `web3user-5i53-gate-a`, `web3user-5i55-local`, and `web3user-5i62-fresh` (plus `web3user-dr2b-postgres`) exist on the workstation—never run `docker compose down -v` or `docker system prune` without explicit approval.

---

## 6. Recommended Immediate Next Steps

1. **Close AWS KMS Gate B & GCP KMS Gate C:** Obtain authorized sandbox keys, SHA-256 fingerprints, credentials, and `WEB3USER_KMS_LIVE_TEST=1` to run `test/witness/cloud-kms-live.real.test.ts` and fault drills.
2. **Close External Operator Alert Delivery:** Configure an authorized non-production external receiver (e.g. Slack/PagerDuty/email) and verify end-to-end firing + resolved alert delivery.
3. **Close Kubernetes Orchestrator Probes:** Configure a non-production Kubernetes cluster context and verify `/healthz` and `/readyz` liveness/readiness probes before re-evaluating the **NO-GO** decision.
