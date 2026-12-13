# Web3User Permission Lab — Engineering Status & Roadmap

**Snapshot date:** 03 December 2026 (BLK-02 Implementation & CI Synchronization)
**Primary branch:** `main` (`PR #9` merged + `BLK-02` implemented)
**Current `main` HEAD:** `9ee783b9c286d535956ff0280ee8dae76927f132` (documentation synchronization)
**Latest code commit:** `616d4572b4477dc3627c198083f3a2a2a00b7c48` (`BLK-02` cleanup)
**BLK-02 implementation commit:** `dc19ab85e6ef19d8e5434898f93167ac5fdb1eca`
**Authoritative Readiness Assessment:** [docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md](WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md)
**Public release tag:** `v0.1.0-rc.1` (historical; not the current `main` head)  

## Current state

The project is on `main` with milestones M0–M13-C.1, **FN-SEC-01 (Cloud KMS/HSM Signing Adapter — Steps 1–4)**, **M13-D Stages 2-B.1, 2-B.2, and 2-B.3**, and **BLK-02 (Revocation Freshness Worker — local & CI-verified; pending production activation)** merged. `BLK-01` is closed; `BLK-02` is implementation-complete and CI-verified (not yet production-activated); `BLK-03` through `BLK-12` remain open. Both `https://web3user.tech` and `https://docs.web3user.tech` serve the identical static preview HTML via Cloudflare Worker `super-tree-7537` (informational preview and client-side JavaScript demo only, not a hosted production backend).

### Latest verified evidence

- **Full repository regression suite (`main` @ `616d457`):** **55 test files passed; 1,003 passed; 6 skipped; 0 failures** in Vitest (where the 6 skipped tests are environment-gated live AWS S3 integration tests in `test/witness/aws-s3-adapter.real.test.ts`); `npx tsc --noEmit`, `npm run build`, and `node scripts/validate-dependency-pins.mjs` exited `0`.
- **GitHub Actions CI & CodeQL (`616d457`):** CI run `47088324196` (run `#45`, `success`) and CodeQL Advanced run `47088324107` (run `#31`, `success`).
- **BLK-02 Revocation Freshness Worker (`dc19ab8`, `616d457`):** PostgreSQL-authoritative `RevocationFreshnessWorker` (`src/witness/revocation-worker.ts`, Migration 005) with independent per-process monotonic `hrtime` freshness tracking, cold-start fail-closed enforcement (`UNAVAILABLE (14)`), optional `etcd` watch acceleration with PostgreSQL polling fallback, and guarded rollback verification (`18/18` tests in `test/witness/revocation-worker.test.ts`). Local & CI verified only — production revocation enforcement is not yet activated.
- **Historical `main` baseline (`7f970ef`, 29 Nov 2026):** 54 test files; 985 passed; 6 skipped; 0 failures; CI `46179277347` & CodeQL `46179277297` (`success`).
- **Cloud KMS qualification (`FN-SEC-01`):** AWS KMS and GCP Cloud KMS signer adapters are implemented and verified in CI against mock service contracts; live AWS/GCP KMS validation remains open under `BLK-03`.
- **Stage 2-B.3 qualification:** Merged in PR #9 (`22f02e5`); provides a 3-node real-`etcd` test harness, loopback fault proxy, and AWS S3 adapter (harness and adapter work only—not a production multi-node Raft cluster, which remains open under Stage 3-A / `BLK-08`).
- **External security audit:** Remains open under `BLK-10`.
- **Historical milestone baselines (preserved for traceability):**
  - *Stage 2-B.1.1 accepted baseline:* 39 test files, 806 passed, 0 failures.
  - *FN-SEC-01 Step 4 (`ef21964`):* 37 test files, 760 passed, 0 failures (`step4-full-suite-run.json`).
  - *DR-2B Docker Compose Linux baseline:* 32 test files, 655 passed, 0 failures.
- **FN-SEC-01 Hermetic PostgreSQL E2E suite:** **1 test file; 9 tests passed; 0 failures** in `test/witness/cloud-kms-e2e-pipeline.test.ts` (verifying Path B1 replay idempotency, Path B2 engine crash reconciliation, single-key trust-anchor enforcement, key rotation, and adversarial error mappings against genuine local PostgreSQL 16 on `127.0.0.1:5432`).
- **Cloud KMS signer unit & integration test suites:**
  - `test/witness/cloud-kms-signer.test.ts`: 38 tests passed (AWS/GCP signer retry budgets, CRC32C, state machine).
  - `test/witness/signer-factory.test.ts`: 17 tests passed (production guardrails, mandatory fingerprints).
  - `test/witness/grpc-kms-integration.test.ts`: 11 tests passed (gRPC server KMS integration and startup failure boundaries).
  - `test/witness/unit-d2.test.ts`: 24 tests passed (mTLS transport, semver validator, and receipt signing).
- **Docker Compose Linux verification (DR-2B):** **32 test files passed; 655 tests passed; 0 failures** (historical container baseline excluding native Windows tests).
- **Native Windows real-etcd validation (Stage 2-A.2 on commit `5f620e2` / HEAD `ec76386`):** **1 test file; 26 tests passed; 0 failures; 0 skipped; 12.61s duration; exit code 0; 0 orphaned processes**.
- **Official pinned etcd binary:** `etcd-v3.5.18-windows-amd64.zip` (SHA-256: `c17126fe42852d2eef181f94b17af26b6289052de9d28f8fe5edb6783f461c59`).
- **Security audit & Git hygiene:** Gitleaks 8.30.1 clean across all Git commits on `feature/m13-d-consensus`.
- Basic authorization example, persistent replay demo, and npm package dry-run passed.
- The PostgreSQL test service uses dedicated test database `web3user_witness_test` with dynamic epoch allocation and accumulator truncation for inter-test isolation. Zero production databases or external cloud APIs are accessed.
- The public `v0.1.0-rc.1` tag remains a historical release-candidate tag. No stable production release is claimed.

### FN-SEC-01 Formal Acceptance Record (Cloud KMS/HSM Signing Adapter — Steps 1–4)

- **Workstream:** `FN-SEC-01` (Production Readiness — Security)
- **Status:** **ACCEPTED, COMMITTED, AND PUSHED**
- **Commit SHA:** `ef219646ce8dbcfb3f6e9120fb2c365a4119f119`
- **Parent Commit:** `dd5cfff8b0d986d2aa118023b5dc8508dd20cf0c`
- **Active Branch:** `feature/m13-d-consensus` (Synchronized with `origin/feature/m13-d-consensus`)
- **Governing Specification:** `FN-SEC-01-STEP-4-PLANNING-PROPOSAL.md` (Revision 4.14)
- **Independent Acceptance Audit:** `FN-SEC-01-STEP-4-INDEPENDENT-ACCEPTANCE-AUDIT.md` (Verdict: `ACCEPT — PASS`)
- **Total Deliverables:** Exactly 18 files (+5,801 / -124 lines):
  - *Step 1:* `package.json`, `package-lock.json`, `scripts/validate-dependency-pins.mjs`, `src/witness/dependency-validator.ts`
  - *Step 2A:* `src/witness/cloud-kms-signer.ts`, `src/witness/aws-kms-signer.ts`, `src/witness/gcp-kms-signer.ts`, `test/witness/cloud-kms-signer.test.ts`
  - *Step 2B:* `src/witness/signing.ts`, `src/witness/grpc-service.ts`, `src/witness/index.ts`
  - *Step 3:* `src/witness/signer-factory.ts`, `src/witness/grpc-server.ts`, `test/witness/signer-factory.test.ts`, `test/witness/grpc-kms-integration.test.ts`, `test/witness/unit-d2.test.ts`
  - *Step 4:* `test/witness/cloud-kms-e2e-pipeline.test.ts`, `docs/OPERATIONS.md` (Section 6 appended)
- **Full Suite Regression:** 37 files / 760 tests passed, 0 failures, 0 pending, 0 todo.

### Stage 2-A.2 Formal Acceptance Record (Single-Node Real-etcd Integration)

- **Status:** **ACCEPTED**
- **Implementation Commit:** `5f620e2`
- **Fresh Validation HEAD:** `ec763861db1fe3d75350149f68dc24c05a3a78fa`
- **Native Windows Environment:** Windows 11 Pro AMD64 (`win32-x64`)
- **etcd Version:** Official v3.5.18 (`windows/amd64`, Git SHA: `5bca08e`, Go: `go1.22.11`)
- **Binary Archive SHA-256:** `c17126fe42852d2eef181f94b17af26b6289052de9d28f8fe5edb6783f461c59`
- **Real-etcd Test Suite:** `test/witness/etcd-client-adapter.real.test.ts`
- **Execution Results:** **26/26 passed** in **12.61 seconds** (Exit code: 0, Failed: 0, Skipped: 0)
- **Orphaned etcd Processes:** Exactly 0 (verified via `Get-Process -Name 'etcd'`)
- **Working Tree State After Validation:** Clean (`git status --porcelain` empty)

> [!IMPORTANT]
> **Stage 2-A.2 Scope Limitation (Mandatory):**
> Stage 2-A.2 validates strictly:
> 1. Single-node etcd integration and wire protocols (`@grpc/grpc-js` and `etcd3@1.1.2`).
> 2. Linearizable reads and range queries.
> 3. Compare-and-swap (CAS) transactions and branches.
> 4. bbolt B+tree disk storage, Raft WAL persistence, and ungraceful restart recovery.
> 5. Watch creation, reconnection catch-up, and physical compaction error handling.
> 6. Client mTLS authentication (valid, missing, untrusted, and corrupt certificates).
>
> It does **NOT** validate three-node Raft quorum, leader election, split-brain prevention, network partition healing, or distributed failover. Those remain future Stage 2-B / Stage 3 work and are not authorized by this acceptance.

## Roadmap

| Milestone / Workstream | Current status |
|---|---|
| M0–M8 — core evaluator, signing, persistence, budgets, and hardening | Implemented |
| M9–M10 — adversarial and disaster-recovery hardening | Implemented in milestone history |
| M11 — monotonic witness adapter and fail-closed recovery | Committed |
| M12 / M13-B — durable monotonic witness and bounded reconciliation | Committed |
| M13-C / 13-C.1 — durable witness lifecycle integration and startup synchronization remediation | Committed on `main` |
| M13-D — durable witness / consensus foundation (Stage 2-B.1–2-B.3) | **Merged on `main`** (PR #2 `b0c6bf5`, PR #9 `22f02e5`; Stage 2-B.3 provides a 3-node `etcd` integration/test harness & AWS S3 adapter — **not** a production multi-node Raft cluster) |
| M13-D real-etcd integration harness (Stage 2-A.2) | **Accepted (Single-Node Scope)**; 26/26 tests passed natively |
| DR-2B — non-root Docker + isolated Compose verification | Accepted; 655/655 Linux-compatible tests |
| Phase 1-A — protect deployment/verification source files | Complete; commit pushed (`25bfe62`) |
| Security Audit & Git Hygiene — secret scanning & ignore hardening | Complete; commit pushed (`ec76386`) |
| **FN-SEC-01 — Cloud KMS/HSM signing adapter & verification (Steps 1–4)** | **Complete & Accepted; committed and pushed (`ef21964`); 760/760 tests passed** |
| **BLK-02 — Revocation Freshness Worker** | **Implemented, pushed, locally validated, CI-verified (`47088324196`), and CodeQL-verified (`47088324107`)** (`dc19ab8`, `616d457`); production activation pending |
| Stage 3-A — Production multi-node `etcd`/Raft cluster & failover (`BLK-08`) | **Open / Unauthorized** |
| Production readiness | **Not ready for production** (`BLK-01` closed; `BLK-02` implemented & CI-verified, pending production activation; `BLK-03`–`BLK-12` open) |
| Stable public release | Not released |

## Production blockers

1. **Revocation freshness (`BLK-02`):** **Implemented, pushed, locally validated, CI-verified, and CodeQL-verified (`dc19ab8`, `616d457`).** Uses PostgreSQL as the authoritative durable revocation source, per-process monotonic freshness tracking, cold-start fail-closed behavior (`UNAVAILABLE (14)`), and optional `etcd` watch acceleration with PostgreSQL polling fallback. **Production activation remains pending.**
2. ~~**Receipt preimage compatibility:**~~ **RESOLVED by FN-SEC-01 Step 2B.** PureEd25519 canonical signing preimage format unified and validated between Engine and gRPC witness service.
3. ~~**Hardware-backed signing:**~~ **RESOLVED by FN-SEC-01 Steps 1–4.** AWS KMS (`ECC_NIST_EDWARDS25519`) and GCP Cloud KMS (`EC_SIGN_ED25519`) signing adapters authored, verified, hardened with CRC32C descriptor validation, signer factory production guardrails, fail-closed error mappings, and hermetic PostgreSQL E2E pipeline (`test/witness/cloud-kms-e2e-pipeline.test.ts`).
4. **Air-gapped backup encryption key ceremony:** Key generation, offline custody, and physical Safes A/B provisioning are not complete.
5. **Cross-store recovery:** PostgreSQL, etcd, and SQLite cross-store backup/restore reconciliation drills remain outstanding.
6. **Authority and availability:** PostgreSQL remains the live authority / single point of failure; do not describe etcd as the live authorization path yet.
7. **RPO / RTO targets:** Have not been demonstrated by measured, repeatable restore drills.
8. **Independent security review:** Formal external commercial security audit has not been completed.

## Next sequence

1. Address the open production gates:
   - Activate `BLK-02` revocation freshness enforcement in production (implementation, local validation, CI, and CodeQL complete; production activation pending).
   - Complete live AWS/GCP KMS (`BLK-03`), live S3/GCS (`BLK-07`), and PostgreSQL TLS/HA/PITR/roles (`BLK-06`) validation.
   - Complete air-gapped backup key ceremony (`BLK-04`) and cross-store disaster recovery drills (`BLK-05`).
   - Measure RPO/RTO with repeatable failure-and-restore drills and establish 24h observability baseline (`BLK-09`).
   - Obtain formal independent commercial security audit (`BLK-10`) before any production deployment.
2. Plan Stage 3-A production multi-node `etcd`/Raft cluster validation (`BLK-08`, when authorized; Stage 2-B.1–2-B.3 test harness/adapters are already merged on `main`).

**Scope warning:** The Cloudflare site is a static project-information preview. It does not mean the authorization engine, PostgreSQL witness service, or consensus path is deployed as a hosted production backend.

---

## Verified Synchronization & Blocker Ledger (28 November 2026 — Post-PR #9 Merge)

- **Merged `main` State:** PR #9 (`feature/m13-d-stage-2b3-multinode`) merged into `main` at `22f02e5715d0271ac273f2581e877ba98f01d029` (`2026-11-28T10:42:06Z`), followed by post-merge finalization commit `29c2a52924965bcd2a5398f045759b17d8bcd581` (founder name `Syed Shahed` verified across all `funding/application/` files; `website-preview/index.html` and `funding/application/` synchronized to `985 passed`).
- **Latest Verified Full Suite (`npm test` on `main`):** **54 test files passed; 985 tests passed; 6 skipped** (env-gated live AWS S3 tests in `test/witness/aws-s3-adapter.real.test.ts`); **0 failures**; `node scripts/ensure-etcd.mjs`, `node scripts/validate-dependency-pins.mjs`, `npx tsc --noEmit`, and `npm run build` exited `0`.
- **Post-Merge GitHub Actions (`main`):**
  - Merge commit `22f02e5`: `CI` (`46136413959`) and `CodeQL Advanced` (`46136413917`) both `completed / success`.
  - Finalization commit `29c2a52`: `CI` (`46145750844` — `Linux container verification`, `Node 22.13.0`, `Node 24`, `Node 26`) and `CodeQL Advanced` (`46145750873` — `Analyze (actions)`, `Analyze (javascript-typescript)`) all `completed / success`.
- **Cloudflare Deployment:** Worker `super-tree-7537` active version `d5f784f7-4fbd-46e4-ad85-2440bcafd1be` (`100%` traffic, `2026-11-28T12:45:38.124Z`) serving `https://web3user.tech` and `https://docs.web3user.tech` (both domains serve identical HTML from `website-preview/`).
- **Stage 2-B.2 & 2-B.3 Status:** Stage 2-B.2 merged on `main` (PR #2, `b0c6bf5`); Stage 2-B.3 multi-node `etcd` integration/test harness (`test/witness/helpers/real-etcd-cluster.ts`, `loopback-fault-proxy.ts`, `raft-compaction-reconciliation.real.test.ts`) and AWS S3 adapter (`src/witness/aws-s3-adapter.ts`, default SDK credential provider chain) merged on `main` in PR #9 (`22f02e5`). Note: Stage 2-B.3 is an `etcd` integration/test harness, **not** a production multi-node Raft cluster (`BLK-08` remains Open).

### 12 Production Blockers (`BLK-01`..`BLK-12`)

| ID | Blocker | Status |
|---|---|---|
| `BLK-01` | Uncommitted Stage 2-B.2 / diverged `main` | **Closed** (PR #2 merged on `main` at `b0c6bf5`) |
| `BLK-02` | Revocation 30s freshness, background sync | **Implemented & CI-Verified** (`dc19ab8`, `616d457`; PG-authoritative worker, per-process monotonic freshness, fail-closed, optional etcd watch + PG fallback, migration/rollback tested, 1003/1009 local & CI/CodeQL passing; pending production activation) |
| `BLK-03` | Live AWS/GCP KMS validation | **Stages 1–4 Complete & Audited (Stage 5 Open)** — GCP production HSM enforcement, sandbox `SOFTWARE` opt-in, AWS/GCP init timeouts, error sanitization, `docs/OPERATIONS.md` sync, and opt-in `cloud-kms-live.real.test.ts` harness completed (`1,006` passed, `8` skipped across `56` files) and independently audited (0 Critical/High; 2 Low deferred). Live AWS/GCP compatibility & HSM behavior remain unverified until Stage 5. |
| `BLK-04` | Air-gapped backup key ceremony, Safes A/B | **Open** |
| `BLK-05` | Cross-store DR drills, measured RPO/RTO | **Open** |
| `BLK-06` | Postgres HA, SSL/TLS, least-privilege roles, PITR | **Open** |
| `BLK-07` | Live S3/GCS snapshot backend validation | **Open** |
| `BLK-08` | Multi-node etcd Raft production cluster (Stage 3) | **Open** |
| `BLK-09` | Observability (Prometheus/OTel), 24h compaction baseline | **Open** |
| `BLK-10` | Independent external security audit | **Open** |
| `BLK-11` | Public SDK / hosted API | **Open** |
| `BLK-12` | Six low advisories (Stage 2-B.2 `F-STEP5-01..04`, `F-STEP6-01..02`) | **Open** |
