# Web3User Permission Lab — Consolidated Production Readiness Assessment (BLK-04 to BLK-12)

**Date:** 2026-12-13  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Assessment Type:** Read-Only Evidence-First Technical Assessment  
**Decisions:**
- **Restricted Non-Production Design-Partner Beta:** **CONDITIONAL GO** *(gated on Stage A Beta Operational Checklist — not yet executed on a hosted beta VM)*
- **Unrestricted Production Use:** **NO-GO**

---

## 1. Executive Summary & Recently Closed Operational Gates

Since the December 3, 2026 authoritative assessment (`BLK-01` closed, `BLK-02` implemented/CI-verified pending prod activation, `BLK-03`–`BLK-12` open), five non-production verification milestones have **PASSED**:
- **Stage 5I.63 (`BLK-03` Gate B — AWS KMS Live Sandbox):** **PASS** (`ECC_NIST_EDWARDS25519` / `ED25519_SHA_512` `RAW` signing, fingerprint pinning, `93/93` KMS regression tests; executed under SSO admin role).
- **Stage 5I.64 (`BLK-03` Gate C — GCP Cloud KMS Live Sandbox):** **PASS** (`EC_SIGN_ED25519`, ADC auth, fingerprint pinning, `98/98` regression tests; executed under `roles/owner` with `SOFTWARE` protection).
- **Stage 5I.65 (`BLK-09` Partial — External Alert Delivery):** **PASS** (Prometheus + Alertmanager `v0.28.1` delivered both `[FIRING:1]` and `[RESOLVED]` alerts to Discord `#web3user-sandbox-alerts` with `0` failures).
- **Stage 5I.66 (Kubernetes Probe Verification):** **PASS** (Docker Desktop `kubeadm` `v1.36.1`; startup, liveness, readiness, gRPC, `/metrics`, PG outage `503`/recovery `200` with `0` restarts, and graceful `SIGTERM` deletion in `6.58s`).
- **Stage 5I.67 (Witness Daemon & Runtime Container):** **PASS** (`src/witness/daemon.ts`, `npm start`, non-root `AS runtime` image `web3user-permission-lab:stage-5i67-runtime` verified in isolated Compose).

**Summary of Remaining Blockers (`BLK-04`–`BLK-12`):** **2 OPEN**, **7 PARTIAL**, **0 PASS**, **0 BLOCKED**, **0 NOT APPLICABLE**.

| Blocker | Title | Classification | Primary Gap |
|---|---|---|---|
| **BLK-04** | Air-Gapped Backup Key Ceremony | **OPEN** | No offline key generation, custody ceremony, or Safes A/B provisioning executed. |
| **BLK-05** | Cross-Store Disaster Recovery | **PARTIAL** | Local PG PITR & crash tests pass; coordinated PG + `etcd` + SQLite restore drills & measured RPO/RTO missing. |
| **BLK-06** | Production PostgreSQL High Availability | **PARTIAL** | Single-node PG PITR & K8s PVC restart pass; multi-AZ HA failover, enforced PG TLS, automated backups & least-privilege roles missing. |
| **BLK-07** | Live S3 / GCS Snapshot Verification | **PARTIAL** | Adapters & mocked tests exist; `6/6` live S3 tests skipped and live GCS never executed. |
| **BLK-08** | Production Multi-Node `etcd` HA Hardening | **PARTIAL** | Local 3-node `etcd v3.5.18` test harness passes; prod Raft cluster, partition healing & leader failover during compaction unverified. |
| **BLK-09** | 24-Hour Operational Baseline | **PARTIAL** | `/metrics`, `/readyz`, K8s probes & Discord alert delivery pass; 24h `etcd_debugging_mvcc_current_revision` scrape missing (`operationalBaselineVerified=false`). |
| **BLK-10** | Independent Commercial Security Audit | **OPEN** | Zero independent third-party commercial security audits completed. |
| **BLK-11** | Public SDK / Hosted API Readiness | **PARTIAL** | Core SDK, `daemon.ts`, and `AS runtime` image exist; `package.json` is `private: true` (`0.1.0-rc.1`), no public release or hosted prod API. |
| **BLK-12** | Remaining Production-Readiness Advisories | **PARTIAL** | 6 Low Stage 2-B.2 advisories (`F-STEP5-01..04`, `F-STEP6-01..02`), 2 Low `BLK-03` test follow-ups, least-privilege KMS IAM/HSM & K8s mTLS+KMS gap, uncommitted working tree. |

---

## 2. Detailed Blocker Assessments (`BLK-04` to `BLK-12`)

### BLK-04: Air-Gapped Backup Key Ceremony
1. **Original Requirement:** Offline recovery/backup encryption key generation, dual-custody protocol, and physical Safes A/B provisioning (`docs/web3user-project-mindmap-2026-11-03.md`, `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`).
2. **Current Implementation:** None in repository (operational/physical ceremony; runtime KMS adapters exist in `src/witness/aws-kms-signer.ts`, `gcp-kms-signer.ts`).
3. **Relevant Files & Tests:** `docs/OPERATIONS.md`, `docs/SECURITY_MODEL.md`. No automated tests (physical ceremony).
4. **Verified Evidence:** None. *(Sandbox AWS/GCP KMS keys in 5I.63/5I.64 are ephemeral non-prod verification keys, not air-gapped root backup keys.)*
5. **Missing Evidence:** Ceremony script/checklist, witness-signed key generation transcript, dual-custody split records, physical Safes A/B verification, and recovery decryption test.
6. **Security & Operational Risks:** Loss or compromise of backup encryption/root recovery keys prevents disaster recovery or exposes historical witness/snapshot material.
7. **Dependencies:** Blocks unrestricted mainnet/enterprise custody (`BLK-05` encrypted backup recovery).
8. **Exact Acceptance Criteria:** Documented air-gapped ceremony completed with two-person custody, Safes A/B sealed, public-key/fingerprint hash recorded, and 1 dry-run recovery decryption verified offline.
9. **Estimated Effort:** 2–3 days (ceremony prep, physical custody setup, dry-run).
10. **Recommended Next Action:** Defer for non-custodial testnet beta; schedule prior to `BLK-05` production DR sign-off and mainnet launch.

---

### BLK-05: Cross-Store Disaster Recovery
1. **Original Requirement:** Repeatable restore drills coordinating PostgreSQL, `etcd`, and SQLite with measured numerical RPO and RTO targets (`docs/OPERATIONS.md` §2–§4, `BLK-05`).
2. **Current Implementation:** `docs/OPERATIONS.md` (§2–§4 DR runbook), `src/witness/disposal-adapter.ts`, `src/witness/consensus-store.ts`, `src/witness/snapshot-manager.ts`.
3. **Relevant Files & Tests:** `test/witness/disposal-and-recovery.test.ts`, `test/witness/deferred-cleanup-and-recovery-5i-43d.test.ts`, `test/witness/snapshot-manager.test.ts`, Stage 5I.46 (`SIGKILL`), Stage 5I.49B (local PG 16.15 WAL PITR).
4. **Verified Evidence:**
   - *Automated / Local:* `SIGKILL` recovery (`6/6` simulator KMS, 5I.46), PG 16.15 physical `pg_basebackup` + WAL PITR (5I.49B), K8s PVC restart recovery (5I.66).
   - *Live Cloud / Production:* None.
5. **Missing Evidence:** Coordinated multi-store restore drill (PG PITR + `etcd` snapshot/revision alignment + SQLite client state) in staging, with measured RPO/RTO timings and monotonic epoch-fencing verification post-restore.
6. **Security & Operational Risks:** Uncoordinated restore across PG and `etcd` can re-expose stale leases, break epoch monotonicity (`SEC-10-01` in `docs/OPERATIONS.md`), or exceed SLA RTO.
7. **Dependencies:** `BLK-06` (PG PITR/backups), `BLK-07` (live S3/GCS snapshots), `BLK-08` (multi-node `etcd`).
8. **Exact Acceptance Criteria:** 2 consecutive repeatable staging DR drills restoring PG + `etcd` + SQLite from S3/GCS + WAL archives with zero monotonicity violations and measured RPO/RTO meeting SLA.
9. **Estimated Effort:** 4–5 days (after `BLK-06`/`BLK-07`/`BLK-08`).
10. **Recommended Next Action:** For beta, run 1 single-store PG backup + restore drill on the beta VM; defer full cross-store `etcd`+PG+SQLite DR drill to pre-production HA milestone.

---

### BLK-06: Production High Availability (PostgreSQL HA, TLS, PITR & Roles)
1. **Original Requirement:** Eliminate single-host PostgreSQL SPOF; enforce PG TLS, HA failover, automated WAL PITR, and least-privilege roles (`web3user_app`, `web3user_migrator`).
2. **Current Implementation:** `src/witness/postgres-store.ts`, `src/witness/daemon.ts`, `src/witness/schema.sql`, `src/witness/migrations/002..006`. Migrations externalize runtime roles.
3. **Relevant Files & Tests:** `test/witness/postgres-store.test.ts`, `test/witness/migration-003.test.ts`, `test/witness/migration-004.test.ts`, Stage 5I.49B (local PITR), Stage 5I.66 (K8s PVC outage/recovery), Stage 5I.67 (Compose outage/recovery).
4. **Verified Evidence:**
   - *Local / K8s:* Local PG 16.15 PITR (5I.49B), bounded `/readyz` `503` on PG outage + `200` recovery (5I.54, 5I.62, 5I.66, 5I.67).
   - *Live Cloud / Production:* None.
5. **Missing Evidence:** Managed/HA PostgreSQL failover test (primary failure -> replica promotion), enforced `sslmode=verify-full` TLS connections, automated off-host WAL archiving, and staging migration + runtime execution under least-privilege `web3user_migrator` / `web3user_app` roles.
6. **Security & Operational Risks:** Single-node DB outage halts all witness admissions; missing PG TLS or superuser runtime credentials violates least privilege.
7. **Dependencies:** Cloud/staging DB provisioning; blocks `BLK-05`.
8. **Exact Acceptance Criteria:** HA PostgreSQL cluster in staging with enforced TLS, `web3user_app` (no DDL) and `web3user_migrator` roles verified, automated off-host WAL PITR verified, and automated failover drill passed.
9. **Estimated Effort:** 3–5 days.
10. **Recommended Next Action:** Provision staging/beta PostgreSQL with TLS, automated daily `pg_basebackup` + WAL archiving, and `web3user_app` role before onboarding external beta testers.

---

### BLK-07: Live S3 / GCS Snapshot Verification
1. **Original Requirement:** Validate `S3SnapshotStorageBackend` and `GcsSnapshotStorageBackend` against real AWS S3 and GCP GCS buckets (`If-None-Match: *`, `ifGenerationMatch: 0`, SHA-256/CRC32C integrity, KMS encryption, least-privilege IAM, lifecycle/cleanup).
2. **Current Implementation:** `src/witness/aws-s3-adapter.ts` (`AwsS3ObjectStorageAdapter`), `src/witness/snapshot-manager.ts` (`S3SnapshotStorageBackend`, `GcsSnapshotStorageBackend`).
3. **Relevant Files & Tests:** `test/witness/aws-s3-adapter.test.ts`, `test/witness/snapshot-manager.test.ts`, `test/witness/aws-s3-adapter.real.test.ts` (6 env-gated live S3 tests).
4. **Verified Evidence:**
   - *Automated (Mocked):* In-memory doubles & mocked unit tests pass (`If-None-Match: *` -> `412`, `ChecksumSHA256`, `crc32cBase64`).
   - *Live Cloud:* **0/6** live S3 tests run (skipped without `WEB3USER_S3_LIVE_TEST=1`); **0** live GCS tests exist/run (no concrete `@google-cloud/storage` adapter/live test).
5. **Missing Evidence:** Live AWS S3 staging bucket execution of `aws-s3-adapter.real.test.ts` (with SSE-KMS and least-privilege IAM) and concrete GCP GCS adapter implementation + live GCS staging bucket verification (if GCS is supported in prod).
6. **Security & Operational Risks:** Bucket versioning/object-lock misconfiguration could silently break `If-None-Match: *` collision guarantees or `DELETING` cleanup.
7. **Dependencies:** AWS/GCP sandbox buckets & least-privilege IAM; blocks `BLK-05` and `BLK-08` snapshot persistence.
8. **Exact Acceptance Criteria:** `test/witness/aws-s3-adapter.real.test.ts` passes `6/6` against an isolated AWS staging bucket (with KMS), and either live GCS staging tests pass or GCS backend is explicitly scoped out of v1.0.
9. **Estimated Effort:** 1–2 days for AWS S3 live verification; +2–3 days if live GCP GCS adapter/testing is included.
10. **Recommended Next Action:** Execute `aws-s3-adapter.real.test.ts` against an isolated AWS sandbox S3 bucket (highest-ROI cloud check).

---

### BLK-08: Production Multi-Node `etcd` Raft HA Hardening
1. **Original Requirement:** Deploy and verify a 3-node or 5-node `etcd` Raft cluster under leader failover during `kv.compact()`, network partition healing, and witness watch reattachment (`docs/M13-D-STAGE-2B3-PRODUCTION-READINESS-ASSESSMENT.md` §4.2).
2. **Current Implementation:** `src/witness/etcd-client-adapter.ts`, `src/witness/compaction-coordinator.ts`, `src/witness/revocation-worker.ts`.
3. **Relevant Files & Tests:** `test/witness/etcd-client-adapter.real.test.ts`, `test/witness/real-etcd-process.real.test.ts`, `test/witness/real-etcd-cluster.real.test.ts`, `test/witness/raft-compaction-reconciliation.real.test.ts`, `test/witness/compaction-coordinator.real.test.ts`.
4. **Verified Evidence:**
   - *Local Infra:* Single-node & local 3-node `etcd v3.5.18` test harness passes locally; `BLK-02` `etcd` watch tested via mocked adapter.
   - *Staging / Prod Cluster:* None.
5. **Missing Evidence:** Staging 3-node `etcd` cluster running across separate failure domains with live leader kill during `kv.compact()`, partition/heal verification, and live `RevocationFreshnessWorker` `etcd` watch failover.
6. **Security & Operational Risks:** Split-brain or unhandled compaction-race errors in multi-node `etcd` could stall witness consensus or revocation propagation.
7. **Dependencies:** Staging cluster infrastructure; feeds into `BLK-09` (24h baseline) and `BLK-05` (DR).
8. **Exact Acceptance Criteria:** 3-node staging `etcd` cluster passes leader-kill-during-compaction, network-partition heal, and live `BLK-02` watch recovery drills with zero data loss.
9. **Estimated Effort:** 4–5 days.
10. **Recommended Next Action:** Not required for single-node <=25 RPS beta (PG-only polling fallback works); schedule for Stage 3 HA infrastructure milestone.

---

### BLK-09: 24-Hour Operational Baseline & Auto-Compaction Gate
1. **Original Requirement:** Collect a continuous 24-hour Prometheus telemetry baseline (`etcd_debugging_mvcc_current_revision`, witness latency, error rates, readiness) and validate alerting before setting `operationalBaselineVerified: true` and enabling `automaticCompactionEnabled: true` (`src/witness/compaction-coordinator.ts:493-497`).
2. **Current Implementation:**
   - `/healthz`, `/readyz`, `/metrics` (`src/witness/grpc-server.ts`, Stage 5I.54).
   - `CompactionCoordinator` enforces `automaticCompactionEnabled=false` unless `operationalBaselineVerified=true`.
   - External Discord alert delivery verified (Stage 5I.65).
   - Kubernetes probes verified (Stage 5I.66).
3. **Relevant Files & Tests:** `src/witness/compaction-coordinator.ts`, `src/witness/grpc-server.ts`, `test/witness/observability-readiness-5i-54.test.ts`, `docs/reports/STAGE-5I-65-EXTERNAL-ALERT-DELIVERY-REPORT.md`, `docs/reports/STAGE-5I-66-KUBERNETES-PROBE-VERIFICATION-REPORT.md`.
4. **Verified Evidence:**
   - *Local / Sandbox:* `/metrics` Prometheus scrape, bounded `/readyz`, K8s probes, and external Discord firing+resolved delivery all **PASS**.
   - *24-Hour Soak:* **None** (`0` hours of continuous staging/production Prometheus soak).
5. **Missing Evidence:** 24-hour continuous Prometheus scrape in staging under realistic traffic (`<=25 RPS`), verified revision-growth calculations, and signed-off `operationalBaselineVerified` report.
6. **Security & Operational Risks:** Enabling automatic `etcd` compaction without measured revision-rate safety buffers risks premature history compaction (`MVCC: required revision has been compacted`).
7. **Dependencies:** Staging Witness + PG + (for auto-compaction) `BLK-08` `etcd` cluster.
8. **Exact Acceptance Criteria:** 24-hour continuous Prometheus baseline archived with `0` unrecovered alert storms, measured revision-rate safety buffer documented, and `operationalBaselineVerified: true` signed off.
9. **Estimated Effort:** 2–3 days (setup + 24h soak + analysis).
10. **Recommended Next Action:** Run 24-hour soak on the staging/beta host prior to external beta testers (PG-only soak for beta; full PG+`etcd` soak before prod).

---

### BLK-10: Independent Commercial Security Audit
1. **Original Requirement:** Formal independent external commercial security audit covering cryptography, authorization lifecycle, witness fencing, KMS/mTLS, and infrastructure boundaries.
2. **Current Implementation:** Internal static/code audits completed for Stage 2-B.2 and `BLK-03` Stages 1–4 (`2026-12-04`, `0` Critical/High).
3. **Relevant Files & Tests:** `docs/SECURITY_MODEL.md`, `docs/M13-D-STAGE-2B2-FORMAL-CLOSURE-RECORD.md`, `test/witness/adversarial-security.test.ts` (if present) / `grpc-lifecycle-adversarial.test.ts`.
4. **Verified Evidence:** Internal audits and automated adversarial tests only; **zero** third-party commercial audit reports.
5. **Missing Evidence:** Signed external commercial security audit report, remediation verification of any High/Critical findings, and public/partner-shareable executive summary.
6. **Security & Operational Risks:** Unaudited cryptographic/distributed-locking edge cases in production custody or multi-tenant environments.
7. **Dependencies:** Frozen release candidate commit (`BLK-12` advisories + `BLK-03` IAM/HSM hardening).
8. **Exact Acceptance Criteria:** Independent third-party security firm completes audit with `0` unresolved Critical/High findings.
9. **Estimated Effort:** 3–6 weeks external elapsed time (budgeted in `docs/strategy/WEB3USER-BETA-LAUNCH-300K-FUNDRAISING-EXECUTION-PLAN.md`).
10. **Recommended Next Action:** Freeze code + close `BLK-12` advisories, disclose *"unaudited pre-release"* for restricted testnet beta, and engage auditor prior to unrestricted production.

---

### BLK-11: Public SDK / Hosted API Readiness
1. **Original Requirement:** Publishable, versioned SDK package and/or production-deployed hosted Witness API with `BLK-02` revocation enforcement active.
2. **Current Implementation:** `src/index.ts`, `src/witness/daemon.ts` (5I.67), `Dockerfile` (`AS runtime`, 5I.67), `package.json` (`0.1.0-rc.1`, `"private": true`), `website-preview/` static demo.
3. **Relevant Files & Tests:** `package.json`, `src/witness/daemon.ts`, `test/witness/witness-daemon-5i-67.test.ts`, `examples/basic-authorization.ts`.
4. **Verified Evidence:** Local `npm pack --dry-run`, `npm run build`, `npm start` (`dist/witness/daemon.js`), and isolated Docker/K8s runtime container verified (5I.66/5I.67).
5. **Missing Evidence:** Public npm package (`"private": false` / `1.0.0`), hosted non-local Witness API deployment with mTLS + `BLK-02` active, API versioning/SLA docs, and clean `git` release tag.
6. **Security & Operational Risks:** Shipping uncommitted workspace code or exposing a witness API without mTLS tenant isolation and `BLK-02` revocation enforcement.
7. **Dependencies:** `BLK-03` IAM/HSM, `BLK-06` DB, `BLK-09` soak, `BLK-12` git integration.
8. **Exact Acceptance Criteria:** Clean tagged commit on `main`, published SDK (or beta tarball) + live hosted staging/prod endpoint with mTLS and `BLK-02` active, and E2E client smoke test passing.
9. **Estimated Effort:** 3–4 days (packaging + hosted deployment wiring).
10. **Recommended Next Action:** Commit/integrate Stage 5I.x–5I.67 work on `main` (after review) and deploy hosted beta VM with mTLS + `BLK-02`.

---

### BLK-12: Remaining Production-Readiness Advisories & Hardening
1. **Original Requirement:** Resolve the 6 Low-severity Stage 2-B.2 advisories (`F-STEP5-01..04`, `F-STEP6-01..02`), 2 Low `BLK-03` test follow-ups, plus operational hardening gaps surfaced in Stages 5I.63–5I.67.
2. **Current Implementation & Specific Items:**
   - `F-STEP5-01`..`04`, `F-STEP6-01`..`02` (`docs/M13-D-STAGE-2B3-PRODUCTION-READINESS-ASSESSMENT.md` §3): e.g., `fs.realpathSync()` symlink containment in `PosixSnapshotStorageBackend` (`F-STEP5-03`), `epochState`/`epochHeight` validation (`F-STEP5-01`), 2 missing error-branch tests (`F-STEP5-04`).
   - `BLK-03` Audit Follow-ups (`docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md` §12): shared live-test env vars & offline negative-branch tests for `assertSandboxGuardrails()`.
   - **Stage 5I.63/5I.64 Least-Privilege & HSM Gap:** Sandbox tests used SSO admin / `roles/owner` and GCP `SOFTWARE` protection; dedicated least-privilege IAM roles (`kms:GetPublicKey`/`kms:Sign`/`kms:DescribeKey`, `roles/cloudkms.signerVerifier`) and GCP `HSM` protection remain unverified.
   - **Stage 5I.66 K8s mTLS + KMS Gap:** K8s probes verified with `LocalEd25519WitnessSigner` and `WITNESS_ALLOW_INSECURE_GRPC=true` (mTLS + Cloud KMS inside K8s not yet tested).
   - **Git Workspace Integration:** Stage 5I.x–5I.67 changes remain uncommitted in local working tree.
3. **Verified Evidence:** All items are documented in internal audits and Stage 5I.63–5I.67 reports.
4. **Missing Evidence:** Patches/tests for `F-STEP5-01`/`03`/`04` & `assertSandboxGuardrails()`, least-privilege KMS IAM + GCP HSM run, K8s mTLS+KMS pod test, and clean committed `main` branch.
5. **Security & Operational Risks:** Shared-host symlink risk (`F-STEP5-03` if POSIX backend is used), overly broad cloud permissions if admin roles were reused, and unverified mTLS+KMS in-cluster wiring.
6. **Dependencies:** Feeds directly into `BLK-10` (audit freeze) and `BLK-11` (release).
7. **Exact Acceptance Criteria:** Advisories patched or formally accepted with host controls, least-privilege KMS IAM + K8s mTLS verified, and working tree committed cleanly to `main`.
8. **Estimated Effort:** 3–4 days.
9. **Recommended Next Action:** Prioritize least-privilege KMS IAM + `F-STEP5-03`/`01`/`04` + Git integration before external audit or beta host launch.

---

## 3. Production & Restricted Beta Decisions

### Decision A: Restricted, Non-Production Design-Partner Beta — **CONDITIONAL GO**
Web3User's core authorization engine, `SIGKILL` crash recovery, `daemon.ts` runtime container, bounded `/readyz`, `/metrics`, Discord alerting, and Kubernetes probes are verified. It **is** technically viable for a **restricted, testnet/non-production design-partner beta (<=25 RPS)** *without* waiting for `BLK-04` (air-gapped ceremony), `BLK-08` (multi-node `etcd`), or `BLK-10` (commercial audit), **ONLY IF** all mandatory Stage A Beta Gates are closed first:
1. **Explicit Disclosure:** Written notice to testers that the beta is *unaudited pre-release*, testnet/capped-non-prod only, and uses `LocalEd25519WitnessSigner` (or sandbox KMS) rather than audited HSM production custody.
2. **Hosted Beta VM Isolation:** Dedicated non-production VM (not developer laptop), `E2=true` (`releaseCommitPreCheckConnBetweenPolls=true`), `E3=false`, `maxAdmissionRetries=0`, rate-capped `<=25 RPS`.
3. **mTLS & Tenant Isolation:** Per-tester mTLS client certificates (`WITNESS_ALLOW_INSECURE_GRPC=false`), strict `policyId` namespace isolation, and `BLK-02` revocation worker active.
4. **Persistent Key & Backup Drill:** Persistent Ed25519 key storage (never ephemeral startup keys) + automated daily `pg_basebackup` / WAL archiving + 1 verified restore drill on the beta VM.
5. **24h Beta Soak & Alerting:** 24h Prometheus + Alertmanager soak delivering live alerts to the founder's Discord/operator channel.

### Decision B: Unrestricted Production Use — **NO-GO**
Unrestricted production remains **NO-GO**. Mandatory blockers before lifting `NO-GO`:
- **Open:** `BLK-04` (air-gapped backup key ceremony), `BLK-10` (independent commercial security audit).
- **Incomplete Live/HA/DR Gates:** `BLK-05` (cross-store PG+`etcd`+SQLite DR & RPO/RTO), `BLK-06` (HA PostgreSQL + TLS + least-privilege roles), `BLK-07` (live S3/GCS snapshots), `BLK-08` (multi-node `etcd` Raft failover), `BLK-09` (24h prod baseline for `operationalBaselineVerified=true`), `BLK-11` (public/hosted release), and `BLK-12` (least-privilege KMS IAM + GCP HSM + K8s mTLS + advisory closure).
