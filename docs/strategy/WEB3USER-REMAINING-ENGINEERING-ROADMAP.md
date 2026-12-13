# Web3User Permission Lab — Remaining Engineering Roadmap (Post-Stage 5I.67)

**Date:** 2026-12-13  
**Baseline:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (with Stages 5I.63–5I.67 **PASS**)  
**Companion Report:** `docs/reports/WEB3USER-CONSOLIDATED-PRODUCTION-READINESS-ASSESSMENT.md`

This roadmap sequences all remaining work into executable milestones, separating **Track 1 (Controlled Design-Partner Beta)** from **Track 2 (Unrestricted Production / `v1.0.0`)** without lowering security acceptance criteria.

---

## Milestone Dependency Graph

```text
[M1: Repo Integration & BLK-12 Hardening]
        │
        ├──► [M2: Least-Privilege KMS IAM + Live S3 (BLK-07) + K8s mTLS]
        │           │
        │           ▼
        ├──► [M3: Beta Host Provisioning (PG TLS/Roles/Backups + BLK-02 + 24h Soak)] ──► GATE A: RESTRICTED BETA GO
        │
        ▼ (Unrestricted Production Track)
[M4: Multi-Node PG HA (BLK-06) + Multi-Node etcd Raft (BLK-08)]
        │
        ▼
[M5: 24h HA Operational Baseline (BLK-09)]
        │
        ▼
[M6: Air-Gapped Key Ceremony (BLK-04) + Cross-Store DR Drills (BLK-05)]
        │
        ▼
[M7: External Commercial Security Audit (BLK-10) + Public Release (BLK-11)] ──► GATE B: UNRESTRICTED PROD GO
```

---

## Track 1 — Controlled Beta Readiness (Minimum Safe Gate)

### Milestone M1: Repository Integration & Code Hardening (`BLK-12`)
- **Scope:**
  - Review, audit, and commit Stage 5I.x–5I.67 deliverables cleanly on `main` (fixing `src/witness/schema.sql:520` trailing newline).
  - Implement `F-STEP5-01` (`epochState`/`epochHeight` validation), `F-STEP5-03` (`fs.realpathSync()` symlink containment), `F-STEP5-04` (2 error-branch tests in `snapshot-manager.test.ts`), and `assertSandboxGuardrails()` offline negative-branch unit tests.
- **Parallelizable:** Independent of cloud provisioning.
- **Exit Criteria:** Clean `git status`, `npx tsc --noEmit`, `npm run build`, and full `vitest run` passing with `0` failures.
- **Est. Effort:** 1–2 days.

### Milestone M2: Least-Privilege KMS IAM, Live S3 (`BLK-07`) & K8s mTLS (`BLK-12`)
- **Scope:**
  - Create dedicated least-privilege AWS IAM role (`kms:GetPublicKey`, `kms:Sign`, `kms:DescribeKey` scoped to sandbox key ARN) and GCP service account (`roles/cloudkms.signerVerifier` scoped to `witness-sandbox-ed25519`); re-verify live signing without admin/owner roles.
  - Execute `test/witness/aws-s3-adapter.real.test.ts` (`6/6`) against an isolated staging S3 bucket with SSE-KMS (`BLK-07`).
  - Run Stage 5I.66 K8s `witness-5i66` with mTLS enabled (`WITNESS_ALLOW_INSECURE_GRPC=false`) and sandbox Cloud KMS.
- **Dependencies:** M1 (or parallelizable with M1).
- **Exit Criteria:** `6/6` live S3 tests pass, least-privilege AWS/GCP signing passes, and K8s mTLS+KMS pod passes `/readyz` + gRPC RPC call.
- **Est. Effort:** 2–3 days.

### Milestone M3: Hosted Non-Prod Beta Infrastructure & 24h Soak (`BLK-06` Partial, `BLK-09` Partial)
- **Scope:**
  - Provision isolated non-production beta VM with PostgreSQL 16 (enforced TLS, `web3user_app` least-privilege role, automated daily `pg_basebackup` + WAL archiving).
  - Deploy `web3user-permission-lab:stage-5i67-runtime` with `E2=true`, `E3=false`, `maxAdmissionRetries=0`, `BLK-02` revocation worker active, per-tester mTLS certs, `<=25 RPS` rate cap, and persistent key custody.
  - Execute 1 full PostgreSQL restore drill on the beta VM and complete a 24-hour Prometheus + Alertmanager soak delivering live alerts to the founder's receiver.
- **Dependencies:** M1, M2.
- **Exit Criteria (**Gate A — Restricted Beta GO**):** Restore drill passes, 24h soak passes with `0` unrecovered errors, live alert verified, and written beta disclosure signed by design partners.
- **Est. Effort:** 3–4 days.

---

## Track 2 — Unrestricted Production Readiness (`v1.0.0`)

### Milestone M4: Production HA Database & Multi-Node `etcd` Raft (`BLK-06`, `BLK-08`)
- **Scope:**
  - Provision multi-AZ HA PostgreSQL with automated failover and test primary-kill promotion.
  - Deploy 3-node staging `etcd` Raft cluster; verify leader failover during `kv.compact()`, network partition healing, and live `RevocationFreshnessWorker` `etcd` watch recovery.
  - (If GCP GCS snapshots are supported in v1.0) Implement concrete `@google-cloud/storage` adapter and run live GCS bucket tests (`BLK-07`).
- **Dependencies:** M2.
- **Exit Criteria:** Multi-AZ PG failover passes; 3-node `etcd` partition + compaction failover passes.
- **Est. Effort:** 5–7 days.

### Milestone M5: 24-Hour Production-Grade Operational Baseline (`BLK-09`)
- **Scope:**
  - Run a 24-hour Prometheus soak against the HA staging cluster (PG HA + 3-node `etcd` + Witness pods) collecting `etcd_debugging_mvcc_current_revision` and latency/error baselines.
  - Calculate and document dimensional safety buffer; flip `operationalBaselineVerified: true` in staging config and verify `automaticCompactionEnabled: true` operates safely.
- **Dependencies:** M4.
- **Exit Criteria:** 24-hour baseline report signed off; `operationalBaselineVerified: true` validated.
- **Est. Effort:** 2–3 days.

### Milestone M6: Air-Gapped Backup Key Ceremony & Cross-Store DR (`BLK-04`, `BLK-05`)
- **Scope:**
  - Conduct dual-custody air-gapped backup key ceremony; provision physical Safes A/B and verify offline recovery decryption.
  - Execute 2 consecutive repeatable cross-store DR drills coordinating PostgreSQL PITR + `etcd` snapshot/revision alignment + SQLite client state, measuring exact RPO and RTO.
- **Dependencies:** M4, M5.
- **Exit Criteria:** Safes A/B ceremony signed off; 2/2 cross-store DR drills pass with zero monotonicity violations (`SEC-10-01`) and RPO/RTO within SLA.
- **Est. Effort:** 5–7 days.

### Milestone M7: External Commercial Audit & Public Release (`BLK-10`, `BLK-11`)
- **Scope:**
  - Freeze release candidate commit; engage independent commercial security auditor (`BLK-10`) and remediate any findings.
  - Update `package.json` (`"private": false`, `1.0.0`), publish SDK/container release artifacts, and deploy production Witness API with full mTLS, HSM-backed KMS (`GCP HSM` / `AWS KMS`), and `BLK-02` enforcement.
- **Dependencies:** M1–M6.
- **Exit Criteria (**Gate B — Unrestricted Production GO**):** Zero unresolved Critical/High external audit findings; production deployment smoke & rollback rehearsal passed.
- **Est. Effort:** 3–6 weeks (audit window) + 3–4 days (release/deploy).
