# Web3User M1-DOC-01 — Operations Guide Architecture & DR Alignment Report

**Date:** 2026-12-13  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Authorized Target Modified:** `docs/OPERATIONS.md` (`+133 / -8` lines)

---

## 1. Sections Added & Reorganized

- **§1 Scope and Architectural Boundaries:** Added an explicit subsystem table separating the **Core SDK (`Web3UserEngine`, SQLite WAL, single-host only)** from the **PostgreSQL-Backed Witness Service (`src/witness/daemon.ts`, PostgreSQL 16, gRPC mTLS, `etcd`, `SnapshotManager`, Cloud KMS)** so SQLite's single-host restriction is not conflated with the Witness architecture.
- **§2.1–§2.2:** Scoped explicitly to Core SDK (SQLite), preserving WAL hazards, `engine.storage.checkpoint("TRUNCATE")`, cold backup, and `VACUUM INTO`.
- **§2.3 Witness Snapshot & Compaction Operations (`BLK-07`, `BLK-12`):** Retained `F-STEP5-02`/`F-STEP6-01`/`F-STEP6-02` and added cleanup eligibility vs. execution, `witness_snapshots` SQL inspection query, `F-STEP5-01`/`F-STEP5-03`/`F-STEP5-04` integrity & symlink containment behavior, and cloud storage verification status.
- **§2.4 PostgreSQL Witness Operations (`BLK-06`):** Documented local PG 16.15 PITR (`5I.49B`), `/readyz` `503`/`200` outage & recovery (`5I.54`/`5I.62`/`5I.66`/`5I.67`), `web3user_app`/`web3user_migrator` role separation, and unverified prod HA/TLS/automated WAL archiving.
- **§2.5 `etcd` Coordination, Revocation & Compaction (`BLK-02`, `BLK-08`, `BLK-09`):** Documented PG polling fallback + `etcd` watch, `operationalBaselineVerified`/`automaticCompactionEnabled` hard gate, and unverified prod multi-node Raft HA.
- **§4.1 & §4.2 Cross-Store Witness Disaster Recovery Framework (`BLK-05`):** Scoped §4.1 to single-host SQLite and added §4.2 covering SQLite + PostgreSQL + `etcd` + snapshot objects, explicitly marked **NOT YET VALIDATED END-TO-END** (`PRODUCTION BLOCKER`).
- **§6.7 Key Custody & Verification Status Summary (`BLK-03`, `BLK-04`):** Preserved §6.1–§6.6 intact and added a clear distinction between `LocalEd25519WitnessSigner`, AWS/GCP sandbox verifications (`5I.63`, `5I.64`), production HSM + least-privilege IAM requirements, and `BLK-04` air-gapped ceremony.
- **§7 Monitoring, Readiness Probes & Incident Response (`BLK-09`):** Documented `/healthz`, `/readyz`, `/metrics`, Discord alerting (`5I.65`), Kubernetes `kubeadm` probes (`5I.66`, noting `LocalEd25519WitnessSigner` + `WITNESS_ALLOW_INSECURE_GRPC=true` scope), and operator incident response runbooks.
- **§8 Deployment Readiness Checklists:** Separate checklists for **Restricted Non-Production Design-Partner Beta (`CONDITIONAL GO`)** (`E2=true, E3=false, retries=0, <=25 RPS`, mTLS, `BLK-02`, local signer disclosure, Stage A gates) and **Unrestricted Commercial Production (`NO-GO`)** (`BLK-03`–`BLK-12`).

---

## 2. Evidence Classifications & Unverified Procedures

Every operational claim in `docs/OPERATIONS.md` is explicitly tagged with:
- **VERIFIED LOCALLY:** SQLite procedures, `SnapshotManager` hardening (`F-STEP5-01`/`03`/`04`), local PG 16.15 PITR, `/healthz`/`/readyz`/`/metrics`, Compose/K8s `kubeadm` probes (`LocalEd25519WitnessSigner`).
- **VERIFIED IN SANDBOX:** AWS KMS (`5I.63` SSO admin), GCP KMS (`5I.64` `SOFTWARE` + `roles/owner`), Discord Alertmanager delivery (`5I.65`).
- **NOT YET VERIFIED / PRODUCTION BLOCKER:** `BLK-04` air-gapped ceremony, `BLK-05` cross-store DR drills & RPO/RTO, `BLK-06` PG HA/TLS/automated PITR/staging roles, `BLK-07` live S3 (`6` skipped) & live GCS, `BLK-08` multi-node `etcd` Raft failover, `BLK-09` 24-hour baseline (`operationalBaselineVerified=true`), `BLK-10` external commercial audit, `BLK-11` hosted prod API, and `BLK-12` least-privilege KMS IAM + GCP HSM + K8s mTLS.

---

## 3. Validation & Preservation Evidence

- **Heading & Structure Review:** Verified all §1–§8 headings (`1` through `547`) in `docs/OPERATIONS.md` render in clean hierarchy with preserved §3, §4.1, §5, and §6.1–§6.6 content.
- **`git diff --check -- docs/OPERATIONS.md`:** **Exit `0`** (`0` whitespace/EOL errors).
- **`git diff --stat -- docs/OPERATIONS.md`:** `1 file changed, 133 insertions(+), 8 deletions(-)`.
- **Preservation:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1`; zero source/test/schema/config/Docker/K8s/AWS/GCP/Git mutations.
