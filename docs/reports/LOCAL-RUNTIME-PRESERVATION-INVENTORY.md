# Web3User — Phase R0: Local Runtime Preservation Inventory

**Date:** 2026-12-14  
**Mode:** Read-Only Discovery (zero services stopped/started, zero files copied/deleted, zero DB writes)  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `2fee7eae0b124bd5ba5429337b7977ecf61359f4` (`0 0` vs `origin/main`)

---

## 1. Git & Filesystem State

- **Synchronized Commits:** `main` matches `origin/main` at `2fee7eae0b124bd5ba5429337b7977ecf61359f4`.
- **Untracked Files (`git status --short`):**
  - `docs/reports/STAGE-5I-51-FINAL-REPORT.zip`
  - `funding/application/WEB3USER-FINAL-SUBMISSION-READINESS-REVIEW.md`, `WEB3USER-FUNDING-READINESS-AUDIT.md` (`funding/` total: `22` files, `2.35 MB`)
  - `scratch/` (`4` files, `0.02 MB`: `stage-5i-66/{k8s-manifests.yaml,verify-k8s-probes.mjs}`, `stage-5i-67/{docker-compose.yml,verify-runtime.mjs}`)
- **Local Runtime Directories:**
  - `.demo-data/`: `2` files, `0.05 MB` (`53,248` bytes)
  - `.tmp/etcd-bin/v3.5.18/`: `4` files, `60.78 MB` (`etcd.exe`, `etcdctl.exe`, zip, `SHA256SUMS`)
  - `.tmp/etcd-data/`: `15` files, `610.63 MB` (`5` historical test data dirs)
  - `.tmp/logs/`: `853` files, `24.18 MB`

---

## 2. PostgreSQL Inventory

### 2.1 Host PostgreSQL (`postgresql-x64-16`, Port `5432`)
- **State:** `Running` (Service `postgresql-x64-16`, main PID `6624`, listening on `0.0.0.0:5432` and `:::5432`).
- **Version:** `PostgreSQL 16.15, compiled by Visual C++ build 1944, 64-bit`.
- **Data Directory:** `C:/Program Files/PostgreSQL/16/data`.
- **Databases (Read-Only Query):**
  - `blk03_bench_p4_b8_5c462aef`: `26,614,807` bytes (~`25.38 MB`) — Web3User benchmark DB
  - `web3user_witness_test`: `24,837,143` bytes (~`23.69 MB`) — Web3User witness test DB
  - `postgres`: `15,866,903` bytes (~`15.13 MB`) — system DB
  - `procurepilot`: `9,921,039` bytes (~`9.46 MB`) — **Unrelated project database (must remain untouched)**
  - `template1` (`7.58 MB`), `template0` (`7.51 MB`)

### 2.2 Docker PostgreSQL Containers
- `k8s_postgres_postgres-5i66-795f5894bd-nj96c` (`postgres:16-alpine` `a0aa83bb6b60`, **Running** in K8s `web3user-5i66-k8s`, PVC `postgres-5i66-pvc`).
- `web3user-5i67-runtime-postgres-1` (`postgres:16-alpine`, `Exited (0)` 4 days ago, volume `web3user-5i67-runtime_web3user_5i67_pgdata`).
- `web3user-5i65-alerts-postgres-1`, `web3user-5i62-fresh-postgres-1`, `web3user-5i55-local-postgres-1`, `web3user-5i53-gate-a-postgres-1` (all `Exited (0)` 4 days ago, volumes `*_pgdata`).
- `web3user-dr2b-postgres` (`721873c34ceb`, `Exited (255)` 2 weeks ago, `127.0.0.1:55432->5432/tcp` — stopped, port `55432` not listening).

---

## 3. SQLite Inventory

- `C:\Users\syeds\Projects\Web3User\.demo-data\authorization-replay.sqlite`: `12,288` bytes (`2026-10-22 13:08:01`).
- `C:\Users\syeds\Projects\Web3User\.demo-data\bound-authorization-replay.sqlite`: `40,960` bytes (`2026-10-23 19:58:34`).
- No active `-wal` or `-shm` files present (cleanly closed).

---

## 4. Docker, `etcd`, & Kubernetes Inventory

- **Docker Compose Projects (All Stopped):** `web3user-5i67-runtime`, `web3user-5i65-alerts`, `web3user-5i62-fresh`, `web3user-5i55-local`, `web3user-5i53-gate-a`.
- **Docker Images (Web3User):** `web3user-permission-lab:stage-5i67-runtime` (`432876881493`, `526 MB`), `stage-5i61` (`391c87cd57cf`, `686 MB`), `verify` (`19d593e45534`, `607 MB`), `web3user-m13d-f26-validation-tester` (`607 MB`), `web3user-tester` (`609 MB`), `postgres:16-alpine` (`435 MB`).
- **Docker Desktop Kubernetes:** `Mode: kubeadm`, `Running`, `v1.36.1`, node `docker-desktop` `Ready`.
  - Namespace `web3user-5i66-k8s` (`Active`): `pod/postgres-5i66-795f5894bd-nj96c` (`1/1 Running`, `1` restart), `pod/witness-5i66-759798d85d-zxgz7` (`1/1 Running`, `1` restart), `pvc/postgres-5i66-pvc` (`1Gi` `hostpath`), `secret/witness-5i66-db`.
- **Unrelated Docker/Host Resources (Do NOT Touch):** `ghcr.io/yc-software/paxel-client:latest`, volume `paxel-cache-197609`, `seoforge-api:local`, `procurepilot` host PG database.

---

## 5. Secrets & Configuration Locations (Contents NOT Read)

- `C:\Users\syeds\.secrets\discord-sandbox-webhook.txt` (`121` bytes)
- `C:\Users\syeds\.aws\` (`cli`, `login`, `sso`, `config`)
- `C:\Users\syeds\AppData\Roaming\gcloud\` (`application_default_credentials.json`, `credentials.db`, `access_tokens.db`, etc.)
- `docker-compose.yml` (`1,732` bytes), `scratch\stage-5i-67\docker-compose.yml` (`1,238` bytes), `scratch\stage-5i-66\k8s-manifests.yaml` (`4,969` bytes), K8s `secret/witness-5i66-db`.

---

## 6. Classification & Backup Readiness Matrix

| Resource | Class | State | Location | Est. Size | Persistent? | Safe Live Backup? | Recommended Backup Method | Window? |
|---|---|---|---|---|---|---|---|---|
| Host PG DBs (`blk03_bench_*`, `web3user_witness_test`) | **A** | Running (`5432`) | `C:/Program Files/PostgreSQL/16/data` | ~`49 MB` (logical) | Yes | Yes (`pg_dump` / `pg_basebackup`) | `pg_dump -Fc` per Web3User DB (or `pg_basebackup` for cluster) | No (for `pg_dump`) |
| `funding/application/` & `STAGE-5I-51-FINAL-REPORT.zip` | **A** | Static files | Repo working tree (untracked) | ~`2.4 MB` | Yes | Yes | File copy / encrypted archive outside repo | No |
| `.demo-data/*.sqlite` | **A/D** | Closed (no WAL) | `.demo-data/` | `0.05 MB` | Yes | Yes (closed) | `sqlite3 ... ".backup"` or file copy | No (currently idle) |
| `scratch/stage-5i-66/`, `stage-5i-67/` | **B/D** | Static scripts | `scratch/` | `0.02 MB` | Yes | Yes | Copy with untracked backup bundle | No |
| Docker PG volumes (`5i67`, `5i65`, `5i62`, `5i55`, `5i53`, `dr2b`) | **D** | Stopped | Docker volumes | Low (`<200 MB` est.) | Test data | Yes (stopped) | `docker run --rm -v <vol>:/src ... tar` if needed; reproducible | No |
| K8s `web3user-5i66-k8s` + `postgres-5i66-pvc` | **B/D** | Running (`kubeadm`) | `hostpath` PV | Ephemeral test | While enabled | Reproducible | Reproducible from `scratch/stage-5i-66/k8s-manifests.yaml` | N/A |
| `.tmp/etcd-bin`, `.tmp/etcd-data`, `.tmp/logs` | **B/D** | Static test artifacts | `.tmp/` | `695.6 MB` | Test cache | Yes | Exclude from backup (reproducible via tests) or archive `.tmp/etcd-bin` (`61 MB`) | No |
| Cloud/Discord creds (`~/.aws`, `gcloud`, `~/.secrets`) | **C** | Active | User profile dirs | `<5 MB` | Yes | **Separate protection** | Never bundle into repo/public backups; back up separately encrypted | No |
| `procurepilot` DB, `paxel-*`, `seoforge-api` | **E** | Active/Stopped | Host PG / Docker | — | Yes | **Leave untouched** | Do not modify, drop, or prune | N/A |

**Classification Key:** `A` = Critical persistent data, `B` = Reproducible runtime resources, `C` = Secrets/credentials, `D` = Temporary test data, `E` = Unrelated resources (untouched).
