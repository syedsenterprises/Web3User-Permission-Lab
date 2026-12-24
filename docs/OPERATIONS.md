# Web3User Permission Lab — Operations, Backup Consistency & Disaster Recovery Guide

## 1. Scope and Architectural Boundaries

Web3User Permission Lab consists of two distinct persistence and operational architectures. Operators **must** apply the correct backup, concurrency, and recovery procedures to each subsystem:

| Subsystem | Persistence & State | Concurrency / Topology | Applicable Backup & Recovery Procedures |
|---|---|---|---|
| **Core SDK (`Web3UserEngine`)** | Embedded SQLite in WAL mode (`.sqlite`, `.sqlite-wal`, `.sqlite-shm`) | **Single-host only** (local block storage; `BEGIN IMMEDIATE`) | §2.1–§2.2 (SQLite WAL checkpoint / cold backup / `VACUUM INTO`), §3–§5 |
| **Witness Service (`src/witness/daemon.ts`)** | **PostgreSQL 16** (authoritative durable state, epochs, outbox, revocation) + optional **`etcd` v3.5.18** (Raft coordination/watch) + **Snapshot Object Storage** (POSIX / S3 / GCS) + **Cloud KMS** (AWS / GCP) | Multi-process / containerized gRPC mTLS service (single-node verified; multi-node HA **NOT YET VERIFIED**) | §2.3–§2.5, §4.2, §6, §7 |

> [!NOTE]
> The single-host block-storage restriction in §1.1–§1.2 applies strictly to the **Core SDK's embedded SQLite store**, **not** to the PostgreSQL-backed Witness service architecture.

### 1.1 Core SDK: Local Block Storage Requirement (No Network Filesystems)
- **Local Storage Only**: The SQLite database (`.sqlite`, `.sqlite-wal`, `.sqlite-shm`) must reside on directly attached, high-performance local block storage (such as NVMe SSDs or dedicated cloud block storage like AWS EBS or GCP Persistent Disk mounted locally with standard journaling filesystems like ext4, XFS, or NTFS).
- **Network Filesystems Strictly Prohibited**: Network-mounted filesystems—including **NFS, SMB/CIFS, AWS EFS, Azure Files, and GlusterFS**—are strictly unsupported. Network storage protocols frequently implement non-compliant or high-latency POSIX advisory byte-range file locking and lack coherent shared memory across nodes, creating severe hazards of database corruption, deadlock, and silent lost updates under multi-process concurrency.

### 1.2 Core SDK: Single-Host Operational Boundary (No Multi-Host Clustering)
- **Single-Host Concurrency**: Concurrency governance, write transaction serialization (`BEGIN IMMEDIATE;`), and contention retry backoff are designed exclusively for multiple worker processes running on the **same operating system host** sharing a common local database file.
- **No Multi-Host Clustering**: Web3User does **not** implement distributed consensus (such as Raft or Paxos) across independent network nodes. Deploying multiple hosts where each host connects to an independent local SQLite database creates disjoint replay state: an authorization consumed on Host A cannot be tracked by Host B, permitting duplicate transaction approvals.
- **Relayer Routing**: When scaling relayers across multiple worker hosts, architecture designs must ensure that requests for a given authorization identity or policy are pinned to a single authoritative engine instance, or rely on downstream on-chain nonces for network-wide deduplication.

---

## 2. Backup Consistency & Snapshot Procedures

### 2.1 Core SDK (SQLite): The Inconsistent Backup Hazard
Taking a cold copy of `web3user.sqlite` while worker processes are actively writing or without flushing WAL frames will result in an inconsistent or incomplete backup:
- Transactions committed in the `-wal` file may be omitted from the backup copy.
- Copying `.sqlite` and `.sqlite-wal` at different instants while concurrent writes occur can create mismatched log frames, causing database corruption (`SQLITE_CORRUPT`) upon restore.

### 2.2 Recommended Backup Procedures

#### Procedure A: Coordinated Truncate Checkpoint (Online Backup)
1. Invoke the engine's storage checkpoint API in `TRUNCATE` mode during a low-traffic maintenance window:
   ```typescript
   const result = engine.storage.checkpoint("TRUNCATE");
   if (result.busy || result.logFrames !== 0 || result.checkpointedFrames !== 0) {
     throw new Error(
       `Checkpoint incomplete (busy=${result.busy}, logFrames=${result.logFrames}, checkpointedFrames=${result.checkpointedFrames}); do not copy primary .sqlite file.`
     );
   }
   ```
2. **Safety Requirement:** A `busy` checkpoint does **not** establish that the `-wal` file is empty. Operators **must not** copy only the primary `.sqlite` file while uncheckpointed WAL frames remain. If `result.busy` is `true` or `logFrames !== 0`, stop, wait for active readers/writers to clear and retry `checkpoint("TRUNCATE")`, or use Procedure B or Procedure C.
3. Only after verifying `result.busy === false`, `result.logFrames === 0`, and `result.checkpointedFrames === 0`, capture the primary `.sqlite` file.

#### Procedure B: Clean Cold Backup (Process Stopped)
1. Gracefully terminate all worker processes accessing the database (`engine.close()`).
2. Verify that SQLite automatically merged and removed the `-wal` and `-shm` files.
3. Archive the `.sqlite` file using filesystem snapshot tools.

#### Procedure C: SQLite Online Backup API / `VACUUM INTO`
Utilize SQLite's `VACUUM INTO` SQL command:
```sql
VACUUM INTO '/path/to/backup/web3user-backup.sqlite';
```
This produces a consistent, single-file snapshot of the database. **Concurrency Limitation:** `VACUUM INTO` is subject to SQLite locking and transaction semantics—concurrent write transactions can cause it to block or fail with `SQLITE_BUSY` depending on `busy_timeout`. Run it during a low-write window or handle retries cleanly.

### 2.3 Witness Snapshot & Compaction Operations (`BLK-07`, `BLK-12`)
- **`STAGED` Duplicate-Index Behavior (`F-STEP5-02`):** `SnapshotManager.createAndPublishSnapshot()` enforces `(cluster_id, epoch_id, snapshot_index)` uniqueness. If a worker crashes after inserting a `STAGED` row and a retry targets the exact same index before cleanup, PostgreSQL rejects the insert deterministically with `witness_snapshots_pkey` (`23505`). Subsequent indices succeed normally, and `cleanupSnapshots()` purges expired `STAGED` rows once `cleanupGracePeriodSeconds` (default `3600s`) elapses.
- **Cleanup Eligibility vs. Execution (`F-STEP5-04`):** `cleanupSnapshots()` transitions eligible rows (`DELETING`, expired `STAGED`, or superseded `COMMITTED` rows beyond `retainCount` and not referenced by `witness_raft_state.last_snapshot_hash`) to `DELETING` before calling `storage.delete()`. Non-`ENOENT` storage deletion failures propagate and leave the row in `DELETING` so subsequent cleanup runs retry idempotently. Operators can inspect stuck/pending rows directly:
  ```sql
  SELECT snapshot_id, cluster_id, epoch_id, snapshot_index, status, created_at_seconds
  FROM witness_snapshots
  WHERE status IN ('STAGED', 'DELETING')
  ORDER BY created_at_seconds ASC;
  ```
- **Cleanup Grace Period vs. Compaction Cycle (`F-STEP6-01`):** `cleanupSnapshots()` does not acquire the `etcd` compaction advisory lock; safety relies on `witness_raft_state.last_snapshot_hash` protection, `INV-COMP-01`, and the `STAGED`/`COMMITTED` grace period. Operators must keep `cleanupGracePeriodSeconds` (`3600s` default) greater than or equal to the maximum compaction cycle duration.
- **`compactedRevision` Restart Reconciliation (`F-STEP6-02`):** `Etcd3CompactionClient.getStatus()` queries `maintenance.status()` and leaves `compactedRevision` undefined, so `CompactionCoordinator.currentCompactedRevision` starts `null` after process restart until either a compaction succeeds or `etcd` returns `ALREADY_COMPACTED` and reconciles `lastSuccessfulCompactionRevision` idempotently.
- **Snapshot Integrity & Symlink Containment (`F-STEP5-01`, `F-STEP5-03`):** `verifyAndDeserializeSnapshot()` validates `epochState` (`"INITIAL" | "ACTIVE" | "QUARANTINED" | "TERMINATED"`), `Number.isSafeInteger(epochHeight) && epochHeight >= 0`, `byteSize`, `snapshotHash`, and canonical `integrityHash`. `loadAndVerifyStrict()` rejects non-`COMMITTED` rows (`SNAPSHOT_NOT_COMMITTED`). `PosixSnapshotStorageBackend.resolveSafePath()` enforces lexical and `fs.realpathSync()` symlink containment inside `rootDir` (`PATH_TRAVERSAL_REJECTED`).
- **Cloud Object Storage (`BLK-07`):** `S3SnapshotStorageBackend` (`AwsS3ObjectStorageAdapter`) and `GcsSnapshotStorageBackend` pass mocked/in-memory tests (**VERIFIED LOCALLY**); live AWS S3 (`test/witness/aws-s3-adapter.real.test.ts`, 6 skipped tests) and live GCP GCS bucket execution remain **NOT YET VERIFIED** (**PRODUCTION BLOCKER**).

### 2.4 PostgreSQL Witness Operations (`BLK-06`)
- **Physical Backup & WAL PITR:** Physical `pg_basebackup` + WAL PITR restore passed on local PostgreSQL 16.15 (**VERIFIED LOCALLY**, Stage 5I.49B). Automated off-host scheduled backups and production PITR pipelines are **NOT YET VERIFIED** (**PRODUCTION BLOCKER**).
- **Database Outage & Readiness Behavior:** Witness `/readyz` executes a bounded database health check (`WITNESS_HEALTH_CHECK_TIMEOUT_MS`, default `1500ms`) and returns HTTP `503` (`databaseAvailable: false`) during PostgreSQL outages while `/healthz` remains HTTP `200` (**VERIFIED LOCALLY** in Docker Compose Stage 5I.62/5I.67 and `kubeadm` Kubernetes Stage 5I.66).
- **Role Separation & TLS:**
  - *Migration / Schema Grants:* `003_d3_consensus_state.sql` includes conditional grants (`IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'web3user_app')`), while `schema.sql` and `005_blk02_revocation_registry.sql` document `web3user_app` grants in comments; the `web3user_app` and `web3user_migrator` roles themselves are **externalized** and are not created by migrations (**DOCUMENTED REQUIREMENT**).
  - *Runtime Credentials:* `src/witness/daemon.ts` connects using the explicit `DATABASE_URL` (or `PG*`) credentials provided at runtime.
  - *Deployed Enforcement:* Least-privilege `web3user_app` / `web3user_migrator` enforcement in a deployed environment, enforced PostgreSQL TLS (`sslmode=verify-full`), and multi-AZ HA failover remain **NOT YET VERIFIED** (**PRODUCTION BLOCKER**).

### 2.5 `etcd` Coordination, Revocation & Compaction Operations (`BLK-02`, `BLK-08`, `BLK-09`)
- **Revocation Freshness (`BLK-02`):** `RevocationFreshnessWorker` (`src/witness/revocation-worker.ts`) uses PostgreSQL `REPEATABLE READ READ ONLY` polling (5s fallback) as the authoritative source, optionally accelerated by `etcd` watch with epoch-fenced reattachment (**VERIFIED LOCALLY**; production enforcement **NOT YET VERIFIED**).
- **Compaction Safety Gate (`BLK-09`):** `CompactionCoordinator` (`src/witness/compaction-coordinator.ts`) hard-blocks `automaticCompactionEnabled: true` unless `operationalBaselineVerified: true` is explicitly set after a 24-hour Prometheus revision-rate baseline (**VERIFIED LOCALLY**; 24-hour baseline **NOT YET VERIFIED** — **PRODUCTION BLOCKER**).
- **Multi-Node Raft Limitations (`BLK-08`):** A local 3-node `etcd v3.5.18` test harness passes (**VERIFIED LOCALLY**), but production multi-node `etcd` HA, leader failover during live `kv.compact()`, and network partition healing remain **NOT YET VERIFIED** (**PRODUCTION BLOCKER**).

---

## 3. Restoration Risks & Threat Vectors (SEC-10-01)

Restoring an earlier database snapshot rewinds persistent state. Because Web3User relies on persistent SQLite records for replay prevention and cumulative budget enforcement, snapshot restorations introduce specific security risks:

### 3.1 Authorization Replay Hazard
- **Threat Scenario**:
  1. At time $T_0$, authorization `auth_1` is issued (`state = 'issued'`). A database backup is taken.
  2. At time $T_1$, `auth_1` is consumed (`state = 'consumed'`), and the relayer broadcasts the transaction to Ethereum.
  3. At time $T_2$, a system fault occurs. The operator restores the database from the $T_0$ backup.
  4. In the restored database, `auth_1` has reverted to `state = 'issued'`.
  5. If $T_2$ is still within the authorization's validity window ($T_2 < \text{expiresAtSeconds}$) and within the startup forward gap ($T_2 - T_0 \le 3600\text{s}$), a second consumption request for `auth_1` will return `ALLOW`.
- **Impact**: Off-chain replay of previously authorized transactions. If the downstream wallet or contract does not enforce on-chain nonces, the transaction may be executed twice on the blockchain.

### 3.2 Cumulative Budget Rewind Hazard
- **Threat Scenario**:
  1. A policy configures an hourly spending budget of 100 tokens. A backup is taken at $T_0$ with 0 spent.
  2. At $T_1$, transactions totaling 90 tokens are consumed.
  3. At $T_2$, a transaction for 20 tokens is rejected with `DENY` (budget exceeded: $90 + 20 = 110 > 100$).
  4. The database is restored to the $T_0$ backup.
  5. In the restored database, recorded spend is rewound to 0 tokens.
  6. Subsequent transactions up to 100 tokens will be approved within the same UTC hour.
- **Impact**: Cumulative spending limits are bypassed across the incident window, allowing total approved spending to exceed the policy's configured cap.

### 3.3 Clock Drift & Startup Forward Gap Protection
- `ClockGuard` enforces a startup damage-containment threshold (`MAX_STARTUP_FORWARD_GAP_SECONDS = 3600` / 1 hour):
  $$\text{startupGap} = \text{currentWallClockSeconds} - \text{persistedHighWaterSeconds}$$
- If a restored backup was taken more than 1 hour prior to current host wall time, the store will fail closed immediately during initialization:
  ```text
  Error: Store startup rejected: forward clock gap of X seconds exceeds maximum allowed startup threshold (3600s).
  ```
- **Operator Implication**: Restoring long-term backups requires explicit operational handling (overriding `maxStartupForwardGapSeconds`) after verifying clock alignment and completing the safe recovery procedures below.

---

## 4. Safe Disaster Recovery Runbook

### 4.1 Core SDK (SQLite) Safe Recovery Procedure (Single-Host)

When a disaster recovery event requires restoring a Core SDK SQLite database from backup, operators **MUST** follow this sequence to prevent authorization replay and budget overruns:

```mermaid
flowchart TD
    A[Disaster Event / Restore Required] --> B[Restore SQLite Backup File]
    B --> C[Step 1: Emergency Key Revocation / Rotation]
    C --> D[Step 2: Enforce Authorization TTL Drain Period]
    D --> E[Step 3: Verify Host Clock NTP Synchronization]
    E --> F[Step 4: Reconcile On-Chain Broadcast Receipts]
    F --> G[Step 5: Register Fresh Issuer Key & Resume Traffic]
```

### Step 1: Emergency Key Revocation / Rotation *(Supported SDK API — Controlled Incident Procedure)*
1. Immediately upon opening the restored database (before enabling public ingestion), revoke all issuer keys that were active during the gap between the backup timestamp and the current time using the supported SDK API:
   ```typescript
   engine.keys.revoke("active-issuer-key-id");
   ```
2. **Security Guarantee:** Because `consumeSignedTransactionAuthorizationV3` strictly checks `keyRow.status !== 'revoked'`, revoking the issuer key permanently invalidates **all** authorizations signed by that key. Any restored `issued` authorization presented by an attacker will immediately fail closed with `"Issuer key has been revoked."`.

### Step 2: Enforce Authorization TTL Drain Period
1. Maintain authorization endpoints in maintenance mode for at least the maximum configured authorization TTL (default: 300 seconds / 5 minutes).
2. **Security Guarantee:** All unexpired authorizations issued prior to the incident will naturally cross their signed `expiresAtSeconds` threshold. Once expired, consumption is permanently rejected regardless of database state.

### Step 3: Verify Host Clock NTP Synchronization
1. Verify that the host operating system is actively synchronized via NTP:
   ```bash
   chronyc tracking   # or: timedatectl status
   ```
2. Ensure clock offset is within acceptable bounds (< 100ms) before restarting application workers.

### Step 4: Reconcile On-Chain Broadcast Receipts *(Independent Evidence Required)*
1. Query downstream Ethereum RPC nodes or block explorer APIs for transactions broadcast by relayers during the incident window and retain independent reconciliation evidence before considering traffic resumption.
2. Identify which authorizations were executed on-chain and compute real on-chain expenditures.
3. **Budget-Reconciliation Hard-Stop Condition:** Reconciling on-chain broadcast receipts does **not** automatically restore or reconcile SDK cumulative budget accumulators, and on-chain receipt reconciliation alone is **insufficient evidence** that budget state is safe. Do **not** resume traffic merely because issuer-key revocation/rotation or on-chain receipt reconciliation has completed.
4. **Prohibition on Ad-Hoc Manual DB Edits:** The Core SDK does **not** expose a supported API for retroactively mutating consumed authorization rows or historical cumulative budget accumulators after a restore. Manual database edits remain **prohibited** as an ad-hoc recovery technique. Manual intervention is permissible **only** under an explicit, exceptional change-control process using a separately reviewed and tested recovery script.
5. **Fail-Closed Halt:** If budget state cannot be reconciled through a reviewed, tested, supported recovery mechanism (or if no approved recovery mechanism exists for the affected budget state), **traffic must remain halted** until a safe recovery path is established.

### Step 5: Generate & Register Fresh Issuer Key, Then Resume Traffic *(Supported SDK APIs — Controlled Incident Procedure)*
1. Only after Steps 1–4—including the Step 4 budget-reconciliation hard-stop—are verified complete, generate key material via `engine.keys.generate()` and separately persist/activate it via `engine.keys.register(...)`:
   - `engine.keys.generate()` generates an in-memory Ed25519 `{ publicKey, privateKey }` keypair **only**; it does **not** assign a `keyId`, persist to SQLite, register with the key store, or activate the key for signing.
   - `engine.keys.register(metadata)` persists the public key and activates it (`status: "active"`) in the key store (`this.store.getKeyStore().registerKey(metadata)`).
   ```typescript
   const { publicKey, privateKey } = engine.keys.generate();
   engine.keys.register({
     keyId: "recovery-issuer-key-id",
     publicKey,
     status: "active",
     validFromSeconds: currentNowSeconds,
     expiresAtSeconds: currentNowSeconds + 86_400, // or policy-appropriate window
   });
   // Pass { keyId: "recovery-issuer-key-id", privateKey } as `signer` to `engine.issue(...)`.
   ```
2. Re-enable relayer traffic only after all preceding recovery gates are satisfied.

### 4.2 Cross-Store Witness Disaster Recovery Framework (`BLK-05`)

> [!WARNING]
> **Status: NOT YET VALIDATED END-TO-END (`PRODUCTION BLOCKER`).**
> Independently restoring SQLite, PostgreSQL, `etcd`, and snapshot object storage does **not** guarantee a consistent system. Furthermore, **the repository does not yet implement a deterministic, automated cross-store reconciliation tool/API** across PostgreSQL, `etcd`, and SQLite—this remains an unresolved `PRODUCTION BLOCKER` (`BLK-05`). This framework remains unvalidated until **two consecutive repeatable staging DR drills** pass with measured RPO/RTO and zero monotonicity violations.

Proposed recovery ordering (**DOCUMENTED REQUIREMENT** — *controlled incident procedure requiring explicit authorization and change window*):
1. **Halt Ingestion & Fence Witness Traffic:** Stop Witness gRPC listeners / scale Witness deployment to `0` so no stale leases or outbox entries can be committed during restore.
2. **Select & Restore Authoritative PostgreSQL Recovery Point (`BLK-06`):** Recover PostgreSQL via `pg_basebackup` + WAL PITR to a selected recovery target timestamp/LSN; verify `witness_epochs`, `witness_raft_state`, and `witness_snapshots` tables are intact.
3. **Match & Verify Snapshot Objects (`BLK-07`):** Ensure snapshot objects referenced by `witness_snapshots` (`status = 'COMMITTED'`) exist in POSIX/S3/GCS storage and pass `SnapshotManager.loadAndVerifyStrict()` / `verifyAndDeserializeSnapshot()` (`snapshot_id`, `cluster_id`, `epoch_id`, `byteSize`, `snapshotHash`, `integrityHash`).
4. **Restore / Re-align `etcd` Revision State (`BLK-08`):** Inspect `witness_raft_state` and `witness_snapshots` (`last_applied_etcd_revision`, `last_applied_sub_index`) for the restored PostgreSQL point, and restore/align `etcd` so `etcd` does not lag behind or diverge from committed PostgreSQL epoch state. Confirm `CompactionCoordinator` reconciles `compactedRevision` cleanly (`ALREADY_COMPACTED` / `getStatus()`). *(Unresolved gap: deterministic automated cross-store alignment is not yet implemented.)*
5. **Reconcile Core SDK SQLite Clients:** Apply §4.1 (revoke affected issuer keys, drain TTLs, verify NTP, obtain independent on-chain receipt reconciliation).
6. **Post-Restore Readiness & RPC Validation (Required Before Traffic Resumes):** Start Witness daemon (`npm start` / Kubernetes Deployment), verify `GET /readyz` returns HTTP `200` with **all** readiness flags healthy (`startupReconciliationComplete: true`, `databaseAvailable: true`, `revocationReady: true`, `shuttingDown: false`, `admissionAccepting: true`), and execute a smoke `GetSyncStatus` gRPC check before re-enabling client traffic.

---

## 5. Fundamental Limitation: The External Monotonicity Requirement

> [!IMPORTANT]
> **Defending Against Whole-System Rollback Requires External Monotonicity**
> An embedded local database (such as SQLite) running on a single host **cannot** theoretically detect or prevent rollback of its own underlying storage volume if the entire disk image or virtual machine snapshot is rewound by an operator or infrastructure provider.
>
> If absolute protection against local snapshot rollback is mandatory in your threat model, the authorization system **must** be coupled with an **external, durable monotonic sequence source**:
> - **On-Chain EVM Nonces**: The Ethereum blockchain enforces monotonic account nonces. Even if an off-chain authorization engine is rewound to an earlier state, an EVM transaction signed with a previously mined nonce will be rejected by blockchain consensus.
> - **External Epoch / Monotonic Counter Service**: A distributed consensus cluster (e.g. Raft, Apache ZooKeeper, Google Cloud Spanner) or hardware security module (HSM) with monotonic hardware counters can act as an external sequence witness that cannot be rewound by local disk snapshot restores.

Web3User Permission Lab is an off-chain decision engine prototype and does not provide built-in distributed consensus. Production integrations must rely on downstream blockchain nonces or external consensus witnesses to achieve whole-system rollback resilience.


---

## 6. Cloud KMS Witness Operations & Key Lifecycle Runbooks

### 6.1 AWS KMS Manual Key Resource Rotation Runbook
AWS KMS does **not** support automatic or on-demand rotation for asymmetric keys. Rotation is performed via manual resource provisioning:

#### Step 1: Provision New Key Resource
```bash
aws kms create-key \
  --key-spec ECC_NIST_EDWARDS25519 \
  --key-usage SIGN_VERIFY \
  --description "Web3User Monotonic Witness Production Signing Key (Key Resource B)"
```
Note the newly generated Key ARN (`arn:aws:kms:<region>:<account>:key/<new-key-id>`).

#### Step 2: Extract Public Key & SHA-256 Fingerprint
```bash
aws kms get-public-key --key-id <new-key-arn> --output text --query PublicKey | base64 -d > new_pub.der

# Extract canonical SHA-256 fingerprint via self-contained Node.js command:
# (Hashes strictly the 32-byte raw public key point der[12..44] per canonical definition):
node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const der = fs.readFileSync("new_pub.der");
const prefix = Buffer.from("302a300506032b6570032100", "hex");
if (der.length !== 44 || !der.subarray(0, 12).equals(prefix)) throw new Error("Invalid Ed25519 SPKI DER");
const keyObj = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
if (keyObj.asymmetricKeyType !== "ed25519") throw new Error("Not ed25519");
console.log(crypto.createHash("sha256").update(der.subarray(12, 44)).digest("hex").toLowerCase());
'
```

#### Step 3: Verifier Trust-Anchor Configuration
`Web3UserEngine` receives the **actual public key** (`string` PEM or Node.js `KeyObject`) via `options.witnessPublicKey` at instantiation. A SHA-256 fingerprint is **not** a supported substitute for this public-key parameter (passing a fingerprint string causes `parseEd25519PublicKey` to throw `ValidationError`).

Because `Web3UserEngine` accepts only a **single public key** at instantiation and does **not** support multiple concurrent trust anchors or runtime registry updates, operators cannot configure a single engine instance with a multi-key set. Instead, operators must utilize one of the two supported operational approaches:
- **Separate Web3UserEngine Instances:** Deploy newly provisioned `Web3UserEngine` instances configured with the actual new public key (`pubNew`, e.g. from `new_pub.der` / PEM, with fingerprint $F_{\text{new}}$ recorded as audit metadata) for processing newly issued transactions, while retaining separate existing engine instances configured with the actual old public key (`pubOld`) for any operational contexts requiring historical key validation; or
- **Standalone Historical Receipt Verification:** Utilize the existing standalone cryptographic verification function `verifyWitnessReceipt(pubOld, receipt)` (`src/monotonic-witness.ts:272`) with the actual retained public key to verify historical receipts offline without involving an active engine instance.

#### Step 4: Reconfigure Witness Daemon
Update witness environment configuration:
```bash
WITNESS_AWS_KEY_ID="<new-key-arn>"
WITNESS_EXPECTED_KEY_FINGERPRINT="<new-fingerprint>"
```

#### Step 5: Rolling Restart & Validation
Restart witness daemon instances. Sockets bind only after successful key probe against the new Key ARN.

#### Step 6: Old Key Retirement Policy *(Irreversible — Controlled Change-Window Procedure)*
> [!CAUTION]
> Disabling or scheduling deletion of a cloud KMS key is a high-impact, potentially irreversible operation. Execute only under an approved change window after verifying zero active instances depend on the key.
- Once all in-flight tickets signed by the old key have drained, disable signing on the old key resource to prevent further use:
  ```bash
  aws kms disable-key --key-id <old-key-arn>
  ```
- Retain the old KMS key resource in `Disabled` state or schedule deletion. Note that the AWS KMS key deletion waiting period (`--pending-window-in-days`) is configurable from 7 to 30 days, with 30 days being the AWS default if omitted. This operational runbook explicitly chooses and enforces **30 days** as its operational policy to provide a maximum recovery buffer against accidental deletion before permanent cryptographic erasure:
  ```bash
  aws kms schedule-key-deletion --key-id <old-key-arn> --pending-window-in-days 30
  ```

---

### 6.2 Google Cloud KMS CryptoKeyVersion Lifecycle Runbook
Google Cloud KMS manages key versions hierarchically under a `CryptoKey`:

#### Step 1: Create New Key Version
```bash
gcloud kms keys versions create \
  --location <location> \
  --keyring <keyring-name> \
  --key <key-name>
```
Cloud KMS assigns version number $N+1$ (e.g. `.../cryptoKeyVersions/2`).

#### Step 2: Extract Public Key & Fingerprint
```bash
gcloud kms keys versions get-public-key 2 \
  --location <location> \
  --keyring <keyring-name> \
  --key <key-name> \
  --output-file new_pub.pem

# Extract canonical SHA-256 fingerprint via self-contained Node.js command:
# (Hashes strictly the 32-byte raw public key point der[12..44] per canonical definition):
node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const pem = fs.readFileSync("new_pub.pem", "utf8");
const keyObj = crypto.createPublicKey(pem);
if (keyObj.asymmetricKeyType !== "ed25519") throw new Error("Not ed25519");
const spkiDer = keyObj.export({ type: "spki", format: "der" });
const prefix = Buffer.from("302a300506032b6570032100", "hex");
if (spkiDer.length !== 44 || !spkiDer.subarray(0, 12).equals(prefix)) throw new Error("Invalid Ed25519 SPKI DER");
console.log(crypto.createHash("sha256").update(spkiDer.subarray(12, 44)).digest("hex").toLowerCase());
'
```

#### Step 3: Verifier Trust-Anchor Configuration
As documented in §6.1, `Web3UserEngine` accepts a single public key and does not support runtime multi-key trust anchors. Deploy separate `Web3UserEngine` instances configured with `pubNew` for new traffic, and rely on standalone `verifyWitnessReceipt(pubOld, receipt)` for offline historical receipt verification.

#### Step 4: Reconfigure Witness Daemon
Update witness environment configuration:
```bash
WITNESS_GCP_KEY_VERSION_NAME="projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/2"
WITNESS_EXPECTED_KEY_FINGERPRINT="<new-fingerprint>"
```

#### Step 5: Rolling Restart
Restart witness daemon instances. Service verifies `ENABLED` state, fetches public key, validates CRC32C, and confirms fingerprint match before listener binding.

#### Step 6: Old Key Version Deprecation & Scheduled Destruction *(Irreversible — Controlled Change-Window Procedure)*
> [!CAUTION]
> Disabling or scheduling destruction of a `CryptoKeyVersion` prevents future signing and becomes irreversible after the destruction window. Execute only under an approved change window.
- Disable old version:
  ```bash
  gcloud kms keys versions disable 1 \
    --location <location> \
    --keyring <keyring-name> \
    --key <key-name>
  ```
- Schedule version destruction (Cloud KMS enforces a 24-hour to 30-day scheduled destruction window, defaulting to 30 days):
  ```bash
  gcloud kms keys versions destroy 1 \
    --location <location> \
    --keyring <keyring-name> \
    --key <key-name>
  ```

---

### 6.3 Reusable Multi-Format SPKI Fingerprint Extraction Helper & OpenSSL Parsing

#### Reusable Node.js Helper Function
```javascript
import { createPublicKey, createHash } from "node:crypto";

const CANONICAL_ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * Extracts the canonical lowercase 64-character SHA-256 fingerprint from an Ed25519 public key.
 * Canonical Fingerprint Definition: SHA-256(raw 32-byte Ed25519 public-key point), lowercase hex.
 * Explicitly validates canonical RFC 8410 ASN.1 DER structure and OID prior to cryptographic instantiation.
 *
 * @param {string | Buffer} input - Public key in PEM format or 44-byte DER SPKI format
 * @param {"pem" | "der" | "auto"} [format="auto"] - Expected encoding format
 * @returns {string} Lowercase 64-character hex SHA-256 fingerprint of the 32-byte raw public key
 */
export function extractEd25519Fingerprint(input, format = "auto") {
  let keyObj;
  let spkiDer;

  const isDer =
    format === "der" ||
    (format === "auto" && Buffer.isBuffer(input) && !input.toString("utf8").includes("-----BEGIN"));

  if (isDer) {
    if (!Buffer.isBuffer(input)) {
      throw new Error("DER format requires a Buffer input");
    }
    // 1. Strict buffer-level length validation (no smuggled or truncated bytes)
    if (input.length !== 44) {
      throw new Error(`Invalid Ed25519 SPKI DER buffer length: expected exactly 44 bytes, got ${input.length}`);
    }
    // 2. Strict OID and bitstring prefix check (RFC 8410: 1.3.101.112 + 33-byte bitstring)
    if (!input.subarray(0, 12).equals(CANONICAL_ED25519_SPKI_PREFIX)) {
      throw new Error("Invalid Ed25519 SPKI structure: AlgorithmIdentifier OID mismatch (expected 1.3.101.112)");
    }
    // 3. Cryptographic instantiation with explicit DER SPKI options
    keyObj = createPublicKey({
      key: input,
      format: "der",
      type: "spki",
    });
    spkiDer = input;
  } else {
    // PEM format branch
    keyObj = createPublicKey(input);
    spkiDer = keyObj.export({ type: "spki", format: "der" });
    if (spkiDer.length !== 44 || !spkiDer.subarray(0, 12).equals(CANONICAL_ED25519_SPKI_PREFIX)) {
      throw new Error("Exported PEM key does not match canonical Ed25519 SPKI DER structure");
    }
  }

  // 4. Validate parsed cryptographic key type
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(`Invalid key type: expected ed25519, got ${keyObj.asymmetricKeyType}`);
  }

  // 5. Extract strictly the trailing 32 raw public key bytes and hash
  const rawKey = spkiDer.subarray(12, 44);
  return createHash("sha256").update(rawKey).digest("hex").toLowerCase();
}
```

#### OpenSSL ASN.1 Parsing Command for Independent Human Audit
```bash
openssl asn1parse -inform DER -in new_pub.der
```
Expected output:
```text
 0:d=0  hl=2 l=  42 cons: SEQUENCE
 2:d=1  hl=2 l=   5 cons:  SEQUENCE
 4:d=2  hl=2 l=   3 prim:   OBJECT            :ED25519
 9:d=1  hl=2 l=  33 prim:  BIT STRING
```

---

### 6.4 Key Rotation, Deprecation & Archival Public-Key Retention Protocol

#### The Mathematical One-Way Hash Limitation
The canonical fingerprint is defined as the SHA-256 hash of the raw 32-byte public-key point ($H(Q_{\text{raw}})$ where $Q_{\text{raw}} = \text{SPKI}[12..44]$). Because a cryptographic hash cannot be inverted to recover the elliptic-curve point $Q$, **a SHA-256 fingerprint alone CANNOT verify an Ed25519 signature and MUST NOT be treated as sufficient material for historical signature verification.**

#### Mandatory Recoverable Public-Key Retention
Operators **MUST** retain the actual public-key material in a fully recoverable form:
- Valid RFC 8410 SubjectPublicKeyInfo PEM string (`-----BEGIN PUBLIC KEY-----...\n-----END PUBLIC KEY-----`); or
- Canonical 44-byte SubjectPublicKeyInfo DER byte buffer (`302a300506032b6570032100` prefix + 32-byte raw key); or
- The raw 32-byte Ed25519 public-key point ($Q_{\text{raw}}$).

#### Archival Raw 32-Byte Key Conversion Protocol
The existing verification API `verifyWitnessReceipt(publicKey, receipt)` (`src/monotonic-witness.ts:272`) accepts a Node.js `KeyObject` or a PEM string. If an operator archives the raw 32-byte public-key point ($Q_{\text{raw}}$), it is converted into an accepted verification input as follows:
1. Prepend the canonical 12-byte RFC 8410 ASN.1 prefix (`302a300506032b6570032100` hex) to form the canonical 44-byte SPKI DER buffer:
   ```javascript
   const CANONICAL_ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
   const spkiDer = Buffer.concat([CANONICAL_ED25519_SPKI_PREFIX, rawKeyBytes]);
   ```
2. Instantiate a Node.js `KeyObject`:
   ```javascript
   const keyObj = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
   ```
3. Pass `keyObj` to `verifyWitnessReceipt(keyObj, receipt)` or configure `Web3UserEngine({ witnessPublicKey: keyObj })`.

**Preservation Guarantee:** This conversion is an exact, bijective structural wrapping reconstructing RFC 8410 §3. It preserves the exact original public key bit-for-bit, does not alter verification outcomes, and produces the exact same canonical fingerprint ($\text{SHA-256}(Q_{\text{raw}})$).

#### Role of the Fingerprint
The SHA-256 fingerprint is retained strictly as **supplementary identity, indexing, and audit metadata** (e.g. for key matching, configuration verification, and logging), not as the verification key itself.

#### Retention Lifespan
The retention duration for historical public-key material must strictly track the operational, legal, and compliance lifespan of the witness receipts themselves (e.g., 7–10+ years for financial records, audit logs, and dispute resolution).

#### Decoupling Cloud Private-Key Lifecycle from Public Trust Material
Remote cloud KMS lifecycle actions (such as disabling an AWS KMS key resource, scheduling AWS key deletion, or disabling/destroying a GCP `CryptoKeyVersion`) terminate the remote provider's ability to create *new* signatures. They have **zero cryptographic impact** on the offline verification of past receipts. Destroying remote private keys prevents future unauthorized signing; deleting local public-key material permanently destroys the ability to verify historical receipts.

---

### 6.5 Offline vs. Online Boundary Limitations

```
┌────────────────────────────────────────────────────────────────────────────────┐
│                           OFFLINE HERMETIC BOUNDARY                            │
├─────────────────────────────────────────────────┬──────────────────────────────┤
│               PROVABLE OFFLINE                  │      CANNOT PROVE OFFLINE    │
├─────────────────────────────────────────────────┼──────────────────────────────┤
│ 1. Full ASN.1 SPKI parsing & OID validation     │ 1. Real-time IAM revocation  │
│ 2. Unsigned 32-bit CRC32C descriptor checks     │    state in AWS/GCP IAM.     │
│ 3. Lowercase 64-char SHA-256 Fingerprint Match  │ 2. KMS key deletion schedule │
│ 4. PureEd25519 Pre-Commit Signature Match       │    state changes in cloud.   │
│ 5. Mapping simulated provider error codes       │ 3. Physical HSM hardware     │
│    (DisabledException, FAILED_PRECONDITION)     │    fault isolation.          │
│ 6. Listener socket non-binding on init failure  │ 4. Cloud API latency spikes. │
│ 7. Cross-database crash recovery idempotency    │ 5. Cloud billing / quotas.   │
└─────────────────────────────────────────────────┴──────────────────────────────┘
```

#### Least-Privilege IAM Specifications
- **AWS KMS Policy:**
  ```json
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "Web3UserWitnessSigningOnly",
        "Effect": "Allow",
        "Action": [
          "kms:GetPublicKey",
          "kms:Sign"
        ],
        "Resource": "arn:aws:kms:<REGION>:<ACCOUNT>:key/<KEY_ID>"
      }
    ]
  }
  ```
- **GCP Cloud KMS Custom IAM Role:**
  - `cloudkms.cryptoKeyVersions.get` (initialization metadata check for state, protection level, and algorithm)
  - `cloudkms.cryptoKeyVersions.viewPublicKey` (initialization probe and fingerprint verification)
  - `cloudkms.cryptoKeyVersions.useToSign` (receipt signing)

---

### 6.6 Cloud KMS Environment Policy & Opt-In Live Sandbox Validation

#### GCP Protection Level Policy
- **Production (`NODE_ENV=production`):** Only **HSM**-backed GCP Cloud KMS keys (`protectionLevel: "HSM"` / `2`) are accepted. `SOFTWARE`, `EXTERNAL`, `EXTERNAL_VPC`, and unknown protection levels are rejected. Attempting to set `WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX=true` (or `allowSoftwareInSandbox: true` in code) in production fails closed immediately with `KmsConfigurationError`.
- **Non-Production Sandbox (`NODE_ENV !== "production"`):** `HSM` is accepted by default and `SOFTWARE` is rejected by default. `SOFTWARE` keys are permitted **only** when `WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX=true` (exact string `"true"`).

#### AWS FIPS Endpoint Configuration
- `AwsKmsWitnessSigner` defaults `useFipsEndpoint` to `true` when `NODE_ENV=production`, targeting `https://kms-fips.<region>.amazonaws.com`.
- In AWS regions that do not publish a KMS FIPS endpoint (or during non-FIPS sandbox testing), set `WITNESS_AWS_USE_FIPS=false` explicitly.
- The canonical environment variable for the AWS KMS key is `WITNESS_AWS_KEY_ID` (never `WITNESS_AWS_KMS_KEY_ID`).

#### Opt-In Live Sandbox Validation (`test/witness/cloud-kms-live.real.test.ts`)
Live AWS/GCP KMS tests are **skipped by default** in all CI and local test runs. To run them against isolated, pre-provisioned sandbox keys:
1. Ensure `NODE_ENV` is **not** `production` (live sandbox tests fail closed if `NODE_ENV=production` or `NODE_ENV` is unset).
2. Set `WEB3USER_KMS_LIVE_TEST=1` and provider-specific confirmation and fingerprint variables (never shared across providers):
   - **AWS:** `WITNESS_AWS_KEY_ID`, `WITNESS_AWS_SANDBOX_CONFIRM` (must match `WITNESS_AWS_KEY_ID`), `WITNESS_AWS_REGION`, and `WITNESS_AWS_EXPECTED_KEY_FINGERPRINT`.
   - **GCP:** `WITNESS_GCP_KEY_VERSION_NAME`, `WITNESS_GCP_SANDBOX_CONFIRM` (must match `WITNESS_GCP_KEY_VERSION_NAME`), `WITNESS_GCP_EXPECTED_KEY_FINGERPRINT`, and `WITNESS_GCP_ALLOW_SOFTWARE_IN_SANDBOX=true` (only if testing a GCP `SOFTWARE` sandbox key).
   Resource identifiers containing production-like markers (`prod`, `production`) or lacking a `sandbox`/`staging`/`dev`/`test` marker are rejected.
3. Provide scoped sandbox credentials.
4. The live harness never creates, rotates, or deletes keys, never modifies IAM policies, and cleans up signer/client instances in `finally` blocks.

### 6.7 Key Custody & Verification Status Summary (`BLK-03`, `BLK-04`)

| Signer / Custody Mode | Current Evidence | Production Suitability |
|---|---|---|
| `LocalEd25519WitnessSigner` | **VERIFIED LOCALLY** (unit, `SIGKILL`, Docker/K8s tests) | **Non-prod / capped beta only** (in-memory key; requires persistent host secret & explicit tester disclosure). |
| **AWS KMS (`ECC_NIST_EDWARDS25519`)** | **VERIFIED IN SANDBOX** (Stage 5I.63, `ap-south-1`, SSO admin role) | Requires dedicated least-privilege IAM role (§6.5) before production (**NOT YET VERIFIED**). |
| **GCP Cloud KMS (`EC_SIGN_ED25519`)** | **VERIFIED IN SANDBOX** (Stage 5I.64, `SOFTWARE` key, `roles/owner`) | Production requires **`HSM`** protection level (§6.6) + scoped `roles/cloudkms.signerVerifier` (**NOT YET VERIFIED**). |
| **Air-Gapped Backup Key Ceremony (`BLK-04`)** | **NOT YET VERIFIED** (**PRODUCTION BLOCKER**) | Mandatory offline key generation, dual custody, and physical Safes A/B provisioning before unrestricted production. |

*(Sandbox signing success proves cryptographic and adapter compatibility only; it is **not** production key-custody or least-privilege IAM approval.)*

---

## 7. Monitoring, Readiness Probes & Incident Response (`BLK-09`)

### 7.1 Verified Endpoints & Alerting Stack
- **HTTP Health & Metrics (`WITNESS_HEALTH_PORT`, opt-in; default `undefined`):**
  - `GET /healthz`: Process liveness (`200 {"alive":true,"status":"ok"}`); independent of PostgreSQL availability (**VERIFIED LOCALLY**).
  - `GET /readyz`: Bounded readiness (`WITNESS_HEALTH_CHECK_TIMEOUT_MS=1500`); checks `startupReconciliationComplete`, `!shuttingDown`, `admissionAccepting`, `databaseAvailable`, and `revocationReady` (**VERIFIED LOCALLY**).
  - `GET /metrics`: Prometheus text exposition (`web3user_witness_alive`, `web3user_witness_ready`, `web3user_witness_shutting_down`, etc.) (**VERIFIED LOCALLY**).
- **External Alert Delivery (Stage 5I.65):** Prometheus + Alertmanager `v0.28.1` verified firing and resolved alert delivery to Discord `#web3user-sandbox-alerts` (**VERIFIED IN SANDBOX**).
- **Kubernetes Probes (Stage 5I.66):** Verified on single-node `kubeadm` (`v1.36.1`) with `LocalEd25519WitnessSigner` and `WITNESS_ALLOW_INSECURE_GRPC=true`: startup (`/readyz`), liveness (`/healthz`), readiness (`/readyz` `503` on PG outage / `200` on recovery with `0` restarts), and graceful `SIGTERM` (`6.58s` < `terminationGracePeriodSeconds: 30`) (**VERIFIED LOCALLY**). *Note: This does **not** verify in-cluster mTLS + Cloud KMS integration.*
- **24-Hour Operational Baseline (`BLK-09`):** Continuous 24-hour staging/production Prometheus soak is **NOT YET VERIFIED** (**PRODUCTION BLOCKER**).

### 7.2 Operator Incident Response Procedures (**DOCUMENTED REQUIREMENT** — *Controlled Incident Procedures*)
> [!NOTE]
> Infrastructure scaling, pod/process termination, manual `etcd` compaction, and DR restores are controlled incident procedures requiring operator authorization.
- **PostgreSQL Outage / `/readyz` Returning `503`:** Confirm `/healthz` stays `200` (do not force-restart Witness pods). Inspect PostgreSQL connectivity/health (`pg_isready`), restore PostgreSQL service, and confirm `/readyz` recovers to `200` (`databaseAvailable: true`). If storage was lost, follow §4.2.
- **Revocation Stale (`revocationReady: false`):** Inspect PostgreSQL connectivity and `witness_revocation_state` table integrity; verify `RevocationFreshnessWorker` polling is not blocked. Traffic remains fail-closed (`UNAVAILABLE (14)`) until synced.
- **Snapshot Cleanup Failure (`status = 'DELETING'`):** Inspect storage backend logs/permissions (S3/GCS/POSIX); fix underlying I/O or IAM issue and re-run `cleanupSnapshots()` (idempotent).
- **`etcd` Revision / Compaction Alerts:** Keep `automaticCompactionEnabled=false` until `operationalBaselineVerified=true`; inspect `etcd` cluster health and revision growth before manual compaction.
- **Alert Delivery Failure:** Check Alertmanager `/metrics` (`alertmanager_notifications_failed_total`) and webhook secret/TLS validity; verify fallback operator escalation channel.

---

## 8. Deployment Readiness Checklists (Beta vs. Unrestricted Production)

### 8.1 Restricted Non-Production Design-Partner Beta (**CONDITIONAL GO** — Stage A Gates Required)
Permitted **only** for testnet / capped non-production workloads after all Stage A gates are closed on a dedicated beta host:
- [ ] Written partner disclosure: *unaudited pre-release*, non-production/testnet only, `LocalEd25519WitnessSigner` (non-HSM) where applicable.
- [ ] Hosted non-production VM (not developer laptop) with `E2=true` (`releaseCommitPreCheckConnBetweenPolls=true`), `E3=false`, `maxAdmissionRetries=0`, and global rate limit `<= 25 RPS` (under E2-only qualified conditions).
- [ ] Per-tenant mTLS client certificates (`WITNESS_ALLOW_INSECURE_GRPC=false`), strict `policyId` isolation, and `BLK-02` revocation freshness worker active.
- [ ] Persistent Ed25519 signing key storage + automated daily `pg_basebackup` / WAL archiving + 1 verified restore drill on the beta VM.
- [ ] 24-hour Prometheus + Alertmanager soak on the beta VM with verified live alert delivery to the operator channel.

### 8.2 Unrestricted Commercial Production (**NO-GO** — Open Blockers)
Unrestricted production remains **NO-GO** until all remaining blockers are closed with auditable evidence:
- [ ] `BLK-03` / `BLK-12`: Least-privilege AWS/GCP KMS IAM roles, GCP `HSM` protection verification, K8s mTLS + Cloud KMS verification, and clean committed `main` release.
- [ ] `BLK-04`: Air-gapped backup key ceremony + dual custody + physical Safes A/B.
- [ ] `BLK-05`: Two repeatable cross-store DR drills (SQLite + PG + `etcd` + snapshots) with measured RPO/RTO.
- [ ] `BLK-06`: Multi-AZ HA PostgreSQL failover, enforced PG TLS, automated WAL PITR, and least-privilege `web3user_app` / `web3user_migrator` verification.
- [ ] `BLK-07`: Live AWS S3 (`6/6`) and (if supported) live GCP GCS snapshot verification.
- [ ] `BLK-08`: Production multi-node `etcd` Raft failover during compaction + partition healing.
- [ ] `BLK-09`: 24-hour HA Prometheus operational baseline (`operationalBaselineVerified: true`).
- [ ] `BLK-10`: Independent external commercial security audit (`0` unresolved Critical/High).
- [ ] `BLK-11`: Public SDK / hosted production API release with `BLK-02` enforced.

---

## 9. Pre-Migration 007 Operator Procedure (BLK-05 Phase 3B-1.1)

Migration `007_blk05_policy_and_accumulators.sql` is strictly fail-closed: it never invents default `cluster_id`, `policy_id`, or `policy_revision` values, never infers governing revisions from `MAX(witness_tickets.policy_revision)` or `max_limit` matching, and never merges or resets balances.

1. **Snapshot Pre-Migration Balances:**
   ```sql
   SELECT COUNT(*) AS row_count,
          COALESCE(SUM(current_amount), 0) AS total_current,
          COALESCE(SUM(held_amount), 0) AS total_held,
          COALESCE(SUM(max_limit), 0) AS total_max_limit
   FROM witness_accumulators;
   ```
2. **Audit Legacy Accumulator Lineage:**
   - Identify any zero-ticket or NULL-policy accumulators:
     ```sql
     SELECT a.window_id, a.window_type, a.window_start, a.current_amount, a.held_amount
     FROM witness_accumulators a
     LEFT JOIN witness_tickets t ON t.window_id = a.window_id
     GROUP BY a.window_id, a.window_type, a.window_start, a.current_amount, a.held_amount
     HAVING COUNT(DISTINCT t.policy_id) FILTER (WHERE t.policy_id IS NOT NULL) <> 1
         OR COUNT(*) FILTER (WHERE t.policy_id IS NULL) > 0;
     ```
   - Identify any accumulators spanning multiple `cluster_id`s via `witness_tickets JOIN witness_raft_state`.
3. **Prepare `witness_policies`:**
   - Pre-create `witness_policies` (`CREATE TABLE IF NOT EXISTS ...` matching Migration `007`) and insert the authoritative active revision (`schemaVersion: 1`, `policyId`, `revision`, `windowLimits`, canonical `policy_hash`) for every `(cluster_id, policy_id)` present in legacy accumulators.
4. **Prepare `witness_accumulator_migration_map` for Unmapped or Ambiguous Rows:**
   - Pre-create `witness_accumulator_migration_map (window_id, cluster_id, policy_id, policy_revision)` and insert explicit operator-verified mappings for every zero-ticket row (including zero-spend rows) and every multi-policy or multi-cluster row flagged in Step 2.
5. **Apply Migration 007 & Verify Post-Migration Balances:**
   - Execute `007_blk05_policy_and_accumulators.sql` inside its transaction.
   - Re-run the Step 1 aggregate query and confirm `row_count`, `total_current`, `total_held`, and `total_max_limit` match pre-migration totals identically, and verify `cluster_id`, `policy_id`, and `policy_revision` are non-null across all rows.
6. **Multi-Policy Runtime Contract:**
   - Single-policy `BLK-02` `pg-only` deployments keep `enableStrictAuthoritativePolicyInPgOnly: false` (default).
   - Multi-policy deployments on Migration 007 databases **must** set `enableStrictAuthoritativePolicyInPgOnly: true`; otherwise `ReserveTicket` fails closed with `MULTI_POLICY_REQUIRES_STRICT_AUTHORITATIVE_POLICY` once a second `policy_id` is encountered.

---

## 10. Fresh Provisioning & Ordered Migration Procedure (`BLK-05` / Gate B Stage 1 + Stage 2A Migration 015)

### 10.1 Fresh Database Provisioning
For a **brand-new empty database or PostgreSQL schema**:
1. Programmatically via `PostgresWitnessStore`:
   - Call `await store.initializeBlk05Schema()` (or `await store.initializeSchema({ blk05Complete: true, requireMigrationHistory: true })`).
   - `startWitnessDaemon` with `consensusMode: "etcd-consensus"` invokes `store.initializeSchema({ blk05Complete: true, allowProvisioningResume: false, requireMigrationHistory: true })` automatically on startup under a schema-scoped PostgreSQL session advisory lock.
   - When `witness_epochs` does not yet exist in `current_schema()`, it executes `schema.sql`, creates `witness_schema_migrations`, commits the baseline record (`000_schema_baseline.sql`), then applies every migration in `ORDERED_BLK05_MIGRATIONS` (`004_d3_consensus_persistence.sql` through `015_blk05_stage2_etcd_ownership_binding.sql`) atomically with its `witness_schema_migrations` record in the same transaction, and verifies all tables, constraints, partial unique indexes, triggers, and ordered migration history via `verifyBlk05GateBSchema(client, { requireMigrationHistory: true })`.
2. Manually via `psql` / SQL files:
   - Execute `src/witness/schema.sql`, create `witness_schema_migrations (migration_name VARCHAR(128) PRIMARY KEY, applied_at_seconds BIGINT NOT NULL CHECK (applied_at_seconds >= 0))`, record `000_schema_baseline.sql`, and execute each migration `004` through `015` in strict numeric order atomically alongside its `witness_schema_migrations` row.

### 10.2 Upgrading an Existing Database (`006`/`007` -> `015`)
Auto-migration over an already-populated database is **prohibited** to prevent accidental mutation of live balances or pre-007 accumulators:
- If `initializeBlk05Schema()` (or `etcd-consensus` daemon startup) detects an existing `witness_epochs` table without Migration `015` tables/columns/triggers or without complete ordered `witness_schema_migrations` history (`000_schema_baseline.sql` + `004`..`015`), it fails closed with `SCHEMA_MIGRATION_REQUIRED`.
- Operators upgrading an existing database must:
  1. If currently below Migration `007`, complete the **Section 9 Pre-Migration 007 Operator Procedure** first.
  2. Apply each missing migration in strict numeric order (`004` -> ... -> `015`), inspecting each transaction before continuing, and ensure `witness_schema_migrations` records `000_schema_baseline.sql` and `004`..`015` in monotonic timestamp order.
  3. Confirm readiness with `await store.verifyBlk05GateBSchema(undefined, { requireMigrationHistory: true })`.

### 10.3 Migration `014` & `015` Rollback Behavior
- `014_blk05_gate_b_recovery_fencing.rollback.sql` inspects `current_schema()` and **refuses rollback** (`ROLLBACK_BLOCKED`) whenever monotonic Gate B evidence exists (`RECOVERY_V2` / `max_etcd_generation_seen > 0` execution locks, boundary-fenced accumulators with `recovery_fence_intent_id IS NOT NULL`, `witness_recovery_op_auth_consumptions` rows, or nullable `ARCHIVED_RECEIPT_RECONCILED` placeholder quarantine records), unless `SET LOCAL blk05.allow_destructive_rollback = 'true'` is explicitly set.
- `015_blk05_stage2_etcd_ownership_binding.rollback.sql` inspects `current_schema()` and **unconditionally refuses rollback** (`ROLLBACK_PROHIBITED_IMMUTABLE_EVIDENCE`, ignoring any `blk05.allow_destructive_rollback` GUC) whenever **any** row exists in `witness_recovery_provenance_reattestations`, `witness_recovery_attempt_events`, or `witness_recovery_lock_pg_events`, or any Stage 2 (`015`) column/status is populated on `witness_etcd_recovery_intents`, `witness_recovery_execution_locks`, `witness_recovery_op_auth_consumptions`, or `witness_epochs`. On an unused `015` schema (or a `014` schema where `015` was never applied), it rolls back cleanly to `014` (or no-ops) while preserving `011`–`014` invariants.

### 10.4 Stage 2A Dormant Boundary & Mandatory Stage 2 Synchronization Invariant
- **Stage 2A Dormant Enforcement (`Migration 015`):** Migration `015` keeps `RECOVERY_V2` inactive and blocks Stage 2 OpAuth signature bundles, Stage 2 lock lease bundles, `witness_recovery_attempt_events` writes, `witness_recovery_provenance_reattestations` writes, `PROVENANCE_HOLD`, `SUPERSEDED_FORWARD_RECOVERY`, and `supersedes_intent_id` at the PostgreSQL trigger layer (`STAGE2_VERIFIER_BOUNDARY_REQUIRED`, zero GUC bypasses). `witness_recovery_lock_pg_events` enforces `pg_trigger_depth() >= 2` (blocking top-level `INSERT`s inside the `BEFORE INSERT` trigger, which execute at depth 1) plus live lock-row consistency as defense-in-depth only (`pg_temp` trigger paths remain possible until Migration `016` revokes `INSERT`/`TEMP`). PostgreSQL does not verify Ed25519 signatures natively; `verifier_session_user` / `recorded_by_role` are forensic metadata only, and `web3user_verifier` compromise remains a critical residual trust-boundary risk once introduced in Migration `016` (mitigated by offline root-key audit and operator-side verifier isolation).
- **Pre-`BEGIN` Session Lock (Gate B Stage 2, Unauthorized in Stage 1/2A):** Every future Stage 2 `RECOVERY_V2` lock creation, transition, renewal, release, or generation mutation method that uses `SERIALIZABLE` transactions **must** acquire `acquireClusterRecoverySyncSessionLock(client, clusterId)` **before** opening `BEGIN ISOLATION LEVEL SERIALIZABLE`, and release it in `finally` on the same `pg.PoolClient` via `releaseClusterRecoverySyncSessionLock(client, syncLockKey)` (destroying the client via `client.release(!lockHealthy)` if unlock fails).
- **Triggers Are Supplementary Only:** Migration `014`'s `BEFORE INSERT` and `BEFORE UPDATE` triggers on `witness_recovery_execution_locks` (`witness_acquire_cluster_recovery_sync_lock`, using `pg_advisory_xact_lock`) are supplementary database-level protection and **not** a replacement for the pre-`BEGIN` session lock. In PostgreSQL `SERIALIZABLE`, a transaction's MVCC snapshot is fixed at its first statement before a `BEFORE INSERT`/`UPDATE` trigger executes `pg_advisory_xact_lock()`, so relying solely on the trigger would allow a `RECOVERY_V2` transaction racing behind a concurrent Legacy transaction to observe a stale pre-commit snapshot.
