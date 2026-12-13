# Web3User Permission Lab — Stage 5I.65: External Operational Alert Delivery Preflight Report

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch:** `main`  
**HEAD:** `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Phase 0 Classification:** **PASS (Read-Only Inspection & Plan Complete)**  
**External Alert Delivery Gate Status:** **BLOCKED** *(awaiting authorized non-production destination & Phase 1 approval)*  
**Overall Production Decision:** **NO-GO**

---

## 1. Current Monitoring Architecture

- **Committed Repository Configs:** **None.** Zero `prometheus.yml`, `alert-rules.yml`, or `alertmanager.yml` files are committed in the tracked repository (`C:\Users\syeds\Projects\Web3User`).
- **Application Telemetry & Probes (`src/witness/grpc-server.ts`):**
  - Opt-in HTTP server (`healthPort`, default `undefined`) serves `GET /healthz` (JSON), `GET /readyz` (JSON, bounded `healthCheckTimeoutMs` default `1500` ms), and `GET /metrics` (Prometheus 0.0.4 text exposition, `text/plain; version=0.0.4; charset=utf-8`, 17 bounded-cardinality metrics).
- **Non-Production Monitoring Harness (`scratch/stage-5i-55/`):**
  - Isolated Docker Compose stack `web3user-5i55-local` (`postgres:16-alpine`, `witness`, `prom/prometheus:v2.55.1`, `prom/alertmanager:v0.27.0`, local `node` HTTP receiver `receiver:9999`), all cleanly stopped after Stage 5I.55.
- **Runbooks:** Operational Runbooks #1–#13 are documented in `scratch/production-blocker-closure-5i-49/BLK-03-STAGE-5I-49-OPERATIONAL-RUNBOOKS.md` (not yet committed under `docs/`).

---

## 2. Existing Alert Inventory

| Alert Category | Rule Name (Actual) | Trigger Expression | Severity | Eval / `for` | `send_resolved` | Locally Tested? | Status / Gap |
|---|---|---|---|---|---|---|---|
| **Witness Scrape Down** | `WitnessTargetDown` (`scratch/stage-5i-55/alert-rules.yml`) | `up{job="witness-stage-5i55"} == 0` | `critical` | `2s` / `4s` | `true` | **Yes (Stage 5I.55)** | Tested firing & resolved to local receiver |
| **DB Availability / Readiness** | *None loaded* | *Gap* (`web3user_witness_ready == 0` / `/readyz` blackbox probe available) | — | — | — | No PromQL rule | Needs PromQL rule + blackbox `/readyz` probe |
| **High gRPC Error Rate** | *None loaded* | *Gap* (`rate(web3user_witness_grpc_unavailable_total[1m])` metric exists) | — | — | — | No PromQL rule | Needs PromQL rule |
| **KMS Signing Failures / Quarantine** | *None loaded* | *Gap* (`web3user_witness_phase2_failures_total`, `web3user_witness_quarantined_total` exist) | — | — | — | No PromQL rule | Needs PromQL rule |
| **Admission Saturation** | *None loaded* | *Gap* (`web3user_witness_admission_commit_queue_depth`, `..._timed_out_total` exist) | — | — | — | No PromQL rule | Needs PromQL rule |
| **Outbox / Fencing Failures** | *None loaded* | *Gap* (`startup_reconciliation_complete` exists; `sweeper.fenced` not yet on `/metrics`) | — | — | — | No PromQL rule | Needs `/metrics` export + PromQL rule |
| **Revocation Freshness** | *None loaded* | *Gap* (reflected in `web3user_witness_ready`, no dedicated metric) | — | — | — | No PromQL rule | Needs dedicated metric + rule |
| **Disk / Memory Pressure** | *None loaded* | *Gap* (`process_resident_memory_bytes` exists; no `node_exporter` disk metric) | — | — | — | No PromQL rule | Needs `node_exporter` + PromQL rule |

---

## 3. Local Delivery Evidence

- **Stage 5I.55 (`web3user-5i55-local`, `scratch/stage-5i-55/alert-delivery-evidence.json`):** Verified Prometheus `v2.55.1` scraping `witness:8080/metrics`, `WitnessTargetDown` firing when `witness` stopped, Alertmanager `v0.27.0` routing to `local-http-receiver` (`http://receiver:9999/alert`), and receipt of both `"status":"firing"` (`2026-12-08T22:04:31.210Z`) and `"status":"resolved"` (`2026-12-08T22:04:41.191Z`) HTTP `200` POST notifications.

---

## 4. External Delivery Status

- **Status:** **BLOCKED**
- **Reason:** Alertmanager is configured only with `http://receiver:9999/alert`; host environment variables `ALERTMANAGER_URL`, `SLACK_WEBHOOK_URL`, and `PAGERDUTY_ROUTING_KEY` are unset; zero external notifications have been sent.

---

## 5. Missing Configuration and Coverage

1. Authorized external non-production receiver endpoint/credentials (e.g., Slack sandbox incoming webhook, PagerDuty non-prod routing key, or dedicated alert email/webhook).
2. Committed/versioned production-ready Prometheus & Alertmanager configs + PromQL rules covering DB readiness, KMS failures/quarantine, admission saturation, outbox/revocation, and host disk/memory.
3. Prometheus scraping Alertmanager (`alertmanager:9093/metrics`) to monitor `alertmanager_notifications_failed_total`.

---

## 6. Security & Secret-Handling Assessment

- **Alertmanager Secret Handling:** Never commit webhook URLs, SMTP passwords, or routing keys into `alertmanager.yml` or Git. Use Alertmanager's `webhook_configs[].url_file` (or `slack_configs[].api_url_file` / `pagerduty_configs[].routing_key_file`) mounted read-only from an untracked local/runtime secret file, and enforce TLS (`tls_config.insecure_skip_verify: false`).
- **Payload Hygiene:** Synthetic test alerts must contain zero customer data, keys, internal DB connection strings, or PII.

---

## 7. Recommended External Destination Options

1. **Option 1 (Recommended — Dedicated Non-Prod Slack / Discord Channel Webhook):** Fast, free, clear firing/resolved formatting, isolated to `#web3user-sandbox-alerts`.
2. **Option 2 (Non-Prod PagerDuty / Opsgenie Sandbox Integration):** Best for testing escalation/dedup policies if an existing non-prod account exists.
3. **Option 3 (Dedicated Non-Prod SMTP/Email Receiver):** Works anywhere without chat workspaces, though slower for automated webhook verification.

---

## 8. Exact Proposed Synthetic Delivery Test (Phase 1 — Pending Approval)

1. Mount the user-provided non-production receiver URL/key via an untracked read-only secret file (`*_file` in an isolated Stage 5I.65 Alertmanager config, `send_resolved: true`, `group_wait: 2s`, `resolve_timeout: 15s`).
2. Start the isolated Stage 5I.65 Compose stack (`web3user-5i65-alerts`) using `web3user-permission-lab:stage-5i61`, `postgres:16-alpine`, `prometheus:v2.55.1`, and `alertmanager:v0.27.0` (no production outage).
3. Trigger **one clearly labelled synthetic alert** (`alertname: Web3UserStage5I65SyntheticTest`, `severity: warning`, `environment: non-prod-sandbox`, summary: `"Stage 5I.65 synthetic alert-delivery verification test — safe to ignore"`), either via Alertmanager `/api/v2/alerts` or a deterministic local Prometheus `vector(1)` synthetic rule.
4. Confirm Alertmanager delivers `"status":"firing"` to the authorized external destination and record HTTP `200`/timestamp (with URL/secrets redacted).
5. Clear the synthetic condition (`vector(0)` or `endsAt`), confirm `"status":"resolved"` arrives at the external destination, and capture user/UI confirmation + sanitized Alertmanager logs.

---

## 9. Expected Costs

- **Local Prometheus + Alertmanager + `stage-5i61` Witness:** `\$0.00` (local Docker containers).
- **External Receiver:** `\$0.00` if using an existing Slack/email/free non-prod webhook (or standard existing plan rates; no new paid subscriptions will be created).

---

## 10. Explicit Approvals Required for Phase 1

1. **Destination Choice & Secret Provisioning:** Confirm which non-production external receiver you authorize (Slack sandbox webhook, PagerDuty sandbox key, or email) and supply its non-prod endpoint/credential securely outside Git.
2. **Permission to Send Synthetic Test Alerts:** Explicitly authorize sending **one firing + one resolved** clearly labelled synthetic alert to that destination.
3. **Confirmation of Existing Baseline Preservation:** Confirm continuing without modifying source code, production defaults, AWS/GCP sandbox keys, or existing Docker volumes.
