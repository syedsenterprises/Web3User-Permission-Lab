# Web3User Permission Lab — Beta Launch & \$300K Fundraising Execution Plan

**Date:** 2026-12-09  
**Repository:** `C:\Users\syeds\Projects\Web3User`  
**Branch / HEAD:** `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1`  
**Verified Container Image:** `web3user-permission-lab:stage-5i61` (`sha256:391c87cd57cff87642ccf59ff8072fec44bf6ce1e84f647a259b20f5590ecc28`)  
**Full Production Decision:** **NO-GO** *(Restricted 10-team non-custodial/testnet beta is conditional on Stage A safety gates below)*

> **Statement Classification Key (used throughout this plan):**
> - **[Verified Evidence]:** Directly observed in repository code, test runs, Docker/Postgres verification, or Stage 5I.46–5I.62 reports.
> - **[Existing Business Target]:** Stated founder/application objective from `funding/application/` or this planning mandate.
> - **[Recommendation]:** Proposed operational, pricing, or fundraising action based on verified constraints.
> - **[Assumption Requiring Validation]:** Hypothesis not yet backed by external customer, market, or live-infrastructure data.

---

## 1. Executive Summary

- **[Verified Evidence]:** Web3User Permission Lab (`web3user-permission-lab@0.1.0-rc.1`, `private: true`) has a verified core authorization engine, SQLite WAL single-use replay protection, PostgreSQL durable witness with policy-partitioned epochs, `SIGKILL` crash recovery (`6/6 PASS`, simulator KMS), PostgreSQL 16.15 physical WAL/PITR (`PASS`), bounded `/readyz` + Prometheus `/metrics` (`PASS` in Stage 5I.54 & fresh-image Stage 5I.62), local Alertmanager delivery (`PASS` in Stage 5I.55), and clean TypeScript compilation (`npx tsc --noEmit` & `npm run build` exit `0` in Stage 5I.61).
- **[Verified Evidence]:** Full production remains **NO-GO** because live AWS/GCP KMS (`BLK-03`), air-gapped backup key ceremony (`BLK-04`), cross-store DR drills (`BLK-05`), Postgres HA (`BLK-06`), live S3/GCS snapshots (`BLK-07`), production multi-node Raft (`BLK-08`), external alert delivery (`BLK-09`), independent commercial security audit (`BLK-10`), public API packaging (`BLK-11`), and Kubernetes probes remain **OPEN / BLOCKED**.
- **[Recommendation]:** Run a **controlled, gated 2 → 5 → 10 Web3 team beta** strictly on **testnet / capped-non-production** workloads using the disclosed `LocalEd25519WitnessSigner` mode (capped at **25 RPS global**), convert early pilots via **60–90-day structured evaluations** (rather than a 12-month free giveaway), and execute a lean **\$300,000** capital plan (**\$79K grants + \$221K SAFE @ \$2M cap**) that prioritizes closing `BLK-03`, `BLK-09`/`10`, and external commercial validation before full-scale hiring.

---

## 2. Current Verified Technical Baseline

- **[Verified Evidence]:** Git baseline is `main` @ `4c0f58803418a17c822535f66cde96a083ece4b1` (consistent with Stage 5I.51–5I.62).
- **[Verified Evidence]:** Fresh Docker image `web3user-permission-lab:stage-5i61` (`sha256:391c87cd57cff87642ccf59ff8072fec44bf6ce1e84f647a259b20f5590ecc28`, `amd64/linux`, built `2026-12-08T23:01:49Z` outside Antigravity proxy) passed isolated Compose checks for `/healthz` (`200`), `/readyz` (`200` healthy, `503` in `1542ms` on PG stop, `200` on PG restart), and Prometheus `/metrics` (`200`, `text/plain; version=0.0.4; charset=utf-8`, target `up`).
- **[Verified Evidence]:** Production defaults remain unchanged: `releaseCommitPreCheckConnBetweenPolls=false`, `enablePreTxAdmissionControl=false`, `maxAdmissionRetries=0`, `healthPort=undefined`.
- **[Verified Evidence — Baseline Discrepancy Note]:** `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md` classifies `BLK-02` (revocation freshness worker) as *"Implemented & CI-Verified (Pending Production Activation)"*, whereas `Web3User-Application-Content.md` earlier summarized `BLK-02` as *"closed on main"*. Both agree code/tests (`18/18`) are on `main`, while live production activation has not occurred.

---

## 3. Readiness Matrix

| Requirement | Latest Evidence | Status | Impact on Restricted Beta | Impact on Full Production | Next Action |
|---|---|---|---|---|---|
| **Local Ed25519 signer** | `src/witness/signing.ts` (`LocalEd25519WitnessSigner`), tested in Stage 5I.46–5I.62 | **CLOSED** *(local/testnet)* | Permitted **only** with explicit custody disclosure & non-prod caps | Unsuitable for high-value mainnet custody without HSM/KMS | Add tenant-key isolation & key-persistence/rotation runbook for beta |
| **AWS KMS live verification (`BLK-03`)** | Stage 5I.50–5I.51: `cloud-kms-signer.test.ts` (`45/45` mock) passed; `cloud-kms-live.real.test.ts` skipped (expired AWS CLI, no sandbox key/opt-in) | **BLOCKED** | Beta must explicitly exclude AWS KMS claims | **Hard blocker (`NO-GO`)** | Re-auth AWS sandbox, run `cloud-kms-live.real.test.ts` + fault drills |
| **GCP KMS live verification (`BLK-03`)** | Stage 5I.50–5I.51: mock unit tests passed; live test skipped (no sandbox CryptoKeyVersion/ADC/opt-in) | **BLOCKED** | Beta must explicitly exclude GCP KMS claims | **Hard blocker (`NO-GO`)** | Provision sandbox `EC_SIGN_ED25519` key & run live suite |
| **Production key custody (`BLK-04`)** | Air-gapped key ceremony, Safes A/B, hardware custody not executed | **OPEN** | Acceptable only for testnet/low-value capped beta | **Hard blocker (`NO-GO`)** | Execute key ceremony before any mainnet/tier-3 custody |
| **Local monitoring tests (`BLK-09`)** | Stage 5I.54–5I.62: `/metrics` + Prometheus scrape `up` verified | **CLOSED** *(local)* | Sufficient for local/staging visibility | Requires external receiver & 24h soak | Deploy Prometheus + Alertmanager in beta host |
| **External alert delivery (`BLK-09`)** | Stage 5I.55 delivered firing+resolved alerts to local HTTP receiver; external Slack/PagerDuty unconfigured | **BLOCKED** | Must connect a real non-prod PagerDuty/Slack/email receiver before Stage B testers | **Hard blocker (`NO-GO`)** | Configure & test-fire authorized founder alert channel |
| **Local PostgreSQL PITR (`BLK-06`)** | Stage 5I.49B physical `pg_basebackup` + WAL PITR passed on PG 16.15 | **CLOSED** *(local)* | Proves PITR mechanism works locally | Needs automated backup & off-host storage | Automate scheduled backups in beta env |
| **Backup/restore in beta deployment (`BLK-05/06`)** | No cross-store (PG + `etcd` + SQLite) DR drill in actual hosted beta target | **OPEN** | Required in Stage A before onboarding external testers | **Hard blocker (`NO-GO`)** | Run 1 full backup + restore drill on target beta host |
| **Docker image verification** | Stage 5I.62: fresh `stage-5i61` image passed build + `/healthz`/`/readyz`/`/metrics` + PG outage/recovery | **CLOSED** | Ready for containerized single-node beta | Needs registry push + signed release pipeline | Tag & deploy to isolated staging/beta VM |
| **Kubernetes readiness (`BLK-08/09`)** | Stage 5I.51: `kubectl` has no active context; multi-node Raft is Stage 3 work (`BLK-08`) | **BLOCKED / DEFERRED** | **Not needed** for 10-team beta (Docker Compose VM suffices) | Required for Tier 2/3 HA SLAs | Defer K8s/multi-node Raft until post-beta HA milestone |
| **External security audit (`BLK-10`)** | No third-party commercial audit completed | **OPEN** | Disclose *"unaudited pre-release"* to testers; cap risk | **Hard blocker (`NO-GO`)** | Allocate `\$35K–\$60K` from `$300K` raise for external audit |

---

## 4. Beta Threat Model & Safety Gates (Stage A)

**[Recommendation]:** Before inviting Tester #1, the founder must close all **Stage A Beta Safety Gates** on a dedicated non-production beta host (never the developer laptop):

1. **Key Generation, Storage, Custody, Rotation & Revocation:** Persist beta Ed25519 witness signing key in a host-protected secret volume (not ephemeral random startup generation, or receipts break across restarts), document manual key rotation, and enable `RevocationFreshnessWorker` (`BLK-02`).
2. **Fail-Closed Authorization Behavior:** Preserve `CommitTicket` zero-retry quarantine (`AMBIGUOUS_COMMIT_TIMEOUT_QUARANTINED`) and verify fail-closed denial on stale revocation or DB outage (`/readyz` `503`).
3. **Tester Authentication & Tenant Isolation:** Issue distinct mTLS client certificates (`CN`/SAN bound per tester) and enforce strict `policyId` namespace prefixes (`beta-<teamId>-*`) with separate PostgreSQL schemas or policy partitions per tester.
4. **mTLS & Revocation Freshness:** Enforce mTLS 1.3 client cert validation (`caCert`, `serverCert`, `serverKey`) and run `etcd` revocation sync (`maxFreshnessSeconds=30`).
5. **Durable Witness & PostgreSQL Behavior:** Enable **E2 (`releaseCommitPreCheckConnBetweenPolls=true`)**, keep **E3 (`enablePreTxAdmissionControl=false`)** and **`maxAdmissionRetries=0`** per Stage 5I.47/5I.49 capacity qualification, and configure `pg_isready` + automated daily `pg_basebackup` + WAL archiving.
6. **Backup Restoration & DR:** Complete at least one end-to-end restore test on the beta host proving RPO/RTO bounds before external traffic.
7. **Monitoring & Actual Alert Delivery:** Scrape `GET /metrics` and `GET /readyz`, and verify **one live end-to-end alert** (`WitnessReadinessDown` or `WitnessTargetDown`) delivers to the founder's real Slack/PagerDuty/email receiver.
8. **Incident Response & Emergency Shutdown:** Document 1-command emergency kill/drain (`docker compose stop witness` or mTLS cert revocation) and publish founder contact SLA.
9. **Rate Limiting & Overload Rejection:** Enforce reverse-proxy / mTLS per-tenant rate limits so aggregate load stays safely below the **25 RPS** ceiling (e.g., `2 RPS` sustained / `5 RPS` burst per tester across `10` testers).
10. **Data Handling & Retention:** Prohibit mainnet private keys, PII, or production customer funds during beta; retain anonymized telemetry logs `30–90` days max.

---

## 5. Progressive `2 → 5 → 10` Tester Rollout

### Stage B — Two Design Partners (Weeks 3–5)
- **[Recommendation]:** Select 2 teams building backend AI-agent wallets, treasury bots, or automated payout workers on **EVM testnets** (Sepolia / Base Sepolia / Arbitrum Sepolia).
- **Onboarding:** 30-min kickoff, issue unique mTLS client cert + scoped `policyId` prefix, provide TypeScript SDK package + Docker Compose quickstart, sign non-production beta disclaimer (acknowledging local Ed25519 signer & 25 RPS cap).
- **Integration Objectives:** Integrate `authorize` → `reserveTicket` → `commitTicket` → receipt verification in a real testnet worker within `<= 5` engineering days.
- **Metrics & Exit Criteria:** `2/2` teams execute `>= 500` end-to-end testnet authorizations each, `0` silent double-spend/budget leaks, `0` unhandled witness crashes, `< 1%` unrecovered errors, and verified founder alert delivery.

### Stage C — Five Testers (Weeks 6–8)
- **[Recommendation]:** Expand to 5 teams only after Stage B exit criteria pass and feedback from Teams 1–2 (DX friction, error clarity, latency under concurrent partitions) is triaged. Verify multi-tenant PostgreSQL contention and per-tenant rate limiting hold cleanly under 5 concurrent teams (`<= 12.5 RPS` aggregate).

### Stage D — Ten Testers (Weeks 9–12)
- **[Recommendation]:** Admit Teams 6–10 for a **60–90 day evaluation window** each with founder-led async Slack/Discord support (`< 24h` business-day response) and weekly 15-min feedback check-ins.
- **Case-Study & Reference Policy:** Public logos, quotes, or case studies must be **strictly voluntary and opt-in via a separate written release**, never bundled as a mandatory condition of beta access.

---

## 6. Local Signer Disclosure (Plain-Language Beta Notice)

> **[Verified Evidence] Plain-Language Beta Signer Disclosure:**
> - **Current Signing Mode:** During this restricted beta, witness receipts are signed using **`LocalEd25519WitnessSigner`** (`src/witness/signing.ts`), **not** AWS KMS or GCP Cloud KMS HSMs. AWS KMS and GCP Cloud KMS adapters have passed mocked/unit tests only and **have not passed live cloud sandbox verification**.
> - **Where Keys Reside & Who Controls Them:** The Ed25519 private signing key resides in memory inside the Web3User witness container process operated by the beta host administrator (**service-side signing**, not tester-side signing).
> - **Compromise & Revocation Implications:** If the beta host OS/memory is compromised, an attacker could forge witness receipts for that key until the key is rotated and testers update their trusted witness public key. Client authentication uses separate per-tester mTLS certificates revocable via `etcd` (`BLK-02`).
> - **Not Production-Certified:** This beta deployment is **not** audited by a third-party security firm (`BLK-10` open), has **not** completed air-gapped key ceremonies (`BLK-04`), and must **only** be used with testnet assets or strictly capped non-critical sandbox workflows.

---

## 7. Capacity Policy

- **[Verified Evidence]:** Benchmark evidence (Stage 5I.47 / 5I.49) qualifies the single-instance PostgreSQL witness at **`25 RPS` maximum** under **`E2=ON, E3=OFF, maxAdmissionRetries=0`**. **`50 RPS` is NOT qualified** and **`100 RPS` is UNSUPPORTED**.
- **[Recommendation]:** Do **not** promise `25 RPS` per tester (`10 × 25 = 250 RPS` would fail). Enforce a **global admission ceiling of `20–25 RPS`** across the shared beta witness (or `2 RPS` sustained / `5 RPS` burst per tester) with explicit HTTP/gRPC `RESOURCE_EXHAUSTED` overload rejection and zero unbounded retries.

---

## 8. Commercial Validation Plan

- **[Existing Business Target]:** `10` free beta testers → `10` paying customers (next milestone) → `100` paying customers (long-term), targeting **`~$250/month`** (`$3,000/yr`) average revenue per paying customer.
- **[Recommendation — Evidence Required Before Scaling Sales]:**
  - **Product Usage:** Weekly active authorization volume (`>= 1,000` calls/mo per active team) and policy-block catch events.
  - **Integration Success:** Time-to-first-receipt (`<= 5` days) without custom patches.
  - **Willingness to Pay & Conversion:** Paid pilot invoices (`$100–$500/mo`), signed **Letters of Intent (LOIs)** conditioned explicitly on closing `BLK-03` (Cloud KMS) + `BLK-10` (Security Audit), and `>= 2` opt-in customer reference calls for investors.
  - **Retention / Expansion:** `>= 80%` 90-day active retention across Cohort 1 (`10` teams).

---

## 9. Pricing & Revenue Model Reconciliation

- **[Existing Business Target]:** Proposed annual tiers (`Web3User-Application-Content.md`): Tier 1 Developer (`$1,200/yr` = `$100/mo`), Tier 2 Growth/Fintech (`$6,000/yr` = `$500/mo`), Tier 3 Enterprise (`$25,000/yr` = `$2,083/mo`).
- **[Recommendation — Reconciling `$250/mo` Average vs Annual Tiers]:**
  - No single listed tier equals `$250/mo` (`$3,000/yr`). Instead, **`$250/mo` is a blended ARPU**: e.g., across `10` paying customers, **`6` Tier 1 (`$1,200/yr`) + `4` Tier 2 (`$6,000/yr`) = `$31,200/yr` = `$260/mo` average** (or `5` Tier 1 + `3` Tier 2 + `2` `$250/mo` Starter Pro teams).
  - **1-Year-Free `$6,000` Tier Evaluation:** **Reject 12 months free** as the default offer. Giving away a full year destroys urgency, delays willingness-to-pay validation past the `$300K` fundraising cycle, and creates unshipped-feature liability (Tier 2 HA Raft/SLA `BLK-08` is not built yet).
  - **Recommended Offer:** Replace 1-year-free with a **60–90-day free beta evaluation** (for the first 10 teams) that converts into either **$100/mo (`$1,200/yr`) Developer** (for single-node/KMS once `BLK-03` closes) or **$250–$500/mo (`$3,000–$6,000/yr`) Early-Partner Growth** with a 50% Year-1 design-partner discount upon production GA.

---

## 10. \$300,000 Fundraising Strategy

- **[Existing Business Target]:** **`$79,000` non-dilutive grants + `$221,000` investor capital = `$300,000` total**, using a **proposed SAFE with a `$2,000,000` cap**.
- **[Recommendation]:**
  1. **Grant Strategy (`$79K` target):** Target developer-tooling / wallet-security / AI-agent-safety ecosystem grants (Ethereum Foundation ESP, Arbitrum/Optimism/Base builder grants, Protocol Labs / Filecoin / Cloud credits) emphasizing open-core deterministic policy verification + formal TLA+/crash-recovery rigor.
  2. **Strategic Angel Strategy (`$75K–$125K` of `$221K`):** Target Web3 security founders, wallet/custody CTOs, and AI-agent infra operators who can double as design-partner introducers.
  3. **Early-Stage Pre-Seed / Micro-VC Strategy (`$96K–$146K`):** Lead with `10` active testnet design partners, `2–4` LOIs/paid pilots, live AWS/GCP KMS closure (`BLK-03`), and a concrete `BLK-10` audit quote.
  4. **Technical Milestones Raising Valuation Credibility:** (a) Close `BLK-03` (AWS + GCP KMS live), (b) Live hosted 10-team beta with external alerting, (c) `BLK-10` external audit engaged/completed.
  5. **SAFE & Legal Clarification:** A **`$2,000,000` SAFE cap is NOT a fixed valuation** — it sets the ceiling price at which the SAFE converts in a future priced round. Raising `$221K` on a **post-money** `$2M` SAFE represents `~11.05%` implied cap ownership (`221 / 2000`, assuming no discount conversion at lower valuation and excluding any unallocated option pool expansion or multiple SAFEs); **pre-money** vs **post-money** YC SAFE form, pro-rata rights, and India/US corporate structure (`Delaware C-Corp` vs local entity) **must** be reviewed by qualified startup counsel before accepting funds.

---

## 11. Revised Use-of-Funds Recommendations (Auditing the `~$296K` Year-1 Budget)

**[Assumption Requiring Validation / Recommendation]:** Reviewing a `~$296,000` Year-1 budget against a `$300,000` raise leaves virtually zero margin (`$4K` buffer) if non-essential spend is not trimmed. Reallocate as follows:

| Category | Assessment | Recommended Range | Rationale |
|---|---|---|---|
| **Independent Security Audit (`BLK-10`)** | **Essential** | `\$40,000–\$60,000` | Mandatory before mainnet production GA & Tier 2/3 enterprise deals |
| **Founder Survival / Core Eng Runway (12 mos)** | **Essential** | `\$72,000–\$96,000` | Keeps founder full-time on `BLK-03..09`, beta support, and sales |
| **Targeted Contractors (KMS/SRE/Docs)** | **Essential (Scoped)** | `\$30,000–\$45,000` | Milestone-based help only; avoid premature full-time FTE payroll |
| **Beta Cloud Infra (PG, KMS, Monitoring, CI)** | **Essential** | `\$6,000–\$12,000` | Single-region HA Postgres, KMS calls, Prometheus/Alertmanager |
| **Legal, Incorporation, SAFE & Terms** | **Essential** | `\$12,000–\$18,000` | Corporate setup, SAFE review, beta liability disclaimers, IP assignment |
| **Premature Full-Time Hiring / Office / Events** | **Deferrable / Cut** | `\$0–\$10,000` | Defer FTE sales/marketing hires & physical office until `$10K+ MRR` or next round |
| **Unallocated Contingency Reserve (15–20%)** | **Essential** | **`\$55,000–\$75,000`** | Protects runway if grant payouts (`$79K`) or audit remediation slip |

---

## 12. 90-Day Execution Roadmap

| Days | Workstream | Owner | Deliverable | Dependencies | Acceptance Criteria | Est. Cost | Gate |
|---|---|---|---|---|---|---|---|
| **1–14** | **Beta Safety & Legal** | Founder + Legal Counsel | Host beta stack (`stage-5i61`), external alert receiver, PITR backup test, beta disclaimer & LoA | None | Alert fires & delivers externally; PG restore drill `PASS`; disclaimer signed | `\$1K–\$3K` | **Stage A GO** |
| **1–30** | **Engineering (`BLK-03`)** | Founder | Live AWS KMS & GCP KMS sandbox sign-off (`cloud-kms-live.real.test.ts` + fault drills) | Sandbox cloud accounts & keys | Both AWS & GCP live suites `PASS` with `0` regressions | `\$50–\$200` | **Gate B/C GO** |
| **15–35** | **Design-Partner Recruitment** | Founder | Onboard **2** testnet design partners (Stage B) | Stage A GO | `2` teams live with mTLS certs & scoped `policyId` | `\$0` | **Stage B GO** |
| **35–60** | **Rollout (`2 → 5` Teams)** | Founder | Triage Cohort 1 DX fixes; onboard Teams 3–5 (Stage C) | Stage B exit (`>= 500` ops/team) | `5` active teams; `<= 25 RPS` cap respected; `0` data leaks | `\$200–\$500/mo` | **Stage C GO** |
| **45–90** | **Fundraising & Grants** | Founder | Grant applications (`\$79K` pool), data room, `20–30` angel/pre-seed pitches | Stage B metrics + `BLK-03` | `>= 2` grant submissions + active angel/VC pipeline | `\$2K–\$5K` (legal) | **Raise Active** |
| **60–90** | **Rollout (`5 → 10`) & Commercial** | Founder | Onboard Teams 6–10; convert `2–4` LOIs / paid pilots; scope `BLK-10` audit RFP | Stage C stability | `10` beta teams; `>= 2` LOIs/paid pilots; `2+` audit quotes | `\$500/mo` | **Stage D GO** |

---

## 13. Risk Register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **Mainnet/high-value key misuse on Local Ed25519 beta** | Medium | Critical | Mandatory written disclosure, testnet-only policy, capped sandbox limits |
| **Shared witness exceeds 25 RPS ceiling** | Medium | High | Per-tester rate limits (`2–5 RPS`), global `25 RPS` cap, isolated Stage A load test |
| **1-year-free tier hides zero real demand** | High | High | Use 60–90-day structured evaluations with explicit paid conversion checkpoints |
| **Grant delays (`$79K`) starve audit budget** | Medium | High | Keep `$55K–$75K` contingency; sequence `$221K` angel SAFE independently of grants |
| **Audit (`BLK-10`) uncovers critical findings** | Medium | High | Close `BLK-03` + `BLK-12` first and reserve `$15K–$20K` engineering buffer for fixes |

---

## 14. Data-Room Checklist

1. **Corporate & Legal:** Cap table, incorporation docs, IP assignment agreements, draft SAFE (`$2M` cap, post/pre-money specified), beta terms & Local Signer disclosure.
2. **Technical & Security:** `docs/SECURITY_MODEL.md`, `docs/OPERATIONS.md`, `docs/WEB3USER-AUTHORITATIVE-PRODUCTION-READINESS-ASSESSMENT-2026-12-03.md`, Stage 5I.46–5I.62 evidence reports (`docs/reports/`), architecture diagram, external audit RFP/quotes (`BLK-10`).
3. **Product & Traction:** Live SDK quickstart, testnet demo recording, Cohort 1 usage telemetry (anonymized), signed LOIs / pilot agreements, voluntary reference contacts.
4. **Financials:** `$300K` use-of-funds model (`~$296K` audited down to lean burn + `$55K–$75K` contingency), 12–18 month runway scenario with & without `$79K` grants.

---

## 15. Explicit GO / NO-GO Criteria

- **Restricted Beta Launch (`Stage A → B`):** **CONDITIONAL GO** *only after* (1) hosted beta stack (`stage-5i61`) is deployed off-laptop, (2) external Alertmanager receiver delivers a live test alert, (3) one full beta-host PG backup/restore drill passes, (4) per-tenant mTLS + `25 RPS` global rate limit is active, and (5) Local Ed25519 disclosure is signed by each tester.
- **Commercial Production GA (`v1.0.0`):** **STRICT NO-GO** until `BLK-03` (AWS + GCP KMS live), `BLK-04` (key ceremony), `BLK-05/06` (cross-store DR & HA PG), `BLK-07/08` (live snapshots & multi-node Raft for HA tiers), `BLK-09` (external monitoring & soak), `BLK-10` (independent commercial security audit), and `BLK-12` (remediation) are formally closed.
