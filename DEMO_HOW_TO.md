# 60-Second How-To: Test & Share SuiteMark Free Provenance (`c2pa-mark` & `c2pa-verify`)

SuiteMark lets **developers, modders, artists, writers, and studios** attach cryptographic `ES256` authorship proof, machine-readable `--do-not-train` rights reservations (`EU AI Act Art. 53(1)(c)` / C2PA), and offline-verifiable `EU AI Act Art. 50` certificates **without mutating source files or breaking build hashes**.

---

## Option A: 10-Second Browser Demo (Zero Install)
1. Open **https://suitemark.org** on any desktop or phone browser.
2. Enter a **Human DID** (e.g., `did:web:yourname.example`), **AI Model**, and **AI Lines / Total Lines** (e.g., `25` / `100`).
3. Click **1. Sign Commit (--do-not-train)** to generate a real NIST `P-256` (`ES256`) signature in browser WebCrypto.
4. Click **2. Verify Art. 50 Certificate** to confirm `Article 50(4)` compliance (`>= 5%` human oversight), then click **3. Simulate Tamper Attack** to watch signature verification reject tampered metrics.

---

## Option B: 60-Second Local CLI Demo (`c2pa-mark` & `c2pa-verify`)

```bash
# 1. Install globally from crates.io (includes c2pa-mark, c2pa-verify, and c2pa-mcp)
cargo install c2pa-project-cli

# 2. Generate a P-256 test key & sign HEAD out-of-tree in refs/notes/c2pa
export C2PA_SIGNING_KEY_HEX=\$(openssl rand -hex 32)
c2pa-mark --commit HEAD --human-did "did:web:creator.example" --model "claude-sonnet-4-6" --ai-lines 25 --total-lines 100 --do-not-train

# 3. Verify commit & emit EU AI Act Article 50 certificate (pass your compressed P-256 public key hex)
c2pa-verify --range HEAD --public-key-hex "\$C2PA_PUBLIC_KEY_HEX"
```

---

## Shareable Discord / Reddit / Forum Blurb (Copy & Paste)
> Want a free, open-source (`MIT OR Apache-2.0`) way to stamp cryptographic `--do-not-train` (`EU AI Act Art. 53(1)(c)`) and human-oversight proof onto your code, mods, or creative projects without touching source files or build hashes?
> Try the 10-second zero-install browser demo here: **https://suitemark.org** (or `cargo install c2pa-project-cli` • full 60s guide: **https://suitemark.org**).

---

## Option C: Add SuiteMark to Your Public Offering (30-Second Copy-Paste Badges)
Tried the demo and want to offer verifiable C2PA provenance, --do-not-train (EU AI Act Art. 53(1)(c)), and zero-iLok creator protection to your own users, buyers, or enterprise clients? Paste these directly into your GitHub README.md, product page, or client SOW:

### 1. GitHub Repository & Open-Source Badges
    [![C2PA Provenance Verified](https://shields.io)](https://suitemark.org)
    [![C2PA Do-Not-Train](https://shields.io)](https://suitemark.org)

### 2. Sample-Pack, Audio & Creator Storefront Badge (Zero-iLok / AI Opt-Out)
    [![SuiteMark Creator-Protected - Zero iLok - Do-Not-Train](https://shields.io)](https://suitemark.org)

### 3. Agency & Enterprise Deliverable Offering
* Bundle EU AI Act Art. 50(4) Human-Oversight Certificates into client deliverables using our drop-in SOW rider: https://suitemark.org
* Tag your GitHub repo or catalog with topic suitemark-provenance so buyers and developers can verify your manifests out of the box.
### Free Layer 1 Licensing & Dataset Summary Commands (EU AI Act Art. 53(1)(c) & 53(1)(d))
- **TDM Opt-Out:** c2pa-mark --do-not-train (c2pa.training-mining: notAllowed)
- **Affirmative License Grant:** c2pa-mark --license-id MIT,CC-BY-4.0 (or LicenseRef-Creator-SplitSheet)
- **Dataset Licensing Audit:** c2pa-verify --dataset-summary dataset-summary.json (validates schemas/dataset-licensing-summary.schema.json)
- **Web Crawler TDM Export (W3C TDMRep + robots.txt):** `c2pa-mark export-web-tdm --out-dir .` (generates /.well-known/tdmrep.json + robots.txt synchronized with DSM Art. 4(3) & EU AI Act Art. 53(1)(c))
## v0.3.4-dev Architecture & Split-Sheet Sync (Dec 21, 2026)
- **Negotiated Compute Recoupment (`declared_compute_micros`):** `ProjectTerms` supports both token-metered telemetry and co-signed flat/invoice compute allowances (declared_compute_micros) when works originate from external DAWs, NLEs, or AI tools.
- **Outcome-Based Milestone Splits (`OutcomeMilestoneRule`):** Event-driven payouts (commercial_release, 	raining_license, evenue_threshold, catalog_buyout) settle deterministically in integer micro-dollars via settle_outcome_milestone().
- **N-Party Collaborator Splits & Unanimous Co-Signing (`creator_splits` + `co_creators`):** Divides human residuals (distribute_human_splits(), exact 10,000 bps) and enforces 100% stakeholder co-signing (erify_unanimous_and_settle()) for EU AI Act Art. 50(4) and Art. 53(1)(c)-(d) compliance.
- **External Organization Pointers & Opt-In Layer 2 Consent:** Supports ECOSYSTEM_ORGANIZATIONS_REGISTRY.md pointers (	he-mlc, scap, mi, gema, credtent, 	race, ilc), 
on_exclusive default guardrail, and opt-in ES256 did:key: challenge-response anchoring (studio.html).
