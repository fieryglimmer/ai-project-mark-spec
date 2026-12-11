# SuiteMark (`ai-project-mark-spec`) — C2PA Provenance, `--do-not-train` & EU AI Act Compliance for Git & AI Agents

[![crates.io](https://shields.io/crates/v/c2pa-project-cli?style=flat-square&color=f97316)](https://crates.io/crates/c2pa-project-cli) [![GitHub Release](https://shields.io/badge/Release-v0.3.2-0ea5e9?style=flat-square)](https://github.com/fieryglimmer/ai-project-mark-spec/releases/tag/v0.3.2)
[![Live Standard](https://img.shields.io/badge/Standard-suitemark.org-0066cc?style=flat-square)](https://suitemark.org)
[![Developer Hub](https://img.shields.io/badge/Docs-suitemark.dev-111827?style=flat-square)](https://suitemark.dev)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-16a34a?style=flat-square)](IPR_POLICY.md)
[![EU AI Act Art. 50 & 53(1)(c)](https://img.shields.io/badge/EU_AI_Act-Art._50_%26_53(1)(c)_Ready-2563eb?style=flat-square)](SPEC.md)

**Cryptographically prove human oversight on AI-assisted code (`EU AI Act Art. 50(4)`), attach machine-readable `--do-not-train` rights reservations (`C2PA c2pa.training-mining` & `Art. 53(1)(c)`), and sign Git commits out-of-tree (`refs/notes/c2pa`) — without touching a single source file or build hash.**

---

## Why Developers, Studios & Legal Teams Use SuiteMark

* **Zero Source-File Mutation (`refs/notes/c2pa`):** Attaches `ES256` (ECDSA P-256) signed C2PA manifests (`org.suitemark.code.provenance`) in Git Object Notes so compilers, SBOMs, and deterministic build hashes never break.
* **Instant EU AI Act Article 50 Compliance (`c2pa-verify`):** Generates offline-verifiable compliance certificates distinguishing synthetic generation (`Art. 50(2)`) from human-reviewed editorial works (`Art. 50(4)`).
* **Asset-Bound `--do-not-train` & Rights Reservations (`Art. 53(1)(c)`):** Stamps machine-readable `c2pa.training-mining: notAllowed` and unanimous `10,000 bps` split-sheet consent directly into the `ES256` signature—traveling with the work regardless of platform ToS changes.
* **Native AI Coding Agent Integration (`c2pa-mcp`):** JSON-RPC 2.0 MCP server so **Cursor, Claude Code, Windsurf, and Gemini CLI** automatically sign AI-assisted commits.
* **Drop-In Enterprise Procurement Clause (`PROCUREMENT_CLAUSE.md`):** Ready-to-paste vendor SOW rider requiring cryptographic human-oversight proof on delivered code.

---

## Why Standard Approaches Break (Before vs. After)

| Problem | Naive Approach | SuiteMark (`v0.3.2`) |
| :--- | :--- | :--- |
| **Proving AI vs. Human Code** | Adding header comments inside `.rs`/`.ts`/`.py` files | **Out-of-tree `refs/notes/c2pa`** — source files & build hashes stay 100% untouched |
| **EU AI Act Art. 50(4) Audits** | Manual spreadsheets or self-reported commit messages | **Cryptographic `ES256` certificates** (`c2pa-verify`) with `>= 5%` effective human-diff verification |
| **Blocking Unauthorized AI Training** | Hoping websites honor `robots.txt` or platform ToS | **Asset-bound `--do-not-train`** (`c2pa.training-mining: notAllowed` / `Art. 53(1)(c)`) signed inside the manifest |

## 15-Second Copy-Paste Quickstart

```bash
# 1. Install globally from crates.io (c2pa-mark, c2pa-verify, c2pa-mcp)
cargo install c2pa-project-cli

# 2. Generate a P-256 test key & sign HEAD out-of-tree with --do-not-train
export C2PA_SIGNING_KEY_HEX=\$(openssl rand -hex 32)
c2pa-mark --attest-authorship --commit HEAD --human-did "did:web:dev.example" --model "claude-sonnet-4-6" --ai-lines 25 --total-lines 100 --do-not-train

# 3. Verify commit range & emit EU AI Act Article 50 certificate
c2pa-verify --range HEAD --public-key-hex "$C2PA_PUBLIC_KEY_HEX"
```

#### Example Output (`c2pa-verify`)
```json
{
  "standard": "org.suitemark.code.provenance/v0.3.2",
  "commit_range": "HEAD~1..HEAD",
  "verified_commits": 1,
  "human_oversight_ratio_bps": 7500,
  "eu_ai_act_classification": "Article 50(4) Human-Reviewed Editorial Work — Compliant",
  "training_mining_policy": "notAllowed (EU AI Act Art. 53(1)(c))",
  "signature_status": "VALID (ES256 / P-256)"
}
```

## Choose Your Integration Path

| Use Case | Setup Guide | What You Get |
| :--- | :--- | :--- |
| **AI Coding Agents** (Cursor, Claude Code, Windsurf, Gemini CLI) | [`MCP_SETUP.md`](MCP_SETUP.md) & [`server.json`](server.json) | Automatic `refs/notes/c2pa` commit signing via stdio MCP |
| **GitHub Actions CI/CD** | [`action.yml`](action.yml) | Automated PR gate enforcing `ES256` signatures & `Art. 50(4)` human oversight |
| **Enterprise Legal & Vendor SOWs** | [`PROCUREMENT_CLAUSE.md`](PROCUREMENT_CLAUSE.md) | Copy-pasteable contract clause requiring C2PA & EU AI Act Art. 50 proof |
| **Full Step-by-Step User Manual** | [`USER_MANUAL.md`](USER_MANUAL.md) | Complete CLI flags, key generation, split sheets & troubleshooting |
| **Normative Spec & JSON Schemas** | [`SPEC.md`](SPEC.md) & [`schemas/`](schemas/) | Draft 2020-12 schemas & [`EU_STANDARDS_SUBMISSION.md`](EU_STANDARDS_SUBMISSION.md) |

---

## Verified Provenance README Badges (Copy & Paste)

Display verifiable C2PA & EU AI Act compliance on any repository using `c2pa-mark` and `c2pa-verify`:

```markdown
[![C2PA Provenance Verified](https://img.shields.io/badge/C2PA_Provenance-Verified_%E2%80%A2_EU_AI_Act_Art._50-0066cc?style=flat-square&logo=git&logoColor=white)](https://suitemark.org)
[![C2PA Do-Not-Train](https://img.shields.io/badge/C2PA_Policy-Do_Not_Train_%E2%80%A2_Art._53(1)(c)-111827?style=flat-square&logo=shield&logoColor=white)](https://suitemark.org)
```

---

## Legal, IP & Regulatory Disclaimer

* **Patent & License:** Patent Pending (USPTO Provisional Application Filed Nov. 26, 2026; `35 U.S.C. § 287`). Layer 1 open-standard specifications, JSON Schemas, and Rust CLI/MCP crates are licensed under **MIT OR Apache-2.0** (see [`IPR_POLICY.md`](IPR_POLICY.md) for patent scope).
* **Regulatory Notice:** Provided "AS IS" without warranty. SuiteMark provides technical cryptographic provenance tooling; compliance certificates attest to technical specification criteria and do not constitute formal legal advice. C2PA™ is a trademark of the Coalition for Content Provenance and Authenticity.
---

## Authorship & Governance
- **Specification Maintainer:** `@fieryglimmer` (`standards@suitemark.org`)
- **ORCID iD:** [![ORCID](https://shields.io)](https://orcid.org/0009-0005-9482-5437) (`https://orcid.org/0009-0005-9482-5437`)
- **License:** `MIT OR Apache-2.0`
## MCP Directory & Online Inspector

[![fieryglimmer/ai-project-mark-spec MCP server](https://glama.ai/mcp/servers/fieryglimmer/ai-project-mark-spec/badges/score.svg)](https://glama.ai/mcp/servers/fieryglimmer/ai-project-mark-spec)

Explore the **[SuiteMark C2PA MCP Server listing on Glama](https://glama.ai/mcp/servers/fieryglimmer/ai-project-mark-spec)** to inspect tool definitions, check quality scores, or test the server online using [MCP Inspector](https://glama.ai/mcp/inspector) before installing locally via `cargo install c2pa-project-cli`.
### Free Layer 1 Licensing & Dataset Summary Commands (EU AI Act Art. 53(1)(c) & 53(1)(d))
- **TDM Opt-Out:** c2pa-mark --do-not-train (c2pa.training-mining: notAllowed)
- **Affirmative License Grant:** c2pa-mark --license-id MIT,CC-BY-4.0 (or LicenseRef-Creator-SplitSheet)
- **Dataset Licensing Audit:** c2pa-verify --dataset-summary dataset-summary.json (validates schemas/dataset-licensing-summary.schema.json)
- **Web Crawler TDM Export (W3C TDMRep + robots.txt):** `c2pa-mark export-web-tdm --out-dir .` (generates /.well-known/tdmrep.json + robots.txt synchronized with DSM Art. 4(3) & EU AI Act Art. 53(1)(c))

## Ecosystem, Changelog & Citation
- **Interoperability Index:** [ECOSYSTEM_INDEX.md](ECOSYSTEM_INDEX.md) — C2PA v2.x, EU AI Act Art. 50/53, NIST PQC, and supported MCP clients
- **Release Changelog:** [CHANGELOG.md](CHANGELOG.md) — `v0.3.2` release notes and anti-gaming security updates
- **Contributing & Code of Conduct:** [CONTRIBUTING.md](CONTRIBUTING.md) & [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Cite This Standard:** [CITATION.cff](CITATION.cff) (`DOI: 10.5281/zenodo.19044163`)
