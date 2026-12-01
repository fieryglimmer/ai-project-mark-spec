# SuiteMark (`ai-project-mark-spec`) — C2PA Provenance, `--do-not-train` & EU AI Act Compliance for Git & AI Agents

[![Live Standard](https://shields.io)](https://suitemark.org)
[![Developer Hub](https://shields.io)](https://suitemark.dev)
[![License: MIT OR Apache-2.0](https://shields.io)](IPR_POLICY.md)
[![EU AI Act Art. 50 & 53(1)(c)](https://shields.io)](SPEC.md)

**Cryptographically prove human oversight on AI-assisted code (`EU AI Act Art. 50(4)`), attach machine-readable `--do-not-train` rights reservations (`C2PA c2pa.training-mining` & `Art. 53(1)(c)`), and sign Git commits out-of-tree (`refs/notes/c2pa`) — without touching a single source file or build hash.**

---

## Why Developers, Studios & Legal Teams Use SuiteMark

* **Zero Source-File Mutation (`refs/notes/c2pa`):** Attaches `ES256` (ECDSA P-256) signed C2PA manifests (`org.suitemark.code.provenance`) in Git Object Notes so compilers, SBOMs, and deterministic build hashes never break.
* **Instant EU AI Act Article 50 Compliance (`c2pa-verify`):** Generates offline-verifiable compliance certificates distinguishing synthetic generation (`Art. 50(2)`) from human-reviewed editorial works (`Art. 50(4)`).
* **Asset-Bound `--do-not-train` & Rights Reservations (`Art. 53(1)(c)`):** Stamps machine-readable `c2pa.training-mining: notAllowed` and unanimous `10,000 bps` split-sheet consent directly into the `ES256` signature—traveling with the work regardless of platform ToS changes.
* **Native AI Coding Agent Integration (`c2pa-mcp`):** JSON-RPC 2.0 MCP server so **Cursor, Claude Code, Windsurf, and Gemini CLI** automatically sign AI-assisted commits.
* **Drop-In Enterprise Procurement Clause (`PROCUREMENT_CLAUSE.md`):** Ready-to-paste vendor SOW rider requiring cryptographic human-oversight proof on delivered code.

---

## 30-Second Quickstart

### 1. Install the Rust CLI & MCP Server (`c2pa-mark`, `c2pa-verify`, `c2pa-mcp`)
```bash
cargo install --git https://github.com --bin c2pa-mark --bin c2pa-verify --bin c2pa-mcp
```

### 2. Sign a Commit Out-of-Tree (With `--do-not-train` Rights Reservation)
```bash
c2pa-mark --commit HEAD --human-did "did:web:dev.example" --model "claude-sonnet-4-6" --ai-lines 25 --total-lines 100 --do-not-train --signing-key-hex "\$C2PA_SIGNING_KEY_HEX"
```

### 3. Verify Commit Range & Emit EU AI Act Article 50 Certificate
```bash
c2pa-verify --range main..HEAD
```

---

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
[![C2PA Provenance Verified](https://shields.io)](https://suitemark.org)
[![C2PA Do-Not-Train](https://shields.io)](https://suitemark.org)
```

---

## Legal, IP & Regulatory Disclaimer

* **Patent & License:** Patent Pending (USPTO Provisional Application Filed Nov. 26, 2026; `35 U.S.C. § 287`). Layer 1 open-standard specifications, JSON Schemas, and Rust CLI/MCP crates are licensed under **MIT OR Apache-2.0** (see [`IPR_POLICY.md`](IPR_POLICY.md) for patent scope).
* **Regulatory Notice:** Provided "AS IS" without warranty. SuiteMark provides technical cryptographic provenance tooling; compliance certificates attest to technical specification criteria and do not constitute formal legal advice. C2PA™ is a trademark of the Coalition for Content Provenance and Authenticity.