# `ai-project-mark` — Open C2PA Code Provenance & Bounded-Compute Standard (Layer 1 SDK)

[![SuiteMark C2PA Audit](https://github.com)](https://github.com) [![Live Spec](https://shields.io)](https://suitemark.org) [![License: MIT OR Apache-2.0](https://shields.io)](LICENSE-MIT)

**Status:** Patent Pending (USPTO Provisional Application Filed Nov. 26, 2026) | **License:** MIT OR Apache-2.0

An open, content-agnostic C2PA provenance specification, JSON Schema suite, and Rust CLI (`c2pa-mark` & `c2pa-verify`) supporting:
* **Non-Invasive Git Notes Provenance (`refs/notes/c2pa`):** Attaches `ES256`-signed `c2pa.code.provenance` manifests without mutating source files or build hashes.
* **EU AI Act Article 50 Compliance Certificates:** Automated verification and machine-readable regulatory attestation.
* **Multi-Party Co-Signed Agreements & Multi-Holder Split Sheets:** Cryptographic `10,000 bps` consent-first licensing with creator-selected `DistributionScope` (`UsNonEuOnly` vs. `GlobalIncludingEu`).
* **Deterministic Integer Micro-Dollar Settlement & Idempotent Ledger:** Eliminates floating-point drift, duplicate payouts, and split-commit cap evasion.

See [`SPEC.md`](SPEC.md), [`TECHNICAL_BRIEF.md`](TECHNICAL_BRIEF.md), and [`schemas/`](schemas/) for complete standardization documentation.


## AI Coding Agent Integration (MCP Server) & Enterprise Procurement
* **MCP Server (c2pa-mcp):** Native JSON-RPC 2.0 stdio server allowing Cursor, Claude Code, Windsurf, and Gemini CLI to sign commits (efs/notes/c2pa) automatically.
* **Enterprise SOW Rider (PROCUREMENT_CLAUSE.md):** Copy-pasteable vendor contract clause requiring c2pa.code.provenance & EU AI Act Art. 50(4) compliance certificates.


## Legal & Regulatory Disclaimer

Provided "AS IS" under MIT OR Apache-2.0 (see [IPR_POLICY.md](IPR_POLICY.md) for patent scope). SuiteMark provides technical cryptographic provenance tooling; compliance certificates attest to technical specification criteria and do not constitute formal legal advice.
