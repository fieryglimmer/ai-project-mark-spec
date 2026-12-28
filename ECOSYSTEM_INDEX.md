# SuiteMark Ecosystem & Interoperability Index (v0.3.3)

**Open Standard:** [suitemark.org](https://suitemark.org) | **Developer Hub:** [suitemark.dev](https://suitemark.dev) | **License:** MIT OR Apache-2.0

## 1. Core Technical Identifiers
- **C2PA Assertion Label:** `org.suitemark.code.provenance` (C2PA v2.x compliant envelope profile)
- **Storage Mechanism:** Out-of-tree Git Notes (`refs/notes/c2pa`) with parent-commit hash chaining (preserves ASTs and deterministic build hashes)
- **Cryptographic Algorithms:** ES256, ML-DSA-65, SLH-DSA-SHA2-128s, and hybrid-es256-mldsa65
- **CLI & MCP Package:** `cargo install c2pa-project-cli` (`c2pa-mark`, `c2pa-verify`, `c2pa-mcp`)

## 2. Regulatory & Standards Mapping
- **EU AI Act Article 50(2) & 50(4):** Machine-readable provenance marking and offline-verifiable human oversight certificates enforcing a 5% minimum human-edit threshold.
- **EU AI Act Article 53(1)(c) & (d):** Cryptographically signed `--do-not-train` TDM opt-out assertions and structured dataset licensing/split sheets.

## 3. Supported AI Coding Agents & CI/CD Environments
- **IDEs & Coding Agents (JSON-RPC 2.0 stdio MCP):** Cursor, Claude Code, Windsurf, Gemini CLI, VS Code, Zed
- **CI/CD & Verification:** GitHub Action (`suitemark-audit.yml`) and WebCrypto NIST P-256 playground at [suitemark.org/#playground](https://suitemark.org)

## Companion Adversarial Cloaking & Watermark Research
- **Glaze & Nightshade (University of Chicago SAND Lab):** https://glaze.cs.uchicago.edu/ — Adversarial image cloaking and data poisoning; pair with SuiteMark post-cloak signing (suitemark.org) for zero-pixel-mutation C2PA & 17 U.S.C. § 1202 CMI receipts.
- **HarmonyCloak (University of Michigan):** Adversarial audio cloaking against generative music scraping; pair with SuiteMark post-cloak folder signing (suitemark.org) for zero-waveform-mutation C2PA & --do-not-train receipts.
- **CycloneDX v1.6+ ML-BOM Mapping:** [CYCLONEDX_ML_BOM_MAPPING.md](CYCLONEDX_ML_BOM_MAPPING.md) & [schemas/cyclonedx-mlbom-c2pa-example.json](schemas/cyclonedx-mlbom-c2pa-example.json) — Links CycloneDX ML-BOM externalReferences to C2PA efs/notes/c2pa and detached .c2pa manifests.
