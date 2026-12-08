# Changelog

## — 2026-12-08
### Added
- **C2PA v2.x Reverse-DNS Envelope (`org.suitemark.code.provenance`):** Out-of-tree Git Object Notes (`refs/notes/c2pa`) with parent-commit hash chaining (`parent_claim_sha256`) and canonical tree digests (`tree_sha256`).
- **EU AI Act Article 50 & 53 Compliance Primitives:** Offline-verifiable Art. 50(2) / 50(4) certificates enforcing a 5% normalized human-edit threshold, signed `--do-not-train` TDM reservations (Art. 53(1)(c)), and affirmative SPDX / `LicenseRef-` dataset summaries (Art. 53(1)(d)).
- **Post-Quantum Crypto-Agility:** Support for `ES256`, `ML-DSA-65` (NIST FIPS 204), `SLH-DSA-SHA2-128s` (NIST FIPS 205), hybrid dual-signatures, and 32-byte Merkle batch counter-signing.
- **Anti-Gaming & Key-Continuity Security Model:** Enforces `ERR_KEY_CONTINUITY_VIOLATION` on third-party `--supersedes` policy flips, monotonic sequence (`seq`) anti-replay, non-whitespace token normalization, and point-in-time key revocation.
- **Rust CLI & MCP Server (`c2pa-project-cli`):** `c2pa-mark`, `c2pa-verify`, and `c2pa-mcp` (`stdio` JSON-RPC 2.0) for Cursor, Claude Code, Windsurf, and Gemini CLI.
