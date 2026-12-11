# Changelog

## [2026-12-11] Zero-Suppression Quality Gate & CI Hardening

### Added
- **Zero-suppression pre-flight gate ([0/5])** in scripts/ship-hotfix.ps1 and .github/workflows/ci.yml rejecting any #![allow(...)] or #[allow(...)] attributes under crates/.
- **GitHub Actions CI workflow (.github/workflows/ci.yml)** enforcing zero suppressions, cargo fmt --check, RUSTFLAGS="-D warnings", cargo clippy -- -D warnings, RUSTDOCFLAGS="-D warnings" cargo doc, and cargo test --workspace --release.

### Changed
- **Typed parameter structs**: Replaced wide multi-argument signatures with SplitSheetProposal, CreatorMandateInput (crates/core/src/catalog.rs), and PayeeUpsertInput (crates/clearinghouse/src/tax_vault.rs).
- **Idiomatic iterators**: Refactored dct2_8x8, idct2_8x8, and compute_dhash_64 in crates/clearinghouse/src/watermark.rs to use .iter().enumerate() and .iter_mut().enumerate().
- **Dead-code cleanup**: Removed unused fields from TrustBundleConfig (crates/cli/src/trust_bundle.rs), wired prewrite_inspect_git_note directly (crates/cli/src/bin/mark.rs), and removed stale assignments in crates/clearinghouse/src/lib.rs.
## - 2026-12-10
- Added pure-Rust ISO/IEC 19566-5 binary JUMBF + RFC 8949 CBOR (c2pa.claim.v2, c2pa.actions.v2, c2pa.hash.data, c2pa.training-mining, org.suitemark.code.provenance) + RFC 9052 COSE_Sign1 (ES256) + X.509 v3 x5c (BasicConstraints CA:FALSE, KeyUsage, ExtendedKeyUsage) generator and generic C2PA v2.x validator (c2pa-mark --out-c2pa --cert-chain --asset & c2pa-verify --c2pa-file --asset).
- Added 	est-vectors/c2pa-v2.2-external-manifest-sample.c2pa and browser JUMBF box inspection + binary .c2pa export.

# Changelog

## — 2026-12-08
### Added
- **C2PA v2.x Reverse-DNS Envelope (`org.suitemark.code.provenance`):** Out-of-tree Git Object Notes (`refs/notes/c2pa`) with parent-commit hash chaining (`parent_claim_sha256`) and canonical tree digests (`tree_sha256`).
- **EU AI Act Article 50 & 53 Compliance Primitives:** Offline-verifiable Art. 50(2) / 50(4) certificates enforcing a 5% normalized human-edit threshold, signed `--do-not-train` TDM reservations (Art. 53(1)(c)), and affirmative SPDX / `LicenseRef-` dataset summaries (Art. 53(1)(d)).
- **Post-Quantum Crypto-Agility:** Support for `ES256`, `ML-DSA-65` (NIST FIPS 204), `SLH-DSA-SHA2-128s` (NIST FIPS 205), hybrid dual-signatures, and 32-byte Merkle batch counter-signing.
- **Anti-Gaming & Key-Continuity Security Model:** Enforces `ERR_KEY_CONTINUITY_VIOLATION` on third-party `--supersedes` policy flips, monotonic sequence (`seq`) anti-replay, non-whitespace token normalization, and point-in-time key revocation.
- **Rust CLI & MCP Server (`c2pa-project-cli`):** `c2pa-mark`, `c2pa-verify`, and `c2pa-mcp` (`stdio` JSON-RPC 2.0) for Cursor, Claude Code, Windsurf, and Gemini CLI.
