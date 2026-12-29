# Changelog

## [2026-12-29] v0.3.4-dev Signing Studio, Encrypted Keystore, TDM Verification & Attribution Updates

### Added
- **Signing Studio (`studio.html` & `docs/studio.html`):** Harmonized Obsidian & Emerald theme, 3-step visual progress bar, batch `17 U.S.C. § 1202` Copyright Management Information (CMI) stamping (`-stamped` copies), optional `PBKDF2-SHA256` (`600,000` rounds) + `AES-256-GCM` encrypted keystore (`suitemark-keystore/v1`), and interactive ISO/IEC 19566-5 binary `.c2pa` JUMBF box tree inspector.
- **Web Crawler TDM Verification (`c2pa-verify --check-web-tdm`):** Verifies `/.well-known/tdmrep.json` and `robots.txt` alignment with `EU AI Act Art. 53(1)(c)` `--do-not-train` policies.
- **Survival-Weighted Diff & External Studio Attribution (`crates/core/src/integrity.rs`):** Added `recommend_split_shares_bps` supporting both effective surviving code complexity and external DAW/art/video `declared_units` with deterministic `10,000 bps` largest-remainder rounding.
- **CycloneDX v1.6+ ML-BOM Mapping (`CYCLONEDX_ML_BOM_MAPPING.md` & `schemas/cyclonedx-mlbom-c2pa-example.json`):** Documented `externalReferences` and `properties` mappings to `org.suitemark.code.provenance`.

## [2026-12-11] Expanded E2E Test Coverage, Schema Alignment & JTI Revocation Hardening

### Added
- **CLI & MCP End-to-End Tests (`crates/cli/tests/cli_e2e.rs`):** Added tests for `show-pubkey`, `c2pa-mark --attest-authorship --do-not-train`, `c2pa-verify`, `install-hooks`, `export-web-tdm`, `--dataset-summary` validation, and `c2pa-mcp` stdio `tools/call`.
- **Zero-Suppression Quality Gate & CI Hardening (`.github/workflows/ci.yml`):** Enforced zero `#![allow(...)]` / `#[allow(...)]` attributes, `cargo fmt --check`, `RUSTFLAGS="-D warnings"`, `cargo clippy -- -D warnings`, and `cargo test --workspace --release`.
