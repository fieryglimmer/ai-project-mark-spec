# C2PA Conformance Program v0.2 — Generator & Validator Evidence Package
**Applicant Organization:** SuiteMark Enterprises, LLC (`US`)  
**Conformance Contact:** `standards@suitemark.org`  
**Specification & Release:** C2PA Content Credentials v2.2 • SuiteMark `v0.3.3`  
**Submitted Products:**
1. **Generator Product:** `SuiteMark Generator (c2pa-mark)` (Min Version `0.3.1`, Current `0.3.3`, External Manifests)
2. **Validator Product:** `SuiteMark Validator (c2pa-verify)` (Min Version `0.3.1`, Current `0.3.3`, External Manifests)
3. **CPL Format Scope:** C2PA Conforming Products List (CPL) evaluation covers detached `.c2pa` sidecar generation and validation (`externalManifests.generation` / `externalManifests.validation`) for the 20 declared non-embedded document, text, markup, and archive MIME types (`text/plain`, `text/markdown`, `text/csv`, `text/tab-separated-values`, `text/html`, `application/xml`, `text/xml`, `application/xhtml+xml`, `application/pdf`, `application/epub+zip`, OOXML, OpenDocument, `application/oxps`, and `application/x-zip-based`); arbitrary binary/source files outside those 20 MIME types use SuiteMark's general detached SHA-256 sidecar mode.

## 1. Conformance Architecture Summary
- **External Manifest Delivery:** Detached C2PA manifests stored in Git Object Notes (`refs/notes/c2pa`) and `.c2pa-manifest.json` sidecar files without mutating host files or embedded containers.
- **Generator Self-Validation (Generator Agreement § 2.3.2):** `c2pa-mark` invokes pre-write provenance inspection (`evaluate_three_state_write`) and validates claim/signature integrity using the same core verification engine (`c2pa-project-core::c2pa`) as `c2pa-verify`.
- **Cryptographic Algorithms & Time-Stamping:** ECDSA P-256 (`ES256`), NIST FIPS 204 (`ML-DSA-65`), NIST FIPS 205 (`SLH-DSA-SHA2-128s`), hybrid counter-signatures, and DER-encoded RFC 3161 `TimeStampReq` / `sigTst.tstTokens` (`SHA-256` OID `2.16.840.1.101.3.4.2.1`).

## 2. Reproducible Test Vectors & Proof Artifacts (`test-vectors/`)
- `test-vectors/c2pa-v2.2-external-manifest-sample.c2pa` (ISO/IEC 19566-5 binary JUMBF + CBOR `c2pa.claim.v2` + RFC 9052 `COSE_Sign1` `ES256` + DER X.509 `x5c`) & `test-vectors/c2pa-v2.2-external-manifest-sample.json` — External C2PA v2.2 manifest containing `org.suitemark.code.provenance` and `org.suitemark.training-mining` (`notAllowed`).
- `test-vectors/c2pa-v0.2-conformance-proof.txt` — Automated `cargo test` verification log covering positive round-trip signing, tamper detection, replay rejection, key revocation, and RFC 3161 validation.

## 3. How to Reproduce Locally (Zero-Config Verification)
```bash
cargo install c2pa-project-cli --version 0.3.3
git clone https://github.com/fieryglimmer/ai-project-mark-spec
cd ai-project-mark-spec && cargo test --workspace
```

## Conformulator v0.2 & X.509 Trust-Anchor Verification (`v0.3.3`)
- **Conformulator Verification:** `c2pa-mark` external `.c2pa` manifests pass `56/56` checks on `Asset Conformance 0.1 · Spec 2.2` and `59/59` checks on `Asset Conformance 0.2 · Spec 2.2` (`allActionsIncluded: true`, reverse-DNS `org.suitemark.training-mining` per Spec 2.2 §6.2.2 & §18.16.2).
- **Validator Trust Store (`c2pa-verify`):** Supports user-configured X.509 PEM/DER trust-anchor bundles via `--trust-anchors <PEM_PATH>` (`C2PA_TRUST_ANCHORS`) as well as direct P-256 key pinning via `--public-key-hex <HEX>` (`C2PA_PUBLIC_KEY_HEX`).