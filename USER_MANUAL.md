# SuiteMark Open Provenance SDK — User Manual (`v0.3.3`)

**Live Standard:** https://suitemark.org | **Developer Hub:** https://suitemark.dev | **License:** MIT OR Apache-2.0

SuiteMark attaches cryptographic C2PA v2.x provenance (`org.suitemark.code.provenance`) to Git commits out-of-tree (`refs/notes/c2pa`) without mutating source files, ASTs, or deterministic build hashes—and generates offline-verifiable **EU AI Act Article 50(2) & 50(4)** compliance certificates.

---

## 1. Installation
Install the three Rust CLI binaries (`c2pa-mark`, `c2pa-verify`, and `c2pa-mcp`) directly from GitHub:

```bash
cargo install --git https://github.com --bin c2pa-mark --bin c2pa-verify --bin c2pa-mcp
```

---

## 2. Signing Commits (`c2pa-mark`)
1. Generate or configure a P-256 (`ES256`) signing key hex (`C2PA_SIGNING_KEY_HEX`) and key ID (`C2PA_KEY_ID`).
2. Attach a cryptographic provenance manifest to `HEAD` (stored in `refs/notes/c2pa` without modifying tracked files):

```bash
c2pa-mark \
  --project-id "my-project-01" \
  --human-did "did:key:alice" \
  --model-id "claude-sonnet-4-6" \
  --model-version "20260501" \
  --ai-lines 42 \
  --total-lines 100
```

3. Push provenance notes alongside your Git branch:

```bash
git push origin refs/notes/c2pa
```

---

## 3. Verifying Commits & EU AI Act Art. 50 Compliance (`c2pa-verify`)
Audit a single commit or an entire commit range against your SEC1 public key (`C2PA_PUBLIC_KEY_HEX`):

```bash
c2pa-verify --range main..HEAD --public-key-hex "\$C2PA_PUBLIC_KEY_HEX"
```

### Verification Rules Enforced Automatically
* **`ES256` Signature & Hash-Chain Integrity:** Verifies every manifest signature and `parent_claim_sha256` link across commits.
* **EU AI Act Article 50(4) Human Oversight Gate:** Requires at least **5% substantive human authorship/modification** (`human_lines / total_lines >= 0.05`) before certifying human-reviewed status (`Art. 50(4)`), preventing rubber-stamped AI output from dodging `Art. 50(2)` synthetic disclosure.
* **Canonical Artifact Tree Hashing (`tree_sha256`):** Binds signed certificates to the exact canonical SHA-256 directory tree hash of delivered source code.

---

## 4. AI Coding Agent Integration (`c2pa-mcp`)
Connect `c2pa-mcp` over JSON-RPC 2.0 stdio in **Cursor, Claude Code, Windsurf, or Gemini CLI** so your AI coding agent signs commits automatically. See [`MCP_SETUP.md`](MCP_SETUP.md) for copy-paste IDE configuration.

---

## 5. GitHub Actions CI & Enterprise Procurement
* **Drop-In CI Audit:** Copy [`.github/workflows/suitemark-audit.yml`](.github/workflows/suitemark-audit.yml) into your repository to enforce `ES256` provenance and EU AI Act Art. 50 checks on every pull request.
* **Enterprise Vendor SOW Rider:** Copy [`PROCUREMENT_CLAUSE.md`](PROCUREMENT_CLAUSE.md) into vendor Statements of Work to mandate `org.suitemark.code.provenance` deliverables immediately.
---

## Asset-Bound `--do-not-train` (`EU AI Act Art. 53(1)(c)`) & Point-in-Time Key Revocation

* **Machine-Readable Training Opt-Out (`--do-not-train`):** Pass `--do-not-train` to `c2pa-mark` to embed `"training_mining_policy": "notAllowed"` (`org.suitemark.training-mining` & EU AI Act Article 53(1)(c) TDM reservation) directly inside the `ES256`-signed `claim_bytes()` payload.
* **Point-in-Time Key Revocation (`verify_signature_with_revocation`):** If a developer signing key is compromised at `revoked_at_unix`, verifiers enforce `claim_timestamp_utc < revoked_at_unix` so commits signed prior to key compromise remain valid while commits signed at or after revocation are rejected.
---

## Security & Post-Quantum FAQ: How SuiteMark Protects Creators, Developers & Legacy Catalogs

### 1. Does SuiteMark encrypt my source code or creative files?
**No—SuiteMark uses cryptographic digital signatures, not encryption.** Your source files, audio/media deliverables, ASTs, and deterministic build hashes remain completely untouched and readable. Because SuiteMark does not lock your assets inside proprietary encrypted containers, there is **zero "harvest now, decrypt later" risk** and zero vendor lock-in.

### 2. Why are NIST Post-Quantum (PQC) signatures (`ML-DSA-65` & `SLH-DSA`) built into SuiteMark?
Classical elliptic-curve signatures (`ES256`) can eventually be forged by quantum computers or advanced AI-assisted cryptanalysis. SuiteMark supports **crypto-agile hybrid signing (`ES256+ML-DSA-65`)** and hash-based archival signing (**`SLH-DSA-SHA2-128s`**, NIST FIPS 205). Because manifests live out-of-tree in `refs/notes/c2pa`, larger post-quantum signatures (3.3 KB–7.8 KB) never bloat your source files or break legacy build pipelines.

### 3. What happens to my legacy software and already-marked works?
You never have to re-export or re-commit older projects:
- **Legacy Software Keeps Working:** Hybrid envelopes carry a standard `ES256` signature alongside the `ML-DSA-65` signature, so older CI tools and browsers keep verifying seamlessly.
- **Retroactive PQC Counter-Signing:** Older `ES256`-marked commits and catalogs can be counter-signed with `ML-DSA-65` or `SLH-DSA` over their original manifest hash—wrapping years of existing work in quantum-safe protection while preserving original timestamps and ledger anchors.
### 4. My legacy database or CI pipeline only accepts 64-byte signatures—how does it handle 3.3 KB–7.8 KB PQC signatures?
**Legacy systems never have to store or parse multi-kilobyte PQC blobs:**
- **32-Byte Legacy Anchor Stubs:** Your legacy database column, file header, or commit trailer stores only a fixed **32-byte SHA-256 anchor hash** (or your existing 64-byte `ES256` signature). The full `ML-DSA-65` (FIPS 204) or `SLH-DSA` (FIPS 205) envelope lives out-of-tree in `refs/notes/c2pa` or a detached sidecar.
- **Merkle Tree Batching (>95% Smaller):** For millions of legacy items, SuiteMark hashes items into a SHA-256 Merkle tree and signs **only the 32-byte Merkle root** with PQC—giving every legacy item quantum-safe proof with ~320 bytes of inclusion path instead of 7.8 KB per item.
### 6. How do creators or data teams attach affirmative training licenses (EU AI Act Art. 53(1)(d)) for free?
In addition to --do-not-train (Art. 53(1)(c) opt-out), Layer 1 includes free affirmative licensing and dataset summary validation:
- **Commit / Artifact Licensing:** Run c2pa-mark --license-id MIT,CC-BY-4.0 or c2pa-mark --license-id LicenseRef-Creator-SplitSheet to bind an SPDX or custom LicenseRef- identifier directly into refs/notes/c2pa.
- **Dataset Summary Audit:** Validate corpus-level EU AI Act Art. 53(1)(d) Training Content Summaries offline with c2pa-verify --dataset-summary summary.json against schemas/dataset-licensing-summary.schema.json.
---

## EU Copyright (DSM Directive) & EU AI Act Regulatory Mapping
SuiteMark provides technical compliance primitives mapped directly to the statutory text of **Directive (EU) 2019/790 (DSM Directive)** and **Regulation (EU) 2024/1689 (EU AI Act)**:

| Statutory Provision | Legal Requirement | SuiteMark Technical Mechanism | Attestation Scope |
| :--- | :--- | :--- | :--- |
| **DSM Directive (EU) 2019/790, Art. 4(1)** | Text & Data Mining (TDM) permitted only on **lawfully accessed** works where rights are not reserved. | Tracks cquisition_channel, SPDX / LicenseRef- identifiers, and greement_sha256 digests in dataset-licensing-summary.schema.json. | Cryptographic claim & contract digest integrity |
| **DSM Directive (EU) 2019/790, Art. 4(3)** | Rightholders may reserve TDM rights in an **appropriate, machine-readable manner**. | Signs org.suitemark.training-mining: notAllowed (--do-not-train) into out-of-tree efs/notes/c2pa manifests (and resilient 8x8 DCT-II watermark pointers). | Machine-readable rights reservation |
| **EU AI Act Art. 50(2) & Art. 50(4)** | Synthetic output disclosure (50(2)) vs. human-reviewed editorial responsibility exemption (50(4)). | Enforces anti-rubber-stamp >=500 bps (5%) human-edit threshold and emits offline-verifiable eu-ai-act-certificate.schema.json proofs. | Technical threshold verification |
| **EU AI Act Art. 53(1)(c)** | GPAI providers must maintain a policy to identify and respect **Art. 4(3) DSM Directive** rights reservations. | c2pa-verify enforces opt_out_screening_passed and accounts for 	raining_not_allowed_excluded_count across corpus rollups. | Automated opt-out exclusion audit |
| **EU AI Act Art. 53(1)(d)** | GPAI providers must publish a **Training Content Summary** detailing data sources, licensing, and opt-outs. | dataset-licensing-summary.schema.json + c2pa-verify --dataset-summary verifies ES256 signatures, AND/OR license grants, and exact item-count reconciliation. | cryptographic_claim_integrity_only |
### 6. How do creators or data teams attach affirmative training licenses (EU AI Act Art. 53(1)(d)) for free?
In addition to `--do-not-train` (Art. 53(1)(c) opt-out), Layer 1 includes free affirmative licensing and dataset summary validation:
- **Commit / Artifact Licensing:** Run `c2pa-mark --license-id "MIT OR Apache-2.0"` or `c2pa-mark --license-id LicenseRef-Creator-SplitSheet` to bind SPDX expressions or custom `LicenseRef-` identifiers directly into `refs/notes/c2pa`.
- **Dataset Summary Audit:** Validate corpus-level EU AI Act Art. 53(1)(d) Training Content Summaries offline with `c2pa-verify --dataset-summary summary.json --public-key-hex <HEX>` against `schemas/dataset-licensing-summary.schema.json`.

### 7. How do I generate EU-compliant `robots.txt` and W3C `/.well-known/tdmrep.json` files automatically?
Because web crawlers check domain-level files while social/CDN reposts strip metadata, SuiteMark bridges both layers from one CLI:
- **Opt-Out (`--do-not-train`):** Run `c2pa-mark export-web-tdm --out-dir ./public` to generate `/.well-known/tdmrep.json` (`tdm-reservation: 1`) and `robots.txt` rules for major AI crawlers (`GPTBot`, `ClaudeBot`, `CCBot`, `Google-Extended`, `Bytespider`, `Applebot-Extended`, `Meta-ExternalAgent`, `Amazonbot`).
- **Affirmative License Policy:** Run `c2pa-mark export-web-tdm --out-dir ./public --allow-training --policy-url https://suitemark.org` to publish `tdm-reservation: 0`.

## Modifying Own Works (`--supersedes` & `--allow-train`)
To update training permissions or amend a prior commit manifest without breaking key-continuity:
```bash
c2pa-mark --attest-authorship --commit HEAD --human-did "did:web:creator.example" --allow-train --license-id CC-BY-4.0 --supersedes <prev-manifest-sha256>
```
`c2pa-verify` automatically enforces `verify_supersession_chain` (same signer key + monotonic sequence `seq`).

## Pre-Write Existing-Mark Inspection & RFC 3161 Time-Stamping (`v0.3.3+`)
- **Automatic Pre-Write Check:** Before attaching a manifest to `refs/notes/c2pa`, `c2pa-mark` inspects the target commit for existing provenance marks and enforces the 3-state rule (Unmarked + external DRM/EULA non-conferral notice, Permissive `c2pa.ingredient` lineage, or Restricted `--do-not-train` owner/stakeholder lock).
- **RFC 3161 Trusted Time-Stamping (`--tsa-url`):** Pass `--tsa-url <RFC3161_TSA_ENDPOINT>` to attach a DER-encoded RFC 3161 `TimeStampToken` (`sigTst.tstTokens`, SHA-256 OID `2.16.840.1.101.3.4.2.1`) to the out-of-tree signature envelope.
## Structured JSON Telemetry & C2PA Error Codes (`SUITEMARK_LOG=json`)

Set `SUITEMARK_LOG=json` to emit machine-readable JSON diagnostic events on `stderr` across `c2pa-mark`, `c2pa-verify`, and `c2pa-mcp` without polluting `stdout` (safe for JSON-RPC 2.0 stdio pipes and CI/CD parsers):

| C2PA Status Code | Trigger Condition |
| :--- | :--- |
| `claimSignature.validated` | Valid C2PA v2.2 JUMBF manifest, assertion hashes, and `ES256` signature |
| `manifest.inaccessible` | Truncated/corrupt JUMBF box, missing `c2pa.claim.v2`, or empty `c2pa.assertions` |
| `assertion.hashedURI.mismatch` | Embedded assertion SHA-256 digest does not match `c2pa.claim.v2` |
| `assertion.dataHash.mismatch` | Target `--asset` SHA-256 digest does not match `c2pa.hash.data` |
| `signingCredential.untrusted` | Certificate public key does not match pinned `--public-key-hex` trust anchor |
| `claimSignature.mismatch` | `COSE_Sign1` `ES256` signature verification failed |

### External `.c2pa` JUMBF Manifests, Ingredients & X.509 Trust Anchors
- **Generate Detached `.c2pa` Manifests with Ingredients:** Pass `--out-c2pa <FILE.c2pa> --asset <FILE> --cert-chain <CHAIN.pem>` plus repeatable `--ingredient <PATH>` to `c2pa-mark` to emit C2PA v2.2 JUMBF manifests with `c2pa.ingredient.v3` and `c2pa.actions.v2` (`allActionsIncluded: true`).
- **C2PA CPL Conformance Scope:** C2PA Conforming Products List (CPL) evaluation covers detached `.c2pa` sidecar generation and validation (`externalManifests.generation` / `externalManifests.validation`) for the 20 declared non-embedded document, text, markup, and archive MIME types (`text/plain`, `text/markdown`, `text/csv`, `text/tab-separated-values`, `text/html`, `application/xml`, `text/xml`, `application/xhtml+xml`, `application/pdf`, `application/epub+zip`, OOXML, OpenDocument, `application/oxps`, and `application/x-zip-based`); arbitrary binary/source files outside those 20 MIME types use SuiteMark's general detached SHA-256 sidecar mode.
- **Verify External `.c2pa` Manifests Against X.509 PEM Trust Anchors:** Pass `--c2pa-file <FILE.c2pa> --asset <FILE> --trust-anchors <TRUST_STORE.pem>` (or `C2PA_TRUST_ANCHORS`) to `c2pa-verify` to validate the embedded `x5c` certificate chain up to a trusted root/intermediate CA (`signingCredential.untrusted` on mismatch).

### Encrypted Keystore (`AES-256-GCM`) & Key Rotation (`O.2-L1-R1`–`R3`)
- **Initialize Encrypted Keyfile:** `c2pa-mark init-key --out-key signing.enc.json --passphrase-env C2PA_KEY_PASSPHRASE --ttl-hours 720` (encrypts P-256 private key at rest with `PBKDF2-HMAC-SHA256` 600,000 rounds + `AES-256-GCM`, enforces owner-only ACLs, and zeroizes volatile key buffers immediately after signing).
- **Rotate Signing Key:** `c2pa-mark rotate-key --old-key signing.enc.json --new-key signing-v2.enc.json --new-key-id key-v2 --passphrase-env C2PA_KEY_PASSPHRASE` (generates a new P-256 keypair, updates lease, and marks the predecessor key retired).

## Optional Layer 2 Registry Anchoring & Opt-In Storage Consent (0.3.4-dev)
- **100% Local by Default:** Signing and downloading .json / .c2pa proofs never uploads raw files or private keys.
- **Explicit Opt-In Key-Possession Proof:** Creators who explicitly opt in to anchor a detached public receipt hash & DID authenticate via ES256 challenge-response (POST /v1/auth/challenge -> POST /v1/auth/verify-key with storage_consent_granted: true) and default to 
on_exclusive rights.

### v0.3.4-dev Split-Sheet & Opt-In Registry Notes
- **Local-First Default:** Signing files in `studio.html` or `c2pa-mark` embeds your N-party split sheet directly into the local signed receipt without transmitting data to any server.
- **Explicit Opt-In Anchoring:** Checking the optional Layer 2 consent toggle in `studio.html` records a UTC consent timestamp and anchors your public receipt and split sheet to your chosen clearinghouse endpoint (`?registry=...`).
### Negotiated Compute & Outcome-Based Splits Workflow (v0.3.4-dev)
- **External & Multi-Tool Works:** When bringing works created outside SuiteMark without token logs, enter the agreed compute invoice or flat compute allowance (declared_compute_micros) alongside any outcome milestones; every stakeholder must co-sign the resulting canonical_terms_sha256 digest before settlement activates.
## 4-Layer Video & Media Anti-Scraping + Opt-In Visible Copyright CMI Strategy
- **Why Pure Technical Blocking Fails on Open Video:** Any video playable in an unauthenticated browser can be screen-captured, and pixel-level adversarial cloaking (e.g., Glaze/Nightshade) degrades under H.264/H.265/AV1 compression and frame resampling, while container metadata stripping (fmpeg -map_metadata -1, exiftool -all=) wipes header-only notices in under a millisecond.
- **4-Layer Defense & Economic Leverage Stack:**
  1. **Gated Streaming (HLS/DASH + Short-Lived Signed URLs):** Serve full-resolution video/audio masters behind expiring authenticated tokens (60–120s TTL) rather than raw public .mp4/.wav URLs to stop automated bulk crawler scraping.
  2. **Hardware DRM (Widevine / FairPlay EME):** Keeps compressed frames decrypted only inside the hardware media pipeline to block direct stream ripping.
  3. **Opt-In Visible Copyright Mark + Embedded CMI (17 U.S.C. § 1202):** Creators can optionally generate a derived distribution copy stamped with a visible copyright badge (© YYYY [Creator] • All Rights Reserved • Do Not Train • SuiteMark) plus embedded XMP/IPTC/text DMI-PROHIBITED CMI, then sign **that exact stamped file** with a detached .c2pa sidecar (keeping raw masters untouched). Because visible marks decode directly into AI training pixel tensors, cropping or inpainting them out establishes willful CMI removal under **17 U.S.C. § 1202(b)** and **EU AI Act Art. 53(1)(c)**.
  4. **Per-Buyer Forensic Watermark + Detached .c2pa Receipt:** Combines buyer-specific 80-bit DCT-II / dHash / SimHash64 perceptual binding (POST /v1/inspect) with co-signed, gross-first 10,000 bps + outcome milestone licensing so paying creators directly is cheaper and safer for AI labs than scraping.
- **CMI Stripping Detector (c2pa-verify --check-cmi-removal):** Audits suspect scraped/re-uploaded files for removal of 17 U.S.C. 1202 / DMI-PROHIBITED CMI and emits ERR_CMI_INTENTIONALLY_STRIPPED for 17 U.S.C. § 1202(b) evidentiary records.

## Signing Studio Encrypted Keystore (suitemark-keystore/v1), Binary .c2pa Inspector & Web TDM Check
- **Encrypted Browser Keystore (Save Key / Load Key):** Supplying an optional passphrase derives a 256-bit key via WebCrypto PBKDF2-SHA256 (600,000 iterations) and encrypts the JWK keypair with AES-256-GCM (suitemark-keystore/v1).
- **Binary .c2pa JUMBF Box Inspector:** Open the **Rubrics** tab in studio.html and click **Inspect Binary .c2pa JUMBF** to parse ISO/IEC 19566-5 superboxes (jumb, jumd, cbor, json) locally in RAM.
- **Web Crawler TDM Alignment Audit:** Run c2pa-verify --check-web-tdm --web-root . to verify /.well-known/tdmrep.json and obots.txt policies against EU AI Act Art. 53(1)(c).
