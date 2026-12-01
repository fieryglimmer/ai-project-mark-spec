# Technical & Regulatory Architecture Brief: `ai-project-mark`

**Non-Invasive C2PA Code Provenance, Dual-Bound Watermarking & Neutral Bounded-Compute Settlement**  
*Status: **Patent Pending** (USPTO Provisional Application Filed Nov. 26, 2026) | Aligned with `SPEC.md` v0.3.0*

---

## 1. Executive Summary

As generative AI becomes embedded across software engineering and digital media workflows, enterprises, creators, and regulators face three unresolved structural gaps:
1. **Invasive Metadata Breaks Developer Tooling:** Injecting provenance headers into source files corrupts file hashes, breaks deterministic builds, and pollutes version-control diffs.
2. **Metadata Stripping Breaks Media Traceability:** Social and distribution pipelines routinely strip external C2PA JUMBF headers, severing links to human authorship and licensing terms.
3. **Unbounded Compute & Regulatory Exposure:** Creators lack deterministic protections against runaway AI compute costs, while deployers face strict **Regulation (EU) 2024/1689 (EU AI Act) Article 50** obligations for machine-readable marking, EU/EEA data residency, and tamper-evident auditability.

**SuiteMark** (`ai-project-mark-spec`) solves all three through an open, vendor-agnostic provenance standard (`c2pa-project-core` & `c2pa-project-cli`, Apache-2.0 / MIT) paired with a neutral, compliance-first clearinghouse reference architecture (`c2pa-clearinghouse`).

---

## 2. Core Technical Innovations

### A. Out-of-Tree C2PA `ES256` Provenance in Git Notes (`refs/notes/c2pa`)
* **Zero Source-Tree Mutation:** `c2pa-mark` serializes canonical `c2pa.code.provenance` claims binding the project UUID, human initiator Decentralized Identifier (`DID`), AI model/checkpoint identifier, line-level human/AI attribution counts, and integer micro-dollar compute telemetry.
* **Hardware-Backed Signatures:** Digests are signed via PKCS#11 HSM (`CKM_ECDSA` P-256), normalized from ASN.1 DER to raw 64-byte `(r || s)` COSE `ES256` format, and stored in **`refs/notes/c2pa`**, leaving source files, compiler outputs, and Git diffs 100% untouched.
* **Automated Compliance Auditing:** `c2pa-verify` audits commit ranges and emits machine-readable **EU AI Act Article 50 Compliance Certificates**.

### B. 64-Bit C2PA Claim Hash Dual-Binding in DCT-II Watermarks
* **Survives Header Stripping:** For visual media, `c2pa-clearinghouse` embeds an 80-bit payload—the **first 64 bits of the canonical C2PA manifest SHA-256 hash** plus a **16-bit keyed integrity tag**—differentially across symmetric mid-frequency AC coefficients `(3,4)` and `(4,3)` of pseudo-randomly selected `8x8` luminance `DCT-II` blocks.
* **Cryptographic Lookup Recovery:** Even if external C2PA manifests are stripped in transit, verifiers recover the 64-bit claim pointer to retrieve the full HSM-signed manifest and human copyright record.

### C. Deterministic 64-Bit Integer Bounded-Compute Settlement
* **Zero Floating-Point Drift:** All financial calculations execute in unsigned 64-bit/128-bit integer micro-dollars (`1 USD = 1,000,000 micros`) and basis points (`10,000 bps = 100%`).
* **Human-First Residual Guarantee:** Upfront AI compensation is strictly bounded by `min(floor(V * M / 10000), floor(F * C / 10000))`, guaranteeing 100% of commercial residual—and 100% of downstream royalties after a time-decaying schedule reaches its cumulative cap—accrues to the human creator.

### D. Zero-Trust, EU-Compliant Neutral Clearinghouse Control Plane
* **Pre-Inspection Data-Residency Gate:** Ingress requests are validated against regional deployment boundaries (`X-User-Jurisdiction` vs. `node_region`) *before* payload inspection, logging, or disk I/O, returning `403 Forbidden` with a compliant cluster `routing_hint` on mismatch.
* **Fail-Closed Policy & Consensus:** Stateless OPA policy evaluation blocks unmarked outputs on any error; signing keys synchronize across a 3-node Raft cluster over `rustls` mutual TLS backed by a CRC32-verified Write-Ahead Log (`fdatasync`), while audit batches commit atomically (`If-None-Match: *`) to WORM S3 Apache Iceberg/Parquet storage.

---

## 3. Standardization & Licensing Posture

* **Open Provenance Layer (`c2pa-project-core`, `c2pa-project-cli`):** Dual-licensed under **Apache-2.0 / MIT** to support open adoption across developer toolchains and contribution to **C2PA** and **CEN-CENELEC JTC 21 / ETSI** EU AI Act Article 50 harmonized standards (subject to standard FRAND / royalty-free working-group IPR disclosures).
* **Neutral Clearinghouse Infrastructure (`c2pa-clearinghouse`):** Available for enterprise deployment and licensed clearinghouse operation.
---

## Universal Multi-Detector Aggregation & Anti-Laundering Defense (SuiteMark)
Frontier AI labs embed fragmented, single-vendor watermarks (token Green-List sampling in text, SynthID/AudioSeal in media, or C2PA JUMBF headers) that fail silently when paraphrased, cropped, re-encoded, or stripped. **SuiteMark** acts as the neutral verification hub (POST /v1/inspect) combining:
1. **Out-of-Tree Cryptographic Provenance (efs/notes/c2pa & C2PA JUMBF):** Verifies ES256 signatures and human oversight (EU AI Act Art. 50(4)) without mutating source code tokens or breaking build hashes.
2. **Pluggable Vendor Watermark Adapters:** Normalizes external detector telemetry (SynthID, AudioSeal/VideoSeal, Tree-Ring) into one unified MultiSignalInspectionReport.
3. **Multi-Crop Perceptual & Text Shingle Anti-Laundering:** Combines 64-bit DCT-II pointers, 4-region MultiCropFingerprint (dHash), and 64-bit shingled SimHash text fingerprinting so border-cropped images or synonym-paraphrased prose still resolve to registered catalog assets and trigger fail-closed payout holds (HOLD_PAYOUT_AND_REQUIRE_PROVENANCE).
4. **Anti-Watermark-Scraping & Content-Binding Defense (erify_watermark_content_binding):** Prevents whole-watermark cloning ("badge transplant" from an approved asset onto an unreviewed/infringing work) and partial patch/stem scraping by binding every 64-bit DCT-II claim pointer to the registered asset's MultiCropFingerprint / git_tree_sha256 / TextFingerprint—flagging WATERMARK_SCRAPING_CLONE_DETECTED or PARTIAL_CONTENT_SCRAPING_DETECTED when watermark and content diverge.
5. **Anti-Squatting & Prior-Creation Adjudication (challenge_prior_creation & 14-Day Cooling-Off):** Enforces a 14-day escrow cooling-off hold on newly registered works (CoolingOffHold) and immediately freezes payouts (DisputedHold) whenever a creator presents an earlier cryptographic timestamp (efs/notes/c2pa, RFC 3161, or hardware C2PA signature).
5. **Anti-Squatting & Prior-Creation Adjudication (challenge_prior_creation & 14-Day Cooling-Off):** Enforces a 14-day escrow cooling-off hold on newly registered works (CoolingOffHold) and immediately freezes payouts (DisputedHold) whenever a creator presents an earlier cryptographic timestamp (efs/notes/c2pa, RFC 3161, or hardware C2PA signature).
6. **Fail-Closed Zero-Trust & WORM Ransomware Immunity (44/44 Conformance Tests):** Enforces strict input sanitization (alidate_safe_identifier + bounded payload limits), fail-closed production authentication (C2PA_AUTH_SECRET), $0 client custody (BYOR), PKCS#11 HSM/KMS key isolation, and ObjectLockMode::Compliance WORM SHA-256 snapshot sealing (WormSnapshotSeal).
7. **Delegated Third-Party Representation & Posthumous / Hanging Estate Governance (DelegatedRepresentationGrant & EstateSuccessionStatus):** Supports creator-signed (ES256) agency/guild mandates with transparent commission splitting (<= 5,000 bps), automatic termination of pre-death agency mandates upon death, segregated suspense accrual (HangingEstateEscrow) for unclaimed estates without freezing living co-owners, and probate-verified succession transfers (VerifiedEstateSuccession).
7. **Delegated Third-Party Representation & Posthumous / Hanging Estate Governance (DelegatedRepresentationGrant & EstateSuccessionStatus):** Supports creator-signed (ES256) agency/guild mandates with transparent commission splitting (<= 5,000 bps), automatic termination of pre-death agency mandates upon death, segregated suspense accrual (HangingEstateEscrow) for unclaimed estates without freezing living co-owners, and probate-verified succession transfers (VerifiedEstateSuccession).
8. **End-to-End Idempotency & Uniqueness Invariants:** Enforces strict deduplication across settlement IDs, royalty periods, split-sheet holder_did entries (DuplicateRightsHolder), and catalog content fingerprints (erify_no_duplicate_content).
9. **Tamper-Evident SHA-256 Hash-Chained Audit Trail (ChainedAuditEntry & erify_audit_chain):** Pairs crash-safe sync CRC-32 WAL framing and 7-year WORM Compliance Parquet snapshots (WormSnapshotSeal) with sequential SHA-256 hash-chaining (seq, prev_entry_sha256, entry_sha256), immediately detecting any historical edit, deletion, or reordering (47/47 automated conformance & security tests passing).
---

## Real-World Problems Solved by the SuiteMark Layer 1 Open Standard
...