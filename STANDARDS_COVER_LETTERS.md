# Standards Working Group Submission Packet (`v0.3.1`)

**Reference Specification:** <https://suitemark.org> (Repo: fieryglimmer/ai-project-mark-spec on GitHub)  
**Open-Source Reference SDK (MIT OR Apache-2.0):** <https://suitemark.org> (Repo: fieryglimmer/ai-project-mark-spec on GitHub)  
**IP Disclosure Notice:** Patent Pending (USPTO Provisional Application Filed Nov. 26, 2026). Layer 1 technical schemas, specification, and reference Rust CLI (`c2pa-mark` / `c2pa-verify`) are contributed under **MIT OR Apache-2.0** for royalty-free standard implementation.

---

## 1. Cover Submission — CEN-CENELEC JTC 21 (Artificial Intelligence)
**Target Working Group:** CEN-CENELEC JTC 21 (European Harmonized Standards for Regulation (EU) 2024/1689 — EU AI Act)  
**Subject:** Technical Input & Open Reference Implementation for EU AI Act Article 50(2)/(4)/(5) & Article 53(1)(c) Machine-Readable Provenance

Dear Chair and Members of CEN-CENELEC JTC 21,

I am submitting for the Working Group's consideration a complete, RFC 2119 normative technical specification and working open-source reference implementation (`ai-project-mark-spec`, v0.3.1) addressing machine-readable AI transparency, human-oversight proof, and copyright rights-reservation signaling under **Regulation (EU) 2024/1689 (EU AI Act) Articles 50 and 53(1)(c)**.

### Key Technical Contributions
1. **Non-Destructive Out-of-Tree Provenance (`refs/notes/c2pa`):** Attaches `ES256` (ECDSA P-256) signed provenance assertions to Git commits and digital deliverables without mutating source files, Abstract Syntax Trees, or deterministic build hashes.
2. **Article 50(2) & Article 50(4) Distinction (`EuAiActComplianceCertificate`):** Provides offline-verifiable JSON Schemas and CLI auditing (`c2pa-verify`) distinguishing synthetic generation (`Article 50(2)`) from human-reviewed editorial works (`Article 50(4)`).
3. **Article 53(1)(c) Consent-First Rights Reservations:** Standardizes machine-readable `AllRightsReserved` and unanimous multi-holder split-sheet (`10,000 bps`) verification alongside creator-selected market scope (`UsNonEuOnly` vs. `GlobalIncludingEu`).
4. **Strict Separation of Technical Standard & Financial Rails:** Payment mechanisms and commercial clearing are explicitly scoped out of the normative technical standard so validators remain neutral and interoperable across Member States.

**Full Normative Text & Conformance Suite:**  
* Normative Specification: <https://suitemark.org> (Repo: fieryglimmer/ai-project-mark-spec on GitHub)  
* JSON Schema Suite (Draft 2020-12): <https://github.io | Repo: https://github.com/tree/main/schemas>  

I welcome the opportunity to present this contribution or answer technical questions from the Working Group.

Sincerely,  
**SuiteMark Technologies (SuiteMark Open Provenance SDK)**  
**Contact:** pilots@suitemark.org | **Portal:** https://suitemark.org

---

## 2. Cover Submission — ETSI TC SAI (Securing Artificial Intelligence)
**Target Working Group:** ETSI Technical Committee on Securing Artificial Intelligence (TC SAI)  
**Subject:** Technical Contribution: Dual-Bound C2PA & 64-Bit DCT-II Watermark Resilience Against Metadata Stripping

Dear Chair and Delegates of ETSI TC SAI,

Please find enclosed a technical specification and working Rust reference implementation (`ai-project-mark-spec`, v0.3.1) addressing cryptographic provenance integrity and watermark persistence under adversarial re-encoding and metadata stripping.

### Security & Integrity Highlights
1. **80-Bit `8x8` Luminance `DCT-II` Dual-Binding:** Embeds a 16-bit magic header (`0xC2PA`) and the **64-bit prefix of `claim_sha256`** directly into mid-frequency luminance DCT coefficients, allowing verifiers to recover the full `ES256`-signed C2PA manifest even after JUMBF/EXIF headers are stripped by social platforms or CDNs.
2. **Out-of-Tree Software Supply-Chain Provenance (`refs/notes/c2pa`):** Cryptographically binds model ID, version, human initiator DID, and line-level AI contribution ratios to immutable Git commit hashes without altering source code integrity.
3. **Fail-Closed Regional Residency & Content-Agnostic Neutrality:** Enforces GDPR Chapter V regional pinning (`X-User-Jurisdiction`) while restricting assertions strictly to technical provenance and voluntary rights reservations.

**Repository & Conformance Suite (`cargo test --workspace`):**  
* <https://suitemark.org> (Repo: fieryglimmer/ai-project-mark-spec on GitHub)

Sincerely,  
**SuiteMark Technologies (SuiteMark Open Provenance SDK)**  
**Contact:** pilots@suitemark.org | **Portal:** https://suitemark.org

---

## 3. Cover Submission — Coalition for Content Provenance and Authenticity (C2PA / ISO 22144)
**Target Working Group:** C2PA Technical Working Group (Assertions & Out-of-Tree Bindings)  
**Subject:** Proposed Custom Assertion Profile: `org.suitemark.code.provenance` & Out-of-Tree Git Notes Binding (`refs/notes/c2pa`)

Dear C2PA Technical Working Group,

We submit for review a proposed custom C2PA assertion profile (`org.suitemark.code.provenance`) and out-of-tree binding specification (`ai-project-mark-spec`, v0.3.1) extending Content Credentials to software repositories, build pipelines, and multi-holder rights reservations.

### Summary of Proposed Assertion Profile
1. **Out-of-Tree Git Notes Binding (`refs/notes/c2pa`):** Rather than embedding JUMBF boxes inside plain-text source files (which breaks compilers and deterministic build hashes), `org.suitemark.code.provenance` attaches `ES256`-signed manifests to `refs/notes/c2pa` keyed to the commit SHA.
2. **Dual-Bound Visual Media Pointer:** Pairs standard C2PA JUMBF manifests with an imperceptible 80-bit `DCT-II` watermark encoding the 64-bit `claim_sha256` lookup prefix for soft-binding recovery when JUMBF headers are stripped.
3. **Interoperable JSON Schema & Reference CLI (`c2pa-mark` / `c2pa-verify`):** Released under **MIT OR Apache-2.0** with automated test vectors (`cargo test --workspace`) and EU AI Act Article 50 compliance certificate generation.

**Specification & Reference Implementation:**  
* Technical Spec: <https://suitemark.org> (Repo: fieryglimmer/ai-project-mark-spec on GitHub)  
* EU Regulatory Mapping: <https://suitemark.org> (Repo: fieryglimmer/ai-project-mark-spec on GitHub)  
* JSON Schemas: <https://suitemark.org> (Repo: fieryglimmer/ai-project-mark-spec on GitHub)  

Respectfully submitted,  
**SuiteMark Technologies (SuiteMark Open Provenance SDK)**  
**Contact:** pilots@suitemark.org | **Portal:** https://suitemark.org
