# Normative Technical Specification & Conformance Submission: `org.suitemark.code.provenance` & Out-of-Tree AI Transparency (`v0.3.2`)

**Prepared For:** CEN-CENELEC JTC 21 (Artificial Intelligence), ETSI TC SAI (Securing Artificial Intelligence), & Coalition for Content Provenance and Authenticity (C2PA / ISO 22144)  
**Intellectual Property Notice:** Patent Pending (USPTO Provisional Application Filed Nov. 26, 2026). Layer 1 Open Technical Standard (`SPEC.md`, `EU_STANDARDS_SUBMISSION.md`, JSON Schemas, `c2pa-project-core`, `c2pa-project-cli`) licensed under **MIT OR Apache-2.0** for royalty-free standard implementation.  
**Governance & Standards Intake:** Linux Foundation & C2PA Membership Applications Submitted (standards@suitemark.org); C2PA Conformance Program Expression of Interest Submitted (Dec. 2026).
**Reference Repositories:**  
* Public Layer 1 Open-Standard SDK: <https://suitemark.org> (fieryglimmer/ai-project-mark-spec on GitHub)  

---

## 1. Normative Scope & Out-of-Scope Boundaries (RFC 2119)

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this specification are to be interpreted as described in **RFC 2119** and **RFC 8174**.

### 1.1 In Scope (Normative Technical Standard)
This specification defines a machine-readable, cryptographically verifiable provenance and regulatory transparency profile covering:
1. **Out-of-Tree Source Code & Software Provenance (`refs/notes/c2pa`):** Cryptographic attestation of human-initiated, AI-assisted software artifacts without mutating source files, Abstract Syntax Trees (ASTs), or deterministic build hashes.
2. **Dual-Bound Media & Binary Provenance:** Binding `ES256` (ECDSA P-256) C2PA JUMBF manifests with an imperceptible 80-bit `8x8` luminance `DCT-II` watermark carrying a **64-bit `claim_sha256` lookup pointer**.
3. **Machine-Readable EU AI Act Article 50 Compliance Certificates:** Deterministic, offline-verifiable compliance attestations distinguishing synthetic generation (`Article 50(2)`) from human-reviewed editorial works (`Article 50(4)`).
4. **Consent-First Rights-Reservation & Jurisdiction Metadata (`Article 53(1)(c)`):** Standardized signaling for pre-existing intellectual property reservations (`AllRightsReserved`), multi-holder split-sheet consent (`10,000 bps`), and creator-selected market scope (`UsNonEuOnly` vs. `GlobalIncludingEu`).

### 1.2 Explicitly Out of Scope (Commercial & Financial Execution Layer)
**Payment rails, banking institutions, financial settlement, invoicing, and commercial fee clearing are explicitly OUT OF SCOPE of this technical standard.** Implementations **MAY** pass optional economic-terms assertions (`c2pa.project.terms`) to independent commercial clearinghouses or payment processors, but conformant technical validators **SHALL NOT** require any specific financial institution, currency, or payment network to verify provenance or EU AI Act Article 50 compliance.

---

## 2. Normative Mapping to Regulation (EU) 2024/1689 (EU AI Act)

| EU AI Act Provision | Statutory Mandate | Normative Technical Mechanism in This Specification | Verification Schema / Artifact |
| :--- | :--- | :--- | :--- |
| **Article 50(2)** | Providers of AI systems generating synthetic audio, image, video, or text outputs **SHALL** ensure outputs are marked in a machine-readable format and detectable as artificially generated or manipulated. | Out-of-tree `org.suitemark.code.provenance` JSON-LD / CBOR manifest signed with `ES256` (`refs/notes/c2pa`), paired with a 64-bit `DCT-II` claim-hash pointer for visual media. | [`schemas/c2pa-code-provenance.schema.json`](schemas/c2pa-code-provenance.schema.json) |
| **Article 50(4)** | Disclosure obligations **SHALL NOT** apply where AI-assisted content undergoes human review or editorial control and a natural or legal person holds editorial responsibility. | Explicit cryptographic binding of `human_initiator_did`, `ai_generated_lines` vs. `total_committed_lines`, and human co-signature (`PartyRole::HumanCreator`). | [`schemas/eu-ai-act-certificate.schema.json`](schemas/eu-ai-act-certificate.schema.json) |
| **Article 50(5)** | Information **SHALL** be provided in a clear and distinguishable manner at the latest at the time of first interaction or exposure, in accessible, machine-readable form. | Deterministic `EuAiActComplianceCertificate` emitted by `c2pa-verify`, verifiable offline without proprietary cloud dependencies. | `c2pa-verify` CLI & `EuAiActComplianceCertificate` |
| **Article 53(1)(c)** | Providers **SHALL** put in place a policy to comply with Union copyright law, including identifying and respecting reservations of rights (TDM opt-outs). | Standardized `CatalogEntry` rights-reservation assertion enforcing `AllRightsReserved` blocks unless unanimous co-owner `ES256` consent is present. | [`schemas/catalog-registration.schema.json`](schemas/catalog-registration.schema.json) |

---

## 3. Built-In Architectural Defenses Against Technical, Legal & Policy Objections

### Defense 1: Non-Destructive Software & Build Integrity (Why In-File Marking Fails)
* **Objection:** Embedding C2PA manifests or watermarks directly inside source code files (`.rs`, `.py`, `.c`, `.ts`) corrupts syntax, invalidates deterministic compiler hashes, breaks SBOM reproducibility, and fails security linters.
* **Normative Defense:** Implementations **MUST** attach software provenance out-of-tree via Git Object Notes (`refs/notes/c2pa`) keyed directly to the immutable Git commit SHA-1/SHA-256 object ID (`commit_sha`). The working tree remains byte-for-byte untouched while `c2pa-verify` audits entire commit ranges cryptographically.

### Defense 2: Content-Agnostic Neutrality & Protection of Lawful Expression
* **Objection:** Provenance mandates risk becoming centralized censorship or viewpoint-policing bottlenecks that chill lawful political, artistic, or scientific expression.
* **Normative Defense:** Conformant implementations **MUST** remain strictly **content-agnostic**. Cryptographic assertions (`org.suitemark.code.provenance` and `c2pa.catalog.registration`) attest **solely** to **authorship attribution, compute telemetry, and voluntary rights reservations**—never ideological or viewpoint screening. Transparency under Article 50 is achieved purely via invisible, non-invasive machine-readable metadata (`refs/notes/c2pa` and imperceptible `DCT-II` coefficients) without altering creative expression.

### Defense 3: Creator Sovereignty, Unanimous Co-Owner Consent & Jurisdiction Geofencing
* **Objection:** Automated cross-border distribution or derivative reuse risks subjecting creators to foreign regulatory regimes without consent or violating EU/UK joint-authorship unanimity rules.
* **Normative Defense:**
  1. Every `CatalogEntry` **MUST** carry an explicit creator-selected `DistributionScope` (`UsNonEuOnly` vs. `GlobalIncludingEu`). Assets marked `UsNonEuOnly` **MUST NOT** be placed onto the EU Single Market without a superseding co-signed release.
  2. Multi-owner works **MUST** sum to exactly `10,000 bps` (`100.00%`) and **SHALL** remain in `PendingCoOwnerConsent` (blocking derivative use) until **100%** of listed rights holders attach valid `ES256` signatures.

### Defense 4: Resilience Against Metadata Stripping & Social Re-Compression
* **Objection:** Social platforms and CDNs routinely strip JUMBF/EXIF headers, severing the link between an image/video and its C2PA provenance manifest.
* **Normative Defense:** Media watermarkers **MUST** embed an 80-bit `8x8` luminance `DCT-II` payload containing a 16-bit magic header (`0xC2PA`) and the **64-bit prefix of `claim_sha256`**. Even when all file headers are stripped, pixel-frequency inspection recovers the 64-bit pointer and resolves the full `ES256`-signed manifest.

### Defense 5: Regional Data Residency & GDPR Chapter V Compliance
* **Objection:** Cross-border telemetry transmission violates GDPR Chapter V and EU data-sovereignty mandates.
* **Normative Defense:** Verification and telemetry nodes **MUST** enforce fail-closed regional residency gates (`X-User-Jurisdiction`), pinning EU/EEA (`de-frankfurt`) telemetry to EEA storage (`HTTP 403 Forbidden` on mismatched cross-border routing).

---

## 4. Normative Conformance Test Suite

Any candidate implementation claiming conformance with this Layer 1 technical specification **MUST** pass the reference open-source verification suite (`cargo test --workspace` in `ai-project-mark-spec`):
1. **Cryptographic Provenance (`c2pa::tests`):** `ES256` signature generation, canonical digest verification, and tamper detection.
2. **EU AI Act Article 50 Certificate Generation (`settlement::tests` & `cli_e2e`):** Offline audit of Git commit ranges (`refs/notes/c2pa`) and deterministic emission of `EuAiActComplianceCertificate`.
3. **Consent-First Multi-Holder Rights Reservations (`catalog::tests`):** `10,000 bps` split conservation, unanimous co-owner signature enforcement, `UsNonEuOnly` vs. `GlobalIncludingEu` scope enforcement, `DisputedHold` freezes, and stacked mashup ceilings.
