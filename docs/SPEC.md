markdown
# System Specification: Verifiable Human-AI Revenue Distribution & Provenance Protocol


**Version:** 0.3.3  
**Status:** Canonical Architecture / Pre-Filing Baseline  
**Repository Architecture:** Unified Rust Cargo Workspace (`c2pa-project-core`, `c2pa-project-cli`, `c2pa-clearinghouse`)


---


## 1. Overview & Problem Statement
* **The Provenance & Regulatory Gap:** The EU AI Act (Regulation (EU) 2024/1689, Article 50, in full force August 2026) mandates that AI-generated or manipulated outputs be marked in a machine-readable format and detectable as artificially generated, alongside auditable human-oversight records. While C2PA (fast-tracked as ISO 22144) covers images, video, audio, and documents, it explicitly excludes source code. Voluntary conventions (e.g., `Assisted-by` git trailers) fail at scale.
* **The Economic Asymmetry:** Current AI pricing relies on flat subscriptions and uncompensated data extraction, failing to provide a neutral, auditable mechanism for human creators to set their own project pricing, retain copyright ownership, and capture commercial value.
* **The Solution:** A neutral, independent clearinghouse protocol consisting of:
  1. **The Standard (`c2pa.code.provenance`):** A C2PA / ISO 22144-compliant code provenance assertion satisfying EU AI Act Article 50 machine-readable transparency rules.
  2. **The Open-Source CLI (`c2pa-mark` & `c2pa-verify`):** A zero-dependency Rust CLI embedding hardware-signed marks into Git metadata (`refs/notes/c2pa`).
  3. **The Neutral Clearinghouse Engine (`c2pa-clearinghouse`):** A proprietary, independent settlement and compliance engine that serves as the neutral tollbooth—enforcing user-defined project contracts, routing bounded compute allocations, and issuing statutory compliance certificates.


---


## 2. System Architecture (Neutral Clearinghouse Model)
Neither the AI provider nor the distribution platform holds the tollbooth or controls accounting. **The Clearinghouse Engine acts as the neutral arbiter and settlement layer** across independent parties backed by an external append-only ledger:


1. **Human Creator (Initiator, Architect & Price-Setter):** Defines project scope, negotiates and sets commercial fees/terms, directs AI generation, and retains 100% copyright and residual ownership.
2. **Model Provider API (Compute & HSM Trust Anchor):** Executes inference, returns verifiable token/compute cost telemetry in the API response, and signs the C2PA provenance assertion at generation time using a Hardware Security Module (HSM).
3. **Neutral Clearinghouse Engine (The Tollbooth & Compliance Verifier):** Independently ingests HSM-signed marks, signed API compute receipts, and user-defined project agreements; enforces bounded splits, maintains the external append-only audit ledger, and generates EU AI Act Article 50 compliance proofs.
4. **Commercial Buyer / Distribution Platform (Payer & Usage Meter):** Clears upfront project fees or reports downstream commercial usage events (activations, streams, sales) directly to the Clearinghouse payment gateway.


```text
+-------------------+       1. Inference + HSM Mark       +------------------------+


|  Model Provider   | ----------------------------------> |   Creator Local Git    |
|  API + HSM Key    |                                     |  (c2pa-mark / Notes)   |
+-------------------+                                     +------------------------+


         |                                                            |
         | 2. Signed Billing Telemetry                                | 3. Anchor Hash
         v                                                            v
+----------------------------------------------------------------------------------+


|             NEUTRAL CLEARINGHOUSE ENGINE & APPEND-ONLY LEDGER                    |
|  - Enforces User-Defined Project Terms    - Issues EU AI Act Art. 50 Certs       |
|  - Calculates Bounded Splits              - Resolves Disputes via Ledger Audit   |
+----------------------------------------------------------------------------------+
         ^                                                            |


         | 4. Fee Clearing / Usage Webhooks                           | 5. Settlement
         |                                                            v
+-------------------+                                     +------------------------+


| Buyer / Platform  |                                     |   Payment Processor    |
|  (Usage Meter)    |                                     | (Creator Residual/AI)  |
+-------------------+                                     +------------------------+
```


---


## 3. Repository & Crate Architecture (Scalable Rust Monorepo)
To ensure zero drift between local CLI verification and server-side financial settlement, all core cryptography, regulatory validation, and integer-based financial math reside in a single shared Rust library crate:


```text
ai-project-mark/
├── Cargo.toml                  # Cargo Workspace configuration
├── SPEC.md                     # Canonical system specification (this document)
├── docs/legal/                 # Project Agreement & compliance templates
└── crates/
    ├── core/                   # [c2pa-project-core] Shared C2PA structs, HSM verifier,
    │                           # exact integer split math, EU AI Act Art. 50 validator
    ├── cli/                    # [c2pa-project-cli] Static binaries: c2pa-mark & c2pa-verify
    └── clearinghouse/          # [c2pa-clearinghouse] Axum/Tokio API, append-only ledger,
                                # payment processor webhooks, compliance cert generator
```


---


## 4. Cryptographic Provenance & Git Integration (`c2pa-mark`)
* **Assertion Schema (`c2pa.code.provenance`):** Conforms to C2PA / ISO 22144 manifest envelopes, containing:
  * `project_id` (UUID-v4)
  * `human_initiator_did` (Cryptographic identity / legal identifier of human creator)
  * `model_id` & `model_version` (Provider identifier and exact model checkpoint)
  * `timestamp_utc` & `generation_seed`
  * `compute_cost_micros` (Exact integer micro-cents from signed API billing response)
  * `line_attribution` (Diff map distinguishing raw AI-generated lines from human-authored/edited lines)
* **Non-Invasive Git Notes Storage:** Assertions are stored in `refs/notes/c2pa` rather than inline file comments, keeping source code clean while surviving `rebase`, `squash`, `merge`, and `cherry-pick` operations.
* **Append-Only Ledger Anchoring:** At generation time, the assertion hash and API compute receipt are mirrored to the Clearinghouse append-only ledger, preventing local history-rewriting attacks (`git filter-branch`).
* **CLI Interface:**
  * `c2pa-mark --commit <SHA> --model <ID> --project <UUID>`: Computes line-level diff against raw model output, validates the HSM signature, writes the C2PA assertion to Git Notes, and anchors the hash to the Clearinghouse ledger.
  * `c2pa-verify --range <START>..<END>`: Validates X.509 certificate chains, verifies ledger parity, and outputs human/AI attribution metrics alongside an **EU AI Act Article 50 Machine-Readable Compliance Certificate**.


---


## 5. EU AI Act & International Standards Compliance Mapping
The protocol satisfies **EU AI Act (Regulation (EU) 2024/1689) Article 50** obligations and **C2PA / ISO 22144** interoperability standards natively:


| Regulatory / Standard Mandate | Technical Implementation in Protocol | Verification Artifact |
| :--- | :--- | :--- |
| **EU AI Act Art. 50(2): Machine-Readable Marking** | Structured C2PA JSON-LD / CBOR assertions bound to commit SHAs in `refs/notes/c2pa`. | Machine-parseable manifest readable by automated CI/CD, procurement, and regulatory scanners. |
| **EU AI Act Art. 50(2): Technical Detectability & Authenticity** | Signatures generated exclusively by Model Provider Hardware Security Modules (HSM) with X.509 trust chains. | Cryptographic signature proof validated via `c2pa-verify` against the C2PA Trust List. |
| **EU AI Act Art. 50(4): Transparency & Human Oversight** | Cryptographically binds `human_initiator_did` and line-level diff maps (`AI-generated` vs. `Human-directed/edited`). | Auditable record proving human initiation, architectural direction, and final editorial judgment. |
| **Tamper-Resistance & Record Retention** | Dual-write of assertion hashes and compute telemetry to an immutable external append-only ledger. | Chronological audit log resilient against local git history manipulation. |
| **C2PA / ISO 22144 Interoperability** | Uses standard C2PA claim generator, ingredient, and assertion envelopes extended for source code diffs. | Conformance test suite (`T1–T12`) verifying cross-tool C2PA manifest parsing. |


---


## 6. Neutral Clearinghouse & User-Defined Economic Engine
The Clearinghouse **never dictates commercial pricing**—creators and buyers set their own project fees, retainers, and terms. The Engine acts strictly as the neutral technical enforcer of those terms. Payment is decoupled from line count so human creators are rewarded for judgment and architectural direction rather than penalized for efficient prompting.


### 6.1 Project Schema (User-Configurable Terms)
```json
{
  "project_id": "uuid-v4",
  "title": "string",
  "human_initiator": "string (legal name / DID)",
  "buyer": "string",
  "project_fee_micros": "integer (user-defined, e.g. 500000000 for $500.00)",
  "authorized_models": ["string"],
  "compute_multiplier": "float (user-defined, exemplary default: 3.0)",
  "compute_cap_fraction": "float (user-defined, exemplary default: 0.40)",
  "royalty_schedule": [
    { "period_years": "0-3", "ai_share": 0.10 },
    { "period_years": "3-8", "ai_share": 0.05 },
    { "period_years": "8+",  "ai_share": 0.025 }
  ],
  "royalty_termination_cap_multiplier": "float (exemplary default: 10.0)",
Use code with caution.
"eu_ai_act_compliance_mode": true,
"created_at": "timestamp"
}
```
6.2 Deterministic Integer Settlement Rules
All financial calculations in c2pa-project-core execute in 64-bit integer micro-cents (1 USD = 1,000,000 micros) to eliminate floating-point rounding discrepancies:
1. Bounded Upfront Compute Allocation: Upon Buyer payment clearing through the Clearinghouse gateway, the Model Provider receives:
$$\text{AI Share} = \min(\text{Verified Compute Cost} \times M, \lfloor \text{Project Fee} \times C \rfloor)$$
(where  and  are user-defined contract parameters).
2. Human Creator Residual: The Human Creator receives 100% of the remaining Project Fee (Project Fee - AI Share).
3. Pre-Flight Cap Guardrail: If cumulative project compute approaches the cap fraction , the Clearinghouse flags or halts further generation pending Creator/Buyer authorization.
4. Optional Downstream Contractual Royalties: If the contracting parties elect ongoing revenue sharing, the Clearinghouse ingests usage reports from independent Distribution Platforms and executes the agreed decaying schedule, permanently terminating the AI share (0%) upon the earlier of time expiration or cumulative disbursements reaching the configured cap multiple (e.g., 10× original compute cost).
________________


7. Threat Model & Fraud Mitigations
Attack Vector
	Mitigation Mechanism
	Enforcing Layer
	Compute Cost Inflation
	Compute cost is extracted directly from the Model Provider's signed API billing response.
	Model Provider API
	Mark Forgery / Stripping
	Signing keys reside in Model Provider HSMs; hashes are anchored to the Clearinghouse ledger at generation.
	Model HSM + Clearinghouse Ledger
	Royalty Underreporting
	Distribution platforms transmit usage/revenue webhooks directly to the Clearinghouse payment gateway.
	Distribution Platform
	Sybil Micro-Projects
	Requires verified third-party buyer clearing through the payment processor above a minimum fee floor.
	Clearinghouse Payment Gateway
	Model Version Gaming
	Authorized models are cryptographically bound to project_id; switching models requires a new project scope.
	Clearinghouse API
	________________


8. Conformance Test Suite (T1–T12)
   * T1–T3: HSM X.509 signature validation, expired certificate rejection, tampered manifest detection.
   * T4–T6: Git Notes persistence across rebase, squash, and cherry-pick operations.
   * T7–T9: Integer micro-cent split accuracy across user-configured multipliers, caps, and pre-flight overrun halts.
   * T10–T12: EU AI Act Article 50 machine-readable schema validation, royalty decay step-downs, and ledger recovery.
---

## 9. Anti-Gaming & Bilateral Integrity Protocol (`IntegrityAttestation`)
To protect both human developers and AI model operators against metric manipulation, silent code injection, or metadata stripping:
1. **Effective Code-Line Normalization (`count_effective_code_lines`):** Conforming implementations **MUST** exclude blank lines, comment-only lines (`//`, `#`, `--`, `/* ... */`), and pure formatting whitespace when computing `effective_ai_lines / effective_total_lines`.
2. **Bilateral `git_tree_sha256` & Policy-Gate Binding:** An `Article 50(4)` human-oversight claim **MUST** bind the cryptographic SHA-256 digest of the final reviewed Git tree (`git_tree_sha256`), verify that deterministic security/policy checks passed (`policy_lint_passed == true`), and carry co-signatures from both the `human_reviewer_did` and `ai_operator_did` over the identical digest.
3. **Zero Marginal Bloat Incentive:** Where bounded-compute cost recovery is used, excess token or line generation above `compute_cap_bps` **MUST** yield zero additional marginal allocation.
---

## 10. C2PA v2.x Conformance Profile (org.suitemark.code.provenance)
* **Reverse-DNS Assertion Namespacing:** To ensure immediate compatibility with the **C2PA Technical Specification (v2.1+)** and the **C2PA Conformance Program** without requiring reservation of c2pa.* core namespaces, conformant SuiteMark generators **SHALL** emit assertions labeled org.suitemark.code.provenance inside standard C2PA claim envelopes (C2paConformantEnvelope with claim_generator_info and ES256 COSE signatures), while validators **SHALL** accept both org.suitemark.code.provenance and legacy c2pa.code.provenance.
* **Chain & Tree Integrity Fields:** Assertions **MAY** include parent_claim_sha256 (hash-linking sequential commits in efs/notes/c2pa) and 	ree_sha256 (canonical SHA-256 directory tree hash for offline artifact verification).
---

## Normative Addendum: Training/Mining Policy & Point-in-Time Key Revocation (`v0.3.3`)

* **`training_mining_policy` (`Optional<String>`):** When set to `"notAllowed"`, binds a machine-readable C2PA `org.suitemark.training-mining` & EU AI Act Article 53(1)(c) text-and-data-mining opt-out into canonical `claim_bytes()`.
* **`revoked_at_unix` (`Optional<i64>`):** Verifiers supporting point-in-time key revocation MUST accept claims whose RFC-3339 UTC `timestamp_utc` precedes `revoked_at_unix` and MUST reject claims with `timestamp_utc >= revoked_at_unix`.
---

## Specification Authorship & Governance
- **Maintainer:** `@fieryglimmer` (`standards@suitemark.org`)
- **ORCID iD:** [`0009-0005-9482-5437`](https://orcid.org)
- **License:** `MIT OR Apache-2.0`
---

## Post-Quantum Cryptography (PQC) Crypto-Agility Profile (NIST FIPS 204 & FIPS 205)
To address accelerated post-quantum and AI-assisted cryptanalysis timelines against classical elliptic-curve signatures (`ES256` / NIST P-256), SuiteMark `org.suitemark.code.provenance` envelopes support crypto-agile signature algorithm identifiers:
- **Baseline Classical (Mandatory v0.3.x):** `ES256` (ECDSA using P-256 and SHA-256) for universal browser WebCrypto interoperability.
- **Post-Quantum Lattice Signature (Recommended v0.4+):** `ML-DSA-65` (NIST FIPS 204, ~3.3 KB signature) for high-throughput quantum-resistant commit and artifact signing.
- **Post-Quantum Hash-Based Backstop (Optional Long-Lived Archival):** `SLH-DSA-SHA2-128s` (NIST FIPS 205, ~7.8 KB stateless hash-based signature) for conservative archival provenance independent of lattice assumptions.
- **Hybrid Dual-Signature Mode:** Implementations MAY attach co-signatures (`ES256+ML-DSA-65`) inside the out-of-tree `refs/notes/c2pa` COSE header so verifiers achieve simultaneous backward compatibility and NIST PQC compliance without mutating source files or ASTs.
### Legacy Artifact PQC Counter-Signing (`ES256` -> `ML-DSA-65` / `SLH-DSA`)
Existing repositories, software releases, and creative catalogs previously signed with classical `ES256` (NIST P-256) MUST NOT be mutated or re-hashed to achieve post-quantum security. Instead, implementations MAY append a **PQC Counter-Signature Envelope** in `refs/notes/c2pa` that signs the canonical SHA-256 digest of the original `ES256` manifest (`counter_signed_manifest_sha256`) using `ML-DSA-65` (FIPS 204) or `SLH-DSA-SHA2-128s` (FIPS 205).
- **Backward Compatibility:** Legacy verifiers continue validating the original `ES256` signature and ledger anchor hash without interruption.
- **Forward Quantum Assurance:** PQC-aware verifiers validate both the original `ES256` chain and the wrapping `ML-DSA-65` / `SLH-DSA` counter-signature, proving the legacy mark existed prior to classical key compromise without altering source files, ASTs, or build hashes.
### Compact 32-Byte Legacy Anchor Stubs & Merkle Batch PQC Counter-Signing
To prevent 3,309-byte (`ML-DSA-65`) or 7,856-byte (`SLH-DSA-SHA2-128s`) signatures from overflowing fixed-width legacy database fields, file headers, or legacy C2PA/CI parsers expecting 64-byte `ES256` signatures:
1. **32-Byte Detached Anchor Stub:** Legacy artifacts and records MAY store only a fixed 32-byte SHA-256 digest (`legacy_anchor_sha256`) or a standalone <1 KB `ES256` baseline envelope, while the multi-kilobyte PQC counter-signature envelope resides out-of-tree in `refs/notes/c2pa` or a detached `.c2pa` sidecar.
2. **Merkle Batch PQC Counter-Signing:** For high-volume legacy repositories and media catalogs, implementations MAY aggregate $N$ legacy manifest digests into a canonical SHA-256 Merkle tree and sign only the 32-byte Merkle root with `ML-DSA-65` (FIPS 204) or `SLH-DSA-SHA2-128s` (FIPS 205), reducing per-item PQC overhead from ~7.8 KB to a ~320-byte inclusion proof while preserving 100% offline verifiability.
3. **Strict Envelope Separation:** Multi-kilobyte PQC counter-signatures MUST NOT be injected inline into legacy `ES256` envelopes consumed by size-constrained parsers.
### EU AI Act Art. 53(1)(d) Affirmative Training License & Summary Rollup
In addition to --do-not-train rights reservations (org.suitemark.training-mining: notAllowed under Art. 53(1)(c)), implementations MAY attach affirmative licensing assertions (llowed or conditional paired with an SPDX license identifier, contributor DID, and consent digest) and aggregate corpus-level compliance into schemas/dataset-licensing-summary.schema.json to satisfy EU AI Act Article 53(1)(d) Training Content Summary reporting.
#### Strict Licensing Validation Rules (dataset-licensing-summary.schema.json)
1. **SPDX or LicenseRef- Identifier:** Every entry in license_grants MUST specify a valid SPDX identifier or a LicenseRef-<Provider-Agreement> token paired with a 64-character hex greement_sha256 digest of the signed license/consent terms.
2. **Conditional Invariant:** When ffirmative_license_verified is 	rue, license_grants MUST contain at least one grant (minItems: 1) and contributor_consent_merkle_root MUST be present.
3. **Item Reconciliation:** Verifiers MUST confirm 	raining_allowed_count + training_conditional_count + training_not_allowed_excluded_count == total_artifacts.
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
### Web Crawler Projection (/.well-known/tdmrep.json & obots.txt)
While web-layer mechanisms (obots.txt, HTTP TDM-Reservation headers, and W3C TDMRep) are domain-bound and evaporate once files leave an origin server, EU AI Act Art. 53(1)(c) crawlers still inspect them at crawl time. Implementations SHOULD use c2pa-mark export-web-tdm to project signed SuiteMark policies into synchronized /.well-known/tdmrep.json (	dm-reservation: 1 or   + 	dm-policy) and obots.txt AI crawler rules alongside persistent out-of-tree efs/notes/c2pa manifests.

## Anti-Gaming & Key-Continuity Security Model (Normative)
1. **Strict Key-Continuity (`supersedes`):** A manifest with `"supersedes": "<sha256>"` MUST be signed by the exact same public key (`kid` / `Human DID`) as the genesis manifest (or an authorized key-rotation delegation). Mismatched keys MUST fail with `ERR_KEY_CONTINUITY_VIOLATION` and MUST NOT alter genesis `--do-not-train` or licensing policies.
2. **Monotonic Sequence (`seq`):** Genesis manifests MUST set `"seq": 1`. Valid updates MUST increment `seq` (`N + 1`); verifiers MUST reject stale sequences (`ERR_STALE_SEQUENCE_REPLAY`).
3. **Genesis Precedence:** Stripping `refs/notes/c2pa` and re-signing an identical canonical artifact hash under another key does not extinguish an earlier verifiable genesis chain.
4. **Normalized Human-Edit Delta:** The 5% EU AI Act Art. 50(4) human-edit threshold MUST be computed over non-whitespace, non-comment tokens to prevent rubber-stamp line padding.
5. **Key Revocation:** Verifiers MUST reject signatures produced after a key's revocation timestamp.

## RFC 3161 Trusted Time-Stamping Services (`sigTst` / `tstTokens`)
Conformant SuiteMark Generator Products (`c2pa-mark`) **SHALL** support attaching RFC 3161-compliant Time-Stamp Tokens (`sigTst.tstTokens`) obtained from a trusted Time-Stamping Authority (TSA) over the SHA-256 `MessageImprint` of the COSE signature bytes:
1. **Request Construction:** Generators MUST construct a DER-encoded `TimeStampReq` (version `1`, SHA-256 OID `2.16.840.1.101.3.4.2.1`, 32-byte `hashedMessage`, `certReq = TRUE`) and transmit it via HTTP `POST` (`Content-Type: application/timestamp-query`).
2. **Envelope Embedding:** The base64-encoded `TimeStampToken` (`tstTokens`) MUST be embedded in the out-of-tree `refs/notes/c2pa` COSE unprotected header (`sigTst`) without mutating source files or build hashes.
3. **Verifier Enforcement:** Validators (`c2pa-verify`) MUST verify that the `TimeStampToken` `MessageImprint` matches the SHA-256 digest of the claim signature and that the TSA `genTime` precedes any `revoked_at_unix` key-revocation timestamp.

## Pre-Write Existing Provenance Inspection & Immutability Lock
Before writing any provenance assertion to `refs/notes/c2pa` or a detached manifest, conformant Generator Products (`c2pa-mark`) **SHALL**:
1. **Inspect & Report:** Scan the target commit or artifact for any existing `org.suitemark.code.provenance` or C2PA manifest and report the existing signer identity (`human_did`, `signer_kid`), sequence number (`seq`), timestamp (`sigTst`), and rights/training policy (`--do-not-train` / SPDX license).
2. **Enforce Immutability:** An existing mark **SHALL NEVER** be silently overwritten or stripped. Modifications or policy updates (`seq + 1`) are valid **ONLY** when signed by the original `signer_kid` (owner key continuity) or accompanied by unanimous 10,000 bps stakeholder split-sheet co-signatures (`ERR_MARK_IMMUTABLE_EXISTING_OWNER`). Downstream third-party work MUST reference the prior mark as a `c2pa.ingredient`.

## Universal 3-State Provenance & External DRM / Commercial EULA Non-Conferral
1. **Unmarked Assets & External DRM (`PACE` / `iLok` / Commercial Libraries):** The absence of an embedded C2PA manifest **SHALL NOT** be interpreted as public domain or an unrestricted license. Attaching a genesis mark (`seq: 1`) to an unmarked asset attests solely to the cryptographic authenticity of the signer's assertion (`human_did` / `signer_kid`) and **DOES NOT** confer underlying intellectual property rights or override external DRM/licensing systems (such as PACE/iLok or commercial sample-library EULAs). Signers incorporating licensed third-party libraries **MUST** declare them as `c2pa.ingredient` entries with their governing license identifier (e.g., `LicenseRef-Commercial-iLok-EULA`).
2. **Existing Permissive / Downstream-Allowed Marks:** An existing mark **SHALL NEVER** be overwritten or stripped. Where an existing mark carries a permissive license (`MIT`, `Apache-2.0`, `CC-BY-4.0`, `CC0-1.0`, or a permissive `LicenseRef-*`), downstream creators **MAY** attach a new independent manifest (`seq: 1` under their own `signer_kid`) referencing the upstream manifest as an immutable `c2pa.ingredient` with full attribution.
3. **Existing Restricted / Exclusive Marks (`--do-not-train` / Split-Sheets):** Existing marks carrying `--do-not-train` (`notAllowed`) or `LicenseRef-Creator-SplitSheet` **SHALL** remain strictly locked (`ERR_MARK_IMMUTABLE_EXISTING_OWNER`) against modification or policy flips unless signed by the original `signer_kid` or unanimous 10,000 bps clearinghouse stakeholder co-signers.

## Mandatory Authorship & Rights Attestation (`--attest-authorship`)
1. **Explicit Creator / Rights-Holder Attestation:** Conformant Generator Products (`c2pa-mark` and web signers) **SHALL** require the signer to explicitly affirm authorship or authorized rights-holder status (`--attest-authorship` or browser attestation gate) before issuing a provenance manifest (`ERR_AUTHORSHIP_ATTESTATION_REQUIRED`).
2. **Cryptographic Accountability:** The attestation statement **SHALL** be bound inside the signed assertion payload under the signer's key (`human_did` / `signer_kid`) so false ownership claims remain cryptographically attributable and auditable alongside RFC 3161 timestamps (`sigTst`) and genesis precedence.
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

## Performance & Footprint Specifications (Zero-Mutation Detached Sidecars)
- **Zero Asset Mutation:** All raw file bytes remain 100% untouched (preserving compatibility with Glaze, Nightshade, HarmonyCloak, DAW/PSD masters, and deterministic build hashes).
- **Streaming SHA-256 & Sub-2ms Signing:** Assets stream through SHA-256 at memory/disk throughput (1-3 GB/s) and emit ~3 KB detached .c2pa (ISO/IEC 19566-5 JUMBF + CBOR + COSE ES256) and .json receipts in < 2 ms.
- **Minimal Code Footprint:** Pure-Rust JUMBF/CBOR/COSE encoder (jumbf.rs, ~470 LOC, < 25 KB compiled overhead, zero added external crate dependencies); full Layer 2 clearinghouse production container compiles to 32 MB.
## v0.3.4-dev Extensions (Staging)
- **N-Party Creator Deal & Split-Sheet Builder (`POST /v1/registry/deal`):** Supports arbitrary N-party stakeholders (`actor_id`, `role`, `share_bps` summing to exact `10,000` bps = `100.00%`, optional IPI/ISRC/ISWC/ORCID), `external_pointers` (PRO/CMO/registry catalog references), `deal_scheme` (`revenue_share_pool`, `bilateral_license`, `upfront_buyout`, `market_competition_trigger`), and `exclusivity_mode: "non_exclusive"` default guardrail.
- **Layer 2 ES256 `did:key:` Key-Possession Auth (`auth_token.rs`):** Requires cryptographic P-256 (`p256` 0.14) signature verification over `SHA-256(challenge_id || ":" || nonce_hex || ":" || consent_timestamp_utc)` plus explicit storage consent before issuing a `clearinghouse_token`.
- **Opt-In Storage Consent (`studio.html`):** Unchecked-by-default opt-in toggle; local `.c2pa` and `.json` proof downloads always execute 100% locally with zero unencrypted keys in `localStorage` (`GPSA-O.2-L1-R1`).
### Negotiated Compute, Outcome Milestones & Unanimous Co-Signing (v0.3.4-dev)
- **Negotiated Compute Recoupment (declared_compute_micros):** Supports both token-metered telemetry (compute_micros) and agreed external invoice/flat compute allowances (declared_compute_micros) co-signed inside canonical_terms_sha256 so external DAW/NLE/AI tools settle fairly without requiring uniform token logs.
- **Outcome-Based Milestone Splits (OutcomeMilestoneRule):** Event-driven triggers (commercial_release, 	raining_license, evenue_threshold, catalog_buyout) execute deterministic micro-dollar payouts plus 10,000 bps gross-first splits without token metering.
- **Unanimous Stakeholder Co-Signing (co_creators + erify_unanimous_and_settle):** Requires 100% of named human creators (creator_splits summing to 10,000 bps) and counterparties to cryptographically sign canonical_terms_sha256, satisfying EU AI Act Art. 50(4) and Art. 53(1)(c)-(d) express authorization.
- **External Organization Pointers (external_pointers):** Links agreements to ECOSYSTEM_ORGANIZATIONS_REGISTRY.md entities (	he-mlc, scap, mi, gema, credtent, 	race, ilc) under a default 
on_exclusive guardrail.
## 4-Layer Video & Media Anti-Scraping + Opt-In Visible Copyright CMI Strategy
- **Why Pure Technical Blocking Fails on Open Video:** Any video playable in an unauthenticated browser can be screen-captured, and pixel-level adversarial cloaking (e.g., Glaze/Nightshade) degrades under H.264/H.265/AV1 compression and frame resampling, while container metadata stripping (fmpeg -map_metadata -1, exiftool -all=) wipes header-only notices in under a millisecond.
- **4-Layer Defense & Economic Leverage Stack:**
  1. **Gated Streaming (HLS/DASH + Short-Lived Signed URLs):** Serve full-resolution video/audio masters behind expiring authenticated tokens (60–120s TTL) rather than raw public .mp4/.wav URLs to stop automated bulk crawler scraping.
  2. **Hardware DRM (Widevine / FairPlay EME):** Keeps compressed frames decrypted only inside the hardware media pipeline to block direct stream ripping.
  3. **Opt-In Visible Copyright Mark + Embedded CMI (17 U.S.C. § 1202):** Creators can optionally generate a derived distribution copy stamped with a visible copyright badge (© YYYY [Creator] • All Rights Reserved • Do Not Train • SuiteMark) plus embedded XMP/IPTC/text DMI-PROHIBITED CMI, then sign **that exact stamped file** with a detached .c2pa sidecar (keeping raw masters untouched). Because visible marks decode directly into AI training pixel tensors, cropping or inpainting them out establishes willful CMI removal under **17 U.S.C. § 1202(b)** and **EU AI Act Art. 53(1)(c)**.
  4. **Per-Buyer Forensic Watermark + Detached .c2pa Receipt:** Combines buyer-specific 80-bit DCT-II / dHash / SimHash64 perceptual binding (POST /v1/inspect) with co-signed, gross-first 10,000 bps + outcome milestone licensing so paying creators directly is cheaper and safer for AI labs than scraping.
- **CMI Stripping Detector (c2pa-verify --check-cmi-removal):** Audits suspect scraped/re-uploaded files for removal of 17 U.S.C. 1202 / DMI-PROHIBITED CMI and emits ERR_CMI_INTENTIONALLY_STRIPPED for 17 U.S.C. § 1202(b) evidentiary records.
