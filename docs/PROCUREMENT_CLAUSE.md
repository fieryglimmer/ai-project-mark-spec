# SuiteMark Enterprise Procurement & SOW Provenance Rider (Layer 1 Open Standard)

**Purpose:** Drop-in contractual clause allowing enterprise buyers, agencies, and public-sector procurement teams to require cryptographic AI provenance and EU AI Act Article 50 compliance **immediately**—without waiting for formal CEN-CENELEC or ISO committee adoption.

---

### Recommended Statement of Work (SOW) Rider

> **Section [X]. Cryptographic AI Provenance & EU AI Act Article 50 Compliance (`SuiteMark` Open Standard)**
> 1. **Out-of-Tree Commit Provenance:** For all software deliverables, Vendor shall attach valid `ES256` (ECDSA P-256) signed `c2pa.code.provenance` manifests to `refs/notes/c2pa` in accordance with the **SuiteMark Open Provenance Specification** (`https://suitemark.org`, `v0.3.2`), recording model identifier, version, initiator DID, and effective non-comment AI/human line counts without mutating source files or build hashes.
> 2. **Human Oversight Threshold (EU AI Act Art. 50(4)):** Any deliverable designated as human-reviewed under EU AI Act Article 50(4) must demonstrate at least **5% substantive human authorship or modification** (`editing_distance_ratio >= 0.05`) verified via `c2pa-verify`.
> 3. **Artifact Tree-Hash Binding:** Upon delivery, Vendor shall provide an offline-verifiable `EuAiActComplianceCertificate` bound to the canonical SHA-256 tree hash (`tree_sha256`) of the delivered source archive.
> 4. **Optional Clearinghouse Settlement (`SuiteMark` Layer 2):** Where automated compute-cap auditing (`compute_cap_bps`) or multi-holder royalty split-sheet clearing is elected, settlement records shall clear through a mutually designated SuiteMark-compatible clearinghouse (`https://suitemark.org`).