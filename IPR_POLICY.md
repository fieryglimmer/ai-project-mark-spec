# Intellectual Property Rights (IPR) & Standards Licensing Policy (`v0.3.1`)

**Patent Application Notice:** Patent Pending — USPTO Provisional Utility Patent Application Filed **November 26, 2026**.  
**Specification & Reference SDK Repository:** <https://github.com>

## 1. Royalty-Free (RF) Commitment for Layer 1 Standard Conformance
To facilitate rapid adoption by **CEN-CENELEC JTC 21**, **ETSI TC SAI**, **C2PA (ISO 22144)**, open-source developers, and regulatory conformance laboratories, the patent applicant grants a **worldwide, non-exclusive, perpetual, royalty-free (RF) license** under any Essential Patent Claims solely to the extent required to implement **Layer 1 Technical Conformance**:
1. Generating, parsing, signing (`ES256`), and verifying `c2pa.code.provenance` manifests and out-of-tree Git Object Notes (`refs/notes/c2pa`).
2. Generating and verifying offline `EuAiActComplianceCertificate` outputs (`Article 50(2)`, `Article 50(4)`, and `Article 50(5)`).
3. Encoding and decoding `CatalogEntry` rights-reservation assertions (`AllRightsReserved`, `DistributionScope`, and `10,000 bps` split-sheet metadata).

## 2. Explicit Reservation of Commercial Layer 2 Rights
No license (express or implied) is granted under this policy for **Layer 2 Commercial Clearinghouse & Settlement Systems**, including:
* Automated bounded-compute cost-recovery clearinghouses (`compute_multiplier_bps` + `compute_cap_bps`) and multi-party settlement ledgers (`SettlementLedger`).
* Commercial watermark-recovery clearing pipelines and multi-region SaaS/enterprise clearinghouse servers.

Commercial licenses for Layer 2 clearinghouse deployments are available upon request.
