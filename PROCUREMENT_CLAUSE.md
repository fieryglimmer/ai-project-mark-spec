# Enterprise Procurement & Vendor SOW Rider Clause (`c2pa.code.provenance`)

Copy and paste the following standard compliance clause into Statements of Work (SOWs), Master Services Agreements (MSAs), and software/media procurement contracts to require machine-readable AI transparency and human-oversight proof:

---

## Standard Contractual Clause: Machine-Readable AI Provenance & EU AI Act Article 50 Compliance

> **1. Out-of-Tree Provenance Attestation:** For all software source code, build artifacts, and digital deliverables created or modified with the assistance of Artificial Intelligence systems under this Agreement, Vendor **SHALL** attach a cryptographically signed (`ES256`) machine-readable provenance manifest conforming to the open **`c2pa.code.provenance` (`ai-project-mark-spec v0.3.0`)** specification via out-of-tree Git Object Notes (`refs/notes/c2pa`), without mutating source files or reproducible build hashes.  
> **2. EU AI Act Article 50(4) Human Oversight & Editorial Control:** Where deliverables rely on the human-review exemption under **Regulation (EU) 2024/1689 Article 50(4)**, Vendor **SHALL** deliver an offline-verifiable **`EuAiActComplianceCertificate`** binding the human initiator's Decentralized Identifier (`DID`), AI-assisted vs. total committed line counts, and human editorial attestation.  
> **3. Pre-Existing Intellectual Property & Rights-Reservation Clearance (`Article 53(1)(c)`):** Vendor warrants that no third-party intellectual property subject to an `AllRightsReserved` reservation or unconsented co-owner split sheet (`< 10,000 bps` unanimous approval) has been incorporated into the deliverables without documented cryptographic release.