markdown

```
# VERIFIABLE HUMAN-AI PROJECT, COMPLIANCE & CLEARINGHOUSE AGREEMENT

**Agreement Version:** 0.3.0 (Aligned with `SPEC.md` v0.3.0)  
**Project ID:** `[UUID-V4]`  
**Effective Date:** `[Date]`  
**Neutral Clearinghouse:** `[Your Entity Name]` ("Clearinghouse")  
**Authorized Model(s):** `[Model ID & Version]`  
**Distribution Platform(s):** `[Platform Name(s) or "Direct Delivery Only"]`  

---

### PARTIES
1. **Human Creator ("Creator"):** `[Legal Name / Entity]`, `[Address]`, `[Cryptographic DID / Key ID]`
2. **AI System Operator ("Operator"):** `[Entity Name]`, `[Address]`
3. **Project Buyer ("Buyer"):** `[Buyer Name / Entity]`, `[Address]`

---

### 1. SCOPE, USER-DEFINED PRICING & CREATOR OWNERSHIP
* **1.1 User-Defined Commercial Terms:** Creator and Buyer have independently negotiated and established a total upfront fee of **`$[Amount]`** (`[Amount in Micros]` micro-cents) ("Project Fee") for `[Description of Deliverable]` ("Deliverable"). **Clearinghouse acts strictly as an independent, neutral technical arbiter and settlement engine** and does not set, negotiate, or control commercial pricing.
* **1.2 Human Authorship & Copyright Ownership:** Creator is the sole human initiator, architect, and director of the Deliverable and retains 100% of all copyright and intellectual property rights in the Deliverable (subject to separate license or assignment terms agreed directly between Creator and Buyer).
* **1.3 Deliverable Attribution:** All Deliverables shall display the human attribution notice: *"Initiated, architected, and directed by `[Creator Name]`."* Cryptographic provenance marks record AI generation events for regulatory compliance and accounting and do not diminish Creator's authorship or creative control.

---

### 2. CRYPTOGRAPHIC PROVENANCE & EU AI ACT / STANDARDS COMPLIANCE
* **2.1 Machine-Readable Provenance Marks:** All AI-generated contributions within the Project shall be marked at generation time via Hardware Security Module (HSM)-signed C2PA (ISO 22144) assertions (
`c2pa.code.provenance`) embedded in repository metadata (`refs/notes/c2pa`) and anchored to Clearinghouse's external append-only ledger ("Provenance Record").
* **2.2 Statutory & Standards Compliance:** The Parties acknowledge that the Provenance Record satisfies machine-readable AI origin marking, cryptographic detectability, and human-oversight auditability requirements under **EU AI Act (Regulation (EU) 2024/1689) Article 50** and **C2PA / ISO 22144** provenance standards. Clearinghouse shall issue an auditable Compliance Certificate upon verification.
* **2.3 Generation-Time Baseline:** The Provenance Record establishes verified API compute telemetry as marked at generation time. Subsequent human editing, refactoring, or deletion of marked lines does not alter the verified compute record. Switching to an unauthorized model requires a new Project ID.

---

### 3. NEUTRAL CLEARINGHOUSE SETTLEMENT & BOUNDED SPLITS
* **3.1 Upfront Project Fee Settlement:** Upon Deliverable acceptance and Buyer payment clearing through the Clearinghouse payment gateway, Clearinghouse shall execute deterministic integer settlement as follows:
  * **Operator Compute Allocation:** \(\min(\text{Verified API Compute Cost} \times [M], \lfloor \text{Project Fee} \times [C] \rfloor)\), where Multiplier `[M]` (exemplary default: `3.0`) and Cap `[C]` (exemplary default: `40%`) are configured by the Parties in the Project Schema. Generation automatically halts or requires Creator/Buyer re-authorization if projected compute reaches the Cap.
  * **Creator Residual:** 100% of the remaining Project Fee (`Project Fee - Operator Compute Allocation`) disbursed directly to Creator.
* **3.2 Optional Downstream Contractual Royalties:** In consideration for Operator's verified compute contribution (and **not** as a claim of copyright ownership), *only if elected in the Project Schema*, Operator shall receive a contractual royalty on Gross Commercial Revenue metered directly by the designated Distribution Platform(s) according to the following user-configured decaying schedule:
  * **Years 1–3:** `[10.0%]` (`[90.0%]` to Creator)
  * **Years 4–8:** `[5.0%]` (`[95.0%]` to Creator)
  * **Years 9+:** `[2.5%]` (`[97.5%]` to Creator)
* **3.3 Early Royalty Termination Cap:** Any elected ongoing royalty entitlement permanently terminates (`0%`) upon the earlier of: **(a)** expiration of the statutory copyright term, or **(b)** cumulative royalty disbursements to Operator reaching **`[10.0x]`** the original Verified API Compute Cost.

---

### 4. NEUTRAL ARBITRATION & ENFORCEMENT
* **4.1 Binding Technical Arbitration:** Any dispute regarding API compute telemetry, HSM signature validity, or platform metering shall be submitted to an independent Technical Arbiter equipped with `c2pa-verify` tools to inspect the Clearinghouse append-only ledger and signed API logs. The Arbiter's determination is binding within fourteen (14) days; arbitration costs shall be split 50/50 between disputing parties.
* **4.2 Non-Payment Cure & Public Registry:** Distribution Platforms shall route elected royalty splits directly to the Clearinghouse payment gateway. If direct routing is bypassed and owed contractual splits remain unpaid for six (6) months following a verified platform report, the unpaid Party may direct Clearinghouse to publish this executed Agreement, the Provenance Record, and the default notice to a public non-payment registry.

---

### SIGNATURES

**CREATOR:** ___________________________ Date: __________  
**OPERATOR:** __________________________ Date: __________  
**BUYER:** _____________________________ Date: __________ 
```

