# Technical & Regulatory Architecture Brief: SuiteMark Open Provenance SDK (`ai-project-mark-spec`)
# (Full public technical specification content available in repository [ai-project-mark-spec](https://github.com))

---

**Governance & Standards Intake:** Linux Foundation & C2PA Membership Applications Submitted (standards@suitemark.org); C2PA Conformance Program Expression of Interest Submitted (Dec. 2026).
## v0.3.4-dev Architecture & Split-Sheet Sync (Dec 21, 2026)
- **Negotiated Compute Recoupment (`declared_compute_micros`):** `ProjectTerms` supports both token-metered telemetry and co-signed flat/invoice compute allowances (declared_compute_micros) when works originate from external DAWs, NLEs, or AI tools.
- **Outcome-Based Milestone Splits (`OutcomeMilestoneRule`):** Event-driven payouts (commercial_release, 	raining_license, evenue_threshold, catalog_buyout) settle deterministically in integer micro-dollars via settle_outcome_milestone().
- **N-Party Collaborator Splits & Unanimous Co-Signing (`creator_splits` + `co_creators`):** Divides human residuals (distribute_human_splits(), exact 10,000 bps) and enforces 100% stakeholder co-signing (erify_unanimous_and_settle()) for EU AI Act Art. 50(4) and Art. 53(1)(c)-(d) compliance.
- **External Organization Pointers & Opt-In Layer 2 Consent:** Supports ECOSYSTEM_ORGANIZATIONS_REGISTRY.md pointers (	he-mlc, scap, mi, gema, credtent, 	race, ilc), 
on_exclusive default guardrail, and opt-in ES256 did:key: challenge-response anchoring (demo.html).
