# Technical & Regulatory Architecture Brief: SuiteMark Open Provenance SDK (`ai-project-mark-spec`)
# (Full public technical specification content available in repository [ai-project-mark-spec](https://github.com))

---

**Governance & Standards Intake:** Linux Foundation & C2PA Membership Applications Submitted (standards@suitemark.org); C2PA Conformance Program Expression of Interest Submitted (Dec. 2026).
## v0.3.4-dev Architecture & Split-Sheet Sync (Dec 21, 2026)
- **Negotiated Compute Recoupment (`declared_compute_micros`):** `ProjectTerms` supports both token-metered telemetry and co-signed flat/invoice compute allowances (declared_compute_micros) when works originate from external DAWs, NLEs, or AI tools.
- **Outcome-Based Milestone Splits (`OutcomeMilestoneRule`):** Event-driven payouts (commercial_release, 	raining_license, evenue_threshold, catalog_buyout) settle deterministically in integer micro-dollars via settle_outcome_milestone().
- **N-Party Collaborator Splits & Unanimous Co-Signing (`creator_splits` + `co_creators`):** Divides human residuals (distribute_human_splits(), exact 10,000 bps) and enforces 100% stakeholder co-signing (erify_unanimous_and_settle()) for EU AI Act Art. 50(4) and Art. 53(1)(c)-(d) compliance.
- **External Organization Pointers & Opt-In Layer 2 Consent:** Supports ECOSYSTEM_ORGANIZATIONS_REGISTRY.md pointers (	he-mlc, scap, mi, gema, credtent, 	race, ilc), 
on_exclusive default guardrail, and opt-in ES256 did:key: challenge-response anchoring (studio.html).
## 4-Layer Video & Media Anti-Scraping + Opt-In Visible Copyright CMI Strategy
- **Why Pure Technical Blocking Fails on Open Video:** Any video playable in an unauthenticated browser can be screen-captured, and pixel-level adversarial cloaking (e.g., Glaze/Nightshade) degrades under H.264/H.265/AV1 compression and frame resampling, while container metadata stripping (fmpeg -map_metadata -1, exiftool -all=) wipes header-only notices in under a millisecond.
- **4-Layer Defense & Economic Leverage Stack:**
  1. **Gated Streaming (HLS/DASH + Short-Lived Signed URLs):** Serve full-resolution video/audio masters behind expiring authenticated tokens (60–120s TTL) rather than raw public .mp4/.wav URLs to stop automated bulk crawler scraping.
  2. **Hardware DRM (Widevine / FairPlay EME):** Keeps compressed frames decrypted only inside the hardware media pipeline to block direct stream ripping.
  3. **Opt-In Visible Copyright Mark + Embedded CMI (17 U.S.C. § 1202):** Creators can optionally generate a derived distribution copy stamped with a visible copyright badge (© YYYY [Creator] • All Rights Reserved • Do Not Train • SuiteMark) plus embedded XMP/IPTC/text DMI-PROHIBITED CMI, then sign **that exact stamped file** with a detached .c2pa sidecar (keeping raw masters untouched). Because visible marks decode directly into AI training pixel tensors, cropping or inpainting them out establishes willful CMI removal under **17 U.S.C. § 1202(b)** and **EU AI Act Art. 53(1)(c)**.
  4. **Per-Buyer Forensic Watermark + Detached .c2pa Receipt:** Combines buyer-specific 80-bit DCT-II / dHash / SimHash64 perceptual binding (POST /v1/inspect) with co-signed, gross-first 10,000 bps + outcome milestone licensing so paying creators directly is cheaper and safer for AI labs than scraping.
- **CMI Stripping Detector (c2pa-verify --check-cmi-removal):** Audits suspect scraped/re-uploaded files for removal of 17 U.S.C. 1202 / DMI-PROHIBITED CMI and emits ERR_CMI_INTENTIONALLY_STRIPPED for 17 U.S.C. § 1202(b) evidentiary records.
