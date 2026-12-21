// crates/core/src/ledger.rs
//
// Stateful, idempotent settlement ledger preventing duplicate payouts,
// split-commit cap evasion, duplicate royalty periods, and cross-project replays.

use crate::agreement::{AgreementError, ProjectAgreement};
use crate::c2pa::C2paManifest;
use crate::settlement::{settle_royalty, RoyaltySettlement, SettlementError, UpfrontSettlement};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("agreement verification failed: {0}")]
    Agreement(#[from] AgreementError),
    #[error("settlement math error: {0}")]
    Settlement(#[from] SettlementError),
    #[error("cross-project replay blocked: agreement project '{agreement_project}' != manifest project '{manifest_project}'")]
    ProjectIdMismatch {
        agreement_project: String,
        manifest_project: String,
    },
    #[error("duplicate settlement blocked: claim '{claim_sha256}' on project '{project_id}' was already settled")]
    DuplicateClaimSettlement {
        project_id: String,
        claim_sha256: String,
    },
    #[error("stale agreement revision blocked: active agreement hash is '{active_sha256}', submitted '{submitted_sha256}'")]
    StaleRevisionBlocked {
        active_sha256: String,
        submitted_sha256: String,
    },
    #[error("duplicate royalty period blocked: period '{period_id}' on project '{project_id}' was already settled")]
    DuplicateRoyaltyPeriod {
        project_id: String,
        period_id: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectLedgerState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_terms_sha256: Option<String>,
    #[serde(default)]
    pub active_revision: u32,
    #[serde(default)]
    pub revision_rework_fees_micros: u64,
    pub settled_claim_hashes: HashSet<String>,
    pub settled_royalty_periods: HashSet<String>,
    pub cumulative_upfront_ai_paid_micros: u64,
    pub cumulative_verified_compute_micros: u64,
    pub cumulative_royalty_ai_paid_micros: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SettlementLedger {
    pub projects: HashMap<String, ProjectLedgerState>,
}

impl SettlementLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Deterministic idempotency fingerprint binding project, claim hash, and exact payout amounts.
    pub fn compute_receipt_hash(
        project_id: &str,
        reference_id: &str,
        ai_micros: u64,
        human_micros: u64,
    ) -> String {
        let payload = format!(
            "c2pa.receipt.v1|{}|{}|{}|{}",
            project_id, reference_id, ai_micros, human_micros
        );
        hex::encode(Sha256::digest(payload.as_bytes()))
    }

    /// Register or supersede an agreement revision on the ledger, charging `rework_fee_micros`
    /// whenever Revision 2+ supersedes an existing co-signed agreement.
    pub fn register_agreement_revision(
        &mut self,
        agreement: &ProjectAgreement,
        rework_fee_micros: u64,
    ) -> Result<u64, LedgerError> {
        let _ = agreement.verify_bilateral_and_settle(0, false)?;
        let pid = &agreement.terms.project_id;
        let state = self.projects.entry(pid.clone()).or_default();

        if let Some(current_sha) = &state.active_terms_sha256 {
            if current_sha != &agreement.canonical_terms_sha256 {
                match &agreement.supersedes_terms_sha256 {
                    Some(prev)
                        if prev == current_sha && agreement.revision > state.active_revision =>
                    {
                        state.revision_rework_fees_micros = state
                            .revision_rework_fees_micros
                            .saturating_add(rework_fee_micros);
                    }
                    _ => {
                        return Err(LedgerError::StaleRevisionBlocked {
                            active_sha256: current_sha.clone(),
                            submitted_sha256: agreement.canonical_terms_sha256.clone(),
                        });
                    }
                }
            }
        }

        state.active_terms_sha256 = Some(agreement.canonical_terms_sha256.clone());
        state.active_revision = agreement.revision;
        Ok(state.revision_rework_fees_micros)
    }

    /// Settle an upfront deliverable commit against a bilaterally co-signed `ProjectAgreement`.
    /// Prevents: (1) cross-project replays, (2) duplicate claim replays, and (3) split-commit cap evasion.
    pub fn settle_deliverable(
        &mut self,
        agreement: &ProjectAgreement,
        manifest: &C2paManifest,
        strict_halt_on_cap: bool,
    ) -> Result<UpfrontSettlement, LedgerError> {
        let pid = &agreement.terms.project_id;
        if pid != &manifest.assertion.project_id {
            return Err(LedgerError::ProjectIdMismatch {
                agreement_project: pid.clone(),
                manifest_project: manifest.assertion.project_id.clone(),
            });
        }

        let claim_hash = manifest.claim_sha256_hex();
        let state = self.projects.entry(pid.clone()).or_default();
        if let Some(active_sha) = &state.active_terms_sha256 {
            if active_sha != &agreement.canonical_terms_sha256 {
                return Err(LedgerError::StaleRevisionBlocked {
                    active_sha256: active_sha.clone(),
                    submitted_sha256: agreement.canonical_terms_sha256.clone(),
                });
            }
        } else {
            state.active_terms_sha256 = Some(agreement.canonical_terms_sha256.clone());
            state.active_revision = agreement.revision;
        }

        if state.settled_claim_hashes.contains(&claim_hash) {
            return Err(LedgerError::DuplicateClaimSettlement {
                project_id: pid.clone(),
                claim_sha256: claim_hash,
            });
        }

        // Verify bilateral signatures and base math
        let base = agreement.verify_bilateral_and_settle(
            manifest.assertion.compute_cost_micros,
            strict_halt_on_cap,
        )?;

        // Enforce cumulative lifetime upfront cap across multiple commits on the same project
        let max_project_ai_cap = ((agreement.terms.project_fee_micros as u128)
            * (agreement.terms.compute_cap_bps as u128)
            / 10_000) as u64;
        let remaining_cap =
            max_project_ai_cap.saturating_sub(state.cumulative_upfront_ai_paid_micros);

        let actual_ai_paid = base.ai_share_micros.min(remaining_cap);
        let cap_hit = actual_ai_paid < base.ai_share_micros || base.cap_bound_triggered;
        let actual_human_paid = base
            .project_fee_micros
            .saturating_sub(state.cumulative_upfront_ai_paid_micros)
            .saturating_sub(actual_ai_paid);

        state.settled_claim_hashes.insert(claim_hash);
        state.cumulative_upfront_ai_paid_micros = state
            .cumulative_upfront_ai_paid_micros
            .saturating_add(actual_ai_paid);
        state.cumulative_verified_compute_micros = state
            .cumulative_verified_compute_micros
            .saturating_add(manifest.assertion.compute_cost_micros);

        Ok(UpfrontSettlement {
            project_id: pid.clone(),
            project_fee_micros: base.project_fee_micros,
            verified_compute_micros: manifest.assertion.compute_cost_micros,
            ai_share_micros: actual_ai_paid,
            human_residual_micros: actual_human_paid,
            cap_bound_triggered: cap_hit,
        })
    }

    /// Settle a downstream royalty billing period with period deduplication and lifetime termination cap enforcement.
    pub fn settle_royalty(
        &mut self,
        agreement: &ProjectAgreement,
        period_id: &str,
        years_since_delivery: u32,
        net_period_revenue_micros: u64,
    ) -> Result<RoyaltySettlement, LedgerError> {
        let pid = &agreement.terms.project_id;
        let state = self.projects.entry(pid.clone()).or_default();
        if let Some(active_sha) = &state.active_terms_sha256 {
            if active_sha != &agreement.canonical_terms_sha256 {
                return Err(LedgerError::StaleRevisionBlocked {
                    active_sha256: active_sha.clone(),
                    submitted_sha256: agreement.canonical_terms_sha256.clone(),
                });
            }
        } else {
            state.active_terms_sha256 = Some(agreement.canonical_terms_sha256.clone());
            state.active_revision = agreement.revision;
        }

        if state.settled_royalty_periods.contains(period_id) {
            return Err(LedgerError::DuplicateRoyaltyPeriod {
                project_id: pid.clone(),
                period_id: period_id.to_string(),
            });
        }

        // Ensure bilateral agreement signatures are valid before paying royalties
        let _ = agreement.verify_bilateral_and_settle(0, false)?;

        let outcome = settle_royalty(
            &agreement.terms,
            net_period_revenue_micros,
            years_since_delivery,
            state.cumulative_verified_compute_micros,
            state.cumulative_royalty_ai_paid_micros,
        )?;

        state.settled_royalty_periods.insert(period_id.to_string());
        state.cumulative_royalty_ai_paid_micros = state
            .cumulative_royalty_ai_paid_micros
            .saturating_add(outcome.ai_royalty_micros);

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agreement::PartyRole;
    use crate::c2pa::CodeProvenanceAssertion;
    use crate::settlement::{ProjectTerms, RoyaltyTier};
    use p256::ecdsa::SigningKey;

    fn signed_agreement(project_id: &str) -> ProjectAgreement {
        let creator_sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let ai_sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
        let terms = ProjectTerms {
            project_id: project_id.into(),
            title: "Adversarial Ledger Test Project".into(),
            human_initiator_did: "did:web:creator.example".into(),
            buyer_id: "buyer-01".into(),
            project_fee_micros: 1_000_000_000, // $1,000.00
            compute_multiplier_bps: 30_000,    // 3.0x
            compute_cap_bps: 4_000,            // 40% ($400.00 lifetime upfront cap)
            royalty_schedule: vec![RoyaltyTier {
                start_year: 0,
                end_year: Some(5),
                ai_share_bps: 2_000, // 20%
            }],
            royalty_termination_cap_bps: Some(100_000), // 10.0x original compute
            eu_ai_act_compliance_mode: true,
            declared_compute_micros: None,
            outcome_milestones: Vec::new(),
            creator_splits: Vec::new(),
            external_pointers: Vec::new(),
            exclusivity_mode: None,
        };
        let mut ag = ProjectAgreement::propose(terms);
        ag.sign_party(
            PartyRole::HumanCreator,
            "did:web:creator.example",
            "2026-11-28T18:00:00Z",
            &creator_sk,
        )
        .unwrap();
        ag.sign_party(
            PartyRole::AiOperator,
            "did:web:ai.example",
            "2026-11-28T18:01:00Z",
            &ai_sk,
        )
        .unwrap();
        ag
    }

    fn dummy_manifest(project_id: &str, commit_sha: &str, compute_micros: u64) -> C2paManifest {
        C2paManifest {
            claim_generator: "c2pa-mark/0.3.0".into(),
            assertion: CodeProvenanceAssertion {
                project_id: project_id.into(),
                human_initiator_did: "did:web:creator.example".into(),
                model_id: "gemini-3.1-pro".into(),
                model_version: "2026-11".into(),
                timestamp_utc: "2026-11-28T18:05:00Z".into(),
                generation_seed: None,
                compute_cost_micros: compute_micros,
                ai_generated_lines: 50,
                total_committed_lines: 100,
                commit_sha: commit_sha.into(),
                parent_claim_sha256: None,
                tree_sha256: None,
                training_mining_policy: None,
            },
            signature: None,
        }
    }

    #[test]
    fn attack_blocks_duplicate_settlement_replay() {
        let mut ledger = SettlementLedger::new();
        let ag = signed_agreement("proj-100");
        let m1 = dummy_manifest(
            "proj-100",
            "1111111111111111111111111111111111111111",
            50_000_000,
        );

        let first = ledger.settle_deliverable(&ag, &m1, false).unwrap();
        assert_eq!(first.ai_share_micros, 150_000_000); // $50 * 3x = $150

        // Replay exact same deliverable -> blocked!
        let replay = ledger.settle_deliverable(&ag, &m1, false);
        assert!(matches!(
            replay,
            Err(LedgerError::DuplicateClaimSettlement { .. })
        ));
    }

    #[test]
    fn attack_blocks_split_commit_cap_evasion() {
        let mut ledger = SettlementLedger::new();
        let ag = signed_agreement("proj-200"); // $1,000 fee, $400 max AI cap

        // Commit 1: $100 compute * 3x = $300 AI paid ($100 cap remaining)
        let m1 = dummy_manifest(
            "proj-200",
            "2222222222222222222222222222222222222222",
            100_000_000,
        );
        let s1 = ledger.settle_deliverable(&ag, &m1, false).unwrap();
        assert_eq!(s1.ai_share_micros, 300_000_000);

        // Commit 2: another $100 compute * 3x = $300 requested, but clamped to remaining $100 cap!
        let m2 = dummy_manifest(
            "proj-200",
            "3333333333333333333333333333333333333333",
            100_000_000,
        );
        let s2 = ledger.settle_deliverable(&ag, &m2, false).unwrap();
        assert_eq!(s2.ai_share_micros, 100_000_000);
        assert!(s2.cap_bound_triggered);

        // Commit 3: $50 compute -> $0 AI paid (lifetime cap exhausted), 100% residual to creator
        let m3 = dummy_manifest(
            "proj-200",
            "4444444444444444444444444444444444444444",
            50_000_000,
        );
        let s3 = ledger.settle_deliverable(&ag, &m3, false).unwrap();
        assert_eq!(s3.ai_share_micros, 0);
    }

    #[test]
    fn attack_blocks_duplicate_royalty_period_and_enforces_10x_cap() {
        let mut ledger = SettlementLedger::new();
        let ag = signed_agreement("proj-300");
        // Upfront commit with $100 verified compute -> 10x royalty termination cap = $1,000
        let m1 = dummy_manifest(
            "proj-300",
            "5555555555555555555555555555555555555555",
            100_000_000,
        );
        ledger.settle_deliverable(&ag, &m1, false).unwrap();

        // Q1 2027: $4,000 revenue * 20% = $800 AI royalty
        let q1 = ledger
            .settle_royalty(&ag, "2027-Q1", 1, 4_000_000_000)
            .unwrap();
        assert_eq!(q1.ai_royalty_micros, 800_000_000);

        // Replay Q1 2027 -> blocked!
        let q1_dup = ledger.settle_royalty(&ag, "2027-Q1", 1, 4_000_000_000);
        assert!(matches!(
            q1_dup,
            Err(LedgerError::DuplicateRoyaltyPeriod { .. })
        ));

        // Q2 2027: $4,000 revenue * 20% = $800 requested, clamped to remaining $200 before hitting $1,000 10x cap!
        let q2 = ledger
            .settle_royalty(&ag, "2027-Q2", 1, 4_000_000_000)
            .unwrap();
        assert_eq!(q2.ai_royalty_micros, 200_000_000);
        assert!(q2.cap_terminated);
    }

    #[test]
    fn attack_blocks_stale_revision_after_renegotiation_and_tracks_rework_fee() {
        let creator_sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let ai_sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
        let mut ledger = SettlementLedger::new();

        let v1 = signed_agreement("proj-rev");
        assert_eq!(
            ledger.register_agreement_revision(&v1, 5_000_000).unwrap(),
            0
        ); // Rev 1 = $0 rework fee

        // Renegotiate: increase fee to $1,500 and buy out royalties (empty schedule)
        let mut v2_terms = v1.terms.clone();
        v2_terms.project_fee_micros = 1_500_000_000;
        v2_terms.royalty_schedule = vec![];
        let mut v2 = v1.supersede_with(v2_terms);
        v2.sign_party(
            PartyRole::HumanCreator,
            "did:web:creator.example",
            "2026-11-28T21:00:00Z",
            &creator_sk,
        )
        .unwrap();
        v2.sign_party(
            PartyRole::AiOperator,
            "did:web:ai.example",
            "2026-11-28T21:01:00Z",
            &ai_sk,
        )
        .unwrap();

        // Registering Rev 2 assesses $5.00 (5,000,000 micros) protocol revision rework fee
        assert_eq!(
            ledger.register_agreement_revision(&v2, 5_000_000).unwrap(),
            5_000_000
        );

        // Attempting to settle against stale Rev 1 is blocked!
        let m1 = dummy_manifest(
            "proj-rev",
            "7777777777777777777777777777777777777777",
            50_000_000,
        );
        assert!(matches!(
            ledger.settle_deliverable(&v1, &m1, false),
            Err(LedgerError::StaleRevisionBlocked { .. })
        ));

        // Settling against active Rev 2 succeeds with updated $1,500 fee!
        let s2 = ledger.settle_deliverable(&v2, &m1, false).unwrap();
        assert_eq!(s2.project_fee_micros, 1_500_000_000);
        assert_eq!(s2.human_residual_micros, 1_350_000_000);
    }

    #[test]
    fn attack_blocks_cross_project_agreement_replay() {
        let mut ledger = SettlementLedger::new();
        let ag = signed_agreement("proj-A");
        let m_other = dummy_manifest(
            "proj-B",
            "6666666666666666666666666666666666666666",
            10_000_000,
        );

        let res = ledger.settle_deliverable(&ag, &m_other, false);
        assert!(matches!(res, Err(LedgerError::ProjectIdMismatch { .. })));
    }
}
