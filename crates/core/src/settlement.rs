// crates/core/src/settlement.rs
//
// Deterministic 64-bit integer micro-cent settlement engine & EU AI Act Art. 50 compliance verifier.
// 1 USD = 1,000,000 micros (zero floating-point rounding drift).

use crate::c2pa::{verify_signature, C2paManifest};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MICROS_PER_USD: u64 = 1_000_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SettlementError {
    #[error("invalid multiplier_bps {0}: must be >= 10000 (1.0x)")]
    InvalidMultiplier(u32),
    #[error("invalid cap_bps {0}: must be between 1 and 10000 (0.01% to 100%)")]
    InvalidCap(u32),
    #[error("arithmetic overflow during micro-cent settlement")]
    Overflow,
    #[error("project compute cap exceeded: projected AI share ({projected_micros}) exceeds cap ({cap_micros})")]
    ComputeCapExceeded {
        projected_micros: u64,
        cap_micros: u64,
    },
}

/// Time-bounded royalty tier (rates in basis points: 1000 bps = 10.00%).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoyaltyTier {
    /// Start year inclusive (0-indexed from project delivery)
    pub start_year: u32,
    /// End year exclusive (None = remainder of statutory term)
    pub end_year: Option<u32>,
    /// AI operator share in basis points (e.g., 1000 = 10%, 500 = 5%, 250 = 2.5%)
    pub ai_share_bps: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatorSplitShare {
    pub actor_did: String,
    pub role: String,
    pub share_bps: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ids: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalOrgPointer {
    pub org_slug: String,
    pub registry_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutcomeMilestoneRule {
    pub milestone_id: String,
    pub trigger_event: String,
    pub payout_micros: u64,
    pub ai_share_bps: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutcomeSettlement {
    pub project_id: String,
    pub milestone_id: String,
    pub trigger_event: String,
    pub payout_micros: u64,
    pub ai_share_micros: u64,
    pub human_share_micros: u64,
}

/// User-configured project contract parameters (SPEC.md Section 6.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectTerms {
    pub project_id: String,
    pub title: String,
    pub human_initiator_did: String,
    pub buyer_id: String,
    /// User-defined upfront fee in micro-cents ($500.00 = 500_000_000)
    pub project_fee_micros: u64,
    /// Compute multiplier in basis points (30000 = 3.00x)
    pub compute_multiplier_bps: u32,
    /// Upfront AI compute cap in basis points of project fee (4000 = 40.00%)
    pub compute_cap_bps: u32,
    /// Optional decaying royalty tiers
    pub royalty_schedule: Vec<RoyaltyTier>,
    /// Optional cumulative royalty termination cap multiplier in bps (100000 = 10.00x compute)
    pub royalty_termination_cap_bps: Option<u32>,
    pub eu_ai_act_compliance_mode: bool,
    /// Optional negotiated external/invoice compute allowance in micro-cents
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_compute_micros: Option<u64>,
    /// Optional event-driven outcome milestone rules
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outcome_milestones: Vec<OutcomeMilestoneRule>,
    /// Optional N-party human creator collaborators summing to 10,000 bps
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub creator_splits: Vec<CreatorSplitShare>,
    /// Optional external PRO/CMO/registry pointers
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_pointers: Vec<ExternalOrgPointer>,
    /// Exclusivity guardrail (defaults to "non_exclusive" when omitted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusivity_mode: Option<String>,
}

impl ProjectTerms {
    /// Default exemplary schedule from SPEC.md (3.0x compute, 40% cap, 10% -> 5% -> 2.5% decay, 10x cap).
    pub fn default_schedule() -> Vec<RoyaltyTier> {
        vec![
            RoyaltyTier {
                start_year: 0,
                end_year: Some(3),
                ai_share_bps: 1000,
            },
            RoyaltyTier {
                start_year: 3,
                end_year: Some(8),
                ai_share_bps: 500,
            },
            RoyaltyTier {
                start_year: 8,
                end_year: None,
                ai_share_bps: 250,
            },
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpfrontSettlement {
    pub project_id: String,
    pub project_fee_micros: u64,
    pub verified_compute_micros: u64,
    pub ai_share_micros: u64,
    pub human_residual_micros: u64,
    pub cap_bound_triggered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoyaltySettlement {
    pub project_id: String,
    pub gross_revenue_micros: u64,
    pub ai_royalty_micros: u64,
    pub human_royalty_micros: u64,
    pub active_rate_bps: u32,
    pub cap_terminated: bool,
}

/// Deterministic upfront project fee settlement (SPEC.md Section 6.2).
/// AI gets `min(compute * multiplier, floor(project_fee * cap))`; Human gets 100% of residual.
pub fn settle_upfront(
    terms: &ProjectTerms,
    verified_compute_micros: u64,
    strict_halt_on_cap: bool,
) -> Result<UpfrontSettlement, SettlementError> {
    if terms.compute_multiplier_bps < 10_000 {
        return Err(SettlementError::InvalidMultiplier(
            terms.compute_multiplier_bps,
        ));
    }
    if terms.compute_cap_bps == 0 || terms.compute_cap_bps > 10_000 {
        return Err(SettlementError::InvalidCap(terms.compute_cap_bps));
    }

    let multiplied = (verified_compute_micros as u128)
        .checked_mul(terms.compute_multiplier_bps as u128)
        .ok_or(SettlementError::Overflow)?
        / 10_000;

    let cap_limit = (terms.project_fee_micros as u128)
        .checked_mul(terms.compute_cap_bps as u128)
        .ok_or(SettlementError::Overflow)?
        / 10_000;

    let multiplied_u64 = u64::try_from(multiplied).map_err(|_| SettlementError::Overflow)?;
    let cap_limit_u64 = u64::try_from(cap_limit).map_err(|_| SettlementError::Overflow)?;

    if strict_halt_on_cap && multiplied_u64 > cap_limit_u64 {
        return Err(SettlementError::ComputeCapExceeded {
            projected_micros: multiplied_u64,
            cap_micros: cap_limit_u64,
        });
    }

    let cap_bound_triggered = multiplied_u64 > cap_limit_u64;
    let ai_share_micros = multiplied_u64.min(cap_limit_u64);
    let human_residual_micros = terms.project_fee_micros - ai_share_micros;

    Ok(UpfrontSettlement {
        project_id: terms.project_id.clone(),
        project_fee_micros: terms.project_fee_micros,
        verified_compute_micros,
        ai_share_micros,
        human_residual_micros,
        cap_bound_triggered,
    })
}

/// Deterministic ongoing royalty settlement with time decay and cumulative payout termination cap.
pub fn settle_royalty(
    terms: &ProjectTerms,
    gross_revenue_micros: u64,
    elapsed_years: u32,
    original_compute_micros: u64,
    prior_ai_royalties_paid_micros: u64,
) -> Result<RoyaltySettlement, SettlementError> {
    if gross_revenue_micros == 0 || terms.royalty_schedule.is_empty() {
        return Ok(RoyaltySettlement {
            project_id: terms.project_id.clone(),
            gross_revenue_micros,
            ai_royalty_micros: 0,
            human_royalty_micros: gross_revenue_micros,
            active_rate_bps: 0,
            cap_terminated: false,
        });
    }

    // 1. Find applicable decaying rate for `elapsed_years`
    let rate_bps = terms
        .royalty_schedule
        .iter()
        .find(|tier| {
            elapsed_years >= tier.start_year && tier.end_year.is_none_or(|end| elapsed_years < end)
        })
        .map(|t| t.ai_share_bps)
        .unwrap_or(0);

    let raw_ai_cut = ((gross_revenue_micros as u128)
        .checked_mul(rate_bps as u128)
        .ok_or(SettlementError::Overflow)?
        / 10_000) as u64;

    // 2. Enforce optional cumulative payout cap (e.g., 10.0x original compute cost)
    let (ai_royalty_micros, cap_terminated) = match terms.royalty_termination_cap_bps {
        Some(cap_bps) => {
            let max_cumulative = ((original_compute_micros as u128)
                .checked_mul(cap_bps as u128)
                .ok_or(SettlementError::Overflow)?
                / 10_000) as u64;

            if prior_ai_royalties_paid_micros >= max_cumulative {
                (0, true)
            } else {
                let remaining_allowance = max_cumulative - prior_ai_royalties_paid_micros;
                let bounded = raw_ai_cut.min(remaining_allowance);
                let hit_cap = prior_ai_royalties_paid_micros + bounded >= max_cumulative;
                (bounded, hit_cap)
            }
        }
        None => (raw_ai_cut, false),
    };

    let human_royalty_micros = gross_revenue_micros - ai_royalty_micros;

    Ok(RoyaltySettlement {
        project_id: terms.project_id.clone(),
        gross_revenue_micros,
        ai_royalty_micros,
        human_royalty_micros,
        active_rate_bps: if cap_terminated && ai_royalty_micros == 0 {
            0
        } else {
            rate_bps
        },
        cap_terminated,
    })
}

/// Settle an agreed outcome milestone rule deterministically in integer micro-dollars.
pub fn settle_outcome_milestone(
    terms: &ProjectTerms,
    milestone_id: &str,
) -> Result<OutcomeSettlement, SettlementError> {
    let rule = terms
        .outcome_milestones
        .iter()
        .find(|m| m.milestone_id == milestone_id)
        .ok_or(SettlementError::InvalidCap(0))?;
    if rule.ai_share_bps > 10_000 {
        return Err(SettlementError::InvalidCap(rule.ai_share_bps));
    }
    let ai_share_micros = ((rule.payout_micros as u128)
        .checked_mul(rule.ai_share_bps as u128)
        .ok_or(SettlementError::Overflow)?
        / 10_000) as u64;
    let human_share_micros = rule.payout_micros - ai_share_micros;
    Ok(OutcomeSettlement {
        project_id: terms.project_id.clone(),
        milestone_id: rule.milestone_id.clone(),
        trigger_event: rule.trigger_event.clone(),
        payout_micros: rule.payout_micros,
        ai_share_micros,
        human_share_micros,
    })
}

/// Distribute human creator micro-dollar proceeds across N-party `creator_splits` (must sum to 10,000 bps).
pub fn distribute_human_splits(
    terms: &ProjectTerms,
    total_human_micros: u64,
) -> Result<Vec<(String, u64)>, SettlementError> {
    if terms.creator_splits.is_empty() {
        return Ok(vec![(terms.human_initiator_did.clone(), total_human_micros)]);
    }
    let total_bps: u32 = terms
        .creator_splits
        .iter()
        .try_fold(0u32, |acc, s| acc.checked_add(s.share_bps))
        .ok_or(SettlementError::Overflow)?;
    if total_bps != 10_000 {
        return Err(SettlementError::InvalidCap(total_bps));
    }
    let mut out = Vec::with_capacity(terms.creator_splits.len());
    let mut allocated: u64 = 0;
    for (idx, s) in terms.creator_splits.iter().enumerate() {
        let amt = if idx + 1 == terms.creator_splits.len() {
            total_human_micros.saturating_sub(allocated)
        } else {
            ((total_human_micros as u128)
                .checked_mul(s.share_bps as u128)
                .ok_or(SettlementError::Overflow)?
                / 10_000) as u64
        };
        allocated = allocated.saturating_add(amt);
        out.push((s.actor_did.clone(), amt));
    }
    Ok(out)
}
/// Auditable EU AI Act (Regulation (EU) 2024/1689) Article 50 Compliance Certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EuAiActComplianceCertificate {
    pub regulation: String,
    pub standard: String,
    pub project_id: String,
    pub commit_sha: String,
    pub human_initiator_did: String,
    pub model_id: String,
    pub model_version: String,
    pub signature_valid: bool,
    pub machine_readable_marking: bool,
    pub human_oversight_attested: bool,
    pub ai_generated_lines: u32,
    pub total_committed_lines: u32,
    pub claim_sha256: String,
}

/// Validates a manifest and issues a machine-readable EU AI Act Art. 50 compliance certificate.
pub fn issue_compliance_certificate(
    manifest: &C2paManifest,
    public_key_sec1: &[u8],
) -> EuAiActComplianceCertificate {
    let sig_valid = verify_signature(manifest, public_key_sec1);
    let human_attested = !manifest.assertion.human_initiator_did.trim().is_empty();

    EuAiActComplianceCertificate {
        regulation: "Regulation (EU) 2024/1689 (EU AI Act) Article 50".into(),
        standard: "C2PA / ISO 22144 (c2pa.code.provenance)".into(),
        project_id: manifest.assertion.project_id.clone(),
        commit_sha: manifest.assertion.commit_sha.clone(),
        human_initiator_did: manifest.assertion.human_initiator_did.clone(),
        model_id: manifest.assertion.model_id.clone(),
        model_version: manifest.assertion.model_version.clone(),
        signature_valid: sig_valid,
        machine_readable_marking: true,
        human_oversight_attested: human_attested,
        ai_generated_lines: manifest.assertion.ai_generated_lines,
        total_committed_lines: manifest.assertion.total_committed_lines,
        claim_sha256: manifest.claim_sha256_hex(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_terms() -> ProjectTerms {
        ProjectTerms {
            project_id: "proj-001".into(),
            title: "Rust Provenance CLI".into(),
            human_initiator_did: "did:web:karen.dev".into(),
            buyer_id: "buyer-acme".into(),
            project_fee_micros: 500 * MICROS_PER_USD, // $500.00
            compute_multiplier_bps: 30_000,           // 3.0x
            compute_cap_bps: 4_000,                   // 40% ($200.00 max)
            royalty_schedule: ProjectTerms::default_schedule(),
            royalty_termination_cap_bps: Some(100_000), // 10.0x compute max
            eu_ai_act_compliance_mode: true,
            declared_compute_micros: None,
            outcome_milestones: Vec::new(),
            creator_splits: Vec::new(),
            external_pointers: Vec::new(),
            exclusivity_mode: None,
        }
    }
    #[test]
    fn test_upfront_settlement_unbounded_and_capped() {
        let terms = sample_terms();
        // $50 compute * 3x = $150 AI share (< $200 cap) -> $350 human residual
        let s1 = settle_upfront(&terms, 50 * MICROS_PER_USD, false).unwrap();
        assert_eq!(s1.ai_share_micros, 150 * MICROS_PER_USD);
        assert_eq!(s1.human_residual_micros, 350 * MICROS_PER_USD);
        assert!(!s1.cap_bound_triggered);
        // $100 compute * 3x = $300 -> capped at 40% ($200) -> $300 human residual
        let s2 = settle_upfront(&terms, 100 * MICROS_PER_USD, false).unwrap();
        assert_eq!(s2.ai_share_micros, 200 * MICROS_PER_USD);
        assert_eq!(s2.human_residual_micros, 300 * MICROS_PER_USD);
        assert!(s2.cap_bound_triggered);
        // Strict halt mode blocks overrun
        assert!(settle_upfront(&terms, 100 * MICROS_PER_USD, true).is_err());
    }
    #[test]
    fn test_royalty_decay_and_10x_termination_cap() {
        let terms = sample_terms();
        let orig_compute = 50 * MICROS_PER_USD; // $50 -> 10x cap = $500 max royalties
                                                // Year 1 (10%): $3,000 gross -> $300 AI, $2,700 human
        let r1 = settle_royalty(&terms, 3_000 * MICROS_PER_USD, 1, orig_compute, 0).unwrap();
        assert_eq!(r1.ai_royalty_micros, 300 * MICROS_PER_USD);
        assert_eq!(r1.human_royalty_micros, 2_700 * MICROS_PER_USD);
        assert!(!r1.cap_terminated);
        // Year 4 (5%): $6,000 gross -> raw 5% is $300, but only $200 left before $500 10x cap!
        let r2 = settle_royalty(
            &terms,
            6_000 * MICROS_PER_USD,
            4,
            orig_compute,
            300 * MICROS_PER_USD,
        )
        .unwrap();
        assert_eq!(r2.ai_royalty_micros, 200 * MICROS_PER_USD);
        assert_eq!(r2.human_royalty_micros, 5_800 * MICROS_PER_USD);
        assert!(r2.cap_terminated);
    }
}
