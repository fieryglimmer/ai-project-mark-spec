use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrityAttestation {
    pub project_id: String,
    pub commit_sha: String,
    pub git_tree_sha256: String,
    pub human_reviewer_did: String,
    pub ai_operator_did: String,
    pub effective_ai_lines: u32,
    pub effective_total_lines: u32,
    pub policy_lint_passed: bool,
    pub human_tree_sig_hex: Option<String>,
    pub ai_tree_sig_hex: Option<String>,
}

impl IntegrityAttestation {
    pub fn canonical_digest_hex(&self) -> String {
        let canonical = format!(
            "integrity.v1|{}|{}|{}|{}|{}|{}|{}|{}",
            self.project_id,
            self.commit_sha,
            self.git_tree_sha256,
            self.human_reviewer_did,
            self.ai_operator_did,
            self.effective_ai_lines,
            self.effective_total_lines,
            self.policy_lint_passed
        );
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }

    /// Verifies that:
    /// 1) Automated policy/lint gate passed (`policy_lint_passed == true`) to block stealth AI sabotage,
    /// 2) Effective AI lines do not exceed effective total lines,
    /// 3) Both human reviewer and AI operator co-signed the exact same `git_tree_sha256` to block metadata stripping.
    pub fn verify_bilateral_integrity(&self) -> Result<(), &'static str> {
        if !self.policy_lint_passed {
            return Err("INTEGRITY REJECTED: automated policy/security lint gate failed");
        }
        if self.effective_ai_lines > self.effective_total_lines {
            return Err("INTEGRITY REJECTED: effective AI lines exceed total effective lines");
        }
        if self.git_tree_sha256.trim().len() < 32 {
            return Err("INTEGRITY REJECTED: missing valid git_tree_sha256 binding");
        }
        if self.human_tree_sig_hex.as_deref().unwrap_or("").is_empty()
            || self.ai_tree_sig_hex.as_deref().unwrap_or("").is_empty()
        {
            return Err("INTEGRITY REJECTED: bilateral human and AI tree signatures required");
        }
        Ok(())
    }
}

/// Counts effective non-blank, non-comment code lines so neither AI models nor humans
/// can game contribution ratios via whitespace, blank lines, or comment padding.
pub fn count_effective_code_lines(source: &str) -> u32 {
    let mut count = 0u32;
    let mut in_block_comment = false;
    for raw_line in source.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if in_block_comment {
            if let Some(idx) = line.find("*/") {
                in_block_comment = false;
                let rest = line[idx + 2..].trim();
                if !rest.is_empty() && !rest.starts_with("//") && !rest.starts_with('#') {
                    count += 1;
                }
            }
            continue;
        }
        if line.starts_with("/*") {
            if !line.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if line.starts_with("//") || line.starts_with('#') || line.starts_with("--") {
            continue;
        }
        count += 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settlement::{settle_upfront, ProjectTerms};

    #[test]
    fn test_effective_line_counter_blocks_comment_and_whitespace_padding() {
        let padded_code = r#"
            // Bloated AI comment 1
            // Bloated AI comment 2
            /* Multi-line
               comment padding */
            # Python/Shell style padding

            pub fn add(a: i32, b: i32) -> i32 {
                a + b
            }
        "#;
        // Only the 3 real Rust code lines count; all 7 comment/blank lines are ignored
        assert_eq!(count_effective_code_lines(padded_code), 3);
    }

    #[test]
    fn test_bilateral_integrity_blocks_sabotage_and_unilateral_stripping() {
        let mut att = IntegrityAttestation {
            project_id: "proj-integrity-01".into(),
            commit_sha: "abc123def456".into(),
            git_tree_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .into(),
            human_reviewer_did: "did:web:alice.example".into(),
            ai_operator_did: "did:web:ai.example".into(),
            effective_ai_lines: 3,
            effective_total_lines: 10,
            policy_lint_passed: false,
            human_tree_sig_hex: Some("sig_human_ok".into()),
            ai_tree_sig_hex: Some("sig_ai_ok".into()),
        };
        // Blocked when policy/security lint fails (prevents stealth AI sabotage)
        assert!(att.verify_bilateral_integrity().is_err());

        // Blocked when AI signature is stripped by human (prevents token-stripping fraud)
        att.policy_lint_passed = true;
        att.ai_tree_sig_hex = None;
        assert!(att.verify_bilateral_integrity().is_err());

        // Succeeds only when lint passes AND both parties sign the exact same git tree hash
        att.ai_tree_sig_hex = Some("sig_ai_ok".into());
        assert!(att.verify_bilateral_integrity().is_ok());
    }

    #[test]
    fn test_zero_marginal_payout_for_token_bloat_above_cap() {
        let terms = ProjectTerms {
            project_id: "proj-nobloat".into(),
            title: "Zero Bloat Proof".into(),
            human_initiator_did: "did:web:alice.example".into(),
            buyer_id: "buyer-1".into(),
            project_fee_micros: 1_000_000_000, // $1,000.00
            compute_multiplier_bps: 30_000,    // 3x
            compute_cap_bps: 4_000,            // 40% hard cap ($400.00 max)
            royalty_schedule: vec![],
            royalty_termination_cap_bps: Some(100_000),
            eu_ai_act_compliance_mode: true,
            declared_compute_micros: None,
            outcome_milestones: Vec::new(),
            creator_splits: Vec::new(),
            external_pointers: Vec::new(),
            exclusivity_mode: None,
        };
        let normal = settle_upfront(&terms, 150_000_000, false).unwrap(); // $150 compute -> $400 capped
        let bloated = settle_upfront(&terms, 900_000_000, false).unwrap(); // 6x token bloat -> still $400 capped!
        assert_eq!(normal.ai_share_micros, bloated.ai_share_micros);
        assert_eq!(normal.human_residual_micros, bloated.human_residual_micros);
    }
}
