use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetLicensingSummary {
    pub schema_version: String,
    pub dataset_id: String,
    pub generated_at_utc: String,
    pub eu_ai_act_art53_1d: EuAiActArt53_1d,
    pub items_summary: ItemsSummary,
    pub signature: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EuAiActArt53_1d {
    pub acquisition_channel: String,
    pub opt_out_screening_passed: bool,
    pub affirmative_license_verified: bool,
    #[serde(default)]
    pub contributor_consent_merkle_root: Option<String>,
    #[serde(default)]
    pub license_grants: Vec<LicenseGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseGrant {
    pub license_id: String,
    pub training_scope: String,
    pub agreement_sha256: String,
    #[serde(default)]
    pub agreement_uri: Option<String>,
    pub artifact_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemsSummary {
    pub total_artifacts: u64,
    pub training_allowed_count: u64,
    pub training_conditional_count: u64,
    pub training_not_allowed_excluded_count: u64,
}

fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_license_id(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("LicenseRef-") {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    } else {
        (2..=64).contains(&s.len())
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'+' || b == b'-')
    }
}

pub fn validate_dataset_licensing_json(raw_json: &str) -> Result<DatasetLicensingSummary, String> {
    let doc: DatasetLicensingSummary =
        serde_json::from_str(raw_json).map_err(|e| format!("schema parse error: {e}"))?;

    if doc.schema_version != "0.3.1" {
        return Err(format!("unsupported schema_version '{}'", doc.schema_version));
    }
    if doc.dataset_id.trim().is_empty() || doc.dataset_id.len() > 256 {
        return Err("dataset_id must be 1..=256 characters".into());
    }

    let valid_channels = [
        "commissioned_human_expert",
        "licensed_commercial_catalog",
        "open_source_permissive",
        "synthetic_verified",
        "mixed_curated",
    ];
    if !valid_channels.contains(&doc.eu_ai_act_art53_1d.acquisition_channel.as_str()) {
        return Err(format!("invalid acquisition_channel '{}'", doc.eu_ai_act_art53_1d.acquisition_channel));
    }

    if let Some(ref root) = doc.eu_ai_act_art53_1d.contributor_consent_merkle_root {
        if !is_hex_sha256(root) {
            return Err("contributor_consent_merkle_root must be 64 lowercase hex chars".into());
        }
    }

    if doc.eu_ai_act_art53_1d.affirmative_license_verified {
        if doc.eu_ai_act_art53_1d.contributor_consent_merkle_root.is_none() {
            return Err("affirmative_license_verified=true requires contributor_consent_merkle_root".into());
        }
        if doc.eu_ai_act_art53_1d.license_grants.is_empty() {
            return Err("affirmative_license_verified=true requires at least one license_grant".into());
        }
    }

    let mut grant_sum = 0u64;
    for g in &doc.eu_ai_act_art53_1d.license_grants {
        if !is_valid_license_id(&g.license_id) {
            return Err(format!("invalid SPDX or LicenseRef- identifier '{}'", g.license_id));
        }
        if !matches!(g.training_scope.as_str(), "training_allowed" | "evaluation_only" | "conditional_split_sheet") {
            return Err(format!("invalid training_scope '{}'", g.training_scope));
        }
        if !is_hex_sha256(&g.agreement_sha256) {
            return Err(format!("invalid agreement_sha256 for license '{}'", g.license_id));
        }
        if g.artifact_count == 0 {
            return Err(format!("artifact_count must be >= 1 for license '{}'", g.license_id));
        }
        grant_sum = grant_sum.saturating_add(g.artifact_count);
    }

    let s = &doc.items_summary;
    let accounted = s.training_allowed_count
        .saturating_add(s.training_conditional_count)
        .saturating_add(s.training_not_allowed_excluded_count);
    if accounted != s.total_artifacts {
        return Err(format!(
            "item count mismatch: allowed({}) + conditional({}) + excluded({}) = {}, expected total_artifacts({})",
            s.training_allowed_count, s.training_conditional_count, s.training_not_allowed_excluded_count, accounted, s.total_artifacts
        ));
    }

    let licensable = s.training_allowed_count.saturating_add(s.training_conditional_count);
    if grant_sum > licensable {
        return Err(format!(
            "license_grants artifact_count sum ({}) exceeds allowed + conditional items ({})",
            grant_sum, licensable
        ));
    }

    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_compliant_rlhf_dataset_summary() {
        let json = r#"{
            "schema_version": "0.3.1",
            "dataset_id": "mercor-rlhf-code-2026q4",
            "generated_at_utc": "2026-12-05T14:00:00Z",
            "eu_ai_act_art53_1d": {
                "acquisition_channel": "commissioned_human_expert",
                "opt_out_screening_passed": true,
                "affirmative_license_verified": true,
                "contributor_consent_merkle_root": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "license_grants": [
                    {
                        "license_id": "LicenseRef-Mercor-RLHF-2026",
                        "training_scope": "training_allowed",
                        "agreement_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "artifact_count": 950
                    }
                ]
            },
            "items_summary": {
                "total_artifacts": 1000,
                "training_allowed_count": 950,
                "training_conditional_count": 0,
                "training_not_allowed_excluded_count": 50
            },
            "signature": { "alg": "ES256" }
        }"#;
        assert!(validate_dataset_licensing_json(json).is_ok());
    }

    #[test]
    fn rejects_verified_flag_without_grants() {
        let json = r#"{
            "schema_version": "0.3.1",
            "dataset_id": "bad-dataset",
            "generated_at_utc": "2026-12-05T14:00:00Z",
            "eu_ai_act_art53_1d": {
                "acquisition_channel": "commissioned_human_expert",
                "opt_out_screening_passed": true,
                "affirmative_license_verified": true,
                "contributor_consent_merkle_root": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "license_grants": []
            },
            "items_summary": {
                "total_artifacts": 10,
                "training_allowed_count": 10,
                "training_conditional_count": 0,
                "training_not_allowed_excluded_count": 0
            },
            "signature": {}
        }"#;
        assert!(validate_dataset_licensing_json(json).is_err());
    }

    #[test]
    fn rejects_mismatched_item_counts() {
        let json = r#"{
            "schema_version": "0.3.1",
            "dataset_id": "mismatch-dataset",
            "generated_at_utc": "2026-12-05T14:00:00Z",
            "eu_ai_act_art53_1d": {
                "acquisition_channel": "open_source_permissive",
                "opt_out_screening_passed": true,
                "affirmative_license_verified": false
            },
            "items_summary": {
                "total_artifacts": 100,
                "training_allowed_count": 80,
                "training_conditional_count": 0,
                "training_not_allowed_excluded_count": 10
            },
            "signature": {}
        }"#;
        assert!(validate_dataset_licensing_json(json).is_err());
    }
}
