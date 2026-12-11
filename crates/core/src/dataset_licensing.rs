use crate::c2pa::C2paSignatureBlock;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetLicensingSummary {
    pub schema_version: String,
    pub dataset_id: String,
    pub generated_at_utc: String,
    pub eu_ai_act_art53_1d: EuAiActArt53_1d,
    pub items_summary: ItemsSummary,
    pub signature: Option<C2paSignatureBlock>,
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
    pub grant_combinator: Option<String>,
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

impl DatasetLicensingSummary {
    pub fn canonical_claim_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct C<'a> {
            schema_version: &'a str,
            dataset_id: &'a str,
            generated_at_utc: &'a str,
            eu_ai_act_art53_1d: &'a EuAiActArt53_1d,
            items_summary: &'a ItemsSummary,
        }
        serde_json::to_vec(&C {
            schema_version: &self.schema_version,
            dataset_id: &self.dataset_id,
            generated_at_utc: &self.generated_at_utc,
            eu_ai_act_art53_1d: &self.eu_ai_act_art53_1d,
            items_summary: &self.items_summary,
        })
        .unwrap_or_default()
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_spdx_or_licenseref(expr: &str) -> bool {
    let t = expr.trim();
    if !(2..=256).contains(&t.len()) {
        return false;
    }
    let (mut depth, mut prev_sp) = (0i32, false);
    for b in t.bytes() {
        if !(b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'+' | b'-' | b'_' | b'(' | b')' | b' '))
        {
            return false;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth < 0 {
                return false;
            }
        }
        if b == b' ' {
            if prev_sp {
                return false;
            }
            prev_sp = true;
        } else {
            prev_sp = false;
        }
    }
    if depth != 0 {
        return false;
    }
    for tok in t.split([' ', '(', ')']) {
        if tok.is_empty() || matches!(tok, "AND" | "OR" | "WITH") {
            continue;
        }
        if let Some(rest) = tok.strip_prefix("LicenseRef-") {
            if rest.is_empty() {
                return false;
            }
        } else if tok.len() < 2 {
            return false;
        }
    }
    true
}

pub fn validate_dataset_licensing_json(
    raw: &str,
    pk: Option<&[u8]>,
    allow_unsigned: bool,
) -> Result<DatasetLicensingSummary, String> {
    let doc: DatasetLicensingSummary =
        serde_json::from_str(raw).map_err(|e| format!("schema parse error: {e}"))?;
    if !matches!(doc.schema_version.as_str(), "0.3.1" | "0.3.2" | "0.3.3") {
        return Err("unsupported schema_version".into());
    }
    if doc.dataset_id.trim().is_empty() || doc.dataset_id.len() > 256 {
        return Err("invalid dataset_id".into());
    }
    if ![
        "commissioned_human_expert",
        "licensed_commercial_catalog",
        "open_source_permissive",
        "synthetic_verified",
        "mixed_curated",
    ]
    .contains(&doc.eu_ai_act_art53_1d.acquisition_channel.as_str())
    {
        return Err("invalid acquisition_channel".into());
    }
    if let Some(ref c) = doc.eu_ai_act_art53_1d.grant_combinator {
        if !matches!(c.as_str(), "AND" | "OR") {
            return Err("grant_combinator must be AND or OR".into());
        }
    }
    if let Some(ref r) = doc.eu_ai_act_art53_1d.contributor_consent_merkle_root {
        if !is_hex64(r) {
            return Err("invalid contributor_consent_merkle_root".into());
        }
    }
    if doc.eu_ai_act_art53_1d.affirmative_license_verified
        && (doc
            .eu_ai_act_art53_1d
            .contributor_consent_merkle_root
            .is_none()
            || doc.eu_ai_act_art53_1d.license_grants.is_empty())
    {
        return Err("verified licensing requires consent root and >=1 license grant".into());
    }
    let mut sum = 0u64;
    for g in &doc.eu_ai_act_art53_1d.license_grants {
        if !is_valid_spdx_or_licenseref(&g.license_id) {
            return Err(format!("invalid license_id '{}'", g.license_id));
        }
        if !matches!(
            g.training_scope.as_str(),
            "training_allowed" | "evaluation_only" | "conditional_split_sheet"
        ) {
            return Err("invalid training_scope".into());
        }
        if !is_hex64(&g.agreement_sha256) || g.artifact_count == 0 {
            return Err("invalid grant digest or count".into());
        }
        sum = sum.saturating_add(g.artifact_count);
    }
    let s = &doc.items_summary;
    if s.training_allowed_count
        + s.training_conditional_count
        + s.training_not_allowed_excluded_count
        != s.total_artifacts
    {
        return Err("item count mismatch".into());
    }
    if sum > s.training_allowed_count + s.training_conditional_count {
        return Err("grant artifact sum exceeds licensable items".into());
    }
    match (&doc.signature, pk) {
        (Some(sb), Some(k)) => {
            if sb.alg != "ES256" {
                return Err("unsupported alg".into());
            }
            let vk = VerifyingKey::from_sec1_bytes(k).map_err(|e| format!("bad pubkey: {e}"))?;
            let sig = Signature::from_slice(
                &BASE64
                    .decode(sb.value.trim())
                    .map_err(|e| format!("bad b64: {e}"))?,
            )
            .map_err(|e| format!("bad sig: {e}"))?;
            vk.verify(&doc.canonical_claim_bytes(), &sig)
                .map_err(|_| "ES256 signature verification failed".to_string())?;
        }
        (Some(_), None) if !allow_unsigned => {
            return Err("signed summary requires --public-key-hex".into())
        }
        (None, _) if !allow_unsigned => {
            return Err(
                "unsigned summary rejected (use --allow-unsigned-draft for dry runs)".into(),
            )
        }
        _ => {}
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    #[test]
    fn verifies_signed_spdx_expr_and_rejects_bad_data() {
        assert!(is_valid_spdx_or_licenseref(
            "(MIT OR Apache-2.0) AND LicenseRef-Mercor-2026"
        ));
        assert!(!is_valid_spdx_or_licenseref("(MIT OR Apache-2.0"));
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pk = sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let mut d = DatasetLicensingSummary {
            schema_version: "0.3.1".into(),
            dataset_id: "ds1".into(),
            generated_at_utc: "2026-12-05T14:00:00Z".into(),
            eu_ai_act_art53_1d: EuAiActArt53_1d {
                acquisition_channel: "commissioned_human_expert".into(),
                opt_out_screening_passed: true,
                affirmative_license_verified: true,
                contributor_consent_merkle_root: Some("a".repeat(64)),
                grant_combinator: Some("AND".into()),
                license_grants: vec![LicenseGrant {
                    license_id: "MIT OR Apache-2.0".into(),
                    training_scope: "training_allowed".into(),
                    agreement_sha256: "b".repeat(64),
                    agreement_uri: None,
                    artifact_count: 10,
                }],
            },
            items_summary: ItemsSummary {
                total_artifacts: 10,
                training_allowed_count: 10,
                training_conditional_count: 0,
                training_not_allowed_excluded_count: 0,
            },
            signature: None,
        };
        let sig: Signature = sk.sign(&d.canonical_claim_bytes());
        d.signature = Some(C2paSignatureBlock {
            alg: "ES256".into(),
            key_id: "k1".into(),
            value: BASE64.encode(sig.to_bytes()),
        });
        let j = serde_json::to_string(&d).unwrap();
        assert!(validate_dataset_licensing_json(&j, Some(&pk), false).is_ok());
        assert!(validate_dataset_licensing_json(&j, None, false).is_err());
    }
}
