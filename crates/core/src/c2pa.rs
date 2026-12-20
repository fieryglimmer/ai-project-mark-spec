// crates/core/src/c2pa.rs
//
// Production C2PA ES256 (ECDSA P-256) manifest types and cryptographic verification.
// Shared across `c2pa-project-cli` and `downstream verification services` so local and server verification
// enforce the exact same cryptographic trust rules.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paSignatureBlock {
    /// Must be "ES256" (ECDSA using P-256 and SHA-256) per C2PA spec
    pub alg: String,
    /// Key ID matching a published active key in KeyService
    pub key_id: String,
    /// Base64-encoded signature bytes (64-byte raw r||s per C2PA/COSE standard)
    pub value: String,
}

/// Core C2PA Code Provenance Assertion (`c2pa.code.provenance` per SPEC.md Section 4)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeProvenanceAssertion {
    pub project_id: String,
    pub human_initiator_did: String,
    pub model_id: String,
    pub model_version: String,
    pub timestamp_utc: String,
    pub generation_seed: Option<u64>,
    pub compute_cost_micros: u64,
    pub ai_generated_lines: u32,
    pub total_committed_lines: u32,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_claim_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha256: Option<String>,
    /// C2PA `c2pa.training-mining` & EU AI Act Art. 53(1)(c) policy (e.g., `"notAllowed"`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub training_mining_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paManifest {
    pub claim_generator: String,
    pub assertion: CodeProvenanceAssertion,
    pub signature: Option<C2paSignatureBlock>,
}

impl C2paManifest {
    /// Deterministic canonical bytes over which the HSM ES256 signature is computed.
    /// Uses deterministic JSON serialization of `(claim_generator, assertion)`.
    pub fn claim_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct CanonicalClaim<'a> {
            claim_generator: &'a str,
            assertion: &'a CodeProvenanceAssertion,
        }

        serde_json::to_vec(&CanonicalClaim {
            claim_generator: &self.claim_generator,
            assertion: &self.assertion,
        })
        .unwrap_or_default()
    }

    /// SHA-256 digest of the canonical claim (used as the append-only ledger anchor hash).
    pub fn validate_identifiers(&self) -> Result<(), String> {
        crate::identifiers::validate_project_id(&self.assertion.project_id)?;
        crate::identifiers::validate_did_or_actor(&self.assertion.human_initiator_did)?;
        crate::identifiers::validate_model_id(&self.assertion.model_id)?;
        if let Some(sig) = &self.signature {
            crate::identifiers::validate_key_id(&sig.key_id)?;
        }
        Ok(())
    }

    pub fn claim_sha256_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.claim_bytes());
        hex::encode(hasher.finalize())
    }
}

/// Cryptographically verifies a C2PA ES256 (ECDSA P-256) signature against a SEC1 public key
/// (compressed 33-byte or uncompressed 65-byte SEC1 point).
pub fn verify_raw_es256(message: &[u8], signature_hex: &str, public_key_hex: &str) -> bool {
    let Ok(pk) = hex::decode(public_key_hex.trim()) else { return false; };
    let Ok(sb) = hex::decode(signature_hex.trim()) else { return false; };
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&pk) else { return false; };
    let sig = if sb.len() == 64 {
        match Signature::from_slice(&sb) { Ok(s) => s, Err(_) => return false }
    } else {
        match Signature::from_der(&sb) { Ok(s) => s, Err(_) => return false }
    };
    vk.verify(message, &sig).is_ok()
}

pub fn verify_signature(manifest: &C2paManifest, public_key_sec1: &[u8]) -> bool {
    if manifest.validate_identifiers().is_err() { return false; }
    let sig_block = match &manifest.signature {
        Some(s) => s,
        None => return false,
    };

    if sig_block.alg != "ES256" {
        return false;
    }

    let signature_bytes = match BASE64.decode(sig_block.value.trim()) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let claim = manifest.claim_bytes();
    if claim.is_empty() {
        return false;
    }

    let verifying_key = match VerifyingKey::from_sec1_bytes(public_key_sec1) {
        Ok(vk) => vk,
        Err(_) => return false,
    };

    // C2PA / COSE ES256 mandates 64-byte raw (r || s); also accept DER if legacy wrapper used
    let signature = if signature_bytes.len() == 64 {
        match Signature::from_slice(&signature_bytes) {
            Ok(sig) => sig,
            Err(_) => return false,
        }
    } else {
        match Signature::from_der(&signature_bytes) {
            Ok(sig) => sig,
            Err(_) => return false,
        }
    };

    verifying_key.verify(&claim, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn test_real_es256_sign_and_verify() {
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = VerifyingKey::from(&signing_key);
        let pub_sec1 = verifying_key.to_encoded_point(false);

        let mut manifest = C2paManifest {
            claim_generator: "c2pa-project-mark/0.3.0".into(),
            assertion: CodeProvenanceAssertion {
                project_id: "550e8400-e29b-41d4-a716-446655440000".into(),
                human_initiator_did: "did:example:karen".into(),
                model_id: "claude-sonnet-4-6".into(),
                model_version: "20260501".into(),
                timestamp_utc: "2026-11-25T13:00:00Z".into(),
                generation_seed: Some(42),
                compute_cost_micros: 15_000_000, // $15.00
                ai_generated_lines: 47,
                total_committed_lines: 62,
                commit_sha: "a1b2c3d4".into(),
                parent_claim_sha256: None,
                tree_sha256: None,
                training_mining_policy: None,
            },
            signature: None,
        };

        let claim = manifest.claim_bytes();
        let sig: Signature = signing_key.sign(&claim);

        manifest.signature = Some(C2paSignatureBlock {
            alg: "ES256".into(),
            key_id: "anthropic-hsm-01".into(),
            value: BASE64.encode(sig.to_bytes()),
        });

        assert!(verify_signature(&manifest, pub_sec1.as_bytes()));

        // Tamper with compute_cost_micros and verify signature rejects it
        manifest.assertion.compute_cost_micros = 99_000_000;
        assert!(!verify_signature(&manifest, pub_sec1.as_bytes()));
    }
}
// ============================================================================
// Standalone Layer 1 Hardening: Chain Verification, Tree Hashing & Art. 50(4) Gate
// ============================================================================

/// Verify an ordered sequence of manifests has valid ES256 signatures and unbroken parent_claim_sha256 links.
pub fn verify_provenance_chain(
    manifests: &[C2paManifest],
    public_key_sec1: &[u8],
) -> Result<(), String> {
    let mut prev_hash: Option<String> = None;
    for (idx, m) in manifests.iter().enumerate() {
        if !verify_signature(m, public_key_sec1) {
            return Err(format!(
                "invalid ES256 signature at commit '{}'",
                m.assertion.commit_sha
            ));
        }
        if idx > 0 {
            if let (Some(expected_parent), Some(actual_parent)) =
                (&prev_hash, &m.assertion.parent_claim_sha256)
            {
                if !expected_parent.eq_ignore_ascii_case(actual_parent) {
                    return Err(format!(
                        "broken provenance chain at commit '{}': expected parent_claim_sha256 {}, found {}",
                        m.assertion.commit_sha, expected_parent, actual_parent
                    ));
                }
            }
        }
        prev_hash = Some(m.claim_sha256_hex());
    }
    Ok(())
}

/// Compute a deterministic canonical SHA-256 tree hash of a delivered directory (ignoring `.git` and `target`)
/// so enterprise buyers can verify a delivered artifact matches the signed manifest's `tree_sha256`.
pub fn compute_directory_tree_sha256(root: &std::path::Path) -> std::io::Result<String> {
    fn walk(
        dir: &std::path::Path,
        base: &std::path::Path,
        entries: &mut Vec<(String, String)>,
    ) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == ".git" || name_str == "target" || name_str == "node_modules" {
                continue;
            }
            let ft = entry.file_type()?;
            if ft.is_dir() {
                walk(&path, base, entries)?;
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = std::fs::read(&path)?;
                let digest = hex::encode(Sha256::digest(&bytes));
                entries.push((rel, digest));
            }
        }
        Ok(())
    }

    let mut entries = Vec::new();
    walk(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut tree_hasher = Sha256::new();
    tree_hasher.update(b"suitemark-canonical-tree-v1\n");
    for (rel, file_sha) in entries {
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(b":");
        tree_hasher.update(file_sha.as_bytes());
        tree_hasher.update(b"\n");
    }
    Ok(hex::encode(tree_hasher.finalize()))
}

/// Enforce anti-rubber-stamp EU AI Act Article 50(4) human oversight:
/// requires at least 5% human authorship/modification (`human_lines / total_lines >= 0.05`).
pub fn enforce_art50_human_oversight(assertion: &CodeProvenanceAssertion) -> bool {
    if assertion.total_committed_lines == 0 {
        return false;
    }
    let human_lines = assertion
        .total_committed_lines
        .saturating_sub(assertion.ai_generated_lines);
    (human_lines as f64) / (assertion.total_committed_lines as f64) >= 0.05
}

#[cfg(test)]
mod layer1_hardening_tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rand::rngs::OsRng;

    fn sign_manifest(
        sk: &SigningKey,
        commit_sha: &str,
        parent: Option<String>,
        ai_lines: u32,
        total_lines: u32,
    ) -> C2paManifest {
        let mut m = C2paManifest {
            claim_generator: "suitemark-sdk/0.3.0".into(),
            assertion: CodeProvenanceAssertion {
                project_id: "proj-l1-test".into(),
                human_initiator_did: "did:key:dev1".into(),
                model_id: "claude-sonnet-4-6".into(),
                model_version: "20260501".into(),
                timestamp_utc: "2026-11-30T14:00:00Z".into(),
                generation_seed: None,
                compute_cost_micros: 1_000_000,
                ai_generated_lines: ai_lines,
                total_committed_lines: total_lines,
                commit_sha: commit_sha.into(),
                parent_claim_sha256: parent,
                tree_sha256: None,
                training_mining_policy: None,
            },
            signature: None,
        };
        let sig: Signature = sk.sign(&m.claim_bytes());
        m.signature = Some(C2paSignatureBlock {
            alg: "ES256".into(),
            key_id: "dev-key-1".into(),
            value: BASE64.encode(sig.to_bytes()),
        });
        m
    }

    #[test]
    fn test_chain_verification_tree_hash_and_art50_oversight_gate() {
        let sk = SigningKey::random(&mut OsRng);
        let pub_sec1 = VerifyingKey::from(&sk).to_encoded_point(false);

        let m1 = sign_manifest(&sk, "c1", None, 80, 100);
        let m2 = sign_manifest(&sk, "c2", Some(m1.claim_sha256_hex()), 50, 100);
        assert!(verify_provenance_chain(&[m1.clone(), m2], pub_sec1.as_bytes()).is_ok());

        // Broken parent link fails immediately
        let m2_tampered = sign_manifest(&sk, "c2", Some("deadbeef".into()), 50, 100);
        assert!(verify_provenance_chain(&[m1, m2_tampered], pub_sec1.as_bytes()).is_err());

        // Rubber-stamp 99% AI / 1% human fails Art. 50(4) human oversight threshold
        let rubber_stamp = sign_manifest(&sk, "c3", None, 99, 100);
        assert!(!enforce_art50_human_oversight(&rubber_stamp.assertion));
        let reviewed = sign_manifest(&sk, "c4", None, 85, 100);
        assert!(enforce_art50_human_oversight(&reviewed.assertion));
    }
}
// ============================================================================
// C2PA v2.x Conformance Envelope & Reverse-DNS Assertion Profile
// (`org.suitemark.code.provenance`) — Spec-Conformant Without Committee Veto
// ============================================================================

pub const SUITEMARK_ASSERTION_LABEL: &str = "org.suitemark.code.provenance";
pub const LEGACY_ASSERTION_LABEL: &str = "c2pa.code.provenance";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct C2paGeneratorInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paAssertionEntry {
    pub label: String,
    pub data: CodeProvenanceAssertion,
}

/// Standard C2PA v2.x Claim Envelope wrapping `org.suitemark.code.provenance`
/// so third-party C2PA validators and C2PA Conformance test harnesses recognize the manifest structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paConformantEnvelope {
    #[serde(rename = "@context")]
    pub context: String,
    pub claim_generator: String,
    pub claim_generator_info: Vec<C2paGeneratorInfo>,
    pub assertions: Vec<C2paAssertionEntry>,
    pub signature: Option<C2paSignatureBlock>,
}

impl C2paManifest {
    /// Export this manifest as a C2PA v2.x conformant envelope using reverse-DNS `org.suitemark.code.provenance`.
    pub fn to_c2pa_conformant_envelope(&self) -> C2paConformantEnvelope {
        C2paConformantEnvelope {
            context: "https://c2pa.org".to_string(),
            claim_generator: self.claim_generator.clone(),
            claim_generator_info: vec![C2paGeneratorInfo {
                name: "SuiteMark Open Provenance SDK".to_string(),
                version: "0.3.0".to_string(),
            }],
            assertions: vec![C2paAssertionEntry {
                label: SUITEMARK_ASSERTION_LABEL.to_string(),
                data: self.assertion.clone(),
            }],
            signature: self.signature.clone(),
        }
    }

    /// Reconstruct and cryptographically verify a manifest from a C2PA v2.x conformant envelope,
    /// accepting either `org.suitemark.code.provenance` or legacy `c2pa.code.provenance`.
    pub fn from_c2pa_conformant_envelope(
        env: &C2paConformantEnvelope,
        public_key_sec1: &[u8],
    ) -> Result<Self, String> {
        let entry = env
            .assertions
            .iter()
            .find(|a| a.label == SUITEMARK_ASSERTION_LABEL || a.label == LEGACY_ASSERTION_LABEL)
            .ok_or_else(|| {
                format!(
                    "missing required SuiteMark assertion ('{}' or '{}')",
                    SUITEMARK_ASSERTION_LABEL, LEGACY_ASSERTION_LABEL
                )
            })?;

        let manifest = C2paManifest {
            claim_generator: env.claim_generator.clone(),
            assertion: entry.data.clone(),
            signature: env.signature.clone(),
        };

        if !verify_signature(&manifest, public_key_sec1) {
            return Err("invalid ES256 COSE signature on C2PA conformant envelope".into());
        }
        Ok(manifest)
    }
}

#[cfg(test)]
mod c2pa_conformance_tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn test_c2pa_v2_conformant_envelope_roundtrip_and_tamper_detection() {
        let sk = SigningKey::random(&mut OsRng);
        let pub_sec1 = VerifyingKey::from(&sk).to_encoded_point(false);

        let mut manifest = C2paManifest {
            claim_generator: "SuiteMark-SDK/0.3.0".into(),
            assertion: CodeProvenanceAssertion {
                project_id: "proj-c2pa-cert-01".into(),
                human_initiator_did: "did:key:dev-alice".into(),
                model_id: "claude-sonnet-4-6".into(),
                model_version: "20260501".into(),
                timestamp_utc: "2026-11-30T14:10:00Z".into(),
                generation_seed: Some(7),
                compute_cost_micros: 2_500_000,
                ai_generated_lines: 40,
                total_committed_lines: 100,
                commit_sha: "abcdef123456".into(),
                parent_claim_sha256: None,
                tree_sha256: None,
                training_mining_policy: None,
            },
            signature: None,
        };
        let sig: Signature = sk.sign(&manifest.claim_bytes());
        manifest.signature = Some(C2paSignatureBlock {
            alg: "ES256".into(),
            key_id: "suitemark-conformance-key".into(),
            value: BASE64.encode(sig.to_bytes()),
        });

        let env = manifest.to_c2pa_conformant_envelope();
        assert_eq!(env.assertions[0].label, "org.suitemark.code.provenance");

        let json_str = serde_json::to_string(&env).unwrap();
        let parsed_env: C2paConformantEnvelope = serde_json::from_str(&json_str).unwrap();
        let verified =
            C2paManifest::from_c2pa_conformant_envelope(&parsed_env, pub_sec1.as_bytes()).unwrap();
        assert_eq!(verified.assertion.commit_sha, "abcdef123456");

        // Tamper with AI line count inside envelope -> ES256 verification fails closed
        let mut tampered_env = parsed_env;
        tampered_env.assertions[0].data.ai_generated_lines = 5;
        assert!(
            C2paManifest::from_c2pa_conformant_envelope(&tampered_env, pub_sec1.as_bytes())
                .is_err()
        );
    }
}
#[cfg(test)]
mod training_policy_tests {
    use super::*;

    #[test]
    fn test_do_not_train_policy_roundtrips_and_binds_to_claim_bytes() {
        let mut a = CodeProvenanceAssertion {
            project_id: "proj-tdm-01".into(),
            human_initiator_did: "did:web:creator.example".into(),
            model_id: "human-authored".into(),
            model_version: "1.0".into(),
            timestamp_utc: "2026-11-30T20:00:00Z".into(),
            generation_seed: None,
            compute_cost_micros: 0,
            ai_generated_lines: 0,
            total_committed_lines: 42,
            commit_sha: "abc123def456".into(),
            parent_claim_sha256: None,
            tree_sha256: None,
            training_mining_policy: None,
        };
        let m_open = C2paManifest {
            claim_generator: "c2pa-mark/0.3.0".into(),
            assertion: a.clone(),
            signature: None,
        };
        a.training_mining_policy = Some("notAllowed".into());
        let m_locked = C2paManifest {
            claim_generator: "c2pa-mark/0.3.0".into(),
            assertion: a,
            signature: None,
        };
        assert_ne!(m_open.claim_sha256_hex(), m_locked.claim_sha256_hex());
        let json = serde_json::to_string(&m_locked).unwrap();
        assert!(json.contains("\"training_mining_policy\":\"notAllowed\""));
    }
}
/// Cryptographically verifies a C2PA ES256 signature AND enforces point-in-time key revocation.
/// Commits signed strictly before `revoked_at_unix` remain valid; commits at or after `revoked_at_unix` fail.
fn parse_rfc3339_utc_unix(ts: &str) -> Option<i64> {
    let s = ts.trim().strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let (y, m, d): (i64, i64, i64) = (
        dp.next()?.parse().ok()?,
        dp.next()?.parse().ok()?,
        dp.next()?.parse().ok()?,
    );
    let time_main = time.split('.').next()?;
    let mut tp = time_main.split(':');
    let (hh, mm, ss): (i64, i64, i64) = (
        tp.next()?.parse().ok()?,
        tp.next()?.parse().ok()?,
        tp.next()?.parse().ok()?,
    );
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hh * 3600 + mm * 60 + ss)
}
pub fn verify_signature_with_revocation(
    manifest: &C2paManifest,
    public_key_sec1: &[u8],
    revoked_at_unix: Option<i64>,
) -> Result<(), &'static str> {
    if !verify_signature(manifest, public_key_sec1) {
        return Err("invalid ES256 signature");
    }
    if let Some(rev_ts) = revoked_at_unix {
        let claim_ts = parse_rfc3339_utc_unix(&manifest.assertion.timestamp_utc)
            .ok_or("invalid RFC3339 UTC claim timestamp")?;
        if claim_ts >= rev_ts {
            return Err("signing key revoked prior to or at claim timestamp");
        }
    }
    Ok(())
}

#[cfg(test)]
mod revocation_tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn test_point_in_time_key_revocation_preserves_prior_commits_and_blocks_stolen_key_commits() {
        let sk = SigningKey::random(&mut OsRng);
        let pub_sec1 = VerifyingKey::from(&sk).to_encoded_point(false);

        let make_signed = |ts: &str, sha: &str| {
            let mut m = C2paManifest {
                claim_generator: "c2pa-mark/0.3.1".into(),
                assertion: CodeProvenanceAssertion {
                    project_id: "proj-rev-01".into(),
                    human_initiator_did: "did:web:dev.example".into(),
                    model_id: "claude-sonnet-4-6".into(),
                    model_version: "latest".into(),
                    timestamp_utc: ts.into(),
                    generation_seed: None,
                    compute_cost_micros: 0,
                    ai_generated_lines: 10,
                    total_committed_lines: 50,
                    commit_sha: sha.into(),
                    parent_claim_sha256: None,
                    tree_sha256: None,
                    training_mining_policy: Some("notAllowed".into()),
                },
                signature: None,
            };
            let sig: Signature = sk.sign(&m.claim_bytes());
            m.signature = Some(C2paSignatureBlock {
                alg: "ES256".into(),
                key_id: "subcontractor-dev-09".into(),
                value: BASE64.encode(sig.to_bytes()),
            });
            m
        };

        let legit_before_theft = make_signed("2026-12-01T16:00:00Z", "1111aaaa");
        let forged_after_theft = make_signed("2026-12-01T17:15:00Z", "9999ffff");
        let theft_revoked_unix = parse_rfc3339_utc_unix("2026-12-01T16:45:00Z").unwrap();

        assert!(verify_signature_with_revocation(
            &legit_before_theft,
            pub_sec1.as_bytes(),
            Some(theft_revoked_unix)
        )
        .is_ok());
        assert_eq!(
            verify_signature_with_revocation(
                &forged_after_theft,
                pub_sec1.as_bytes(),
                Some(theft_revoked_unix)
            ),
            Err("signing key revoked prior to or at claim timestamp")
        );
    }
}
