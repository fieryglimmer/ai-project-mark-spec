// crates/core/src/agreement.rs
//
// Multi-party cryptographically co-signed ProjectAgreement matching
// `schemas/project-agreement.schema.json` (v0.3.0).

use crate::settlement::{settle_upfront, ProjectTerms, SettlementError, UpfrontSettlement};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgreementError {
    #[error("canonical terms hash mismatch: expected {expected}, found {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("missing required signature from {0}")]
    MissingSignature(&'static str),
    #[error("invalid signature from {party}: {reason}")]
    InvalidSignature { party: &'static str, reason: String },
    #[error("settlement rejected: {0}")]
    Settlement(#[from] SettlementError),
    #[error("invalid amendment chain: expected predecessor hash '{expected}', found '{actual}'")]
    InvalidAmendmentChain { expected: String, actual: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartyRole {
    HumanCreator,
    AiOperator,
    Buyer,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartySignature {
    pub signer_did: String,
    pub alg: String,
    pub public_key_hex: String,
    pub signature_base64: String,
    pub signed_at_utc: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgreementSignatures {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_creator: Option<PartySignature>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_operator: Option<PartySignature>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buyer: Option<PartySignature>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub co_creators: Vec<PartySignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectAgreement {
    pub agreement_version: String,
    #[serde(default = "default_revision")]
    pub revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_terms_sha256: Option<String>,
    pub terms: ProjectTerms,
    pub canonical_terms_sha256: String,
    pub signatures: AgreementSignatures,
}

fn default_revision() -> u32 {
    1
}

impl ProjectAgreement {
    /// Compute deterministic canonical SHA-256 hex digest over `ProjectTerms`.
    pub fn compute_terms_sha256(terms: &ProjectTerms) -> String {
        let canonical =
            serde_json::to_vec(terms).expect("ProjectTerms serialization is infallible");
        let digest = Sha256::digest(&canonical);
        hex::encode(digest)
    }

    /// Create an unsigned proposal envelope ready for multi-party co-signing.
    pub fn propose(terms: ProjectTerms) -> Self {
        let hash = Self::compute_terms_sha256(&terms);
        Self {
            agreement_version: "0.3.0".to_string(),
            revision: 1,
            supersedes_terms_sha256: None,
            terms,
            canonical_terms_sha256: hash,
            signatures: AgreementSignatures::default(),
        }
    }

    /// Attach an ECDSA P-256 (`ES256`) signature from one of the stakeholders.
    pub fn supersede_with(&self, new_terms: ProjectTerms) -> Self {
        let hash = Self::compute_terms_sha256(&new_terms);
        Self {
            agreement_version: self.agreement_version.clone(),
            revision: self.revision.saturating_add(1),
            supersedes_terms_sha256: Some(self.canonical_terms_sha256.clone()),
            terms: new_terms,
            canonical_terms_sha256: hash,
            signatures: AgreementSignatures::default(),
        }
    }
    pub fn sign_party(
        &mut self,
        role: PartyRole,
        signer_did: impl Into<String>,
        signed_at_utc: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<(), AgreementError> {
        let expected_hash = Self::compute_terms_sha256(&self.terms);
        if self.canonical_terms_sha256 != expected_hash {
            return Err(AgreementError::HashMismatch {
                expected: expected_hash,
                actual: self.canonical_terms_sha256.clone(),
            });
        }

        let canonical_bytes =
            serde_json::to_vec(&self.terms).expect("ProjectTerms serialization is infallible");
        let sig: Signature = signing_key.sign(&canonical_bytes);
        let pub_hex = hex::encode(
            signing_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        );

        let party_sig = PartySignature {
            signer_did: signer_did.into(),
            alg: "ES256".to_string(),
            public_key_hex: pub_hex,
            signature_base64: BASE64.encode(sig.to_bytes()),
            signed_at_utc: signed_at_utc.into(),
        };

        match role {
            PartyRole::HumanCreator => self.signatures.human_creator = Some(party_sig),
            PartyRole::AiOperator => self.signatures.ai_operator = Some(party_sig),
            PartyRole::Buyer => self.signatures.buyer = Some(party_sig),
        }
        Ok(())
    }

    /// Convenience helper accepting a hex-encoded 32-byte P-256 private scalar.
    pub fn sign_party_hex(
        &mut self,
        role: PartyRole,
        signer_did: impl Into<String>,
        signed_at_utc: impl Into<String>,
        signing_key_hex: &str,
    ) -> Result<(), AgreementError> {
        let key_bytes =
            hex::decode(signing_key_hex.trim()).map_err(|e| AgreementError::InvalidSignature {
                party: "signer",
                reason: format!("invalid hex key: {e}"),
            })?;
        let sk =
            SigningKey::from_slice(&key_bytes).map_err(|e| AgreementError::InvalidSignature {
                party: "signer",
                reason: format!("invalid P-256 scalar: {e}"),
            })?;
        self.sign_party(role, signer_did, signed_at_utc, &sk)
    }

    fn verify_party_sig(
        party: &'static str,
        psig: &PartySignature,
        canonical_bytes: &[u8],
    ) -> Result<(), AgreementError> {
        if psig.alg != "ES256" {
            return Err(AgreementError::InvalidSignature {
                party,
                reason: format!("unsupported alg {}", psig.alg),
            });
        }
        let pub_bytes = hex::decode(psig.public_key_hex.trim()).map_err(|e| {
            AgreementError::InvalidSignature {
                party,
                reason: format!("invalid public_key_hex: {e}"),
            }
        })?;
        let verifying_key = VerifyingKey::from_sec1_bytes(&pub_bytes).map_err(|e| {
            AgreementError::InvalidSignature {
                party,
                reason: format!("invalid SEC1 key: {e}"),
            }
        })?;
        let sig_bytes = BASE64.decode(psig.signature_base64.trim()).map_err(|e| {
            AgreementError::InvalidSignature {
                party,
                reason: format!("invalid base64: {e}"),
            }
        })?;
        let sig =
            Signature::from_slice(&sig_bytes).map_err(|e| AgreementError::InvalidSignature {
                party,
                reason: format!("malformed 64-byte ES256 sig: {e}"),
            })?;
        verifying_key
            .verify(canonical_bytes, &sig)
            .map_err(|e| AgreementError::InvalidSignature {
                party,
                reason: format!("ECDSA verification failed: {e}"),
            })
    }

    /// Attach an ES256 signature from an N-party co-creator listed in `terms.creator_splits`.
    pub fn sign_co_creator(
        &mut self,
        signer_did: impl Into<String>,
        signed_at_utc: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<(), AgreementError> {
        let expected_hash = Self::compute_terms_sha256(&self.terms);
        if self.canonical_terms_sha256 != expected_hash {
            return Err(AgreementError::HashMismatch {
                expected: expected_hash,
                actual: self.canonical_terms_sha256.clone(),
            });
        }
        let did = signer_did.into();
        let canonical_bytes =
            serde_json::to_vec(&self.terms).expect("ProjectTerms serialization is infallible");
        let sig: Signature = signing_key.sign(&canonical_bytes);
        let pub_hex = hex::encode(
            signing_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        );
        self.signatures.co_creators.retain(|s| s.signer_did != did);
        self.signatures.co_creators.push(PartySignature {
            signer_did: did,
            alg: "ES256".to_string(),
            public_key_hex: pub_hex,
            signature_base64: BASE64.encode(sig.to_bytes()),
            signed_at_utc: signed_at_utc.into(),
        });
        Ok(())
    }

    /// Verify unanimous co-signatures from all N-party `creator_splits` plus bilateral parties, then settle.
    pub fn verify_unanimous_and_settle(
        &self,
        verified_compute_micros: u64,
        strict_halt_on_cap: bool,
    ) -> Result<UpfrontSettlement, AgreementError> {
        let effective_compute = self
            .terms
            .declared_compute_micros
            .unwrap_or(verified_compute_micros);
        let settled = self.verify_bilateral_and_settle(effective_compute, strict_halt_on_cap)?;
        let canonical_bytes =
            serde_json::to_vec(&self.terms).expect("ProjectTerms serialization is infallible");
        for split in &self.terms.creator_splits {
            let psig = self
                .signatures
                .co_creators
                .iter()
                .find(|s| s.signer_did == split.actor_did)
                .ok_or(AgreementError::MissingSignature("co_creator"))?;
            Self::verify_party_sig("co_creator", psig, &canonical_bytes)?;
        }
        Ok(settled)
    }
    /// Verify canonical hash integrity and require valid signatures from both
    /// Human Creator and AI Operator (plus Buyer if present) before settling.
    pub fn verify_bilateral_and_settle(
        &self,
        verified_compute_micros: u64,
        strict_halt_on_cap: bool,
    ) -> Result<UpfrontSettlement, AgreementError> {
        let expected_hash = Self::compute_terms_sha256(&self.terms);
        if self.canonical_terms_sha256 != expected_hash {
            return Err(AgreementError::HashMismatch {
                expected: expected_hash,
                actual: self.canonical_terms_sha256.clone(),
            });
        }

        let human_sig = self
            .signatures
            .human_creator
            .as_ref()
            .ok_or(AgreementError::MissingSignature("human_creator"))?;
        let ai_sig = self
            .signatures
            .ai_operator
            .as_ref()
            .ok_or(AgreementError::MissingSignature("ai_operator"))?;

        let canonical_bytes =
            serde_json::to_vec(&self.terms).expect("ProjectTerms serialization is infallible");

        Self::verify_party_sig("human_creator", human_sig, &canonical_bytes)?;
        Self::verify_party_sig("ai_operator", ai_sig, &canonical_bytes)?;

        if let Some(buyer_sig) = &self.signatures.buyer {
            Self::verify_party_sig("buyer", buyer_sig, &canonical_bytes)?;
        }

        Ok(settle_upfront(
            &self.terms,
            verified_compute_micros,
            strict_halt_on_cap,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settlement::RoyaltyTier;

    fn sample_terms() -> ProjectTerms {
        ProjectTerms {
            project_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            title: "Co-Signed Creative & Engineering Work".into(),
            human_initiator_did: "did:web:creator.example".into(),
            buyer_id: "buyer-enterprise-01".into(),
            project_fee_micros: 1_000_000_000, // $1,000.00
            compute_multiplier_bps: 30_000,    // 3.0x
            compute_cap_bps: 4_000,            // 40% ($400.00 max AI compute)
            royalty_schedule: vec![RoyaltyTier {
                start_year: 0,
                end_year: Some(2),
                ai_share_bps: 1_000, // 10%
            }],
            royalty_termination_cap_bps: Some(100_000), // 10.0x cap
            eu_ai_act_compliance_mode: true,
            declared_compute_micros: None,
            outcome_milestones: Vec::new(),
            creator_splits: Vec::new(),
            external_pointers: Vec::new(),
            exclusivity_mode: None,
        }
    }

    #[test]
    fn test_bilateral_cosigned_agreement_settles_and_detects_tampering() {
        let creator_sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let ai_sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();

        let mut agreement = ProjectAgreement::propose(sample_terms());

        // Cannot settle before both parties sign
        assert!(matches!(
            agreement.verify_bilateral_and_settle(100_000_000, false),
            Err(AgreementError::MissingSignature("human_creator"))
        ));

        agreement
            .sign_party(
                PartyRole::HumanCreator,
                "did:web:creator.example",
                "2026-11-28T16:00:00Z",
                &creator_sk,
            )
            .unwrap();
        agreement
            .sign_party(
                PartyRole::AiOperator,
                "did:web:ai-operator.example",
                "2026-11-28T16:01:00Z",
                &ai_sk,
            )
            .unwrap();

        // Both signed: $100 compute * 3.0x = $300 AI, $700 Human residual
        let settled = agreement
            .verify_bilateral_and_settle(100_000_000, false)
            .unwrap();
        assert_eq!(settled.ai_share_micros, 300_000_000);
        assert_eq!(settled.human_residual_micros, 700_000_000);

        // Tampering with project_fee_micros after signing must immediately fail
        agreement.terms.project_fee_micros = 2_000_000_000;
        assert!(matches!(
            agreement.verify_bilateral_and_settle(100_000_000, false),
            Err(AgreementError::HashMismatch { .. })
        ));
    }
    #[test]
    fn test_unanimous_n_party_and_outcome_milestone_settlement() {
        use crate::settlement::{
            distribute_human_splits, settle_outcome_milestone, CreatorSplitShare,
            ExternalOrgPointer, OutcomeMilestoneRule,
        };
        let creator1_sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let creator2_sk = SigningKey::from_slice(&[0x33u8; 32]).unwrap();
        let ai_sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();

        let mut terms = sample_terms();
        terms.declared_compute_micros = Some(100_000_000); // $100 agreed invoice compute
        terms.exclusivity_mode = Some("non_exclusive".into());
        terms.external_pointers = vec![ExternalOrgPointer {
            org_slug: "the-mlc".into(),
            registry_ref: "MLC-WORK-9901".into(),
        }];
        terms.creator_splits = vec![
            CreatorSplitShare {
                actor_did: "did:web:creator.example".into(),
                role: "lead_artist".into(),
                share_bps: 6_000,
                external_ids: Some("IPI:00123456789".into()),
            },
            CreatorSplitShare {
                actor_did: "did:web:producer.example".into(),
                role: "producer".into(),
                share_bps: 4_000,
                external_ids: None,
            },
        ];
        terms.outcome_milestones = vec![OutcomeMilestoneRule {
            milestone_id: "ms-training-license".into(),
            trigger_event: "training_license".into(),
            payout_micros: 1_000_000_000, // $1,000 milestone
            ai_share_bps: 1_500,          // 15% AI, 85% human creators
        }];

        let mut agr = ProjectAgreement::propose(terms);
        agr.sign_party(PartyRole::HumanCreator, "did:web:creator.example", "2026-12-21T16:00:00Z", &creator1_sk).unwrap();
        agr.sign_party(PartyRole::AiOperator, "did:web:ai.example", "2026-12-21T16:01:00Z", &ai_sk).unwrap();
        agr.sign_co_creator("did:web:creator.example", "2026-12-21T16:00:00Z", &creator1_sk).unwrap();

        // Must fail until second co-creator signs
        assert!(matches!(
            agr.verify_unanimous_and_settle(0, false),
            Err(AgreementError::MissingSignature("co_creator"))
        ));

        agr.sign_co_creator("did:web:producer.example", "2026-12-21T16:02:00Z", &creator2_sk).unwrap();
        let settled = agr.verify_unanimous_and_settle(0, false).unwrap();
        assert_eq!(settled.human_residual_micros, 700_000_000);

        let splits = distribute_human_splits(&agr.terms, settled.human_residual_micros).unwrap();
        assert_eq!(splits[0].1, 420_000_000); // 60% of $700 = $420
        assert_eq!(splits[1].1, 280_000_000); // 40% of $700 = $280

        let ms = settle_outcome_milestone(&agr.terms, "ms-training-license").unwrap();
        assert_eq!(ms.ai_share_micros, 150_000_000);
        assert_eq!(ms.human_share_micros, 850_000_000);
    }
}
