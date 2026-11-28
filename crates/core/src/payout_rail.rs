// crates/core/src/payout_rail.rs
//
// 100% Non-Custodial Bring-Your-Own-Rail (BYOR) payout instruction builder.
// The clearinghouse NEVER holds, pools, or transmits customer funds; each stakeholder
// cryptographically binds their own chosen bank, payment app, or wallet (`ES256`),
// and the clearinghouse emits signed, conservation-verified payout instructions.

use crate::agreement::PartySignature;
use crate::settlement::UpfrontSettlement;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PayoutRailError {
    #[error("invalid payout endpoint signature for '{holder_did}': {reason}")]
    InvalidEndpointSignature { holder_did: String, reason: String },
    #[error("payout conservation mismatch: sum of instructions ({actual_micros}) != total settled ({expected_micros})")]
    ConservationMismatch { expected_micros: u64, actual_micros: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RailKind {
    BankAch,
    SepaIban,
    FedNow,
    StripeConnect,
    PayPal,
    Wise,
    StablecoinWallet,
    CustomApp,
}

/// Stakeholder-owned payout destination signed by the stakeholder's own `ES256` key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPayoutEndpoint {
    pub holder_did: String,
    pub rail_kind: RailKind,
    pub institution_or_app: String,
    pub destination_reference: String,
    pub currency: String,
    pub signature: PartySignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayoutInstructionLine {
    pub recipient_did: String,
    pub role_label: String,
    pub rail_kind: RailKind,
    pub institution_or_app: String,
    pub destination_reference: String,
    pub amount_micros: u64,
    pub tax_category: String,
}

/// Non-custodial, cryptographically hashed payout schedule executed directly by the buyer or chosen processor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonCustodialPayoutBundle {
    pub project_id: String,
    pub custodial_held_micros: u64, // Strictly 0: clearinghouse holds zero client funds
    pub total_disbursed_micros: u64,
    pub instructions: Vec<PayoutInstructionLine>,
    pub bundle_sha256: String,
}

impl SignedPayoutEndpoint {
    fn digest(
        holder_did: &str,
        rail_kind: &RailKind,
        institution_or_app: &str,
        destination_reference: &str,
        currency: &str,
    ) -> [u8; 32] {
        let payload = format!(
            "c2pa.byor.v1|{}|{:?}|{}|{}|{}",
            holder_did, rail_kind, institution_or_app, destination_reference, currency
        );
        Sha256::digest(payload.as_bytes()).into()
    }

    /// Bind a stakeholder DID to their chosen financial institution or payment app via `ES256`.
    pub fn bind(
        holder_did: impl Into<String>,
        rail_kind: RailKind,
        institution_or_app: impl Into<String>,
        destination_reference: impl Into<String>,
        currency: impl Into<String>,
        signed_at_utc: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Self {
        let did = holder_did.into();
        let inst = institution_or_app.into();
        let dest = destination_reference.into();
        let curr = currency.into();

        let digest = Self::digest(&did, &rail_kind, &inst, &dest, &curr);
        let sig: Signature = signing_key.sign(&digest);
        let pub_hex = hex::encode(signing_key.verifying_key().to_encoded_point(true).as_bytes());

        Self {
            holder_did: did.clone(),
            rail_kind,
            institution_or_app: inst,
            destination_reference: dest,
            currency: curr,
            signature: PartySignature {
                signer_did: did,
                alg: "ES256".into(),
                public_key_hex: pub_hex,
                signature_base64: BASE64.encode(sig.to_bytes()),
                signed_at_utc: signed_at_utc.into(),
            },
        }
    }


    pub fn bind_hex(
        holder_did: impl Into<String>,
        rail_kind: RailKind,
        institution_or_app: impl Into<String>,
        destination_reference: impl Into<String>,
        currency: impl Into<String>,
        signed_at_utc: impl Into<String>,
        signing_key_hex: &str,
    ) -> Result<Self, PayoutRailError> {
        let did = holder_did.into();
        let bytes = hex::decode(signing_key_hex.trim()).map_err(|e| PayoutRailError::InvalidEndpointSignature {
            holder_did: did.clone(),
            reason: format!("invalid hex key: {e}"),
        })?;
        let sk = SigningKey::from_slice(&bytes).map_err(|e| PayoutRailError::InvalidEndpointSignature {
            holder_did: did.clone(),
            reason: format!("invalid P-256 key: {e}"),
        })?;
        Ok(Self::bind(did, rail_kind, institution_or_app, destination_reference, currency, signed_at_utc, &sk))
    }

    pub fn verify(&self) -> Result<(), PayoutRailError> {
        let pub_bytes = hex::decode(self.signature.public_key_hex.trim()).map_err(|e| {
            PayoutRailError::InvalidEndpointSignature {
                holder_did: self.holder_did.clone(),
                reason: e.to_string(),
            }
        })?;
        let vk = VerifyingKey::from_sec1_bytes(&pub_bytes).map_err(|e| {
            PayoutRailError::InvalidEndpointSignature {
                holder_did: self.holder_did.clone(),
                reason: e.to_string(),
            }
        })?;
        let sig_bytes = BASE64
            .decode(self.signature.signature_base64.trim())
            .map_err(|e| PayoutRailError::InvalidEndpointSignature {
                holder_did: self.holder_did.clone(),
                reason: e.to_string(),
            })?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|e| {
            PayoutRailError::InvalidEndpointSignature {
                holder_did: self.holder_did.clone(),
                reason: e.to_string(),
            }
        })?;
        let digest = Self::digest(
            &self.holder_did,
            &self.rail_kind,
            &self.institution_or_app,
            &self.destination_reference,
            &self.currency,
        );
        vk.verify(&digest, &sig)
            .map_err(|e| PayoutRailError::InvalidEndpointSignature {
                holder_did: self.holder_did.clone(),
                reason: e.to_string(),
            })
    }
}

/// Build a 100% non-custodial payout instruction bundle routing funds directly from the buyer/processor
/// to each party's self-selected institution or payment app (with optional clearinghouse fee invoice).
pub fn build_non_custodial_bundle(
    settlement: &UpfrontSettlement,
    creator_endpoint: &SignedPayoutEndpoint,
    ai_endpoint: &SignedPayoutEndpoint,
    clearinghouse_fee_micros: u64,
    clearinghouse_endpoint: Option<&SignedPayoutEndpoint>,
) -> Result<NonCustodialPayoutBundle, PayoutRailError> {
    creator_endpoint.verify()?;
    ai_endpoint.verify()?;
    if let Some(ch_ep) = clearinghouse_endpoint {
        ch_ep.verify()?;
    }

    let mut instructions = Vec::new();

    if settlement.human_residual_micros > 0 {
        instructions.push(PayoutInstructionLine {
            recipient_did: creator_endpoint.holder_did.clone(),
            role_label: "HumanCreator".into(),
            rail_kind: creator_endpoint.rail_kind.clone(),
            institution_or_app: creator_endpoint.institution_or_app.clone(),
            destination_reference: creator_endpoint.destination_reference.clone(),
            amount_micros: settlement.human_residual_micros,
            tax_category: "1099-NEC / EU-DAC7 Creator Residual".into(),
        });
    }

    if settlement.ai_share_micros > 0 {
        instructions.push(PayoutInstructionLine {
            recipient_did: ai_endpoint.holder_did.clone(),
            role_label: "AiOperator".into(),
            rail_kind: ai_endpoint.rail_kind.clone(),
            institution_or_app: ai_endpoint.institution_or_app.clone(),
            destination_reference: ai_endpoint.destination_reference.clone(),
            amount_micros: settlement.ai_share_micros,
            tax_category: "AI Compute Cost Recovery".into(),
        });
    }

    if clearinghouse_fee_micros > 0 {
        if let Some(ch_ep) = clearinghouse_endpoint {
            instructions.push(PayoutInstructionLine {
                recipient_did: ch_ep.holder_did.clone(),
                role_label: "ClearinghouseProtocolFee".into(),
                rail_kind: ch_ep.rail_kind.clone(),
                institution_or_app: ch_ep.institution_or_app.clone(),
                destination_reference: ch_ep.destination_reference.clone(),
                amount_micros: clearinghouse_fee_micros,
                tax_category: "Clearinghouse Verification & Audit Fee".into(),
            });
        }
    }

    let expected_total = settlement
        .project_fee_micros
        .saturating_add(if clearinghouse_endpoint.is_some() { clearinghouse_fee_micros } else { 0 });
    let actual_total: u64 = instructions.iter().map(|i| i.amount_micros).sum();

    if actual_total != expected_total {
        return Err(PayoutRailError::ConservationMismatch {
            expected_micros: expected_total,
            actual_micros: actual_total,
        });
    }

    let canonical = serde_json::to_vec(&instructions).unwrap_or_default();
    let bundle_sha256 = hex::encode(Sha256::digest(&canonical));

    Ok(NonCustodialPayoutBundle {
        project_id: settlement.project_id.clone(),
        custodial_held_micros: 0,
        total_disbursed_micros: actual_total,
        instructions,
        bundle_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_non_custodial_byor_bundle_and_tamper_rejection() {
        let creator_sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let ai_sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
        let ch_sk = SigningKey::from_slice(&[0x99u8; 32]).unwrap();

        let creator_ep = SignedPayoutEndpoint::bind(
            "did:web:creator.example",
            RailKind::BankAch,
            "Credit Union / Checking",
            "acct_creator_ach_9912",
            "USD",
            "2026-11-28T21:30:00Z",
            &creator_sk,
        );
        let ai_ep = SignedPayoutEndpoint::bind(
            "did:web:ai.example",
            RailKind::StripeConnect,
            "Stripe Express",
            "acct_1QAiComputeXYZ",
            "USD",
            "2026-11-28T21:30:05Z",
            &ai_sk,
        );
        let ch_ep = SignedPayoutEndpoint::bind(
            "did:web:clearinghouse.ai-project-mark.org",
            RailKind::FedNow,
            "Clearinghouse Fee Account",
            "fednow_ch_001",
            "USD",
            "2026-11-28T21:30:10Z",
            &ch_sk,
        );

        let settlement = UpfrontSettlement {
            project_id: "proj-byor-01".into(),
            project_fee_micros: 1_000_000_000,
            verified_compute_micros: 100_000_000,
            ai_share_micros: 300_000_000,
            human_residual_micros: 700_000_000,
            cap_bound_triggered: false,
        };

        let bundle = build_non_custodial_bundle(&settlement, &creator_ep, &ai_ep, 5_000_000, Some(&ch_ep)).unwrap();
        assert_eq!(bundle.custodial_held_micros, 0);
        assert_eq!(bundle.total_disbursed_micros, 1_005_000_000);
        assert_eq!(bundle.instructions.len(), 3);

        // Tampering with creator's destination bank account after signing fails immediately!
        let mut tampered_ep = creator_ep.clone();
        tampered_ep.destination_reference = "acct_attacker_stolen_0000".into();
        assert!(matches!(
            build_non_custodial_bundle(&settlement, &tampered_ep, &ai_ep, 5_000_000, Some(&ch_ep)),
            Err(PayoutRailError::InvalidEndpointSignature { .. })
        ));
    }
}
